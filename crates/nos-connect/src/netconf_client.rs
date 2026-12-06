//! NETCONF client (RFC 6241): `<hello>`, operations, RPC errors, observation of exchanges.
//!
//! The client sits on top of a [`TransportNetconf`]. It neither encodes nor interprets
//! the **data** of configuration: `edit_config` receives the exact bytes of the
//! content of `<config>` (produced by `nos_data::codec_xml`), `get_config` returns the bytes of the
//! content of `<data>` (to be decoded by `nos_data::codec_xml`). Only the NETCONF envelope
//! (`<rpc>`, `message-id`, operation parameters) is written here.
//!
//! # Session sequence
//!
//! ```text
//! client                                      device
//!   | -- SSH, netconf subsystem ------------->|
//!   | -- <hello> (capabilities, no session-id) -->|   both <hello> are sent without
//!   | <-- <hello> (capabilities, session-id) -------|   waiting for the other (RFC 6241 §8.1)
//!   |   (base:1.1 on both sides: chunks)     |
//!   | -- <rpc message-id="1"> ----------------->|
//!   | <-- <rpc-reply message-id="1"> -----------|
//!   | -- <rpc message-id="2"> ... ---------------|
//!   | -- <close-session/> ---------------------->|
//! ```
//!
//! Write sequence on a candidate datastore (M4, WP124):
//! `lock(candidate)` → `edit_config(candidate)` → `validate(candidate)` (if `:validate`) →
//! `commit` → `unlock(candidate)`. On failure after `edit_config`:
//! `discard_changes` then `unlock`.
//!
//! # Traits for M4 and M5
//!
//! M4 (`nos-txn`) and M5 (`nos-devices`) are **generic** over [`Connector`] and
//! [`DeviceSession`]; they do not import `ClientNetconf`. So their tests use a
//! test double or the simulator of `nos-testkit`.
//!
//! ```no_run
//! use nos_connect::netconf_client::{Connector, DeviceSession, NetconfConnector};
//! use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
//! use nos_data::tree::IdDatastore;
//! # async fn example() -> Result<(), nos_connect::errors::ConnectionError> {
//! let target = SshTarget::new_value(
//!     "198.51.100.7",
//!     "admin",
//!     Authentication::Password(Secret::from_env("NOS_MDP_EXEMPLE")?),
//!     HostVerification::Fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut session = NetconfConnector::new().open(&target, None).await?;
//! let _config = session.read_config(IdDatastore::Running, None).await?;
//! session.close().await?;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nos_data::defaults::CapabilityWithDefaults;
use nos_data::merge::DefaultOperation;
use nos_data::tree::IdDatastore;
use nos_yang::library::LibraryIdentifier;
use quick_xml::Reader;
use quick_xml::events::Event;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::errors::{ConnectionError, ElementInfo, RpcError, RpcErrorType, RpcLabel, RpcSeverity};
use crate::netconf_transport::{SshTarget, TransportNetconf, TransportTimeouts};
use crate::profile::{DeviceProfile, EffectiveSettings};

/// NETCONF XML namespace (RFC 6241 §3.1).
pub const NETCONF_SPACE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
/// Capability `base:1.0`.
pub const CAP_BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
/// Capability `base:1.1`.
pub const CAP_BASE_1_1: &str = "urn:ietf:params:netconf:base:1.1";
/// Capability `:writable-running`.
pub const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
/// Capability `:candidate`.
pub const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
/// Capability `:confirmed-commit` (read in J1, used in J2).
pub const CAP_CONFIRMED_COMMIT: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
/// Capability `:rollback-on-error`.
pub const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
/// Capability `:validate` (version 1.1; 1.0 is also recognized).
pub const CAP_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.1";
/// Capability `:startup`.
pub const CAP_STARTUP: &str = "urn:ietf:params:netconf:capability:startup:1.0";
/// Capability `:xpath`.
pub const CAP_XPATH: &str = "urn:ietf:params:netconf:capability:xpath:1.0";
/// Capability `ietf-netconf-monitoring` (RFC 6022), which provides `get-schema`.
pub const CAP_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";

/// Capabilities announced by the device in its `<hello>`.
///
/// The fields are public: the test doubles of M4 and M5 build a value by hand (`Default` =
/// nothing announced). Capabilities are recognized by their URI **without** its
/// parameters (`?...`); an unknown capability is kept in `all_of_them` and ignored (RFC 6241 §8).
///
/// ```
/// use nos_connect::netconf_client::Capabilities;
/// let c = Capabilities { candidate: true, validate: true, ..Capabilities::default() };
/// assert!(c.candidate && !c.writable_running);
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Capabilities {
    /// `base:1.0` announced.
    pub base_1_0: bool,
    /// `base:1.1` announced.
    pub base_1_1: bool,
    /// `:candidate`.
    pub candidate: bool,
    /// `:writable-running`.
    pub writable_running: bool,
    /// `:validate` (1.0 or 1.1).
    pub validate: bool,
    /// `:confirmed-commit` (1.0 or 1.1). Read in J1, used in J2.
    pub confirmed_commit: bool,
    /// `:rollback-on-error`.
    pub rollback_on_error: bool,
    /// `:startup`.
    pub startup: bool,
    /// `:xpath`.
    pub xpath: bool,
    /// Announced module `ietf-netconf-monitoring` (condition of `get-schema`).
    pub monitoring: bool,
    /// Capability `with-defaults` (RFC 6243 §4.3) parsed by `nos_data`, if announced. It is a
    /// **declaration** of what the device does (base mode, modes also accepted),
    /// not a request: in J1 the client never writes the parameter `with-defaults` into `get-config`
    /// nor `get`, and reads the configuration in the announced base mode.
    pub with_defaults: Option<CapabilityWithDefaults>,
    /// Capability `yang-library` (RFC 7950 §5.6.4), if announced.
    pub library: Option<LibraryIdentifier>,
    /// URIs of the announced modules (those carrying a `module=`
    /// parameter), as received, in the order of the `<hello>`.
    pub announced_modules: Vec<String>,
    /// All capabilities, as received, in the order of the `<hello>`.
    pub all_of_them: Vec<String>,
}

impl Capabilities {
    /// Parses a list of capability URIs.
    pub fn from_uris(uris: &[String]) -> Result<Capabilities, ConnectionError> {
        let mut c = Capabilities {
            all_of_them: uris.to_vec(),
            ..Capabilities::default()
        };

        for uri in uris {
            let base = uri.split('?').next().unwrap_or(uri.as_str());

            match base {
                CAP_BASE_1_0 => c.base_1_0 = true,
                CAP_BASE_1_1 => c.base_1_1 = true,
                CAP_WRITABLE_RUNNING => c.writable_running = true,
                CAP_CANDIDATE => c.candidate = true,
                CAP_CONFIRMED_COMMIT
                | "urn:ietf:params:netconf:capability:confirmed-commit:1.0" => {
                    c.confirmed_commit = true;
                }
                CAP_ROLLBACK_ON_ERROR => c.rollback_on_error = true,
                CAP_VALIDATE | "urn:ietf:params:netconf:capability:validate:1.0" => {
                    c.validate = true;
                }
                CAP_STARTUP => c.startup = true,
                CAP_XPATH => c.xpath = true,
                _ => {}
            }

            if base == CAP_MONITORING {
                c.monitoring = true;
            }

            if base == "urn:ietf:params:netconf:capability:with-defaults:1.0" {
                match CapabilityWithDefaults::parse(uri) {
                    Ok(wd) => c.with_defaults = wd,
                    Err(e) => return Err(ConnectionError::Data(e)),
                }
            }

            if uri.contains("?module=") || uri.contains("&module=") {
                c.announced_modules.push(uri.clone());
            }
        }

        c.library = parse_library_identifier(uris)?;

        Ok(c)
    }

    /// Parses a `<hello>` document (bytes of a complete message, of a
    /// test file for example). The `session-id`, if any, is ignored here.
    pub fn from_hello_xml(hello: &[u8]) -> Result<Capabilities, ConnectionError> {
        let (caps, _) = parse_hello_xml(hello)?;
        Capabilities::from_uris(&caps)
    }

    /// `true` if a received capability has this URI, parameters excluded from the comparison.
    pub fn announcement(&self, uri: &str) -> bool {
        self.all_of_them
            .iter()
            .any(|c| c.split('?').next() == Some(uri))
    }
}

/// Local parsing of the capability `yang-library`.
fn parse_library_identifier(uris: &[String]) -> Result<Option<LibraryIdentifier>, ConnectionError> {
    let mut candidate_1_1: Option<&String> = None;
    let mut candidate_1_0: Option<&String> = None;

    for u in uris {
        let base = u.split('?').next().unwrap_or(u.as_str());
        if base == "urn:ietf:params:netconf:capability:yang-library:1.1" {
            candidate_1_1 = Some(u);
        } else if base == "urn:ietf:params:netconf:capability:yang-library:1.0" {
            candidate_1_0 = Some(u);
        }
    }

    if let Some(u) = candidate_1_1 {
        let mut revision = None;
        let mut content_id = None;
        if let Some(query) = u.split('?').nth(1) {
            for param in query.split('&') {
                if let Some((key, val)) = param.split_once('=') {
                    let dec = decode_percentage(val)?;
                    if key == "revision" {
                        if revision.is_some() {
                            return Err(ConnectionError::Schema(
                                nos_yang::errors::YangError::InvalidLibrary {
                                    reason: "parameter 'revision' repeated in yang-library 1.1"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            revision = Some(dec);
                        }
                    } else if key == "content-id" {
                        if content_id.is_some() {
                            return Err(ConnectionError::Schema(
                                nos_yang::errors::YangError::InvalidLibrary {
                                    reason: "parameter 'content-id' repeated in yang-library 1.1"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            content_id = Some(dec);
                        }
                    }
                }
            }
        }
        match (revision, content_id) {
            (Some(rev), Some(cid)) => Ok(Some(LibraryIdentifier::Rfc8525 {
                revision: rev,
                content_id: cid,
            })),
            _ => Err(ConnectionError::Schema(
                nos_yang::errors::YangError::InvalidLibrary {
                    reason: "mandatory parameter missing from yang-library 1.1".to_owned(),
                },
            )),
        }
    } else if let Some(u) = candidate_1_0 {
        let mut revision = None;
        let mut module_set_id = None;
        if let Some(query) = u.split('?').nth(1) {
            for param in query.split('&') {
                if let Some((key, val)) = param.split_once('=') {
                    let dec = decode_percentage(val)?;
                    if key == "revision" {
                        if revision.is_some() {
                            return Err(ConnectionError::Schema(
                                nos_yang::errors::YangError::InvalidLibrary {
                                    reason: "parameter 'revision' repeated in yang-library 1.0"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            revision = Some(dec);
                        }
                    } else if key == "module-set-id" {
                        if module_set_id.is_some() {
                            return Err(ConnectionError::Schema(
                                nos_yang::errors::YangError::InvalidLibrary {
                                    reason:
                                        "parameter 'module-set-id' repeated in yang-library 1.0"
                                            .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            module_set_id = Some(dec);
                        }
                    }
                }
            }
        }
        match (revision, module_set_id) {
            (Some(rev), Some(msid)) => Ok(Some(LibraryIdentifier::Rfc7895 {
                revision: rev,
                module_set_id: msid,
            })),
            _ => Err(ConnectionError::Schema(
                nos_yang::errors::YangError::InvalidLibrary {
                    reason: "mandatory parameter missing from yang-library 1.0".to_owned(),
                },
            )),
        }
    } else {
        Ok(None)
    }
}

fn decode_percentage(s: &str) -> Result<String, ConnectionError> {
    let mut bytes = Vec::with_capacity(s.len());
    let mut chars = s.as_bytes().iter();
    while let Some(&b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next().copied().ok_or_else(|| {
                ConnectionError::Schema(nos_yang::errors::YangError::InvalidLibrary {
                    reason: "incomplete percent-encoding".to_owned(),
                })
            })?;
            let h2 = chars.next().copied().ok_or_else(|| {
                ConnectionError::Schema(nos_yang::errors::YangError::InvalidLibrary {
                    reason: "incomplete percent-encoding".to_owned(),
                })
            })?;
            let v1 = char_hex_val(h1).ok_or_else(|| {
                ConnectionError::Schema(nos_yang::errors::YangError::InvalidLibrary {
                    reason: "invalid hexadecimal character".to_owned(),
                })
            })?;
            let v2 = char_hex_val(h2).ok_or_else(|| {
                ConnectionError::Schema(nos_yang::errors::YangError::InvalidLibrary {
                    reason: "invalid hexadecimal character".to_owned(),
                })
            })?;
            bytes.push((v1 << 4) | v2);
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).map_err(|_| {
        ConnectionError::Schema(nos_yang::errors::YangError::InvalidLibrary {
            reason: "invalid UTF-8 string after percent-decoding".to_owned(),
        })
    })
}

fn char_hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an XML document `<hello>` and returns `(capabilities, optional session_id)`.
fn parse_hello_xml(hello: &[u8]) -> Result<(Vec<String>, Option<u32>), ConnectionError> {
    let text = std::str::from_utf8(hello).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    if text.contains("<!DOCTYPE") {
        return Err(ConnectionError::XmlInvalid {
            reason: "<!DOCTYPE declaration not allowed".to_owned(),
        });
    }

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    reader.config_mut().allow_dangling_amp = true;

    let mut buf = Vec::new();
    let mut root_found = false;
    let mut in_capabilities = false;
    let mut in_capability = false;
    let mut in_session_id = false;
    let mut capabilities = Vec::new();
    let mut ongoing_text = String::new();
    let mut session_id = None;
    let mut a_element_capabilities = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if !root_found {
                    if local.as_ref() != "hello" {
                        return Err(ConnectionError::XmlInvalid {
                            reason: format!(
                                "expected root element 'hello', found '{}'",
                                local.as_ref()
                            ),
                        });
                    }
                    let mut ns_ok = false;
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        if (k == "xmlns" || k.starts_with("xmlns:"))
                            && attr.value.as_ref() == NETCONF_SPACE
                        {
                            ns_ok = true;
                            break;
                        }
                    }
                    if !ns_ok {
                        return Err(ConnectionError::XmlInvalid {
                            reason: "missing NETCONF namespace on <hello>".to_owned(),
                        });
                    }
                    root_found = true;
                } else if local.as_ref() == "capabilities" {
                    in_capabilities = true;
                    a_element_capabilities = true;
                } else if in_capabilities && local.as_ref() == "capability" {
                    in_capability = true;
                    ongoing_text.clear();
                } else if local.as_ref() == "session-id" {
                    in_session_id = true;
                    ongoing_text.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_capability || in_session_id {
                    let dec = match quick_xml::escape::unescape(e.as_ref()) {
                        Ok(s) => s,
                        Err(_) => std::borrow::Cow::Borrowed(e.as_ref()),
                    };
                    ongoing_text.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if in_capability || in_session_id {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("invalid XML entity: {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = e.local_name();
                if local.as_ref() == "capabilities" {
                    in_capabilities = false;
                } else if in_capabilities && local.as_ref() == "capability" {
                    in_capability = false;
                    let trimmed = ongoing_text.trim();
                    if !trimmed.is_empty() {
                        capabilities.push(trimmed.to_owned());
                    }
                    ongoing_text.clear();
                } else if local.as_ref() == "session-id" {
                    in_session_id = false;
                    let trimmed = ongoing_text.trim();
                    if let Some(id) = trimmed.parse::<u32>().ok().filter(|&id| id >= 1) {
                        session_id = Some(id);
                    }
                    ongoing_text.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("XML error: {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !root_found || !a_element_capabilities {
        return Err(ConnectionError::InvalidHello {
            reason: "<capabilities> element missing from <hello>".to_owned(),
        });
    }

    Ok((capabilities, session_id))
}

/// Read filter (`<filter>`, RFC 6241 §6 and §8.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// Subtree filter: XML content of the `<filter type="subtree">`, bytes copied as is.
    Subtree(Vec<u8>),
    /// XPath filter (`<filter type="xpath" select="…"/>`); requires `:xpath`.
    XPath(String),
}

/// Parameter `test-option` of `edit-config` (RFC 6241 §8.6.5.1; requires `:validate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionTest {
    /// `test-then-set`.
    TestThenSet,
    /// `set`.
    Set,
    /// `test-only`.
    TestOnly,
}

impl OptionTest {
    fn chain(self) -> &'static str {
        match self {
            OptionTest::TestThenSet => "test-then-set",
            OptionTest::Set => "set",
            OptionTest::TestOnly => "test-only",
        }
    }
}

/// Parameter `error-option` of `edit-config` (RFC 6241 §7.2; `rollback-on-error` requires
/// `:rollback-on-error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorOption {
    /// `stop-on-error`.
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

impl ErrorOption {
    fn chain(self) -> &'static str {
        match self {
            ErrorOption::StopOnError => "stop-on-error",
            ErrorOption::ContinueOnError => "continue-on-error",
            ErrorOption::RollbackOnError => "rollback-on-error",
        }
    }
}

/// Optional parameters of `edit-config` (RFC 6241 §7.2).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OptionsEdition {
    /// `default-operation` (`merge`, `replace`, `none`).
    pub default_operation: Option<DefaultOperation>,
    /// `test-option`; requires `:validate`.
    pub test: Option<OptionTest>,
    /// `error-option`; `RollbackOnError` requires `:rollback-on-error`.
    pub error: Option<ErrorOption>,
}

/// Exchange observer, to prove what is actually sent.
pub trait ExchangeObserver: Send + Sync {
    /// Complete message sent to the device (without splitting).
    fn sent(&self, message: &[u8]);
    /// Complete message received from the device (without splitting).
    fn received(&self, message: &[u8]);
}

/// Type-erasure trait for the underlying transport.
trait TransportClient: Send {
    fn send_msg<'a>(
        &'a mut self,
        body: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send + 'a>>;

    fn receive_message<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ConnectionError>> + Send + 'a>>;

    fn close_transport(
        self: Box<Self>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send>>;
}

impl<F> TransportClient for TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn send_msg<'a>(
        &'a mut self,
        body: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send + 'a>> {
        Box::pin(self.send(body))
    }

    fn receive_message<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ConnectionError>> + Send + 'a>> {
        Box::pin(self.receive())
    }

    fn close_transport(
        self: Box<Self>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send>> {
        Box::pin((*self).close())
    }
}

/// Client of an open NETCONF session.
pub struct ClientNetconf {
    transport: Option<Box<dyn TransportClient>>,
    capabilities: Capabilities,
    id_session: u32,
    usable: bool,
    next_message_id: u32,
    last_warnings: Vec<RpcError>,
    observer: Option<Arc<dyn ExchangeObserver>>,
    device_name: String,
    settings: Option<EffectiveSettings>,
    timeouts: TransportTimeouts,
}

impl ClientNetconf {
    /// Opens the session: sends the client's `<hello>` **without waiting** for the server's, reads
    /// the server's `<hello>`, chooses the base version, switches to chunks if `base:1.1` is common.
    pub async fn open<F>(
        transport: TransportNetconf<F>,
        capabilities_client: &[String],
    ) -> Result<ClientNetconf, ConnectionError>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::open_with_observer(transport, capabilities_client, None).await
    }

    /// As [`ClientNetconf::open`], with an observer that also sees both `<hello>`.
    pub async fn open_with_observer<F>(
        mut transport: TransportNetconf<F>,
        capabilities_client: &[String],
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let dev_name = transport.name().to_owned();
        let timeouts = transport.timeouts();

        let client_a_base = capabilities_client
            .iter()
            .any(|c| c == CAP_BASE_1_0 || c == CAP_BASE_1_1);
        if !client_a_base {
            return Err(ConnectionError::Operation {
                device: dev_name,
                operation: "hello".to_owned(),
                source: Box::new(ConnectionError::InvalidHello {
                    reason: "no base capability announced by the client".to_owned(),
                }),
            });
        }

        let mut hello_client = format!("<hello xmlns=\"{NETCONF_SPACE}\"><capabilities>");
        for c in capabilities_client {
            hello_client.push_str("<capability>");
            hello_client.push_str(&escape_text(c));
            hello_client.push_str("</capability>");
        }
        hello_client.push_str("</capabilities></hello>");

        let client_bytes = hello_client.as_bytes();
        if let Some(ref observation) = observer {
            observation.sent(client_bytes);
        }

        let send_result = transport.send(client_bytes).await;
        if let Err(e) = send_result {
            return Err(ConnectionError::Operation {
                device: dev_name,
                operation: "hello".to_owned(),
                source: Box::new(e),
            });
        }

        let received = match transport.receive().await {
            Ok(msg) => msg,
            Err(e) => {
                let err_final = if let ConnectionError::TimeoutExceeded { .. } = e {
                    ConnectionError::TimeoutExceeded {
                        operation: "hello".to_owned(),
                        duration: timeouts.response,
                    }
                } else {
                    e
                };
                return Err(ConnectionError::Operation {
                    device: dev_name,
                    operation: "hello".to_owned(),
                    source: Box::new(err_final),
                });
            }
        };

        if let Some(ref observation) = observer {
            observation.received(&received);
        }

        let (serveur_caps, session_id_opt) = match parse_hello_xml(&received) {
            Ok(r) => r,
            Err(e) => {
                return Err(ConnectionError::Operation {
                    device: dev_name,
                    operation: "hello".to_owned(),
                    source: Box::new(e),
                });
            }
        };

        let session_id = match session_id_opt {
            Some(id) if id >= 1 => id,
            _ => {
                return Err(ConnectionError::Operation {
                    device: dev_name,
                    operation: "hello".to_owned(),
                    source: Box::new(ConnectionError::InvalidHello {
                        reason: "session-id missing or null in the server <hello>".to_owned(),
                    }),
                });
            }
        };

        let cap_server = match Capabilities::from_uris(&serveur_caps) {
            Ok(c) => c,
            Err(e) => {
                return Err(ConnectionError::Operation {
                    device: dev_name,
                    operation: "hello".to_owned(),
                    source: Box::new(e),
                });
            }
        };

        let client_a_1_1 = capabilities_client.iter().any(|c| c == CAP_BASE_1_1);
        let client_a_1_0 = capabilities_client.iter().any(|c| c == CAP_BASE_1_0);

        let common_1_1 = client_a_1_1 && cap_server.base_1_1;
        let common_1_0 = client_a_1_0 && cap_server.base_1_0;

        if !common_1_1 && !common_1_0 {
            return Err(ConnectionError::Operation {
                device: dev_name,
                operation: "hello".to_owned(),
                source: Box::new(ConnectionError::NoCommonVersion),
            });
        }

        if common_1_1 {
            transport.pass_chunks();
        }

        Ok(ClientNetconf {
            transport: Some(Box::new(transport)),
            capabilities: cap_server,
            id_session: session_id,
            usable: true,
            next_message_id: 1,
            last_warnings: Vec::new(),
            observer,
            device_name: dev_name,
            settings: None,
            timeouts,
        })
    }

    /// Attaches an observer for the following messages (replaces the previous one).
    pub fn with_observer(mut self, observer: Arc<dyn ExchangeObserver>) -> ClientNetconf {
        self.observer = Some(observer);
        self
    }

    /// Gives the device a name for errors (by default the transport name).
    pub fn with_name(mut self, name: &str) -> ClientNetconf {
        self.device_name = name.to_owned();
        self
    }

    /// Capabilities announced by the device.
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Profile settings computed at opening.
    pub fn settings(&self) -> Option<&EffectiveSettings> {
        self.settings.as_ref()
    }

    /// Attaches settings to a client opened by hand (tests).
    pub fn with_settings(mut self, settings: EffectiveSettings) -> ClientNetconf {
        self.settings = Some(settings);
        self
    }

    /// `session-id` given by the device in its `<hello>`.
    pub fn id_session(&self) -> u32 {
        self.id_session
    }

    /// `true` as long as the session can be used.
    pub fn is_usable(&self) -> bool {
        self.usable
    }

    /// Warnings of the last successful operation.
    pub fn last_warnings(&self) -> &[RpcError] {
        &self.last_warnings
    }

    /// Runs a complete RPC exchange with handling of the `message-id`, timeouts, cancellation and observation.
    async fn execute_rpc(
        &mut self,
        operation: &str,
        rpc_body: &[u8],
    ) -> Result<Vec<u8>, ConnectionError> {
        if !self.usable {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: operation.to_owned(),
                source: Box::new(ConnectionError::ClosedSession),
            });
        }

        self.last_warnings.clear();

        let msg_id = self.next_message_id;
        self.next_message_id = self.next_message_id.saturating_add(1);

        let mut request =
            format!("<rpc message-id=\"{msg_id}\" xmlns=\"{NETCONF_SPACE}\">").into_bytes();
        request.extend_from_slice(rpc_body);
        request.extend_from_slice(b"</rpc>");

        if let Some(ref observation) = self.observer {
            observation.sent(&request);
        }

        struct InvalidationGuard<'a> {
            usable: &'a mut bool,
            deactivate: bool,
        }
        impl<'a> Drop for InvalidationGuard<'a> {
            fn drop(&mut self) {
                if !self.deactivate {
                    *self.usable = false;
                }
            }
        }

        let mut guard = InvalidationGuard {
            usable: &mut self.usable,
            deactivate: false,
        };

        let transport = match self.transport.as_mut() {
            Some(t) => t,
            None => {
                guard.deactivate = true;
                return Err(ConnectionError::Operation {
                    device: self.device_name.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(ConnectionError::ClosedSession),
                });
            }
        };

        let send_result = transport.send_msg(&request).await;

        if let Err(e) = send_result {
            *guard.usable = false;
            let err = if let ConnectionError::TimeoutExceeded { .. } = e {
                ConnectionError::TimeoutExceeded {
                    operation: operation.to_owned(),
                    duration: self.timeouts.response,
                }
            } else {
                e
            };
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: operation.to_owned(),
                source: Box::new(err),
            });
        }

        let received = match transport.receive_message().await {
            Ok(msg) => msg,
            Err(e) => {
                *guard.usable = false;
                let err = if let ConnectionError::TimeoutExceeded { .. } = e {
                    ConnectionError::TimeoutExceeded {
                        operation: operation.to_owned(),
                        duration: self.timeouts.response,
                    }
                } else {
                    e
                };
                return Err(ConnectionError::Operation {
                    device: self.device_name.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(err),
                });
            }
        };

        if let Some(ref observation) = self.observer {
            observation.received(&received);
        }

        let analysis_response = parse_rpc_response(&received, msg_id, &self.device_name);
        match analysis_response {
            Ok(response) => {
                guard.deactivate = true;
                self.last_warnings = response.warnings;
                Ok(response.raw_content)
            }
            Err(e) => {
                if let ConnectionError::Rpc { .. } = e {
                    guard.deactivate = true;
                } else {
                    *guard.usable = false;
                }
                Err(ConnectionError::Operation {
                    device: self.device_name.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(e),
                })
            }
        }
    }

    fn verify_datastore(&self, ds: IdDatastore, op: &str) -> Result<&'static str, ConnectionError> {
        match ds {
            IdDatastore::Running => Ok("running"),
            IdDatastore::Candidate => {
                if !self.capabilities.candidate {
                    return Err(ConnectionError::Operation {
                        device: self.device_name.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ConnectionError::AbsentCapability {
                            capability: ":candidate".to_owned(),
                        }),
                    });
                }
                Ok("candidate")
            }
            IdDatastore::Startup => {
                if !self.capabilities.startup {
                    return Err(ConnectionError::Operation {
                        device: self.device_name.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ConnectionError::AbsentCapability {
                            capability: ":startup".to_owned(),
                        }),
                    });
                }
                Ok("startup")
            }
            IdDatastore::Intended => Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: op.to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: "datastore intended".to_owned(),
                }),
            }),
            IdDatastore::Operational => Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: op.to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: "datastore operational".to_owned(),
                }),
            }),
        }
    }

    /// `<get-config>` (RFC 6241 §7.1). Returns the inside of `<data>`.
    pub async fn get_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        let ds_name = self.verify_datastore(source, "get-config")?;

        let mut body = format!("<get-config><source><{ds_name}/></source>").into_bytes();
        if let Some(f) = filter {
            self.write_filter(&mut body, f, "get-config")?;
        }
        log_read_filter(&self.device_name, "get-config", filter);
        body.extend_from_slice(b"</get-config>");

        let rpc_response = self.execute_rpc("get-config", &body).await?;
        extract_data_with_namespaces(&rpc_response, &self.device_name, "get-config")
    }

    /// `<get>` (RFC 6241 §7.7): configuration and state. Returns the inside of `<data>`.
    pub async fn get(&mut self, filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        let mut body = b"<get>".to_vec();
        if let Some(f) = filter {
            self.write_filter(&mut body, f, "get")?;
        }
        log_read_filter(&self.device_name, "get", filter);
        body.extend_from_slice(b"</get>");

        let rpc_response = self.execute_rpc("get", &body).await?;
        extract_data_with_namespaces(&rpc_response, &self.device_name, "get")
    }

    fn write_filter(&self, buf: &mut Vec<u8>, f: &Filter, op: &str) -> Result<(), ConnectionError> {
        match f {
            Filter::Subtree(bytes) => {
                buf.extend_from_slice(b"<filter type=\"subtree\">");
                buf.extend_from_slice(bytes);
                buf.extend_from_slice(b"</filter>");
                Ok(())
            }
            Filter::XPath(select) => {
                if !self.capabilities.xpath {
                    return Err(ConnectionError::Operation {
                        device: self.device_name.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ConnectionError::AbsentCapability {
                            capability: ":xpath".to_owned(),
                        }),
                    });
                }
                let escaped = escape_attribute(select);
                buf.extend_from_slice(
                    format!("<filter type=\"xpath\" select=\"{escaped}\"/>").as_bytes(),
                );
                Ok(())
            }
        }
    }

    /// `<edit-config>` (RFC 6241 §7.2). `config` is the exact content of `<config>`: no byte is modified.
    pub async fn edit_config(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        if config.is_empty() {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ConnectionError::XmlInvalid {
                    reason: "empty <config> payload refused".to_owned(),
                }),
            });
        }

        let ds_name = self.verify_datastore(target, "edit-config")?;

        if target == IdDatastore::Running && !self.capabilities.writable_running {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":writable-running".to_owned(),
                }),
            });
        }

        if options.test.is_some() && !self.capabilities.validate {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":validate".to_owned(),
                }),
            });
        }

        if options.error == Some(ErrorOption::RollbackOnError)
            && !self.capabilities.rollback_on_error
        {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":rollback-on-error".to_owned(),
                }),
            });
        }

        let mut body = format!("<edit-config><target><{ds_name}/></target>");
        if let Some(op_def) = options.default_operation {
            body.push_str(&format!(
                "<default-operation>{}</default-operation>",
                op_def.xml_name()
            ));
        }
        if let Some(t) = options.test {
            body.push_str(&format!("<test-option>{}</test-option>", t.chain()));
        }
        if let Some(err) = options.error {
            body.push_str(&format!("<error-option>{}</error-option>", err.chain()));
        }

        body.push_str("<config>");
        let mut body_bytes = body.into_bytes();
        body_bytes.extend_from_slice(config);
        body_bytes.extend_from_slice(b"</config></edit-config>");

        let response = self.execute_rpc("edit-config", &body_bytes).await?;
        verify_response_ok(&response, &self.device_name, "edit-config")
    }

    /// `<lock>` (RFC 6241 §7.5).
    pub async fn lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        let ds_name = self.verify_datastore(target, "lock")?;
        let body = format!("<lock><target><{ds_name}/></target></lock>");
        let response = self.execute_rpc("lock", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "lock")
    }

    /// `<unlock>` (RFC 6241 §7.6).
    pub async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        let ds_name = self.verify_datastore(target, "unlock")?;
        let body = format!("<unlock><target><{ds_name}/></target></unlock>");
        let response = self.execute_rpc("unlock", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "unlock")
    }

    /// `<commit/>` (RFC 6241 §8.3.4.1). Without `confirmed` in J1.
    pub async fn commit(&mut self) -> Result<(), ConnectionError> {
        if !self.capabilities.candidate {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "commit".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":candidate".to_owned(),
                }),
            });
        }
        let response = self.execute_rpc("commit", b"<commit/>").await?;
        verify_response_ok(&response, &self.device_name, "commit")
    }

    /// Confirmed commit (RFC 6241 §8.4.1): `<commit><confirmed/><confirm-timeout>N</confirm-timeout>`
    /// followed by `<persist>Day</persist>` if `persist` is given; `N` is the timeout in whole seconds.
    ///
    /// Local checks, sending nothing: capability `:confirmed-commit` announced (otherwise
    /// `AbsentCapability`), timeout of at least one second and non-empty token (otherwise `DeniedOperation`).
    /// The token is XML-escaped.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// use std::time::Duration;
    /// let _ = client.confirmed_commit(Duration::from_secs(90), Some("mon-jeton")).await;
    /// # }
    /// ```
    pub async fn confirmed_commit(
        &mut self,
        timeout: Duration,
        persist: Option<&str>,
    ) -> Result<(), ConnectionError> {
        if !self.capabilities.confirmed_commit {
            return Err(confirmed_capacity_error(
                &self.device_name,
                "commit",
                "confirmed-commit",
            ));
        }
        if timeout < Duration::from_secs(1) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "the confirmation timeout must be at least one second",
            ));
        }
        if persist.is_some_and(str::is_empty) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "the persist token cannot be empty",
            ));
        }
        if persist.is_some() && !self.capabilities.announcement(CAP_CONFIRMED_COMMIT) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "persist requires the confirmed-commit:1.1 capability",
            ));
        }

        let seconds = timeout
            .as_secs()
            .saturating_add(u64::from(timeout.subsec_nanos() > 0));
        let mut body = format!("<commit><confirmed/><confirm-timeout>{seconds}</confirm-timeout>");
        if let Some(token) = persist {
            body.push_str("<persist>");
            body.push_str(&escape_text(token));
            body.push_str("</persist>");
        }
        body.push_str("</commit>");
        let response = self.execute_rpc("commit", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "commit")
    }

    /// Confirms a confirmed commit: `<commit/>` without `persist_id` (same session), otherwise
    /// `<commit><persist-id>Day</persist-id></commit>` (RFC 6241 §8.4.1). Same local checks.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// let _ = client.confirm_commit(Some("mon-jeton")).await;
    /// # }
    /// ```
    pub async fn confirm_commit(
        &mut self,
        persist_id: Option<&str>,
    ) -> Result<(), ConnectionError> {
        if !self.capabilities.confirmed_commit {
            return Err(confirmed_capacity_error(
                &self.device_name,
                "commit",
                "confirmed-commit",
            ));
        }
        if persist_id.is_some_and(str::is_empty) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "the persist-id token cannot be empty",
            ));
        }
        if persist_id.is_some() && !self.capabilities.announcement(CAP_CONFIRMED_COMMIT) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "persist-id requires the confirmed-commit:1.1 capability",
            ));
        }

        let body = match persist_id {
            Some(token) => format!(
                "<commit><persist-id>{}</persist-id></commit>",
                escape_text(token)
            ),
            None => "<commit/>".to_owned(),
        };
        let response = self.execute_rpc("commit", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "commit")
    }

    /// Cancels a confirmed commit: `<cancel-commit/>` or
    /// `<cancel-commit><persist-id>Day</persist-id></cancel-commit>` (RFC 6241 §8.4.4.1). Requires
    /// `:confirmed-commit:1.1` (otherwise `AbsentCapability`).
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// let _ = client.cancel_commit(None).await;
    /// # }
    /// ```
    pub async fn cancel_commit(&mut self, persist_id: Option<&str>) -> Result<(), ConnectionError> {
        if !self.capabilities.announcement(CAP_CONFIRMED_COMMIT) {
            return Err(confirmed_capacity_error(
                &self.device_name,
                "cancel-commit",
                "confirmed-commit:1.1",
            ));
        }
        if persist_id.is_some_and(str::is_empty) {
            return Err(operation_denied_error(
                &self.device_name,
                "cancel-commit",
                "the persist-id token cannot be empty",
            ));
        }
        let body = match persist_id {
            Some(token) => format!(
                "<cancel-commit><persist-id>{}</persist-id></cancel-commit>",
                escape_text(token)
            ),
            None => "<cancel-commit/>".to_owned(),
        };
        let response = self.execute_rpc("cancel-commit", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "cancel-commit")
    }

    /// Extends a wait: confirmed commit that follows, identifying the existing wait by its
    /// `persist-id` (RFC 6241 §8.4.1):
    /// `<commit><confirmed/><confirm-timeout>N</confirm-timeout><persist-id>Day</persist-id>[<persist>NJ</persist>]</commit>`.
    /// Same local checks as `confirmed_commit`; `persist_id` empty: `DeniedOperation`.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// use std::time::Duration;
    /// let _ = client.commit_confirmed_extended(Duration::from_secs(120), "mon-jeton", None).await;
    /// # }
    /// ```
    pub async fn commit_confirmed_extended(
        &mut self,
        timeout: Duration,
        persist_id: &str,
        new_token: Option<&str>,
    ) -> Result<(), ConnectionError> {
        if !self.capabilities.announcement(CAP_CONFIRMED_COMMIT) {
            return Err(confirmed_capacity_error(
                &self.device_name,
                "commit",
                "confirmed-commit:1.1",
            ));
        }
        if timeout < Duration::from_secs(1) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "the confirmation timeout must be at least one second",
            ));
        }
        if persist_id.is_empty() || new_token.is_some_and(str::is_empty) {
            return Err(operation_denied_error(
                &self.device_name,
                "commit",
                "the persist-id and optional persist tokens cannot be empty",
            ));
        }

        let seconds = timeout
            .as_secs()
            .saturating_add(u64::from(timeout.subsec_nanos() > 0));
        let mut body = format!(
            "<commit><confirmed/><confirm-timeout>{seconds}</confirm-timeout><persist-id>{}</persist-id>",
            escape_text(persist_id),
        );
        if let Some(token) = new_token {
            body.push_str("<persist>");
            body.push_str(&escape_text(token));
            body.push_str("</persist>");
        }
        body.push_str("</commit>");
        let response = self.execute_rpc("commit", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "commit")
    }

    /// `<discard-changes/>` (RFC 6241 §8.3.4.2).
    pub async fn discard_changes(&mut self) -> Result<(), ConnectionError> {
        if !self.capabilities.candidate {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "discard-changes".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":candidate".to_owned(),
                }),
            });
        }
        let response = self
            .execute_rpc("discard-changes", b"<discard-changes/>")
            .await?;
        verify_response_ok(&response, &self.device_name, "discard-changes")
    }

    /// `<validate>` of a datastore (RFC 6241 §8.6.4.1).
    pub async fn validate(&mut self, source: IdDatastore) -> Result<(), ConnectionError> {
        if !self.capabilities.validate {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "validate".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":validate".to_owned(),
                }),
            });
        }
        let ds_name = self.verify_datastore(source, "validate")?;
        let body = format!("<validate><source><{ds_name}/></source></validate>");
        let response = self.execute_rpc("validate", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "validate")
    }

    /// `<close-session/>` (RFC 6241 §7.8), then closing of the transport.
    pub async fn close_session(mut self) -> Result<(), ConnectionError> {
        let t = match self.transport.take() {
            Some(t) => t,
            None => return Ok(()),
        };

        if !self.usable {
            let _ = t.close_transport().await;
            return Ok(());
        }

        self.transport = Some(t);
        let res = self.execute_rpc("close-session", b"<close-session/>").await;
        if let Some(t) = self.transport.take() {
            let _ = t.close_transport().await;
        }

        match res {
            Ok(rep) => verify_response_ok(&rep, &self.device_name, "close-session"),
            Err(e) => Err(e),
        }
    }

    /// `<copy-config>` (RFC 6241 §7.3) between two datastores.
    pub async fn copy_config(
        &mut self,
        source: IdDatastore,
        target: IdDatastore,
    ) -> Result<(), ConnectionError> {
        let source_name = self.verify_datastore(source, "copy-config")?;
        let target_name = self.verify_datastore(target, "copy-config")?;

        if source == target {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "copy-config".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation {
                    reason: "copy-config source and target are identical".to_owned(),
                }),
            });
        }

        if target == IdDatastore::Running && !self.capabilities.writable_running {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "copy-config".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: ":writable-running".to_owned(),
                }),
            });
        }

        let body = format!(
            "<copy-config><target><{target_name}/></target><source><{source_name}/></source></copy-config>"
        );
        let response = self.execute_rpc("copy-config", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "copy-config")
    }

    /// `<delete-config>` (RFC 6241 §7.4).
    pub async fn delete_config(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        if target == IdDatastore::Running {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "delete-config".to_owned(),
                source: Box::new(ConnectionError::DeniedOperation {
                    reason: "deletion not allowed for the running datastore".to_owned(),
                }),
            });
        }

        let target_name = self.verify_datastore(target, "delete-config")?;
        let body = format!("<delete-config><target><{target_name}/></target></delete-config>");
        let response = self.execute_rpc("delete-config", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "delete-config")
    }

    /// `<kill-session>` of another session (RFC 6241 §7.9).
    pub async fn kill_session(&mut self, id: u32) -> Result<(), ConnectionError> {
        let body = format!("<kill-session><session-id>{id}</session-id></kill-session>");
        let response = self.execute_rpc("kill-session", body.as_bytes()).await?;
        verify_response_ok(&response, &self.device_name, "kill-session")
    }

    /// `<get-schema>` (RFC 6022 §3.1). Returns the module text (content of `<data>`, entities decoded).
    pub async fn get_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ConnectionError> {
        if !self.capabilities.monitoring {
            return Err(ConnectionError::Operation {
                device: self.device_name.clone(),
                operation: "get-schema".to_owned(),
                source: Box::new(ConnectionError::AbsentCapability {
                    capability: "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring".to_owned(),
                }),
            });
        }

        let mut body = format!(
            "<get-schema xmlns=\"{CAP_MONITORING}\"><identifier>{}</identifier>",
            escape_text(identifier)
        );
        if let Some(v) = version {
            body.push_str(&format!("<version>{}</version>", escape_text(v)));
        }
        body.push_str(&format!(
            "<format>{}</format></get-schema>",
            escape_text(format)
        ));

        let response = self.execute_rpc("get-schema", body.as_bytes()).await?;
        extract_schema_text(&response, &self.device_name, "get-schema")
    }

    /// Sends a body of any `<rpc>` and returns the inside of the `<rpc-reply>`.
    pub async fn rpc_raw(&mut self, content: &[u8]) -> Result<Vec<u8>, ConnectionError> {
        let response = self.execute_rpc("rpc-brut", content).await?;
        extract_rpc_reply_body(&response, &self.device_name, "rpc-brut")
    }
}

/// Logs which data roots a read asks for. Only the qualified names of the top-level filter elements
/// are written (never the filter body, whose selection nodes may carry configuration values).
fn log_read_filter(device: &str, operation: &str, filter: Option<&Filter>) {
    let filter = match filter {
        Some(Filter::Subtree(xml)) => format!("subtree roots [{}]", subtree_roots(xml).join(", ")),
        Some(Filter::XPath(_)) => "xpath (expression not logged)".to_owned(),
        None => "no filter".to_owned(),
    };
    tracing::debug!(
        target: "nos_devices::sync",
        device,
        operation,
        filter = %filter,
        "sending NETCONF read filter"
    );
}

/// Qualified names (`name (namespace)`) of the top-level elements of a subtree filter.
fn subtree_roots(xml: &[u8]) -> Vec<String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(xml);
    let mut depth = 0usize;
    let mut roots = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if depth == 0 {
                    roots.push(root_name(&e));
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if depth == 0 {
                    roots.push(root_name(&e));
                }
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
        buf.clear();
    }
    roots
}

fn root_name(e: &quick_xml::events::BytesStart<'_>) -> String {
    let name = e.local_name().as_ref().to_owned();
    let namespace = e
        .attributes()
        .flatten()
        .find(|a| a.key.as_ref() == "xmlns")
        .map(|a| a.value.into_owned());
    match namespace {
        Some(ns) => format!("{name} ({ns})"),
        None => name,
    }
}

fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn confirmed_capacity_error(device: &str, operation: &str, capability: &str) -> ConnectionError {
    ConnectionError::Operation {
        device: device.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(ConnectionError::AbsentCapability {
            capability: capability.to_owned(),
        }),
    }
}

fn operation_denied_error(device: &str, operation: &str, reason: &str) -> ConnectionError {
    ConnectionError::Operation {
        device: device.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(ConnectionError::DeniedOperation {
            reason: reason.to_owned(),
        }),
    }
}

fn escape_attribute(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

struct RpcResponseAnalysis {
    raw_content: Vec<u8>,
    warnings: Vec<RpcError>,
}

/// Returns `true` if `xml` contains a lexical `<!DOCTYPE` declaration outside
/// comments (`<!-- ... -->`), `<![CDATA[ ... ]]>`, processing instructions (`<? ... ?>`),
/// and quoted tag attribute values (`'...'` / `"..."`).
fn contains_doctype_declaration(xml: &str) -> bool {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        if rest.starts_with(b"<!--") {
            i += 4;
            while i + 3 <= len && &bytes[i..i + 3] != b"-->" {
                i += 1;
            }
            i = (i + 3).min(len);
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            i += 9;
            while i + 3 <= len && &bytes[i..i + 3] != b"]]>" {
                i += 1;
            }
            i = (i + 3).min(len);
            continue;
        }
        if rest.starts_with(b"<?") {
            i += 2;
            while i + 2 <= len && &bytes[i..i + 2] != b"?>" {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if rest.len() >= 9
            && rest.starts_with(b"<!")
            && rest[2..9].eq_ignore_ascii_case(b"DOCTYPE")
            && rest
                .get(9)
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'[')
        {
            return true;
        }
        // Normal tag `<...>` or other `<!...>`: advance to closing `>`, skipping quoted attributes.
        i += 1;
        let mut quote: Option<u8> = None;
        while i < len {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
            } else if b == b'>' {
                i += 1;
                break;
            }
            i += 1;
        }
    }
    false
}

/// Parses a complete `<rpc-reply>` and checks the `message-id` and any `<rpc-error>`.
fn parse_rpc_response(
    xml: &[u8],
    expected_id: u32,
    device_name: &str,
) -> Result<RpcResponseAnalysis, ConnectionError> {
    let text = std::str::from_utf8(xml).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8 in the response: {e}"),
    })?;

    if contains_doctype_declaration(text) {
        return Err(ConnectionError::XmlInvalid {
            reason: "<!DOCTYPE declaration not allowed in <rpc-reply>".to_owned(),
        });
    }

    let mut reader = Reader::from_str(text);
    let mut buf = Vec::new();
    let mut root_found = false;
    let mut received_message_id = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: "<!DOCTYPE declaration not allowed in <rpc-reply>".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if local.as_ref() == "rpc-reply" {
                    root_found = true;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "message-id" {
                            received_message_id = Some(attr.value.as_ref().to_owned());
                            break;
                        }
                    }
                    break;
                } else {
                    return Err(ConnectionError::UnexpectedResponse {
                        expected: expected_id.to_string(),
                        received: None,
                        errors: Vec::new(),
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("XML error: {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !root_found {
        return Err(ConnectionError::UnexpectedResponse {
            expected: expected_id.to_string(),
            received: None,
            errors: Vec::new(),
        });
    }

    let id_chain = expected_id.to_string();
    let id_matches = received_message_id.as_deref() == Some(&id_chain);

    let errors = extract_rpc_errors(xml)?;

    if !id_matches {
        return Err(ConnectionError::UnexpectedResponse {
            expected: expected_id.to_string(),
            received: received_message_id,
            errors,
        });
    }

    let at_least_one_error = errors.iter().any(|e| e.severity == RpcSeverity::Error);
    if at_least_one_error {
        return Err(ConnectionError::Rpc {
            device: device_name.to_owned(),
            errors,
        });
    }

    Ok(RpcResponseAnalysis {
        raw_content: xml.to_vec(),
        warnings: errors,
    })
}

/// Parses the `<rpc-error>` elements of a `<rpc-reply>`.
pub(crate) fn extract_rpc_errors(xml: &[u8]) -> Result<Vec<RpcError>, ConnectionError> {
    let text = std::str::from_utf8(xml).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    reader.config_mut().allow_dangling_amp = true;

    let mut buf = Vec::new();
    let mut errors = Vec::new();
    let mut in_rpc_error = false;
    let mut depth = 0usize;
    let mut rpc_reply_depth: Option<usize> = None;
    let mut rpc_error_depth: Option<usize> = None;

    let mut field_current: Option<String> = None;
    let mut ongoing_text = String::new();

    let mut cur_type = RpcErrorType::Application;
    let mut cur_tag = RpcLabel::OperationFailed;
    let mut cur_sev = RpcSeverity::Error;
    let mut cur_app_tag = None;
    let mut cur_path = None;
    let mut cur_message = None;
    let mut cur_info = Vec::new();

    let mut in_error_info = false;
    let mut element_info_name = None;
    let mut element_info_ns = None;
    let mut element_info_pos_start = 0;
    let mut element_info_depth = 0;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let local_name = local.as_ref().to_owned();

                if rpc_reply_depth.is_none() && local.as_ref() == "rpc-reply" {
                    rpc_reply_depth = Some(depth);
                } else if !in_rpc_error
                    && rpc_reply_depth == Some(depth.saturating_sub(1))
                    && local.as_ref() == "rpc-error"
                {
                    in_rpc_error = true;
                    rpc_error_depth = Some(depth);
                    cur_type = RpcErrorType::Application;
                    cur_tag = RpcLabel::OperationFailed;
                    cur_sev = RpcSeverity::Error;
                    cur_app_tag = None;
                    cur_path = None;
                    cur_message = None;
                    cur_info.clear();
                    in_error_info = false;
                } else if in_rpc_error {
                    if !in_error_info {
                        if local.as_ref() == "error-info" {
                            in_error_info = true;
                        } else {
                            field_current = Some(local_name);
                            ongoing_text.clear();
                        }
                    } else if element_info_depth == 0 {
                        element_info_name = Some(local_name);
                        element_info_ns = None;
                        for a in e.attributes().flatten() {
                            let k = a.key.as_ref();
                            if k == "xmlns" {
                                element_info_ns = Some(a.value.as_ref().to_owned());
                            }
                        }
                        element_info_pos_start = reader.buffer_position() as usize;
                        element_info_depth = 1;
                        ongoing_text.clear();
                    } else {
                        element_info_depth += 1;
                    }
                }
                depth += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if !in_rpc_error
                    && rpc_reply_depth == Some(depth.saturating_sub(1))
                    && local.as_ref() == "rpc-error"
                {
                    errors.push(RpcError {
                        error_type: RpcErrorType::Application,
                        label: RpcLabel::OperationFailed,
                        severity: RpcSeverity::Error,
                        label_app: None,
                        path: None,
                        message: None,
                        info: Vec::new(),
                    });
                } else if in_rpc_error && in_error_info && element_info_depth == 0 {
                    let local_name = local.as_ref().to_owned();
                    let mut ns = None;
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == "xmlns" {
                            ns = Some(a.value.as_ref().to_owned());
                        }
                    }
                    cur_info.push(ElementInfo {
                        name: local_name,
                        namespace: ns,
                        content: String::new(),
                    });
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_rpc_error {
                    let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("invalid XML entity: {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if in_rpc_error {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("invalid XML entity: {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let local = e.local_name();

                if in_rpc_error && rpc_error_depth == Some(depth) && local.as_ref() == "rpc-error" {
                    in_rpc_error = false;
                    rpc_error_depth = None;
                    errors.push(RpcError {
                        error_type: cur_type.clone(),
                        label: cur_tag.clone(),
                        severity: cur_sev,
                        label_app: cur_app_tag.take(),
                        path: cur_path.take(),
                        message: cur_message.take(),
                        info: cur_info.clone(),
                    });
                } else if in_rpc_error {
                    if in_error_info {
                        if element_info_depth > 1 {
                            element_info_depth -= 1;
                        } else if element_info_depth == 1 {
                            element_info_depth = 0;
                            let end_pos = pos_before;
                            let raw_content = if end_pos >= element_info_pos_start {
                                &text[element_info_pos_start..end_pos]
                            } else {
                                ""
                            };
                            let content = if raw_content.contains('<') {
                                raw_content.trim().to_owned()
                            } else {
                                ongoing_text.trim().to_owned()
                            };

                            if let Some(name) = element_info_name.take() {
                                cur_info.push(ElementInfo {
                                    name,
                                    namespace: element_info_ns.take(),
                                    content,
                                });
                            }
                            ongoing_text.clear();
                        } else if local.as_ref() == "error-info" {
                            in_error_info = false;
                        }
                    } else if let Some(ref c) = field_current {
                        let txt = ongoing_text.trim();
                        match c.as_str() {
                            "error-type" => cur_type = RpcErrorType::from_text(txt),
                            "error-tag" => cur_tag = RpcLabel::from_text(txt),
                            "error-severity" => {
                                cur_sev = if txt == "warning" {
                                    RpcSeverity::Warning
                                } else {
                                    RpcSeverity::Error
                                };
                            }
                            "error-app-tag" => cur_app_tag = Some(txt.to_owned()),
                            "error-path" => cur_path = Some(txt.to_owned()),
                            "error-message" => cur_message = Some(txt.to_owned()),
                            _ => {}
                        }
                        field_current = None;
                        ongoing_text.clear();
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("XML error: {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(errors)
}

/// Checks that an RPC reply contains `<ok/>`.
fn verify_response_ok(response: &[u8], device_name: &str, op: &str) -> Result<(), ConnectionError> {
    let text = std::str::from_utf8(response).map_err(|e| ConnectionError::Operation {
        device: device_name.to_owned(),
        operation: op.to_owned(),
        source: Box::new(ConnectionError::XmlInvalid {
            reason: format!("invalid UTF-8: {e}"),
        }),
    })?;

    let mut reader = Reader::from_str(text);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut rpc_reply_depth: Option<usize> = None;
    let mut ok_found = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if rpc_reply_depth.is_none() && local.as_ref() == "rpc-reply" {
                    rpc_reply_depth = Some(depth);
                } else if rpc_reply_depth == Some(depth.saturating_sub(1)) && local.as_ref() == "ok"
                {
                    ok_found = true;
                }
                depth += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if rpc_reply_depth == Some(depth.saturating_sub(1)) && local.as_ref() == "ok" {
                    ok_found = true;
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::Operation {
                    device: device_name.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ConnectionError::XmlInvalid {
                        reason: format!("XML error: {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if ok_found {
        Ok(())
    } else {
        Err(ConnectionError::Operation {
            device: device_name.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ConnectionError::XmlInvalid {
                reason: "<ok/> element missing from the response".to_owned(),
            }),
        })
    }
}

/// Extracts the inner content of `<rpc-reply>` for `rpc_raw`.
fn extract_rpc_reply_body(
    response: &[u8],
    device_name: &str,
    op: &str,
) -> Result<Vec<u8>, ConnectionError> {
    let text = std::str::from_utf8(response).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    // The envelope may carry any namespace prefix (`<nc:rpc-reply>`): match on the local name
    // with a real XML pass, and cut the inner text between the end of the opening tag and the
    // start of the matching closing tag.
    let mut reader = Reader::from_str(text);
    let mut depth = 0usize;
    let mut inner_start: Option<usize> = None;
    let mut buf = Vec::new();
    let mut opt_body: Option<Vec<u8>> = None;
    loop {
        let before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                if depth == 0 && inner_start.is_none() && e.local_name().as_ref() == "rpc-reply" {
                    inner_start = Some(reader.buffer_position() as usize);
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(start) = inner_start
                {
                    if before >= start {
                        opt_body = Some(text[start..before].trim().as_bytes().to_vec());
                    }
                    break;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    if let Some(body) = opt_body {
        return Ok(body);
    }

    Err(ConnectionError::Operation {
        device: device_name.to_owned(),
        operation: op.to_owned(),
        source: Box::new(ConnectionError::XmlInvalid {
            reason: "<rpc-reply> envelope not found".to_owned(),
        }),
    })
}

/// Extracts the module text from the `<get-schema>` reply.
fn extract_schema_text(
    response: &[u8],
    device_name: &str,
    op: &str,
) -> Result<String, ConnectionError> {
    let text = std::str::from_utf8(response).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    let mut in_data = false;
    let mut data_found = false;
    let mut content = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) if e.local_name().as_ref() == "data" => {
                in_data = true;
                data_found = true;
            }
            Ok(Event::Text(ref e)) if in_data => {
                let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                    ConnectionError::XmlInvalid {
                        reason: format!("invalid XML entity: {err}"),
                    }
                })?;
                content.push_str(&dec);
            }
            Ok(Event::GeneralRef(ref r)) if in_data => {
                let ref_str = format!("&{};", r.as_ref());
                let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                    ConnectionError::XmlInvalid {
                        reason: format!("invalid XML entity: {err}"),
                    }
                })?;
                content.push_str(&s);
            }
            Ok(Event::CData(ref e)) if in_data => {
                content.push_str(e.as_ref());
            }
            Ok(Event::End(ref e)) if e.local_name().as_ref() == "data" => {
                break;
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::Operation {
                    device: device_name.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ConnectionError::XmlInvalid {
                        reason: format!("XML error: {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !data_found {
        return Err(ConnectionError::Operation {
            device: device_name.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ConnectionError::XmlInvalid {
                reason: "<data> element missing from the get-schema response".to_owned(),
            }),
        });
    }

    Ok(content)
}

/// Extracts the inside of `<data>` with inheritance of the namespaces of `<rpc-reply>` and `<data>`.
fn extract_data_with_namespaces(
    response: &[u8],
    device_name: &str,
    op: &str,
) -> Result<Vec<u8>, ConnectionError> {
    let text = std::str::from_utf8(response).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("invalid UTF-8: {e}"),
    })?;

    let mut reader = Reader::from_str(text);
    let mut buf = Vec::new();

    let mut inherited_namespaces: BTreeMap<String, String> = BTreeMap::new();
    let mut data_found = false;
    let mut data_empty = false;
    let mut data_start_pos = 0;
    let mut data_end_pos = 0;

    let mut depth = 0usize;
    let mut rpc_reply_depth: Option<usize> = None;
    let mut direct_data_depth: Option<usize> = None;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let is_rpc_reply = local.as_ref() == "rpc-reply";
                let is_data = local.as_ref() == "data";

                if rpc_reply_depth.is_none() && is_rpc_reply {
                    rpc_reply_depth = Some(depth);
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        if k == "xmlns" || k.starts_with("xmlns:") {
                            inherited_namespaces
                                .insert(k.to_owned(), attr.value.as_ref().to_owned());
                        }
                    }
                } else if is_data && !data_found {
                    let is_direct_data = (rpc_reply_depth.is_none() && depth == 0)
                        || rpc_reply_depth == Some(depth.saturating_sub(1));
                    if is_direct_data {
                        data_found = true;
                        direct_data_depth = Some(depth);
                        data_start_pos = reader.buffer_position() as usize;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            if k == "xmlns" || k.starts_with("xmlns:") {
                                inherited_namespaces
                                    .insert(k.to_owned(), attr.value.as_ref().to_owned());
                            }
                        }
                    }
                }

                depth += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                let is_data = local.as_ref() == "data";

                if is_data && !data_found {
                    let is_direct_data = (rpc_reply_depth.is_none() && depth == 0)
                        || rpc_reply_depth == Some(depth.saturating_sub(1));
                    if is_direct_data {
                        data_found = true;
                        data_empty = true;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            if k == "xmlns" || k.starts_with("xmlns:") {
                                inherited_namespaces
                                    .insert(k.to_owned(), attr.value.as_ref().to_owned());
                            }
                        }
                        break;
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let local = e.local_name();
                if direct_data_depth == Some(depth) && local.as_ref() == "data" {
                    data_end_pos = pos_before;
                    break;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::Operation {
                    device: device_name.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ConnectionError::XmlInvalid {
                        reason: format!("XML error: {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !data_found {
        return Err(ConnectionError::Operation {
            device: device_name.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ConnectionError::XmlInvalid {
                reason: "<data> element missing from the response".to_owned(),
            }),
        });
    }

    if data_empty || data_start_pos >= data_end_pos {
        return Ok(Vec::new());
    }

    let inner_data = &text[data_start_pos..data_end_pos];
    let outcome = inject_namespaces(inner_data, &inherited_namespaces)?;
    Ok(outcome.into_bytes())
}

/// Parses the top-level elements in `xml_fragment`, removes the whitespace between them,
/// and adds to each the inherited `xmlns` declarations it does not redefine.
fn inject_namespaces(
    xml_fragment: &str,
    inherited_namespaces: &BTreeMap<String, String>,
) -> Result<String, ConnectionError> {
    let mut reader = Reader::from_str(xml_fragment);
    let mut buf = Vec::new();
    let mut outcome = String::new();

    let mut depth = 0;
    let mut item_start = 0;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(_)) => {
                if depth == 0 {
                    item_start = pos_before;
                }
                depth += 1;
            }
            Ok(Event::Empty(_)) => {
                if depth == 0 {
                    let elem_end = reader.buffer_position() as usize;
                    let raw = &xml_fragment[pos_before..elem_end];
                    let modified = enrich_opening_tag(raw, inherited_namespaces, true);
                    outcome.push_str(&modified);
                }
            }
            Ok(Event::End(_)) => {
                depth -= 1;
                if depth == 0 {
                    let item_end = reader.buffer_position() as usize;
                    let raw = &xml_fragment[item_start..item_end];
                    let modified = enrich_opening_tag(raw, inherited_namespaces, false);
                    outcome.push_str(&modified);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("XML error in the data fragment: {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(outcome)
}

/// Position of the `>` that closes the first tag of `fragment`, ignoring any `>` inside a quoted
/// attribute value.
fn find_tag_end(fragment: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (position, c) in fragment.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(open), c) if c == open => quote = None,
            (None, '>') => return Some(position),
            _ => {}
        }
    }
    None
}

/// Injects the namespaces into the first tag of an XML element fragment.
fn enrich_opening_tag(
    raw_elem: &str,
    inherited_items: &BTreeMap<String, String>,
    is_empty: bool,
) -> String {
    let trimmed = raw_elem.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let first_gt = match find_tag_end(trimmed) {
        Some(p) => p,
        None => return trimmed.to_owned(),
    };

    let initial_tag = &trimmed[..first_gt];
    let tag_with_end = format!("{initial_tag}>");
    let mut parser = Reader::from_str(&tag_with_end);
    let mut buf = Vec::new();

    let mut ns_present = Vec::new();
    if let Ok(Event::Start(e)) | Ok(Event::Empty(e)) = parser.read_event_into(&mut buf) {
        for attr in e.attributes().flatten() {
            let k = attr.key.as_ref();
            if k == "xmlns" || k.starts_with("xmlns:") {
                ns_present.push(k.to_owned());
            }
        }
    }

    let mut additions = String::new();
    for (k, v) in inherited_items {
        if !ns_present.contains(k) {
            // The value is kept in its source form (entities already escaped); only a bare
            // double quote (value read from a single-quoted attribute) must be escaped.
            additions.push_str(&format!(" {k}=\"{}\"", v.replace('"', "&quot;")));
        }
    }

    if additions.is_empty() {
        return trimmed.to_owned();
    }

    if is_empty && initial_tag.ends_with('/') {
        let before_slash = initial_tag[..initial_tag.len() - 1].trim_end();
        format!("{before_slash}{additions}/>")
    } else {
        format!("{initial_tag}{additions}>{}", &trimmed[first_gt + 1..])
    }
}

/// What M4 and M5 ask of a session. Implemented by [`ClientNetconf`].
pub trait DeviceSession: Send {
    /// Capabilities announced by the device.
    fn capabilities(&self) -> &Capabilities;

    /// `false` when the session is unusable.
    fn is_usable(&self) -> bool;

    /// Profile settings computed at opening from the `<hello>`.
    fn settings(&self) -> Option<&EffectiveSettings>;

    /// Replaces the settings used by subsequent operations on this session.
    /// Implementations that do not retain mutable settings may ignore the override.
    fn update_settings(&mut self, _settings: EffectiveSettings) {}

    /// Warnings of the last successful operation. Default: none.
    fn last_warnings(&self) -> &[RpcError] {
        &[]
    }

    /// `get-config`: inside of `<data>`.
    fn read_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> impl Future<Output = Result<Vec<u8>, ConnectionError>> + Send;

    /// `get`: inside of `<data>`.
    fn read_state(
        &mut self,
        filter: Option<&Filter>,
    ) -> impl Future<Output = Result<Vec<u8>, ConnectionError>> + Send;

    /// `get-schema`: module text.
    fn obtain_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> impl Future<Output = Result<String, ConnectionError>> + Send;

    /// `edit-config`: `config` is copied as is into `<config>`.
    fn edit(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `lock`.
    fn acquire_lock(
        &mut self,
        target: IdDatastore,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `unlock`.
    fn unlock(
        &mut self,
        target: IdDatastore,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `validate`.
    fn validate(
        &mut self,
        source: IdDatastore,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `commit`.
    fn validate_candidate(&mut self) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `commit` confirmed (RFC 6241 §8.4.1).
    ///
    /// Default body: `AbsentCapability { capability: "confirmed-commit" }` (the test doubles that do not
    /// implement confirmed commit compile without change).
    fn confirmed_commit(
        &mut self,
        _timeout: Duration,
        _persist: Option<&str>,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        async {
            Err(ConnectionError::AbsentCapability {
                capability: "confirmed-commit".to_owned(),
            })
        }
    }

    /// Confirmation of a confirmed commit (`<commit/>` or with `<persist-id>`).
    ///
    /// Default body: `AbsentCapability { capability: "confirmed-commit" }` (the test doubles that do not
    /// implement confirmed commit compile without change).
    fn confirm_commit(
        &mut self,
        _persist_id: Option<&str>,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        async {
            Err(ConnectionError::AbsentCapability {
                capability: "confirmed-commit".to_owned(),
            })
        }
    }

    /// `cancel-commit` (RFC 6241 §8.4.4.1).
    ///
    /// Default body: `AbsentCapability { capability: "confirmed-commit" }` (the test doubles that do not
    /// implement confirmed commit compile without change).
    fn cancel_commit(
        &mut self,
        _persist_id: Option<&str>,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        async {
            Err(ConnectionError::AbsentCapability {
                capability: "confirmed-commit".to_owned(),
            })
        }
    }

    /// Confirmed commit that follows and identifies the wait by its `persist-id` (extension).
    ///
    /// Default body: `AbsentCapability { capability: "confirmed-commit" }` (the test doubles that do not
    /// implement confirmed commit compile without change).
    fn commit_confirmed_extended(
        &mut self,
        _timeout: Duration,
        _persist_id: &str,
        _new_token: Option<&str>,
    ) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        async {
            Err(ConnectionError::AbsentCapability {
                capability: "confirmed-commit".to_owned(),
            })
        }
    }

    /// `discard-changes`.
    fn abandon(&mut self) -> impl Future<Output = Result<(), ConnectionError>> + Send;

    /// `close-session`, then closing of the transport.
    fn close(self) -> impl Future<Output = Result<(), ConnectionError>> + Send
    where
        Self: Sized;
}

impl DeviceSession for ClientNetconf {
    fn capabilities(&self) -> &Capabilities {
        ClientNetconf::capabilities(self)
    }

    fn is_usable(&self) -> bool {
        ClientNetconf::is_usable(self)
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        ClientNetconf::settings(self)
    }

    fn update_settings(&mut self, settings: EffectiveSettings) {
        self.settings = Some(settings);
    }

    fn last_warnings(&self) -> &[RpcError] {
        ClientNetconf::last_warnings(self)
    }

    async fn read_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.get_config(source, filter).await
    }

    async fn read_state(&mut self, filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        self.get(filter).await
    }

    async fn obtain_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ConnectionError> {
        self.get_schema(identifier, version, format).await
    }

    async fn edit(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        self.edit_config(target, config, options).await
    }

    async fn acquire_lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.lock(target).await
    }

    async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.unlock(target).await
    }

    async fn validate(&mut self, source: IdDatastore) -> Result<(), ConnectionError> {
        self.validate(source).await
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        self.commit().await
    }

    async fn confirmed_commit(
        &mut self,
        timeout: Duration,
        persist: Option<&str>,
    ) -> Result<(), ConnectionError> {
        ClientNetconf::confirmed_commit(self, timeout, persist).await
    }

    async fn confirm_commit(&mut self, persist_id: Option<&str>) -> Result<(), ConnectionError> {
        ClientNetconf::confirm_commit(self, persist_id).await
    }

    async fn cancel_commit(&mut self, persist_id: Option<&str>) -> Result<(), ConnectionError> {
        ClientNetconf::cancel_commit(self, persist_id).await
    }

    async fn commit_confirmed_extended(
        &mut self,
        timeout: Duration,
        persist_id: &str,
        new_token: Option<&str>,
    ) -> Result<(), ConnectionError> {
        ClientNetconf::commit_confirmed_extended(self, timeout, persist_id, new_token).await
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        self.discard_changes().await
    }

    async fn close(self) -> Result<(), ConnectionError> {
        self.close_session().await
    }
}

/// Opens sessions to a device.
pub trait Connector: Send + Sync {
    /// Session type returned.
    type Session: DeviceSession;

    /// Opens a session (connection, host key check, authentication, `<hello>`).
    fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> impl Future<Output = Result<Self::Session, ConnectionError>> + Send;
}

/// Real connector: SSH (`russh`) then `<hello>`.
#[derive(Debug, Clone)]
pub struct NetconfConnector {
    _client_capabilities: Vec<String>,
    _timeouts: TransportTimeouts,
    _profile: Option<DeviceProfile>,
    _message_deadline: std::time::Duration,
}

impl NetconfConnector {
    /// Connector of a profile: timeouts of the profile, settings computed at each opening.
    pub fn per_profile(profile: DeviceProfile) -> NetconfConnector {
        NetconfConnector {
            _client_capabilities: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _timeouts: profile.timeouts,
            _profile: Some(profile),
            _message_deadline: crate::netconf_transport::MESSAGE_DEADLINE_DEFAULT,
        }
    }

    /// Connector with `base:1.0`, `base:1.1` and the default timeouts.
    pub fn new() -> NetconfConnector {
        NetconfConnector {
            _client_capabilities: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _timeouts: TransportTimeouts::default(),
            _profile: None,
            _message_deadline: crate::netconf_transport::MESSAGE_DEADLINE_DEFAULT,
        }
    }

    /// Sets the timeouts (for example those of a profile).
    pub fn with_timeouts(self, timeouts: TransportTimeouts) -> NetconfConnector {
        NetconfConnector {
            _timeouts: timeouts,
            ..self
        }
    }

    /// Sets the **total** deadline of one RPC reply (the idle timeout of
    /// [`TransportTimeouts::response`] is reset by every received byte; this one is not). Default:
    /// [`crate::netconf_transport::MESSAGE_DEADLINE_DEFAULT`] (15 minutes).
    pub fn with_message_deadline(self, deadline: std::time::Duration) -> NetconfConnector {
        NetconfConnector {
            _message_deadline: deadline,
            ..self
        }
    }

    /// Replaces the capabilities announced by the client.
    pub fn with_client_capabilities(self, capabilities: Vec<String>) -> NetconfConnector {
        NetconfConnector {
            _client_capabilities: capabilities,
            ..self
        }
    }
}

impl Default for NetconfConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl Connector for NetconfConnector {
    type Session = ClientNetconf;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError> {
        let dev_name = format!("{}:{}", target.host, target.port);
        let transport = TransportNetconf::connect_ssh(target, self._timeouts)
            .await?
            .with_name(&dev_name)
            .with_message_deadline(self._message_deadline);

        let mut client =
            ClientNetconf::open_with_observer(transport, &self._client_capabilities, observer)
                .await?;

        if let Some(ref profile) = self._profile {
            let settings = match profile.effective_settings(client.capabilities()) {
                Ok(r) => r,
                Err(e) => {
                    let _ = client.close_session().await;
                    return Err(e);
                }
            };
            client = client.with_settings(settings);
        }

        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_without_optional_then_completed() {
        let minimal = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<rpc-error>",
            "<error-type>transport</error-type>",
            "<error-tag>in-use</error-tag>",
            "<error-severity>error</error-severity>",
            "</rpc-error>",
            "</rpc-reply>"
        );

        let errs_min = extract_rpc_errors(minimal.as_bytes()).expect("minimal parse");
        assert_eq!(errs_min.len(), 1);
        assert_eq!(errs_min[0].error_type, RpcErrorType::Transport);
        assert_eq!(errs_min[0].label, RpcLabel::InUse);
        assert_eq!(errs_min[0].severity, RpcSeverity::Error);
        assert_eq!(errs_min[0].label_app, None);
        assert_eq!(errs_min[0].path, None);
        assert_eq!(errs_min[0].message, None);
        assert!(errs_min[0].info.is_empty());

        let complete = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<rpc-error>",
            "<error-type>application</error-type>",
            "<error-tag>invalid-value</error-tag>",
            "<error-severity>error</error-severity>",
            "<error-app-tag>mon-app-tag</error-app-tag>",
            "<error-path>/interfaces/interface[name='eth0']</error-path>",
            "<error-message>value out of range</error-message>",
            "<error-info>",
            "<bad-element>mtu</bad-element>",
            "<details><min>64</min><max>9000</max></details>",
            "</error-info>",
            "</rpc-error>",
            "</rpc-reply>"
        );

        let errs_comp = extract_rpc_errors(complete.as_bytes()).expect("complete parse");
        assert_eq!(errs_comp.len(), 1);
        let e = &errs_comp[0];
        assert_eq!(e.error_type, RpcErrorType::Application);
        assert_eq!(e.label, RpcLabel::InvalidValue);
        assert_eq!(e.severity, RpcSeverity::Error);
        assert_eq!(e.label_app.as_deref(), Some("mon-app-tag"));
        assert_eq!(
            e.path.as_deref(),
            Some("/interfaces/interface[name='eth0']")
        );
        assert_eq!(e.message.as_deref(), Some("value out of range"));
        assert_eq!(e.info.len(), 2);
        assert_eq!(e.info_text("bad-element"), Some("mtu"));
        assert_eq!(e.info_text("details"), Some("<min>64</min><max>9000</max>"));
    }

    // exigence: RFC6241-8-MUST-1
    #[test]
    fn extraction_module_revision_with_amp_and_parameters() {
        let hello = concat!(
            "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<capabilities>",
            "<capability>urn:ietf:params:netconf:base:1.0</capability>",
            "<capability>urn:example:conf?module=ex-conf&amp;revision=2024-01-10&amp;features=vlan,ipv6&amp;deviations=ex-conf-dev</capability>",
            "</capabilities>",
            "<session-id>42</session-id>",
            "</hello>"
        );

        let caps = Capabilities::from_hello_xml(hello.as_bytes()).expect("valid hello");
        assert!(caps.base_1_0);
        assert_eq!(caps.announced_modules.len(), 1);
        let uri = &caps.announced_modules[0];
        assert!(uri.starts_with("urn:example:conf?"));
        assert!(uri.contains("module=ex-conf"));
        assert!(uri.contains("revision=2024-01-10"));
        assert!(uri.contains("features=vlan,ipv6"));
        assert!(uri.contains("deviations=ex-conf-dev"));
        assert!(
            !uri.contains("&amp;"),
            "entities &amp; must be decoded to &"
        );
    }

    // exigence: RFC6241-8-MUST-1
    #[test]
    fn capabilities_announce_and_from_uris() {
        let uris = vec![
            CAP_BASE_1_0.to_owned(),
            CAP_BASE_1_1.to_owned(),
            CAP_CANDIDATE.to_owned(),
            CAP_VALIDATE.to_owned(),
            CAP_STARTUP.to_owned(),
            CAP_XPATH.to_owned(),
            CAP_ROLLBACK_ON_ERROR.to_owned(),
            CAP_MONITORING.to_owned(),
            "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=id1".to_owned(),
        ];
        let c = Capabilities::from_uris(&uris).expect("valid uris");
        assert!(c.base_1_0);
        assert!(c.base_1_1);
        assert!(c.candidate);
        assert!(c.validate);
        assert!(c.startup);
        assert!(c.xpath);
        assert!(c.rollback_on_error);
        assert!(c.monitoring);
        assert!(c.announcement(CAP_CANDIDATE));
        assert!(!c.announcement("urn:inconnue"));

        // Repeated parameter -> rejected
        let repeated = vec!["urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&revision=2019-01-05&content-id=id1".to_owned()];
        assert!(Capabilities::from_uris(&repeated).is_err());

        // Malformed percentage -> rejected
        let percent_bad = vec!["urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-%ZZ&content-id=id1".to_owned()];
        assert!(Capabilities::from_uris(&percent_bad).is_err());
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn conversions_labels_and_options() {
        assert_eq!(RpcLabel::from_text("in-use"), RpcLabel::InUse);
        assert_eq!(RpcLabel::from_text("invalid-value"), RpcLabel::InvalidValue);
        assert_eq!(RpcLabel::from_text("too-big"), RpcLabel::TooBig);
        assert_eq!(
            RpcLabel::from_text("missing-attribute"),
            RpcLabel::MissingAttribute
        );
        assert_eq!(RpcLabel::from_text("bad-attribute"), RpcLabel::BadAttribute);
        assert_eq!(
            RpcLabel::from_text("unknown-attribute"),
            RpcLabel::UnknownAttribute
        );
        assert_eq!(
            RpcLabel::from_text("missing-element"),
            RpcLabel::MissingElement
        );
        assert_eq!(RpcLabel::from_text("bad-element"), RpcLabel::BadElement);
        assert_eq!(
            RpcLabel::from_text("unknown-element"),
            RpcLabel::UnknownElement
        );
        assert_eq!(
            RpcLabel::from_text("unknown-namespace"),
            RpcLabel::UnknownNamespace
        );
        assert_eq!(RpcLabel::from_text("access-denied"), RpcLabel::AccessDenied);
        assert_eq!(RpcLabel::from_text("lock-denied"), RpcLabel::LockDenied);
        assert_eq!(
            RpcLabel::from_text("resource-denied"),
            RpcLabel::ResourceDenied
        );
        assert_eq!(
            RpcLabel::from_text("rollback-failed"),
            RpcLabel::RollbackFailed
        );
        assert_eq!(RpcLabel::from_text("data-exists"), RpcLabel::DataExists);
        assert_eq!(RpcLabel::from_text("data-missing"), RpcLabel::DataMissing);
        assert_eq!(
            RpcLabel::from_text("operation-not-supported"),
            RpcLabel::OperationNotSupported
        );
        assert_eq!(
            RpcLabel::from_text("operation-failed"),
            RpcLabel::OperationFailed
        );
        assert_eq!(
            RpcLabel::from_text("partial-operation"),
            RpcLabel::PartialOperation
        );
        assert_eq!(
            RpcLabel::from_text("malformed-message"),
            RpcLabel::MalformedMessage
        );
        assert_eq!(
            RpcLabel::from_text("inconnu-x"),
            RpcLabel::Other("inconnu-x".to_owned())
        );

        assert_eq!(
            RpcErrorType::from_text("transport"),
            RpcErrorType::Transport
        );
        assert_eq!(RpcErrorType::from_text("rpc"), RpcErrorType::Rpc);
        assert_eq!(RpcErrorType::from_text("protocol"), RpcErrorType::Protocol);
        assert_eq!(
            RpcErrorType::from_text("application"),
            RpcErrorType::Application
        );
        assert_eq!(
            RpcErrorType::from_text("inconnu"),
            RpcErrorType::Other("inconnu".to_owned())
        );

        assert_eq!(ErrorOption::StopOnError.chain(), "stop-on-error");
        assert_eq!(ErrorOption::ContinueOnError.chain(), "continue-on-error");
        assert_eq!(ErrorOption::RollbackOnError.chain(), "rollback-on-error");

        assert_eq!(OptionTest::TestThenSet.chain(), "test-then-set");
        assert_eq!(OptionTest::Set.chain(), "set");
        assert_eq!(OptionTest::TestOnly.chain(), "test-only");
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[test]
    fn extraction_text_schema_and_cdata() {
        let xml_cdata = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><![CDATA[module test {}]]></data></rpc-reply>";
        let txt = extract_schema_text(xml_cdata, "eq", "test").unwrap();
        assert_eq!(txt, "module test {}");

        let xml_normal = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">module normal {}</data></rpc-reply>";
        let txt2 = extract_schema_text(xml_normal, "eq", "normal").unwrap();
        assert_eq!(txt2, "module normal {}");

        let xml_body = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><ok/></rpc-reply>";
        let body = extract_rpc_reply_body(xml_body, "eq", "test-op").unwrap();
        assert_eq!(body, b"<ok/>");
    }

    // Internal unit test: connector constructors.
    // exigence: BRIEF-TEST-1
    #[test]
    fn netconf_connector_builders() {
        use std::time::Duration;
        let conn = NetconfConnector::new();
        assert!(conn._client_capabilities.contains(&CAP_BASE_1_0.to_owned()));
        let conn_def = NetconfConnector::default();
        assert_eq!(conn._client_capabilities, conn_def._client_capabilities);

        let timeouts = TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(20),
        };
        let conn = conn.with_timeouts(timeouts);
        assert_eq!(conn._timeouts.connection, Duration::from_secs(10));

        let caps = vec!["urn:custom".to_owned()];
        let conn = conn.with_client_capabilities(caps.clone());
        assert_eq!(conn._client_capabilities, caps);
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn injection_namespaces_and_escape() {
        let parent =
            "<data xmlns:foo=\"urn:foo\" xmlns:bar=\"urn:bar\"><foo:elem>1</foo:elem></data>";
        let extracted = extract_data_with_namespaces(parent.as_bytes(), "eq", "op").unwrap();
        let s = String::from_utf8(extracted).unwrap();
        assert!(s.contains("xmlns:foo=\"urn:foo\""));
        assert!(s.contains("xmlns:bar=\"urn:bar\""));

        assert_eq!(escape_text("a & b < c > d"), "a &amp; b &lt; c &gt; d");
        assert_eq!(escape_attribute("a \" b ' c"), "a &quot; b ' c");

        let mut inherited_items = std::collections::BTreeMap::new();
        inherited_items.insert("xmlns:a".to_owned(), "urn:a".to_owned());

        let enriched = enrich_opening_tag("<config>", &inherited_items, false);
        assert_eq!(enriched, "<config xmlns:a=\"urn:a\">");

        let enriched_empty = enrich_opening_tag("<config/>", &inherited_items, true);
        assert_eq!(enriched_empty, "<config xmlns:a=\"urn:a\"/>");
    }

    // Internal unit test: client accessors and SessionEquipement trait.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn client_netconf_accessors_and_session_trait() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let timeouts = TransportTimeouts {
            connection: Duration::from_secs(5),
            response: Duration::from_secs(5),
        };
        tokio::spawn(async move {
            let hello_srv = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:capability:candidate:1.0</capability></capabilities><session-id>10</session-id></hello>]]>]]>";
            let _ = server_stream.write_all(hello_srv).await;
        });

        let transport = TransportNetconf::on_flow(client_stream, timeouts);
        let mut client = ClientNetconf::open(transport, &[CAP_BASE_1_0.to_owned()])
            .await
            .expect("open")
            .with_name("routeur-1");
        assert_eq!(client.device_name, "routeur-1");
        assert!(client.settings().is_none());
        assert!(client.last_warnings().is_empty());
        assert!(client.is_usable());
        assert_eq!(client.id_session(), 10);

        fn verify_trait<S: DeviceSession>(s: &mut S) {
            assert!(s.is_usable());
            assert!(s.capabilities().candidate);
            assert!(s.settings().is_none());
            assert!(s.last_warnings().is_empty());
        }
        verify_trait(&mut client);
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn verify_response_ok_and_errors() {
        let ok_xml = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><ok/></rpc-reply>";
        assert!(verify_response_ok(ok_xml, "eq", "test").is_ok());

        let err_xml = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><rpc-error><error-type>transport</error-type><error-tag>in-use</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>";
        assert!(verify_response_ok(err_xml, "eq", "test").is_err());

        let empty_xml = b"";
        assert!(verify_response_ok(empty_xml, "eq", "test").is_err());
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn extract_data_with_nested_namespaces() {
        let parent = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<data>",
            "<interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\">",
            "<interface>",
            "<name>eth0</name>",
            "<data>valeur-imbriquee</data>",
            "<data/>",
            "</interface>",
            "</interfaces>",
            "</data>",
            "</rpc-reply>"
        );
        let extracted = extract_data_with_namespaces(parent.as_bytes(), "eq", "get").unwrap();
        let s = String::from_utf8(extracted).unwrap();
        assert!(s.contains("<interfaces"));
        assert!(s.contains("<name>eth0</name>"));
        assert!(s.contains("<data>valeur-imbriquee</data>"));
        assert!(s.contains("<data/>"));

        // A direct child <data/> returns an empty payload
        let empty_direct = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data/></rpc-reply>";
        let empty_result = extract_data_with_namespaces(empty_direct, "eq", "get").unwrap();
        assert!(empty_result.is_empty());
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn verify_response_ok_prefixed_and_rpc_error_in_data() {
        // nc:ok/ prefix allowed
        let ok_pref = b"<nc:rpc-reply xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><nc:ok/></nc:rpc-reply>";
        assert!(verify_response_ok(ok_pref, "eq", "test").is_ok());

        // <ok/> inside <data> must not be taken for a success
        let bogus_ok = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data><ok/></data></rpc-reply>";
        assert!(verify_response_ok(bogus_ok, "eq", "test").is_err());

        // <rpc-error> inside <data> must not count as an RPC error
        let bogus_err = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data><system><rpc-error><error-message>fake</error-message></rpc-error></system></data></rpc-reply>";
        let errs = extract_rpc_errors(bogus_err).expect("valid parse");
        assert!(
            errs.is_empty(),
            "a nested <rpc-error> inside <data> must not count"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn client_netconf_all_operations_session() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_stream, mut server_stream) = tokio::io::duplex(16384);
        let timeouts = TransportTimeouts {
            connection: Duration::from_secs(5),
            response: Duration::from_secs(5),
        };

        tokio::spawn(async move {
            let hello = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:capability:candidate:1.0</capability><capability>urn:ietf:params:netconf:capability:validate:1.0</capability><capability>urn:ietf:params:netconf:capability:startup:1.0</capability><capability>urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring</capability></capabilities><session-id>42</session-id></hello>]]>]]>";
            if server_stream.write_all(hello).await.is_err() {
                return;
            }

            let mut buffer = Vec::new();
            let mut bytes = [0u8; 1024];
            loop {
                let n = match server_stream.read(&mut bytes).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buffer.extend_from_slice(&bytes[..n]);
                while let Some(pos) = buffer.windows(6).position(|w| w == b"]]>]]>") {
                    let msg = String::from_utf8_lossy(&buffer[..pos]).to_string();
                    buffer.drain(..pos + 6);
                    if !msg.contains("<rpc") {
                        continue;
                    }

                    let msg_id = msg
                        .find("message-id=\"")
                        .and_then(|d| {
                            let d = d + 12;
                            msg[d..].find('"').map(|f| msg[d..d + f].to_owned())
                        })
                        .unwrap_or_else(|| "1".to_owned());

                    let response = if msg.contains("<get-schema") {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">module m {{}}</data></rpc-reply>]]>]]>"
                        )
                    } else if msg.contains("<get") {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><data><contenu/></data></rpc-reply>]]>]]>"
                        )
                    } else {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><ok/></rpc-reply>]]>]]>"
                        )
                    };

                    if server_stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    if msg.contains("<close-session") {
                        return;
                    }
                }
            }
        });

        let transport = TransportNetconf::on_flow(client_stream, timeouts);
        let mut client = ClientNetconf::open(transport, &[CAP_BASE_1_0.to_owned()])
            .await
            .expect("open");

        assert!(
            client
                .copy_config(IdDatastore::Running, IdDatastore::Startup)
                .await
                .is_ok()
        );
        let res_del = client.delete_config(IdDatastore::Startup).await;
        assert!(res_del.is_ok(), "delete_config failed: {res_del:?}");
        assert!(client.kill_session(99).await.is_ok());
        assert!(client.rpc_raw(b"<test/>").await.is_ok());

        async fn test_trait<S: DeviceSession>(s: &mut S) {
            assert!(s.read_config(IdDatastore::Running, None).await.is_ok());
            assert!(s.read_state(None).await.is_ok());
            assert!(s.obtain_schema("m", None, "yang").await.is_ok());
            assert!(
                s.edit(IdDatastore::Candidate, b"<a/>", &OptionsEdition::default())
                    .await
                    .is_ok()
            );
            assert!(s.acquire_lock(IdDatastore::Candidate).await.is_ok());
            assert!(s.unlock(IdDatastore::Candidate).await.is_ok());
            assert!(s.validate(IdDatastore::Candidate).await.is_ok());
            assert!(s.validate_candidate().await.is_ok());
            assert!(s.abandon().await.is_ok());
        }
        test_trait(&mut client).await;
        assert!(client.close().await.is_ok());
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn rpc_reply_body_accepts_any_namespace_prefix() {
        let plain = b"<rpc-reply message-id=\"1\"><data><a/></data></rpc-reply>";
        let prefixed = b"<nc:rpc-reply xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><nc:data><a/></nc:data></nc:rpc-reply>";
        assert_eq!(
            extract_rpc_reply_body(plain, "r1", "op").expect("plain"),
            b"<data><a/></data>".to_vec()
        );
        assert_eq!(
            extract_rpc_reply_body(prefixed, "r1", "op").expect("prefixed"),
            b"<nc:data><a/></nc:data>".to_vec()
        );
        assert!(extract_rpc_reply_body(b"<other/>", "r1", "op").is_err());
    }

    #[test]
    fn opening_tag_enrichment_ignores_gt_inside_attribute_values() {
        let mut inherited = BTreeMap::new();
        inherited.insert("xmlns".to_owned(), "urn:x".to_owned());
        let out = enrich_opening_tag("<a title=\"x>y\"><b/></a>", &inherited, false);
        assert_eq!(out, "<a title=\"x>y\" xmlns=\"urn:x\"><b/></a>");
        let single = enrich_opening_tag("<a title='1 > 0'/>", &inherited, true);
        assert_eq!(single, "<a title='1 > 0' xmlns=\"urn:x\"/>");
    }

    #[test]
    fn opening_tag_enrichment_escapes_a_double_quote_in_a_namespace_value() {
        let mut inherited = BTreeMap::new();
        inherited.insert("xmlns:p".to_owned(), "urn:a\"b".to_owned());
        let out = enrich_opening_tag("<a/>", &inherited, true);
        assert_eq!(out, "<a xmlns:p=\"urn:a&quot;b\"/>");
    }

    #[test]
    fn south14_doctype_inside_cdata_or_comment_is_accepted_real_doctype_rejected() {
        let cdata = br#"<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><data><banner><![CDATA[<!DOCTYPE html><html></html>]]></banner></data></rpc-reply>"#;
        assert!(parse_rpc_response(cdata, 7, "r1").is_ok());

        let comment = br#"<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><!-- <!DOCTYPE foo> --><ok/></rpc-reply>"#;
        assert!(parse_rpc_response(comment, 7, "r1").is_ok());

        let escaped = br#"<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><data><banner>&lt;!DOCTYPE html&gt;</banner></data></rpc-reply>"#;
        assert!(parse_rpc_response(escaped, 7, "r1").is_ok());

        let real_doctype = br#"<!DOCTYPE rpc-reply [<!ENTITY xxe "bad">]><rpc-reply message-id="7"><ok/></rpc-reply>"#;
        assert!(matches!(
            parse_rpc_response(real_doctype, 7, "r1"),
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let lower_doctype = br#"<!doctype rpc-reply><rpc-reply message-id="7"><ok/></rpc-reply>"#;
        assert!(matches!(
            parse_rpc_response(lower_doctype, 7, "r1"),
            Err(ConnectionError::XmlInvalid { .. })
        ));
    }
}
