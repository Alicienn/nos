//! Test NETCONF client (SSH, RFC 6242; operations of RFC 6241).
//!
//! Contract of WP017. This client has **its own**
//! frame code: it does not reuse the one from the
//! simulator, so that each checks the other. A `<rpc-error>`
//! is **not** a [`ClientError`]: it is in [`RpcResponse::errors`].

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use thiserror::Error;

use crate::sim_netconf::{Direction, LogMessage, VersionBase};
use crate::sim_store::{
    Datastore, ErrorOption, NS_NETCONF_BASE, NodeXml, OperationDefault, RpcError, Severity,
    XmlError,
};

/// End-of-message for base 1.0 (RFC 6242 §4.3).
const END_10: &[u8] = b"]]>]]>";
/// Maximum size of a received message, in bytes (protects the client's memory).
const MESSAGE_SIZE_MAX: usize = 256 * 1024 * 1024;

/// Connection secret. `Debug` masks the values (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    /// Password.
    Password(String),
    /// Path of a private key file.
    PrivateKey(PathBuf),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Password(_) => f.write_str("MotDePasse(\"***\")"),
            Secret::PrivateKey(_) => f.write_str("ClePrivee(\"***\")"),
        }
    }
}

/// Host key verification policy of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accepts any key (bench and simulators only).
    AcceptEverything,
    /// Accepts only the key whose fingerprint is `SHA256:<base64 without =>`.
    Fingerprint(String),
}

/// Parameters of a NETCONF connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionParameters {
    /// Host name or address.
    pub host: String,
    /// Port TCP.
    pub port: u16,
    /// User name.
    pub user: String,
    /// Secret (never displayed).
    pub secret: Secret,
    /// Host key verification.
    pub host_key: HostKeyPolicy,
    /// Maximum timeout for the connection and for each exchange.
    pub timeout: Duration,
    /// Base versions announced in the `<hello>`.
    pub versions: Vec<VersionBase>,
}

/// Options of `<edit-config>`. `Default` (derived): `Merge` and `StopOnError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsEdition {
    /// `default-operation`.
    pub default_operation: OperationDefault,
    /// `error-option`.
    pub option_error: ErrorOption,
}

/// Response to an RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcResponse {
    /// `message-id` of the response.
    pub message_id: String,
    /// `true` if and only if the response contains **no** `<rpc-error>` of severity
    /// `error`: `<ok/>` alone, `<data>` alone, or even an empty response (neither `<ok/>` nor
    /// `<data>`, for example an `<rpc-reply>` with content specific to an operation) give
    /// `true`. A `<rpc-error>` of severity `warning` does not make `ok` false (it stays in
    /// `errors`).
    pub ok: bool,
    /// The `<rpc-error>` of the response (a protocol error is not a client error).
    pub errors: Vec<RpcError>,
    /// The `<data>` element of an `get` or `get-config`.
    pub data: Option<NodeXml>,
    /// The raw text of the response, without the frames.
    pub raw: String,
}

/// Entry point of the client.
#[derive(Debug)]
pub struct ClientNetconf;

impl ClientNetconf {
    /// Opens a NETCONF session: SSH connection, subsystem `netconf`, exchange of
    /// `<hello>`, choice of the base version (RFC 6242 §3, §4.1).
    ///
    /// # Errors
    ///
    /// [`ClientError`]: connection refused, authentication refused, host key refused,
    /// `<hello>` invalid, timeout exceeded.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::client_netconf::{
    ///     ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret,
    /// };
    /// use nos_testkit::sim_netconf::VersionBase;
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let session = ClientNetconf::connect(ConnectionParameters {
    ///     host: "127.0.0.1".into(),
    ///     port: 830,
    ///     user: std::env::var("NOS_SIM_UTILISATEUR")?,
    ///     secret: Secret::Password(std::env::var("NOS_SIM_MOT_DE_PASSE")?),
    ///     host_key: HostKeyPolicy::AcceptEverything,
    ///     timeout: Duration::from_secs(10),
    ///     versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    /// })
    /// .await?;
    /// println!("session {}", session.id_session());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect(parameters: ConnectionParameters) -> Result<SessionNetconf, ClientError> {
        let timeout = parameters.timeout;
        match tokio::time::timeout(timeout, establish(parameters)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(ClientError::Timeout {
                operation: "connexion".to_string(),
                duration: timeout,
            }),
        }
    }
}

/// NETCONF session opened. The network methods are `async`.
pub struct SessionNetconf {
    handle: client::Handle<Handle>,
    channel: NetconfChannel,
    id: u32,
    capabilities: Vec<String>,
    version: VersionBase,
    timeout: Duration,
    next_id: u64,
    log: Vec<LogMessage>,
    start: Instant,
}

impl SessionNetconf {
    /// Session identifier given by the server in its `<hello>`.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _id = session.id_session();
    /// # }
    /// ```
    pub fn id_session(&self) -> u32 {
        self.id
    }

    /// Capabilities announced by the server.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _a_candidate = session
    ///     .capabilities_server()
    ///     .iter()
    ///     .any(|c| c.contains(":candidate"));
    /// # }
    /// ```
    pub fn capabilities_server(&self) -> &[String] {
        &self.capabilities
    }

    /// Negotiated base version.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _version = session.version_base();
    /// # }
    /// ```
    pub fn version_base(&self) -> VersionBase {
        self.version
    }

    /// Sends an RPC: `content` is placed in `<rpc message-id="...">`,
    /// the `message-id` of the response is checked.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; in particular [`ClientError::MessageIdIncoherent`]. A
    /// `<rpc-error>` from the server is in `RpcResponse::errors`, not here.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.rpc("<get/>").await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc(&mut self, content: &str) -> Result<RpcResponse, ClientError> {
        self.next_id += 1;
        let id = self.next_id.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\">{content}</rpc>");
        let raw = self.exchange(&message, "réponse").await?;
        let response = read_response(&raw)?;
        if response.message_id != id {
            return Err(ClientError::MessageIdIncoherent {
                expected: id,
                received: response.message_id,
            });
        }
        Ok(response)
    }

    /// Sends a message as is (frames added, nothing else) and returns the raw response.
    ///
    /// Used for invalid-message tests.
    ///
    /// # Errors
    ///
    /// [`ClientError::Frame`], [`ClientError::Timeout`], [`ClientError::ClosedSession`].
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let raw = session.rpc_raw("<rpc/>").await?;
    /// assert!(raw.contains("rpc-reply"));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc_raw(&mut self, message: &str) -> Result<String, ClientError> {
        self.exchange(message, "réponse").await
    }

    /// `<get-config>` (RFC 6241 §7.1) with an optional subtree filter (content of
    /// `<filter type="subtree">`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.get_config(Datastore::Running, None).await?;
    /// assert!(response.data.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_config(
        &mut self,
        ds: Datastore,
        filter: Option<&str>,
    ) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<get-config><source><{}/></source>{}</get-config>",
            datastore_name(ds),
            xml_filter(filter)
        );
        self.rpc(&content).await
    }

    /// `<edit-config>` (RFC 6241 §7.2); `config` is the content of `<config>`.
    ///
    /// ```no_run
    /// use nos_testkit::client_netconf::OptionsEdition;
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session
    ///     .edit_config(Datastore::Candidate, "<a xmlns=\"urn:x\"/>", OptionsEdition::default())
    ///     .await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn edit_config(
        &mut self,
        ds: Datastore,
        config: &str,
        options: OptionsEdition,
    ) -> Result<RpcResponse, ClientError> {
        let operation = match options.default_operation {
            OperationDefault::Merge => "merge",
            OperationDefault::Replace => "replace",
            OperationDefault::NoneEntry => "none",
        };
        let error = match options.option_error {
            ErrorOption::StopOnError => "stop-on-error",
            ErrorOption::ContinueOnError => "continue-on-error",
            ErrorOption::RollbackOnError => "rollback-on-error",
        };
        let content = format!(
            "<edit-config><target><{}/></target><default-operation>{operation}</default-operation><error-option>{error}</error-option><config>{config}</config></edit-config>",
            datastore_name(ds)
        );
        self.rpc(&content).await
    }

    /// `<copy-config>` (RFC 6241 §7.3); `source` is the content of `<source>` (for example
    /// `<running/>` or `<config>...</config>`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.copy_config(Datastore::Candidate, "<running/>").await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn copy_config(
        &mut self,
        target: Datastore,
        source: &str,
    ) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<copy-config><target><{}/></target><source>{source}</source></copy-config>",
            datastore_name(target)
        );
        self.rpc(&content).await
    }

    /// `<delete-config>` (RFC 6241 §7.4).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.delete_config(Datastore::Candidate).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn delete_config(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<delete-config><target><{}/></target></delete-config>",
            datastore_name(ds)
        );
        self.rpc(&content).await
    }

    /// `<lock>` (RFC 6241 §7.5).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.lock(Datastore::Running).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn lock(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!("<lock><target><{}/></target></lock>", datastore_name(ds));
        self.rpc(&content).await
    }

    /// `<unlock>` (RFC 6241 §7.6).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.unlock(Datastore::Running).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unlock(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<unlock><target><{}/></target></unlock>",
            datastore_name(ds)
        );
        self.rpc(&content).await
    }

    /// `<get>` (RFC 6241 §7.7) with an optional subtree filter.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.get(None).await?;
    /// assert!(response.data.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get(&mut self, filter: Option<&str>) -> Result<RpcResponse, ClientError> {
        let content = format!("<get>{}</get>", xml_filter(filter));
        self.rpc(&content).await
    }

    /// `<commit>` (RFC 6241 §8.3.4.1).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.commit().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(&mut self) -> Result<RpcResponse, ClientError> {
        self.rpc("<commit/>").await
    }

    /// `<discard-changes>` (RFC 6241 §8.3.4.2).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.discard_changes().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discard_changes(&mut self) -> Result<RpcResponse, ClientError> {
        self.rpc("<discard-changes/>").await
    }

    /// `<kill-session>` (RFC 6241 §7.9) for session identifier `id`.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.kill_session(2).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn kill_session(&mut self, id: u32) -> Result<RpcResponse, ClientError> {
        let content = format!("<kill-session><session-id>{id}</session-id></kill-session>");
        self.rpc(&content).await
    }

    /// `<close-session>` (RFC 6241 §7.8), then closes the connection. Consumes the session.
    ///
    /// ```no_run
    /// # async fn f(session: nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.close_session().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn close_session(mut self) -> Result<RpcResponse, ClientError> {
        let outcome = self.rpc("<close-session/>").await;
        let _ = self.channel.close().await;
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "fin de session", "fr")
            .await;
        outcome
    }

    /// Log of the messages exchanged by this session, **from the client's point of view**:
    /// `Direction::Sent` = sent by the client, `Direction::Received` = received by the client. This is the
    /// opposite of the « device » view of the simulator logs; the scenario action
    /// `capture: log` reverses the directions to write the **device** view
    /// (`Direction::Received` = received by the device).
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _messages = session.log();
    /// # }
    /// ```
    pub fn log(&self) -> Vec<LogMessage> {
        self.log.clone()
    }
}

/// Client error (other than `<rpc-error>`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientError {
    /// The TCP or SSH connection failed.
    #[error("connexion à {host}:{port} impossible : {reason}")]
    Connection {
        /// Target host.
        host: String,
        /// Target port.
        port: u16,
        /// Cause.
        reason: String,
    },
    /// Authentication is denied.
    #[error("authentification refusée pour l'utilisateur {user}")]
    Authentication {
        /// User name.
        user: String,
    },
    /// The server host key does not match the expected fingerprint.
    #[error("clé d'hôte refusée : attendue {expected_value}, reçue {received_entry}")]
    HostKeyRefused {
        /// Expected fingerprint.
        expected_value: String,
        /// Received fingerprint.
        received_entry: String,
    },
    /// The server's `<hello>` is invalid or the negotiation fails.
    #[error("<hello> : {reason}")]
    Hello {
        /// Cause.
        reason: String,
    },
    /// A frame is invalid.
    #[error("trame invalide : {reason}")]
    Frame {
        /// Cause.
        reason: String,
    },
    /// The timeout is exceeded.
    #[error("délai dépassé pendant {operation} ({duration:?})")]
    Timeout {
        /// What was in progress.
        operation: String,
        /// Expected duration.
        duration: Duration,
    },
    /// The session was closed by the server.
    #[error("session fermée")]
    ClosedSession,
    /// A response is not valid XML.
    #[error("XML invalide : {0}")]
    Xml(#[from] XmlError),
    /// The `message-id` of the response is not that of the request.
    #[error("message-id incohérent : attendu {expected}, reçu {received}")]
    MessageIdIncoherent {
        /// Identifier sent.
        expected: String,
        /// Identifier received.
        received: String,
    },
}

// ---------------------------------------------------------------------------------------
// Frames (client-specific code, independent of the simulator's)
// ---------------------------------------------------------------------------------------

/// Encodes a message with the frames of the given version (RFC 6242 §4.2 and §4.3).
fn encoder(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut bytes = message.as_bytes().to_vec();
            bytes.extend_from_slice(END_10);
            bytes
        }
        VersionBase::V1_1 => {
            let mut bytes = Vec::with_capacity(message.len() + 16);
            if !message.is_empty() {
                bytes.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                bytes.extend_from_slice(message.as_bytes());
            }
            bytes.extend_from_slice(b"\n##\n");
            bytes
        }
    }
}

/// A complete message read from the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceivedMessage {
    /// Text of the message, without the frames.
    text: String,
    /// Bytes read, frames included.
    bytes: Vec<u8>,
}

/// Client frame decoder: receives byte chunks of any size and returns
/// the complete messages, one by one.
#[derive(Debug)]
struct Decoder {
    version: VersionBase,
    buffer: Vec<u8>,
    /// Start of the `buffer` area already scanned without finding `]]>]]>` (base 1.0).
    swept: usize,
}

impl Decoder {
    fn new() -> Decoder {
        Decoder {
            version: VersionBase::V1_0,
            buffer: Vec::new(),
            swept: 0,
        }
    }

    /// Changes version; bytes already received are kept.
    fn switch_to(&mut self, version: VersionBase) {
        self.version = version;
        self.swept = 0;
    }

    fn add(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// Extracts the next complete message, if there is one.
    fn next(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        match self.version {
            VersionBase::V1_0 => self.next_10(),
            VersionBase::V1_1 => self.next_11(),
        }
    }

    fn next_10(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        let departure = self.swept.saturating_sub(END_10.len() - 1);
        let position = self.buffer[departure..]
            .windows(END_10.len())
            .position(|window| window == END_10)
            .map(|p| p + departure);
        let Some(position) = position else {
            if self.buffer.len() > MESSAGE_SIZE_MAX + END_10.len() {
                return Err(frame("message trop grand"));
            }
            self.swept = self.buffer.len();
            return Ok(None);
        };
        let end = position + END_10.len();
        let bytes: Vec<u8> = self.buffer.drain(..end).collect();
        self.swept = 0;
        let text = utf8_text(&bytes[..position])?;
        Ok(Some(ReceivedMessage { text, bytes }))
    }

    fn next_11(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        let mut position = 0usize;
        let mut body: Vec<u8> = Vec::new();
        loop {
            // chunk header: "\n#", then the size and "\n", or "#\n" for the end
            if self.byte(position, b'\n')?.is_none() || self.byte(position + 1, b'#')?.is_none() {
                return Ok(None);
            }
            let Some(&first) = self.buffer.get(position + 2) else {
                return Ok(None);
            };
            if first == b'#' {
                if self.byte(position + 3, b'\n')?.is_none() {
                    return Ok(None);
                }
                let bytes: Vec<u8> = self.buffer.drain(..position + 4).collect();
                let text = utf8_text(&body)?;
                return Ok(Some(ReceivedMessage { text, bytes }));
            }
            let mut size: usize = 0;
            let mut digits = 0usize;
            let mut cursor = position + 2;
            loop {
                let Some(&c) = self.buffer.get(cursor) else {
                    return Ok(None);
                };
                if c == b'\n' {
                    break;
                }
                let valid = c.is_ascii_digit() && !(digits == 0 && c == b'0');
                if !valid || digits >= 10 {
                    return Err(frame("taille de bloc invalide"));
                }
                size = size * 10 + usize::from(c - b'0');
                digits += 1;
                cursor += 1;
            }
            if digits == 0 || size > u32::MAX as usize {
                return Err(frame("taille de bloc invalide"));
            }
            if body.len() + size > MESSAGE_SIZE_MAX {
                return Err(frame("message trop grand"));
            }
            let block_start = cursor + 1;
            let block_end = block_start + size;
            if self.buffer.len() < block_end {
                return Ok(None);
            }
            body.extend_from_slice(&self.buffer[block_start..block_end]);
            position = block_end;
        }
    }

    /// Checks the byte at `position`: `Ok(Some(()))` if it is `expected`, `Ok(None)` if it
    /// has not arrived yet, a frame error otherwise.
    fn byte(&self, position: usize, expected: u8) -> Result<Option<()>, ClientError> {
        match self.buffer.get(position) {
            None => Ok(None),
            Some(&o) if o == expected => Ok(Some(())),
            Some(_) => Err(frame("en-tête de bloc invalide")),
        }
    }
}

fn frame(reason: &str) -> ClientError {
    ClientError::Frame {
        reason: reason.to_string(),
    }
}

fn utf8_text(bytes: &[u8]) -> Result<String, ClientError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| frame("message non UTF-8"))
}

// ---------------------------------------------------------------------------------------
// NETCONF channel
// ---------------------------------------------------------------------------------------

/// The `netconf` subsystem opened, with its decoder.
struct NetconfChannel {
    channel: russh::Channel<client::Msg>,
    decoder: Decoder,
}

impl NetconfChannel {
    async fn send(&self, bytes: &[u8]) -> Result<(), ClientError> {
        self.channel
            .data(bytes)
            .await
            .map_err(|_| ClientError::ClosedSession)
    }

    /// Waits for the next complete message.
    async fn receive(&mut self) -> Result<ReceivedMessage, ClientError> {
        loop {
            if let Some(message) = self.decoder.next()? {
                return Ok(message);
            }
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) => self.decoder.add(&data),
                Some(ChannelMsg::Failure) => {
                    return Err(ClientError::Hello {
                        reason: "sous-système netconf refusé par le serveur".to_string(),
                    });
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(ClientError::ClosedSession);
                }
                Some(_) => {}
            }
        }
    }

    async fn close(&self) -> Result<(), russh::Error> {
        self.channel.eof().await?;
        self.channel.close().await
    }
}

/// Client SSH handler: checks the host key and keeps the received fingerprint.
struct Handle {
    policy: HostKeyPolicy,
    received_entry: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handle {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(certificate) => certificate
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
        };
        let accepted_flag = fingerprint_accepted(&self.policy, &fingerprint);
        if let Ok(mut received_entry) = self.received_entry.lock() {
            *received_entry = Some(fingerprint);
        }
        Ok(accepted_flag)
    }
}

/// `true` if the policy accepts the received fingerprint (`SHA256:<base64>`, `=` final tolerated).
fn fingerprint_accepted(policy: &HostKeyPolicy, received_entry: &str) -> bool {
    match policy {
        HostKeyPolicy::AcceptEverything => true,
        HostKeyPolicy::Fingerprint(expected_value) => {
            expected_value.trim_end_matches('=') == received_entry.trim_end_matches('=')
        }
    }
}

/// Establishes the session: SSH, authentication, subsystem, `<hello>`.
async fn establish(parameters: ConnectionParameters) -> Result<SessionNetconf, ClientError> {
    let start = Instant::now();
    let received_entry = Arc::new(Mutex::new(None));
    let handle = Handle {
        policy: parameters.host_key.clone(),
        received_entry: received_entry.clone(),
    };
    let configuration = Arc::new(client::Config::default());
    let address = (parameters.host.as_str(), parameters.port);
    let mut handle = client::connect(configuration, address, handle)
        .await
        .map_err(|e| {
            let fingerprint = received_entry.lock().ok().and_then(|g| g.clone());
            connection_error(&parameters, fingerprint.as_deref(), &e)
        })?;
    authenticate(&mut handle, &parameters).await?;
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| ssh_error(&parameters, &e))?;
    channel
        .request_subsystem(true, "netconf")
        .await
        .map_err(|e| ssh_error(&parameters, &e))?;
    let mut channel = NetconfChannel {
        channel,
        decoder: Decoder::new(),
    };

    // RFC 6241 §8.1: each peer sends its <hello> without waiting for the other.
    let hello_client = build_hello(&parameters.versions);
    let client_bytes = encoder(VersionBase::V1_0, &hello_client);
    channel.send(&client_bytes).await?;
    let hello = channel.receive().await?;
    let server = read_hello(&hello.text)?;
    let version = choose_version(&parameters.versions, &server.capabilities)?;
    channel.decoder.switch_to(version);

    let mut session = SessionNetconf {
        handle,
        channel,
        id: server.session_id,
        capabilities: server.capabilities,
        version,
        timeout: parameters.timeout,
        next_id: 0,
        log: Vec::new(),
        start,
    };
    session.write_log(Direction::Sent, &hello_client, client_bytes);
    session.write_log(Direction::Received, &hello.text, hello.bytes);
    Ok(session)
}

fn ms_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn authenticate(
    handle: &mut client::Handle<Handle>,
    parameters: &ConnectionParameters,
) -> Result<(), ClientError> {
    let outcome = match &parameters.secret {
        Secret::Password(password) => handle
            .authenticate_password(parameters.user.clone(), password.clone())
            .await
            .map_err(|e| ssh_error(parameters, &e))?,
        Secret::PrivateKey(path) => {
            let key =
                russh::keys::load_secret_key(path, None).map_err(|_| ClientError::Connection {
                    host: parameters.host.clone(),
                    port: parameters.port,
                    reason: "clé privée illisible".to_string(),
                })?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| ssh_error(parameters, &e))?
                .flatten();
            handle
                .authenticate_publickey(
                    parameters.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|e| ssh_error(parameters, &e))?
        }
    };
    if outcome.success() {
        Ok(())
    } else {
        Err(ClientError::Authentication {
            user: parameters.user.clone(),
        })
    }
}

fn ssh_error(parameters: &ConnectionParameters, e: &russh::Error) -> ClientError {
    ClientError::Connection {
        host: parameters.host.clone(),
        port: parameters.port,
        reason: e.to_string(),
    }
}

/// `client::connect` error: host key denied if the received fingerprint does not match
/// the expected one, otherwise connection impossible.
fn connection_error(
    parameters: &ConnectionParameters,
    received_entry: Option<&str>,
    e: &russh::Error,
) -> ClientError {
    if let (HostKeyPolicy::Fingerprint(expected_value), Some(received_entry)) =
        (&parameters.host_key, received_entry)
        && !fingerprint_accepted(&parameters.host_key, received_entry)
    {
        return ClientError::HostKeyRefused {
            expected_value: expected_value.clone(),
            received_entry: received_entry.to_string(),
        };
    }
    ssh_error(parameters, e)
}

// ---------------------------------------------------------------------------------------
// <hello> and replies
// ---------------------------------------------------------------------------------------

/// The client's `<hello>`: the base capabilities of the requested versions.
fn build_hello(versions: &[VersionBase]) -> String {
    let mut capabilities = NodeXml::element(Some(NS_NETCONF_BASE), "capabilities");
    for version in versions {
        capabilities = capabilities.with_child(
            NodeXml::element(Some(NS_NETCONF_BASE), "capability").with_text(version.urn()),
        );
    }
    NodeXml::element(Some(NS_NETCONF_BASE), "hello")
        .with_child(capabilities)
        .serialize()
}

/// What the client keeps from the server's `<hello>`.
#[derive(Debug, PartialEq, Eq)]
struct HelloServer {
    session_id: u32,
    capabilities: Vec<String>,
}

fn hello_error(reason: &str) -> ClientError {
    ClientError::Hello {
        reason: reason.to_string(),
    }
}

/// Reads the server's `<hello>` (RFC 6241 §8.1): `<session-id>` mandatory.
fn read_hello(xml: &str) -> Result<HelloServer, ClientError> {
    let hello = NodeXml::parse(xml).map_err(|e| ClientError::Hello {
        reason: e.to_string(),
    })?;
    if hello.name != "hello" || hello.namespace_names.as_deref() != Some(NS_NETCONF_BASE) {
        return Err(hello_error("le premier message n'est pas un <hello>"));
    }
    let capabilities: Vec<String> = hello
        .child(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or_else(|| hello_error("<capabilities> absent"))?
        .named_children(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.text.as_deref().map(|t| t.trim().to_string()))
        .collect();
    let session_id = hello
        .child(Some(NS_NETCONF_BASE), "session-id")
        .and_then(|n| n.text.as_deref())
        .ok_or_else(|| hello_error("<session-id> absent"))?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| hello_error("<session-id> invalide"))?;
    Ok(HelloServer {
        session_id,
        capabilities,
    })
}

/// Highest version announced by both sides (RFC 6242 §4.1).
fn choose_version(
    requested_items: &[VersionBase],
    capabilities: &[String],
) -> Result<VersionBase, ClientError> {
    [VersionBase::V1_1, VersionBase::V1_0]
        .into_iter()
        .find(|v| requested_items.contains(v) && capabilities.iter().any(|c| c == v.urn()))
        .ok_or_else(|| hello_error("aucune version de base commune"))
}

fn datastore_name(ds: Datastore) -> &'static str {
    match ds {
        Datastore::Running => "running",
        Datastore::Candidate => "candidate",
    }
}

fn xml_filter(filter: Option<&str>) -> String {
    filter.map_or_else(String::new, |f| {
        format!("<filter type=\"subtree\">{f}</filter>")
    })
}

/// Parses a `<rpc-reply>`.
fn read_response(raw: &str) -> Result<RpcResponse, ClientError> {
    let root = NodeXml::parse(raw)?;
    if root.name != "rpc-reply" {
        return Err(ClientError::Frame {
            reason: format!("<rpc-reply> attendu, <{}> reçu", root.name),
        });
    }
    let message_id = root
        .attributes
        .iter()
        .find(|a| a.name == "message-id")
        .map(|a| a.value.clone())
        .unwrap_or_default();
    let errors = root
        .named_children(Some(NS_NETCONF_BASE), "rpc-error")
        .into_iter()
        .map(RpcError::from_xml)
        .collect::<Result<Vec<RpcError>, XmlError>>()?;
    let ok = !errors.iter().any(|e| e.severity == Severity::Error);
    let data = root.child(Some(NS_NETCONF_BASE), "data").cloned();
    Ok(RpcResponse {
        message_id,
        ok,
        errors,
        data,
        raw: raw.to_string(),
    })
}

impl SessionNetconf {
    /// Sends a message (frames added) and waits for the next message, within the timeout.
    async fn exchange(&mut self, message: &str, operation: &str) -> Result<String, ClientError> {
        let timeout = self.timeout;
        match tokio::time::timeout(timeout, self.exchange_without_timeout(message)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(ClientError::Timeout {
                operation: operation.to_string(),
                duration: timeout,
            }),
        }
    }

    async fn exchange_without_timeout(&mut self, message: &str) -> Result<String, ClientError> {
        let bytes = encoder(self.version, message);
        self.channel.send(&bytes).await?;
        self.write_log(Direction::Sent, message, bytes);
        let received = self.channel.receive().await?;
        self.write_log(Direction::Received, &received.text, received.bytes);
        Ok(received.text)
    }

    fn write_log(&mut self, direction: Direction, xml: &str, bytes: Vec<u8>) {
        self.log.push(LogMessage {
            session_id: self.id,
            direction,
            instant_ms: ms_since(self.start),
            xml: xml.to_string(),
            bytes,
        });
    }
}

impl fmt::Debug for SessionNetconf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNetconf")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(d: &mut Decoder, bytes: &[u8]) -> Vec<String> {
        d.add(bytes);
        let mut output = Vec::new();
        while let Some(m) = d.next().unwrap() {
            output.push(m.text);
        }
        output
    }

    #[test]
    fn encoder_formats() {
        assert_eq!(encoder(VersionBase::V1_0, "<a/>"), b"<a/>]]>]]>".to_vec());
        assert_eq!(
            encoder(VersionBase::V1_1, "<a/>"),
            b"\n#4\n<a/>\n##\n".to_vec()
        );
        assert_eq!(encoder(VersionBase::V1_1, ""), b"\n##\n".to_vec());
    }

    #[test]
    fn decoder_10_cut_mark() {
        let mut d = Decoder::new();
        assert!(push(&mut d, b"<a/>]]>").is_empty());
        assert_eq!(push(&mut d, b"]]><b/>]]"), vec!["<a/>".to_string()]);
        assert_eq!(push(&mut d, b">]]>"), vec!["<b/>".to_string()]);
    }

    #[test]
    fn decoder_10_bytes_and_two_messages() {
        let mut d = Decoder::new();
        d.add(b"<a/>]]>]]><b/>]]>]]>");
        let a = d.next().unwrap().unwrap();
        assert_eq!(a.text, "<a/>");
        assert_eq!(a.bytes, b"<a/>]]>]]>".to_vec());
        assert_eq!(d.next().unwrap().unwrap().text, "<b/>");
        assert!(d.next().unwrap().is_none());
    }

    #[test]
    fn decoder_11_blocks() {
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        let m = b"\n#2\n<a\n#3\n/>x\n##\n";
        for o in m.iter().take(m.len() - 1) {
            assert!(push(&mut d, &[*o]).is_empty());
        }
        assert_eq!(push(&mut d, &m[m.len() - 1..]), vec!["<a/>x".to_string()]);
    }

    #[test]
    fn decoder_11_invalid() {
        let case: [&[u8]; 7] = [
            b"x",
            b"\n#zz\n",
            b"\n#0\n",
            b"\n#\n",
            b"\n#12345678901\n",
            b"\n#1\nab\n##\n",
            b"\n#4294967296\n",
        ];
        for raw in case {
            let mut d = Decoder::new();
            d.switch_to(VersionBase::V1_1);
            d.add(raw);
            assert!(
                matches!(d.next(), Err(ClientError::Frame { .. })),
                "{raw:?}"
            );
        }
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        d.add(b"\n#2\n\xff\xfe\n##\n");
        assert!(matches!(d.next(), Err(ClientError::Frame { .. })));
        let mut d = Decoder::new();
        d.add(b"\xff]]>]]>");
        assert!(matches!(d.next(), Err(ClientError::Frame { .. })));
    }

    #[test]
    fn decoder_11_incomplete() {
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        let case: [&[u8]; 8] = [
            b"",
            b"\n",
            b"\n#",
            b"\n#1",
            b"\n#1\n",
            b"\n#1\na",
            b"\n#1\na\n##",
            b"\n#",
        ];
        for raw in case {
            d.buffer.clear();
            d.add(raw);
            assert!(d.next().unwrap().is_none(), "{raw:?}");
        }
    }

    #[test]
    fn hello_client_and_server() {
        let h = build_hello(&[VersionBase::V1_0, VersionBase::V1_1]);
        assert!(h.contains(VersionBase::V1_0.urn()) && h.contains(VersionBase::V1_1.urn()));
        assert!(!h.contains("session-id"));
        let s = format!(
            "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities><capability> {} </capability><capability>urn:x</capability></capabilities><session-id>7</session-id></hello>",
            VersionBase::V1_1.urn()
        );
        let lu = read_hello(&s).unwrap();
        assert_eq!(lu.session_id, 7);
        assert_eq!(lu.capabilities.len(), 2);
        assert_eq!(lu.capabilities[0], VersionBase::V1_1.urn());
    }

    #[test]
    fn hello_invalid() {
        let case = [
            "<hello".to_string(),
            "<autre/>".to_string(),
            "<hello xmlns=\"urn:x\"/>".to_string(),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"/>"),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/></hello>"),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>0</session-id></hello>"
            ),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>x</session-id></hello>"
            ),
        ];
        for c in case {
            assert!(
                matches!(read_hello(&c), Err(ClientError::Hello { .. })),
                "{c}"
            );
        }
    }

    #[test]
    fn version_choice() {
        let two = vec![
            VersionBase::V1_0.urn().to_string(),
            VersionBase::V1_1.urn().to_string(),
        ];
        let everything = [VersionBase::V1_0, VersionBase::V1_1];
        assert_eq!(
            choose_version(&everything, &two).unwrap(),
            VersionBase::V1_1
        );
        assert_eq!(
            choose_version(&[VersionBase::V1_0], &two).unwrap(),
            VersionBase::V1_0
        );
        assert_eq!(
            choose_version(&everything, &two[..1]).unwrap(),
            VersionBase::V1_0
        );
        assert!(choose_version(&[], &two).is_err());
        assert!(choose_version(&everything, &[]).is_err());
        assert!(choose_version(&[VersionBase::V1_1], &two[..1]).is_err());
    }

    #[test]
    fn reading_responses() {
        let ok = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"3\"><data><a/></data></rpc-reply>"
        );
        let r = read_response(&ok).unwrap();
        assert!(r.ok);
        assert_eq!(r.message_id, "3");
        assert_eq!(r.data.unwrap().name, "data");
        assert_eq!(r.raw, ok);
        let err = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>"
        );
        let r = read_response(&err).unwrap();
        assert!(!r.ok);
        assert_eq!(r.message_id, "");
        assert_eq!(r.errors.len(), 1);
        assert!(r.data.is_none());
        assert!(matches!(
            read_response("<hello/>"),
            Err(ClientError::Frame { .. })
        ));
        assert!(matches!(
            read_response("<rpc-reply"),
            Err(ClientError::Xml(_))
        ));
        let bad_value = format!("<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error/></rpc-reply>");
        assert!(matches!(
            read_response(&bad_value),
            Err(ClientError::Xml(_))
        ));
    }

    #[test]
    fn filters_and_datastores() {
        assert_eq!(datastore_name(Datastore::Running), "running");
        assert_eq!(datastore_name(Datastore::Candidate), "candidate");
        assert_eq!(xml_filter(None), "");
        assert_eq!(
            xml_filter(Some("<a/>")),
            "<filter type=\"subtree\"><a/></filter>"
        );
    }

    fn params(key: HostKeyPolicy) -> ConnectionParameters {
        ConnectionParameters {
            host: "h".into(),
            port: 22,
            user: "u".into(),
            secret: Secret::Password("m".into()),
            host_key: key,
            timeout: Duration::from_secs(1),
            versions: vec![],
        }
    }

    #[test]
    fn fingerprints() {
        let e = HostKeyPolicy::Fingerprint("SHA256:abc=".into());
        assert!(fingerprint_accepted(&e, "SHA256:abc"));
        assert!(!fingerprint_accepted(&e, "SHA256:abd"));
        assert!(fingerprint_accepted(&HostKeyPolicy::AcceptEverything, "x"));
        let err = russh::Error::Disconnect;
        let p = params(e);
        assert!(matches!(
            connection_error(&p, Some("SHA256:zzz"), &err),
            ClientError::HostKeyRefused { .. }
        ));
        assert!(matches!(
            connection_error(&p, Some("SHA256:abc"), &err),
            ClientError::Connection { .. }
        ));
        assert!(matches!(
            connection_error(&p, None, &err),
            ClientError::Connection { .. }
        ));
        let p = params(HostKeyPolicy::AcceptEverything);
        assert!(matches!(
            connection_error(&p, Some("x"), &err),
            ClientError::Connection { host, port: 22, .. } if host == "h"
        ));
    }

    #[test]
    fn secret_and_defaults() {
        assert_eq!(
            format!("{:?}", Secret::Password("zz".into())),
            "MotDePasse(\"***\")"
        );
        assert_eq!(
            format!("{:?}", Secret::PrivateKey("zz".into())),
            "ClePrivee(\"***\")"
        );
        let o = OptionsEdition::default();
        assert_eq!(o.default_operation, OperationDefault::Merge);
        assert_eq!(o.option_error, ErrorOption::StopOnError);
        assert!(ms_since(Instant::now()) < 1000);
    }
}
