//! NETCONF simulator over SSH: frames, message processor, server, log.
//!
//! Contract of WP014, implemented by WP015 (the server); WP016 wires the settings (latency, failures,
//! quirks). `nos-testkit` depends on no product crate.
//!
//! The test client ([`crate::client_netconf`]) has its own frame code: it reuses nothing from this module except the data
//! types, so that each one verifies the other.
//!
//! # How it works
//!
//! Each SSH connection has a `russh` handler; the `netconf` subsystem request
//! starts a task per NETCONF session. The task sends the server's
//! `<hello>`, waits for the client's one (`hello_timeout` timeout), then decodes the
//! frames, passes each message to the [`NetconfProcessor`] and returns the response.
//! The store is shared by all sessions of a simulator (`Arc<Mutex<_>>`);
//! NETCONF locks are held there per session number.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey, run_stream,
};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::sim_behaviors::{
    Behaviors, Effect, FailuresState, Latency, OperationStep, Quirks, Random,
};
use crate::sim_store::{
    CopySource, Datastore, ErrorOption, ErrorType, LightSchema, NS_NETCONF_BASE, NodeXml,
    OperationDefault, RpcError, Severity, SimulatedStore, SubtreeFilter, TagError, XmlAttribute,
    protocol_error,
};

/// NETCONF base version negotiated in the `<hello>` (RFC 6241 §8.1, RFC 6242 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionBase {
    /// NETCONF 1.0: messages terminated by `]]>]]>`.
    V1_0,
    /// NETCONF 1.1: messages split into chunks (RFC 6242 §4.2).
    V1_1,
}

impl VersionBase {
    /// URN of the base capability (`urn:ietf:params:netconf:base:1.0` or `...:1.1`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::VersionBase;
    /// assert!(VersionBase::V1_1.urn().ends_with("1.1"));
    /// ```
    pub fn urn(&self) -> &'static str {
        match self {
            VersionBase::V1_0 => "urn:ietf:params:netconf:base:1.0",
            VersionBase::V1_1 => "urn:ietf:params:netconf:base:1.1",
        }
    }
}

/// Encodes a message with the frames of the given version.
///
/// In 1.0: the message followed by `]]>]]>`. In 1.1: one or
/// more `\n#<size>\n...` chunks, then `\n##\n` (RFC 6242 §4.2).
///
/// ```no_run
/// use nos_testkit::sim_netconf::{encode_frame, VersionBase};
/// let bytes = encode_frame(VersionBase::V1_0, "<hello/>");
/// assert!(bytes.ends_with(b"]]>]]>"));
/// ```
pub fn encode_frame(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut bytes = Vec::with_capacity(message.len() + MARK_END_10.len());
            bytes.extend_from_slice(message.as_bytes());
            bytes.extend_from_slice(MARK_END_10);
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

/// End-of-message marker in base 1.0 (RFC 6242 §4.3).
const MARK_END_10: &[u8] = b"]]>]]>";

/// Largest chunk size allowed in base 1.1 (RFC 6242 §4.2).
const BLOCK_MAX: u64 = 4_294_967_295;

/// Splits a byte stream into complete NETCONF messages.
#[derive(Debug)]
pub struct FrameDecoder {
    version: VersionBase,
    max_size: usize,
    /// Bytes received and not yet consumed.
    buffer: Vec<u8>,
    /// Base 1.0: length of the buffer already examined without finding the end marker.
    sweep: usize,
    /// Base 1.1: content of the chunks already read of the current message.
    message: Vec<u8>,
    /// Base 1.1: bytes (headers included) of the chunks already read of the current message.
    raw: Vec<u8>,
}

impl FrameDecoder {
    /// Creates a decoder for a version and a maximum message size.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let _x = FrameDecoder::new(VersionBase::V1_0, 64 * 1024 * 1024);
    /// ```
    pub fn new(version: VersionBase, max_size: usize) -> FrameDecoder {
        FrameDecoder {
            version,
            max_size,
            buffer: Vec::new(),
            sweep: 0,
            message: Vec::new(),
            raw: Vec::new(),
        }
    }

    /// Changes the frame version (after the exchange of `<hello>`, RFC 6242 §4.1).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let mut d = FrameDecoder::new(VersionBase::V1_0, 1024);
    /// d.switch_to(VersionBase::V1_1);
    /// ```
    pub fn switch_to(&mut self, version: VersionBase) {
        self.version = version;
        self.sweep = 0;
    }

    /// Adds received bytes and returns the messages that became complete (the rest is kept).
    ///
    /// # Errors
    ///
    /// [`FrameError`] if the header or the size of a chunk is invalid, if a message exceeds the maximum size, or if
    /// the text is not UTF-8.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let mut d = FrameDecoder::new(VersionBase::V1_0, 1024);
    /// let messages = d.push(b"<hello/>]]>]]>");
    /// assert_eq!(messages.map(|m| m.len()).ok(), Some(1));
    /// ```
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<String>, FrameError> {
        Ok(self
            .push_raw(bytes, usize::MAX)?
            .into_iter()
            .map(|(message, _)| message)
            .collect())
    }

    /// Like [`FrameDecoder::push`], but also returns the exact bytes of each message
    /// (framing included) and stops after `limit` messages; the rest waits
    /// in the buffer (useful to change version after the `<hello>`).
    pub(crate) fn push_raw(
        &mut self,
        bytes: &[u8],
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, FrameError> {
        self.buffer.extend_from_slice(bytes);
        let mut output = Vec::new();
        while output.len() < limit {
            let next = match self.version {
                VersionBase::V1_0 => self.extract_10()?,
                VersionBase::V1_1 => self.extract_11()?,
            };
            match next {
                Some(message) => output.push(message),
                None => break,
            }
        }
        Ok(output)
    }

    fn too_big(&self) -> FrameError {
        FrameError::MessageTooBig {
            limit: self.max_size,
        }
    }

    /// Base 1.0: a message ends with `]]>]]>`.
    fn extract_10(&mut self) -> Result<Option<(String, Vec<u8>)>, FrameError> {
        let brand = MARK_END_10.len();
        let departure = self.sweep.saturating_sub(brand - 1);
        let found = self
            .buffer
            .get(departure..)
            .and_then(|remains| remains.windows(brand).position(|w| w == MARK_END_10))
            .map(|p| p + departure);
        let Some(position) = found else {
            if self.buffer.len() > self.max_size.saturating_add(brand) {
                return Err(self.too_big());
            }
            self.sweep = self.buffer.len();
            return Ok(None);
        };
        self.sweep = 0;
        let raw: Vec<u8> = self.buffer.drain(..position + brand).collect();
        if position > self.max_size {
            return Err(self.too_big());
        }
        let load = raw.get(..position).unwrap_or_default().to_vec();
        let text = String::from_utf8(load).map_err(|_| FrameError::Utf8Invalid)?;
        Ok(Some((text, raw)))
    }

    /// Base 1.1: chunks `\n#<size>\n<data>`, then `\n##\n` (RFC 6242 §4.2).
    fn extract_11(&mut self) -> Result<Option<(String, Vec<u8>)>, FrameError> {
        loop {
            let Some(step) = self.read_header_11()? else {
                return Ok(None);
            };
            match step {
                BlockStep::End => {
                    self.raw.extend(self.buffer.drain(..4));
                    let message = std::mem::take(&mut self.message);
                    let raw = std::mem::take(&mut self.raw);
                    let text = String::from_utf8(message).map_err(|_| FrameError::Utf8Invalid)?;
                    return Ok(Some((text, raw)));
                }
                BlockStep::Block { start, size } => {
                    let block: Vec<u8> = self.buffer.drain(..start + size).collect();
                    self.message
                        .extend_from_slice(block.get(start..).unwrap_or_default());
                    self.raw.extend_from_slice(&block);
                }
            }
        }
    }

    /// Examines the start of the buffer: `None` if incomplete,
    /// an error if invalid. The chunk is not consumed here.
    fn read_header_11(&self) -> Result<Option<BlockStep>, FrameError> {
        let buffer = &self.buffer;
        match buffer.first() {
            None => return Ok(None),
            Some(b'\n') => {}
            Some(_) => return Err(FrameError::InvalidHeader),
        }
        match buffer.get(1) {
            None => return Ok(None),
            Some(b'#') => {}
            Some(_) => return Err(FrameError::InvalidHeader),
        }
        match buffer.get(2) {
            None => return Ok(None),
            Some(b'#') => {
                return match buffer.get(3) {
                    None => Ok(None),
                    Some(b'\n') => Ok(Some(BlockStep::End)),
                    Some(_) => Err(FrameError::InvalidHeader),
                };
            }
            Some(_) => {}
        }
        let after = buffer.get(2..).unwrap_or_default();
        let digits = match after.iter().position(|b| *b == b'\n') {
            Some(end) => after.get(..end).unwrap_or_default(),
            None => {
                // Incomplete header: reject immediately what can no longer become valid.
                if after.len() > 10 || !after.iter().all(u8::is_ascii_digit) {
                    return Err(FrameError::InvalidBlockSize);
                }
                return Ok(None);
            }
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(FrameError::InvalidBlockSize);
        }
        let size: u64 = std::str::from_utf8(digits)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(FrameError::InvalidBlockSize)?;
        if size == 0 || size > BLOCK_MAX {
            return Err(FrameError::InvalidBlockSize);
        }
        let size = usize::try_from(size).map_err(|_| FrameError::InvalidBlockSize)?;
        if self.message.len().saturating_add(size) > self.max_size {
            return Err(self.too_big());
        }
        let start = 3 + digits.len();
        if buffer.len() < start + size {
            return Ok(None);
        }
        Ok(Some(BlockStep::Block { start, size }))
    }
}

/// What the start of the buffer contains in base 1.1.
enum BlockStep {
    /// `\n##\n`: end of message.
    End,
    /// A complete chunk: length of the header and of the content.
    Block { start: usize, size: usize },
}

/// Frame decoding error (RFC 6242 §4).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrameError {
    /// The header of a chunk (`\n#`) is invalid.
    #[error("invalid block header")]
    InvalidHeader,
    /// The size of a chunk is invalid (zero, non-numeric, out of bounds).
    #[error("invalid chunk size")]
    InvalidBlockSize,
    /// The message exceeds the maximum size.
    #[error("message too large (limit: {limit} bytes)")]
    MessageTooBig {
        /// The configured limit, in bytes.
        limit: usize,
    },
    /// The message is not valid UTF-8.
    #[error("message non UTF-8")]
    Utf8Invalid,
}

/// Credentials accepted by the simulator.
///
/// `Debug` masks secrets (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Authentication {
    /// Password authentication.
    Password {
        /// User name.
        user: String,
        /// Password (never displayed).
        password: String,
    },
    /// Public key authentication.
    PublicKeys {
        /// User name.
        user: String,
        /// Authorized keys, in `authorized_keys` OpenSSH format.
        openssh_keys: Vec<String>,
    },
}

impl fmt::Debug for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Authentication::Password { user, .. } => f
                .debug_struct("MotDePasse")
                .field("utilisateur", user)
                .field("mot_de_passe", &"***")
                .finish(),
            Authentication::PublicKeys { user, openssh_keys } => f
                .debug_struct("ClesPubliques")
                .field("utilisateur", user)
                .field(
                    "cles_openssh",
                    &format_args!("*** ({})", openssh_keys.len()),
                )
                .finish(),
        }
    }
}

/// YANG module served by `<get-schema>` (RFC 6022 §3.1) and listed in the YANG library.
///
/// In the computed lists (`/netconf-state/schemas`, `/yang-library`, `/modules-state`), each module
/// has `conformance-type` = `implement`; its `feature` and its `deviation` are **empty**.
/// The schema format served is `yang` only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Module name.
    pub name: String,
    /// Revision (`AAAA-MM-JJ`).
    pub revision: String,
    /// Namespace (URI).
    pub namespace_names: String,
    /// YANG text of the module.
    pub text: String,
}

/// SSH host key that can be shared between several simulators (a fleet generates only one).
///
/// `Debug` displays only the fingerprint, never the private key.
pub struct SharedHostKey {
    key: PrivateKey,
}

impl fmt::Debug for SharedHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CleHotePartagee")
            .field("empreinte", &self.fingerprint())
            .finish()
    }
}

impl SharedHostKey {
    /// Generates a new host key (Ed25519).
    ///
    /// # Errors
    ///
    /// [`SimulatorError::HostKey`] if generation fails.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::SharedHostKey;
    /// assert!(SharedHostKey::generate().is_ok());
    /// ```
    pub fn generate() -> Result<SharedHostKey, SimulatorError> {
        let pair = Ed25519Keypair::from_seed(&random_seed());
        let key = PrivateKey::new(KeypairData::Ed25519(pair), "nos-sim").map_err(|e| {
            SimulatorError::HostKey {
                path: None,
                reason: e.to_string(),
            }
        })?;
        Ok(SharedHostKey { key })
    }

    /// Reads a host key in OpenSSH format.
    ///
    /// # Errors
    ///
    /// [`SimulatorError::HostKey`] if the file is unreadable or invalid.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::sim_netconf::SharedHostKey;
    /// assert!(SharedHostKey::do_load(Path::new("cle_hote")).is_ok());
    /// ```
    pub fn do_load(path: &Path) -> Result<SharedHostKey, SimulatorError> {
        let error = |reason: String| SimulatorError::HostKey {
            path: Some(path.to_path_buf()),
            reason,
        };
        let text = std::fs::read_to_string(path).map_err(|e| error(e.to_string()))?;
        let key = PrivateKey::from_openssh(text.as_bytes()).map_err(|e| error(e.to_string()))?;
        if key.is_encrypted() {
            return Err(error("encrypted key not supported".to_string()));
        }
        Ok(SharedHostKey { key })
    }

    /// Fingerprint of the key, in OpenSSH format: `SHA256:<base64 without =>`.
    ///
    /// ```no_run
    /// # fn f(key: &nos_testkit::sim_netconf::SharedHostKey) {
    /// assert!(key.fingerprint().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// 32 unpredictable bytes for the generated host key: the random state of the standard library (seeded
/// by the system), mixed with the time, the process and a counter. Sufficient for the key of a test
/// simulator; not for a production secret.
fn random_seed() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut seed = [0_u8; 32];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        let mut hash = state.build_hasher();
        hash.write_usize(i);
        hash.write_u128(time);
        hash.write_u32(std::process::id());
        chunk.copy_from_slice(&hash.finish().to_le_bytes());
    }
    seed
}

/// Origin of a simulator's host key.
#[derive(Debug, Clone)]
pub enum HostKey {
    /// Key read from a file in OpenSSH format.
    File(PathBuf),
    /// Key generated at start-up, specific to this simulator.
    Generated,
    /// Key already loaded and shared (a fleet generates only one for all its devices).
    Shared(Arc<SharedHostKey>),
}

/// Confirmed-commit version announced and handled by the simulator (J2, WP203).
///
/// | Value | Announced capability | `<confirmed/>`, `<confirm-timeout>` | `<persist>`, `<persist-id>`, `<cancel-commit>` |
/// |---|---|---|---|
/// | `NoneEntry` | none (J0) | refused (`operation-not-supported`) | refused |
/// | `V1_0` | `urn:ietf:params:netconf:capability:confirmed-commit:1.0` | accepted (confirmation on the **same** session, rollback at session end) | **refused** (`operation-not-supported`) |
/// | `V1_1` | `urn:ietf:params:netconf:capability:confirmed-commit:1.1` | accepted | accepted |
///
/// Used to test the `1.0` fallback of M4 (`ModeProtection::ConfirmedCandidate { with_persist: false }`).
///
/// ```
/// use nos_testkit::sim_netconf::ConfirmedCommitVersion;
///
/// assert_ne!(ConfirmedCommitVersion::V1_0, ConfirmedCommitVersion::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ConfirmedCommitVersion {
    /// No confirmed commit (J0 behaviour, default of `ConfigSimulator::new_value`).
    #[default]
    NoneEntry,
    /// `:confirmed-commit:1.0` only.
    V1_0,
    /// `:confirmed-commit:1.1` (default of `ConfigSimulator::new_j2`).
    V1_1,
}

/// Configuration of a NETCONF simulator.
///
/// No `PartialEq`: the shared host key is opaque.
#[derive(Debug, Clone)]
pub struct ConfigSimulator {
    /// Name of the simulator (used in logs and fleets).
    pub name: String,
    /// Listen address (port 0: chosen by the system).
    pub listen: SocketAddr,
    /// Accepted credentials.
    pub authentication: Authentication,
    /// Origin of the host key.
    pub host_key: HostKey,
    /// Base versions announced in the `<hello>`.
    pub versions_base: Vec<VersionBase>,
    /// Announces and handles `:candidate`.
    pub with_candidate: bool,
    /// Announces `:writable-running` (`running` can be changed).
    pub running_modifiable: bool,
    /// Capabilities announced in addition to the base capabilities.
    pub capabilities_additional: Vec<String>,
    /// Light schema of the store.
    pub schema: LightSchema,
    /// Initial configuration: element `<data>`, shared by `Arc` (copied
    /// only at the first modification of a datastore).
    pub config_initial: Option<Arc<NodeXml>>,
    /// Settings for latency, failures and quirks.
    pub behaviors: Behaviors,
    /// Keeps a log of messages.
    pub write_log: bool,
    /// Maximum delay to receive the client's `<hello>`.
    pub hello_timeout: Duration,
    /// Maximum size of a message, in bytes.
    pub max_message_size: usize,
    /// YANG modules served by `<get-schema>` and the YANG library.
    pub modules: Vec<ModuleYang>,
    /// Refuses subtree filter roots absent from the selected datastore with `unknown-element`.
    pub reject_unknown_get_config_filter: bool,
    /// Roots that receive `unknown-namespace` when selected by a strict `get-config` filter.
    pub get_config_unknown_namespace_roots: Vec<(String, String)>,
    /// **J2 (WP203)**: announces and handles `:confirmed-commit:1.1`
    /// (`<confirmed/>`, `<confirm-timeout>`, `<persist>`, `<persist-id>`, `<cancel-commit>`). Default `false`
    /// (J0/J1 unchanged); `ConfigSimulator::new_j2` sets it to `true`.
    pub with_confirmed_commit: bool,
    /// **J2 (WP203)**: confirmed-commit version (`with_confirmed_commit`). Remains consistent with `with_confirmed_commit`: `NoneEntry` ⇔ `false`. Default `NoneEntry`;
    /// `new_j2`: `V1_1`.
    pub confirmed_commit_version: ConfirmedCommitVersion,
    /// **J2 (WP203)**: announces and handles `:validate:1.1`. Default `false`.
    pub with_validate: bool,
    /// **J2 (WP203)**: **manual** clock: the confirmed-commit
    /// timers only move through `SimulatorHandle::advance`. Default `false` (real time).
    pub manual_clock: bool,
    /// **J2 (WP203)**: the timer of a confirmed commit never comes back
    /// (a device that does not roll back on its own). Default `false`.
    pub ignore_timer: bool,
}

impl ConfigSimulator {
    /// Creates a configuration with the default values.
    ///
    /// Values: listen `127.0.0.1:0`, host key `Generated`, both base versions,
    /// `candidate` and `running` modifiable, active log, `hello_timeout` timeout of 30 s, 64 MiB,
    /// no module, no extra capability, neutral behaviours.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let user = std::env::var("NOS_SIM_UTILISATEUR").unwrap_or_default();
    /// let password = std::env::var("NOS_SIM_MOT_DE_PASSE").unwrap_or_default();
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::Password { user, password },
    /// );
    /// assert!(config.write_log);
    /// ```
    pub fn new_value(name: &str, authentication: Authentication) -> ConfigSimulator {
        ConfigSimulator {
            name: name.to_string(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            authentication,
            host_key: HostKey::Generated,
            versions_base: vec![VersionBase::V1_0, VersionBase::V1_1],
            with_candidate: true,
            running_modifiable: true,
            capabilities_additional: Vec::new(),
            schema: LightSchema::empty(),
            config_initial: None,
            behaviors: Behaviors::default(),
            write_log: true,
            hello_timeout: Duration::from_secs(30),
            max_message_size: 64 * 1024 * 1024,
            modules: Vec::new(),
            reject_unknown_get_config_filter: false,
            get_config_unknown_namespace_roots: Vec::new(),
            with_confirmed_commit: false,
            confirmed_commit_version: ConfirmedCommitVersion::NoneEntry,
            with_validate: false,
            manual_clock: false,
            ignore_timer: false,
        }
    }

    /// Configuration **J2**: like [`ConfigSimulator::new_value`]
    /// with `:confirmed-commit:1.1` and `:validate:1.1` announced and
    /// managed (`candidate_announced` of WP223T). The
    /// `<hello>` then contains `urn:ietf:params:netconf:capability:confirmed-commit:1.1` and `urn:ietf:params:netconf:capability:validate:1.1`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let c = ConfigSimulator::new_j2(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// assert!(c.with_confirmed_commit && c.with_validate);
    /// ```
    pub fn new_j2(name: &str, authentication: Authentication) -> ConfigSimulator {
        let mut config = ConfigSimulator::new_value(name, authentication);
        config.with_confirmed_commit = true;
        config.confirmed_commit_version = ConfirmedCommitVersion::V1_1;
        config.with_validate = true;
        config
    }

    /// **J2 (WP203)**: sets the version of the confirmed commit (see [`ConfirmedCommitVersion`]); also sets
    /// `with_confirmed_commit` (`version != NoneEntry`). `V1_0`: the `<hello>` announces
    /// `:confirmed-commit:1.0` **only**, and `<persist>`, `<persist-id>` and `<cancel-commit>` are
    /// rejected. Changes neither `new_value` nor `new_j2`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, ConfirmedCommitVersion};
    /// let c = ConfigSimulator::new_j2(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// )
    /// .with_confirmed_commit(ConfirmedCommitVersion::V1_0);
    /// assert_eq!(c.confirmed_commit_version, ConfirmedCommitVersion::V1_0);
    /// ```
    pub fn with_confirmed_commit(mut self, version: ConfirmedCommitVersion) -> ConfigSimulator {
        self.confirmed_commit_version = version;
        self.with_confirmed_commit = version != ConfirmedCommitVersion::NoneEntry;
        self
    }
}

/// Read error on a `<hello>` from the client.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HelloError {
    /// The message is not a well-formed `<hello>`.
    #[error("invalid <hello>")]
    XmlInvalid,
    /// No base version in common with the server.
    #[error("no common base version")]
    WithoutCommonVersion,
    /// The client sent a `<session-id>` (reserved for the server, RFC 6241 §8.1).
    #[error("<session-id> forbidden in the client <hello>")]
    SessionIdPresent,
}

/// Processor response to a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessorResponse {
    /// Message to send back (`None`: no reply).
    pub xml: Option<String>,
    /// Close the session after sending (`<close-session>`).
    pub close: bool,
    /// Session to force-close (`<kill-session>`), if there is one.
    pub kill_session: Option<u32>,
}

/// NETCONF message processor: turns a `<rpc>` into a `<rpc-reply>`, without network.
///
/// It serves the SSH simulator and the processing measurements (`bench`).
#[derive(Debug)]
pub struct NetconfProcessor {
    store: Arc<Mutex<SimulatedStore>>,
    versions_base: Vec<VersionBase>,
    capabilities_additional: Vec<String>,
    running_modifiable: bool,
    modules: Vec<ModuleYang>,
    prefix_response: Option<String>,
    attributes_response: Vec<(String, String)>,
    confirmed_commit_version: ConfirmedCommitVersion,
    with_validate: bool,
    ignore_timer: bool,
    manual_clock: bool,
    reject_unknown_get_config_filter: bool,
    get_config_unknown_namespace_roots: Vec<(String, String)>,
    clock: Mutex<Duration>,
    start: Instant,
    /// Base version negotiated for each session (RFC 6242 §4.1): it decides the
    /// response to an unreadable message (RFC 6241 annex A, `malformed-message`).
    versions_sessions: Mutex<HashMap<u32, VersionBase>>,
}

impl NetconfProcessor {
    /// Creates a processor on top of a shared store and a configuration.
    ///
    /// The processor reads from `config`: `versions_base`, `capabilities_additional`,
    /// `running_modifiable`, `modules` and, in `behaviors.quirks`,
    /// `prefix_response` and `attributes_response`. It **does not apply** itself
    /// `Quirks::apply`: `Simulator::start` has already done so, and a test that
    /// builds the processor alone passes an already adjusted configuration. `name`, `listen`,
    /// `authentication` and `host_key` are ignored.
    ///
    /// Capabilities announced in `hello_server`:
    /// - one base capability per version of `versions_base`;
    /// - `urn:ietf:params:netconf:capability:candidate:1.0` if the store has
    ///   `candidate` (`SimulatedStore::owns_candidate`), and `...:validate`/`confirmed-commit`
    ///   never;
    /// - `urn:ietf:params:netconf:capability:writable-running:1.0` if `running_modifiable`;
    /// - the `ietf-netconf-monitoring` capability (RFC 6022 §2) **as soon as `modules` is not
    ///   empty**;
    /// - then `capabilities_additional`, in order.
    ///
    /// ```no_run
    /// use std::sync::{Arc, Mutex};
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, NetconfProcessor};
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// let store = Arc::new(Mutex::new(m));
    /// let _p = NetconfProcessor::new(store, &config);
    /// ```
    pub fn new(store: Arc<Mutex<SimulatedStore>>, config: &ConfigSimulator) -> NetconfProcessor {
        let quirks = &config.behaviors.quirks;
        NetconfProcessor {
            store,
            versions_base: config.versions_base.clone(),
            capabilities_additional: config.capabilities_additional.clone(),
            running_modifiable: config.running_modifiable,
            modules: config.modules.clone(),
            prefix_response: quirks.prefix_response.clone().filter(|p| !p.is_empty()),
            attributes_response: quirks.attributes_response.clone(),
            confirmed_commit_version: config.confirmed_commit_version,
            with_validate: config.with_validate,
            ignore_timer: config.ignore_timer,
            manual_clock: config.manual_clock,
            reject_unknown_get_config_filter: config.reject_unknown_get_config_filter,
            get_config_unknown_namespace_roots: config.get_config_unknown_namespace_roots.clone(),
            clock: Mutex::new(Duration::ZERO),
            start: Instant::now(),
            versions_sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Server `<hello>` text for a session (RFC 6241 §8.1).
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// assert!(p.hello_server(1).contains("session-id"));
    /// # }
    /// ```
    pub fn hello_server(&self, session_id: u32) -> String {
        let mut capabilities = NodeXml::element(Some(NS_NETCONF_BASE), "capabilities");
        for capability in self.capabilities_announced() {
            capabilities = capabilities.with_child(
                NodeXml::element(Some(NS_NETCONF_BASE), "capability").with_text(&capability),
            );
        }
        NodeXml::element(Some(NS_NETCONF_BASE), "hello")
            .with_child(capabilities)
            .with_child(
                NodeXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .with_text(&session_id.to_string()),
            )
            .serialize()
    }

    /// Reads the client's `<hello>` and returns the base version to use.
    ///
    /// The version is the highest announced by both sides (RFC 6242 §4.1); the
    /// server versions are those of `versions_base`.
    ///
    /// # Errors
    ///
    /// [`HelloError`]: invalid XML, no common version, `<session-id>` present.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// assert!(p.process_hello_client("<hello/>").is_err());
    /// # }
    /// ```
    pub fn process_hello_client(&self, xml: &str) -> Result<VersionBase, HelloError> {
        let hello = NodeXml::parse(xml).map_err(|_| HelloError::XmlInvalid)?;
        if hello.name != "hello" || hello.namespace_names.as_deref() != Some(NS_NETCONF_BASE) {
            return Err(HelloError::XmlInvalid);
        }
        let capabilities = named_child(&hello, "capabilities").ok_or(HelloError::XmlInvalid)?;
        if named_child(&hello, "session-id").is_some() {
            return Err(HelloError::SessionIdPresent);
        }
        let announced_items: Vec<&str> = capabilities
            .children
            .iter()
            .filter(|c| c.name == "capability")
            .filter_map(|c| c.text.as_deref().map(str::trim))
            .collect();
        [VersionBase::V1_1, VersionBase::V1_0]
            .into_iter()
            .find(|v| self.versions_base.contains(v) && announced_items.contains(&v.urn()))
            .ok_or(HelloError::WithoutCommonVersion)
    }

    /// Processes a message from an established session.
    ///
    /// Handles the operations of RFC 6241 §7.1 to §7.9 (`get-config`, `edit-config`,
    /// `copy-config`, `delete-config`, `lock`, `unlock`, `get`, `close-session`,
    /// `kill-session`) and `commit`, `discard-changes` (§8.3).
    ///
    /// The attributes of the `<rpc>` are returned in the `<rpc-reply>` (§4.2); a missing `message-id`
    /// gives `missing-attribute` (§4.1), an unreadable message `malformed-message`.
    /// `prefix_response` and `attributes_response` particularities apply to each
    /// `<rpc-reply>`.
    ///
    /// Monitoring and schemas (only if `modules` is not empty; otherwise these operations
    /// and this data are absent and give `operation-not-supported` / a `<data/>`
    /// without these subtrees):
    /// - `<get-schema>` (RFC 6022 §3.1, format `yang`) returns the module text; unknown module
    ///   or a format other than `yang` → `invalid-value`; `version` omitted although
    ///   the module exists in several revisions → `operation-failed` with
    ///   `error-app-tag` = `data-not-unique`;
    /// - `<get>` additionally returns `/netconf-state/schemas` (RFC 6022 §2), `/yang-library`
    ///   (RFC 8525 §3) and `/modules-state` (RFC 7895 §2), computed from `modules`.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// let r = p.process(1, "<rpc message-id=\"1\"><get/></rpc>");
    /// assert!(r.xml.is_some());
    /// # }
    /// ```
    pub fn process(&self, session_id: u32, message: &str) -> ProcessorResponse {
        if !self.manual_clock {
            lock(&self.store).verify_expiration(self.now(), self.ignore_timer);
        }
        let root = match NodeXml::parse(message) {
            Ok(root) if is_rpc(&root) => root,
            _ => return self.unreadable_message(session_id),
        };
        let attributes = root.attributes.clone();
        if !root
            .attributes
            .iter()
            .any(|a| a.namespace_names.is_none() && a.name == "message-id")
        {
            return self.respond(&attributes, Output::error(attribute_missing()));
        }
        let Some(operation) = root.children.first() else {
            return self.respond(&attributes, Output::error(element_missing("operation")));
        };
        let output = self.execute(session_id, operation);
        self.respond(&attributes, output)
    }

    /// Forced `<rpc-error>` reply to a message (error injection of WP016), with the
    /// attributes of the received `<rpc>` when readable.
    pub(crate) fn error_response(&self, message: &str, error: RpcError) -> ProcessorResponse {
        let attributes = NodeXml::parse(message)
            .ok()
            .filter(is_rpc)
            .map(|r| r.attributes)
            .unwrap_or_default();
        self.respond(&attributes, Output::error(error))
    }

    /// Notes the negotiated base version of a session (called after the `<hello>`).
    pub(crate) fn record_session(&self, session_id: u32, version: VersionBase) {
        lock(&self.versions_sessions).insert(session_id, version);
    }

    /// Forgets a finished session.
    pub(crate) fn forget_session(&self, session_id: u32) {
        lock(&self.versions_sessions).remove(&session_id);
        lock(&self.store).terminate_session(session_id);
    }

    /// Capabilities announced in the server's `<hello>`, in contract order.
    pub(crate) fn capabilities_announced(&self) -> Vec<String> {
        let mut capabilities: Vec<String> = self
            .versions_base
            .iter()
            .map(|v| v.urn().to_string())
            .collect();
        if lock(&self.store).owns_candidate() {
            capabilities.push(CAP_CANDIDATE.to_string());
        }
        match self.confirmed_commit_version {
            ConfirmedCommitVersion::NoneEntry => {}
            ConfirmedCommitVersion::V1_0 => capabilities.push(CAP_CONFIRMED_10.to_string()),
            ConfirmedCommitVersion::V1_1 => capabilities.push(CAP_CONFIRMED_11.to_string()),
        }
        if self.with_validate {
            capabilities.push(CAP_VALIDATE_11.to_string());
        }
        if self.running_modifiable {
            capabilities.push(CAP_WRITABLE_RUNNING.to_string());
        }
        if !self.modules.is_empty() {
            capabilities.push(format!(
                "{NS_MONITORING}?module=ietf-netconf-monitoring&revision=2010-10-04"
            ));
        }
        capabilities.extend(self.capabilities_additional.iter().cloned());
        capabilities
    }

    /// Session base version; failing that, the one the server would impose alone.
    fn version_session(&self, session_id: u32) -> VersionBase {
        lock(&self.versions_sessions)
            .get(&session_id)
            .copied()
            .unwrap_or(if self.versions_base.contains(&VersionBase::V1_1) {
                VersionBase::V1_1
            } else {
                VersionBase::V1_0
            })
    }

    /// Unreadable message: `malformed-message` (base 1.1) or close (base 1.0, RFC 6241
    /// annex A: this code exists only for a base 1.1 peer).
    fn unreadable_message(&self, session_id: u32) -> ProcessorResponse {
        if self.version_session(session_id) == VersionBase::V1_0 {
            return ProcessorResponse {
                xml: None,
                close: true,
                kill_session: None,
            };
        }
        let mut error = protocol_error(TagError::MalformedMessage, "unreadable message");
        error.error_type = ErrorType::Rpc;
        self.respond(&[], Output::error(error))
    }

    fn respond(&self, attributes: &[XmlAttribute], output: Output) -> ProcessorResponse {
        let mut response = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
        response.attributes = attributes.to_vec();
        for (name, value) in &self.attributes_response {
            response.attributes.push(XmlAttribute {
                namespace_names: None,
                name: name.clone(),
                value: value.clone(),
            });
        }
        response.children = output.body;
        let xml = match &self.prefix_response {
            Some(path_prefix) => response.serialize_with_prefix(path_prefix, NS_NETCONF_BASE),
            None => response.serialize(),
        };
        ProcessorResponse {
            xml: Some(xml),
            close: output.close,
            kill_session: output.kill,
        }
    }

    fn execute(&self, session: u32, operation: &NodeXml) -> Output {
        match operation.name.as_str() {
            "get-config" => self.get_config(operation),
            "get" => self.get(operation),
            "edit-config" => self.edit_config(session, operation),
            "copy-config" => self.copy_config(session, operation),
            "delete-config" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).delete(session, ds)),
                Err(e) => Output::error(e),
            },
            "lock" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).acquire_lock(ds, session)),
                Err(e) => Output::error(e),
            },
            "unlock" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).unlock(ds, session)),
                Err(e) => Output::error(e),
            },
            "close-session" => {
                lock(&self.store).terminate_session(session);
                Output {
                    close: true,
                    ..Output::ok()
                }
            }
            "kill-session" => self.kill_session(session, operation),
            "commit" => self.commit(session, operation),
            "cancel-commit" => self.cancel_commit(session, operation),
            "validate" => self.validate(operation),
            "discard-changes" => self.discard_changes(session),
            "get-schema" => self.get_schema(operation),
            other => Output::error(protocol_error(
                TagError::OperationNotSupported,
                &format!("operation not supported: {other}"),
            )),
        }
    }

    fn get_config(&self, operation: &NodeXml) -> Output {
        let ds = match datastore_of(operation, "source") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        let filter = match filter_of(operation) {
            Ok(f) => f,
            Err(e) => return Output::error(e),
        };
        if self.reject_unknown_get_config_filter
            && let Some(filter) = &filter
        {
            let data = lock(&self.store).snapshot(ds);
            if let Err(error) = filter.validate_known_roots_with_namespace_errors(
                &data,
                &self.get_config_unknown_namespace_roots,
            ) {
                return Output::error(error);
            }
        }
        match lock(&self.store).read(ds, filter.as_ref()) {
            Ok(data) => Output::content(data),
            Err(e) => Output::error(e),
        }
    }

    fn get(&self, operation: &NodeXml) -> Output {
        let filter = match filter_of(operation) {
            Ok(f) => f,
            Err(e) => return Output::error(e),
        };
        let mut data = lock(&self.store).snapshot(Datastore::Running);
        if !self.modules.is_empty() {
            data.children.push(self.monitoring_state());
            data.children.push(self.yang_library());
            data.children.push(self.state_modules());
        }
        Output::content(match filter {
            Some(f) => f.apply(&data),
            None => data,
        })
    }

    fn edit_config(&self, session: u32, operation: &NodeXml) -> Output {
        let ds = match datastore_of(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        if let Err(e) = self.permitted_writing(ds) {
            return Output::error(e);
        }
        let Some(config) = named_child(operation, "config") else {
            return Output::error(element_missing("config"));
        };
        let default_value = match child_text(operation, "default-operation") {
            None | Some("merge") => OperationDefault::Merge,
            Some("replace") => OperationDefault::Replace,
            Some("none") => OperationDefault::NoneEntry,
            Some(other) => return Output::error(value_invalid("default-operation", other)),
        };
        let option = match child_text(operation, "error-option") {
            None | Some("stop-on-error") => ErrorOption::StopOnError,
            Some("continue-on-error") => ErrorOption::ContinueOnError,
            Some("rollback-on-error") => {
                // RFC 6241 §8.5: the option exists only if the capability is announced.
                if !self
                    .capabilities_additional
                    .iter()
                    .any(|c| c == CAP_ROLLBACK_ON_ERROR)
                {
                    return Output::error(protocol_error(
                        TagError::OperationNotSupported,
                        "rollback-on-error is not announced",
                    ));
                }
                ErrorOption::RollbackOnError
            }
            Some(other) => return Output::error(value_invalid("error-option", other)),
        };
        match lock(&self.store).edit(session, ds, config, default_value, option) {
            Ok(()) => Output::ok(),
            Err(errors) => Output::errors(errors),
        }
    }

    fn copy_config(&self, session: u32, operation: &NodeXml) -> Output {
        let target = match datastore_of(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        if let Err(e) = self.permitted_writing(target) {
            return Output::error(e);
        }
        let Some(source) = named_child(operation, "source") else {
            return Output::error(element_missing("source"));
        };
        let Some(content) = source.children.first() else {
            return Output::error(element_missing("source"));
        };
        let source = match content.name.as_str() {
            "running" => CopySource::Datastore(Datastore::Running),
            "candidate" => CopySource::Datastore(Datastore::Candidate),
            "config" => CopySource::Config(content.clone()),
            other => {
                return Output::error(protocol_error(
                    TagError::OperationNotSupported,
                    &format!("source not supported: {other}"),
                ));
            }
        };
        Output::since(lock(&self.store).do_copy(session, target, source))
    }

    /// `running` is modifiable only if `:writable-running` is announced (RFC 6241 §8.2).
    fn permitted_writing(&self, ds: Datastore) -> Result<(), RpcError> {
        if ds == Datastore::Running && !self.running_modifiable {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                ":writable-running is not announced",
            ));
        }
        Ok(())
    }

    fn kill_session(&self, session: u32, operation: &NodeXml) -> Output {
        let Some(text) = child_text(operation, "session-id") else {
            return Output::error(element_missing("session-id"));
        };
        let Ok(target) = text.parse::<u32>() else {
            return Output::error(value_invalid("session-id", text));
        };
        if target == session {
            return Output::error(protocol_error(
                TagError::InvalidValue,
                "a session cannot kill itself (use <close-session>)",
            ));
        }
        lock(&self.store).terminate_session(target);
        Output {
            kill: Some(target),
            ..Output::ok()
        }
    }

    fn commit(&self, session: u32, operation: &NodeXml) -> Output {
        let confirmed = named_child(operation, "confirmed").is_some();
        let persist = child_text(operation, "persist");
        let persist_id = child_text(operation, "persist-id");
        let timeout = match child_text(operation, "confirm-timeout") {
            None => Duration::from_secs(600),
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n > 0 => Duration::from_secs(n),
                _ => return Output::error(value_invalid("confirm-timeout", v)),
            },
        };
        let extended = confirmed
            || persist.is_some()
            || persist_id.is_some()
            || named_child(operation, "confirm-timeout").is_some();
        if extended && self.confirmed_commit_version == ConfirmedCommitVersion::NoneEntry {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":confirmed-commit is not announced",
            ));
        }
        if !confirmed && (persist.is_some() || named_child(operation, "confirm-timeout").is_some())
        {
            return Output::error(value_invalid(
                "commit",
                "persist and confirm-timeout require <confirmed/>",
            ));
        }
        if self.confirmed_commit_version != ConfirmedCommitVersion::V1_1
            && (persist.is_some() || persist_id.is_some())
        {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "persist requires :confirmed-commit:1.1",
            ));
        }
        let mut store = lock(&self.store);
        if confirmed {
            Output::since(store.confirmed_commit(session, timeout, persist, persist_id, self.now()))
        } else {
            Output::since(store.confirm(session, persist_id, self.now()))
        }
    }

    fn cancel_commit(&self, session: u32, operation: &NodeXml) -> Output {
        if self.confirmed_commit_version != ConfirmedCommitVersion::V1_1 {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "<cancel-commit> requires :confirmed-commit:1.1",
            ));
        }
        Output::since(lock(&self.store).cancel_commit(session, child_text(operation, "persist-id")))
    }

    fn validate(&self, operation: &NodeXml) -> Output {
        if !self.with_validate {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":validate is not announced",
            ));
        }
        if named_child(operation, "source")
            .and_then(|s| s.children.first())
            .is_none_or(|d| d.name != "candidate")
        {
            return Output::error(protocol_error(
                TagError::BadElement,
                "<validate> requires <source><candidate/></source>",
            ));
        }
        Output::since(lock(&self.store).validate_candidate_content())
    }

    fn now(&self) -> Duration {
        if self.manual_clock {
            *lock(&self.clock)
        } else {
            self.start.elapsed()
        }
    }

    fn advance(&self, duration: Duration) {
        if self.manual_clock {
            let mut clock = lock(&self.clock);
            *clock = clock.saturating_add(duration);
            lock(&self.store).verify_expiration(*clock, self.ignore_timer);
        }
    }

    fn restart_server(&self) {
        lock(&self.store).restart_server();
        lock(&self.versions_sessions).clear();
    }

    fn verify_timer(&self) {
        if !self.manual_clock {
            lock(&self.store).verify_expiration(self.now(), self.ignore_timer);
        }
    }

    fn discard_changes(&self, session: u32) -> Output {
        let mut store = lock(&self.store);
        if !store.owns_candidate() {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":candidate is not announced",
            ));
        }
        if let Some(holder) = store.lock_holder(Datastore::Candidate)
            && holder != session
        {
            return Output::error(protocol_error(
                TagError::InUse,
                &format!("candidate is locked by session {holder}"),
            ));
        }
        store.abandon_candidate(session);
        Output::ok()
    }

    fn get_schema(&self, operation: &NodeXml) -> Output {
        if self.modules.is_empty() {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "<get-schema> is not available without module",
            ));
        }
        let Some(identifier) = child_text(operation, "identifier") else {
            return Output::error(element_missing("identifier"));
        };
        if let Some(format) = child_text(operation, "format")
            && format != "yang"
        {
            return Output::error(value_invalid("format", format));
        }
        let candidates: Vec<&ModuleYang> = self
            .modules
            .iter()
            .filter(|m| m.name == identifier)
            .collect();
        let version = child_text(operation, "version").filter(|v| !v.is_empty());
        let module = match (version, candidates.as_slice()) {
            (_, []) => return Output::error(value_invalid("identifier", identifier)),
            (Some(v), list) => list.iter().find(|m| m.revision == v).copied(),
            (None, [only]) => Some(*only),
            (None, _) => {
                let mut error = protocol_error(
                    TagError::OperationFailed,
                    "several revisions of this module: specify <version>",
                );
                error.app_tag = Some("data-not-unique".to_string());
                return Output::error(error);
            }
        };
        match module {
            Some(m) => {
                Output::content(NodeXml::element(Some(NS_MONITORING), "data").with_text(&m.text))
            }
            None => Output::error(value_invalid("version", version.unwrap_or_default())),
        }
    }

    /// `/netconf-state/schemas` (RFC 6022 §2).
    fn monitoring_state(&self) -> NodeXml {
        let field =
            |name: &str, text: &str| NodeXml::element(Some(NS_MONITORING), name).with_text(text);
        let mut schemas = NodeXml::element(Some(NS_MONITORING), "schemas");
        for module in &self.modules {
            schemas = schemas.with_child(
                NodeXml::element(Some(NS_MONITORING), "schema")
                    .with_child(field("identifier", &module.name))
                    .with_child(field("version", &module.revision))
                    .with_child(field("format", "yang"))
                    .with_child(field("namespace", &module.namespace_names))
                    .with_child(field("location", "NETCONF")),
            );
        }
        NodeXml::element(Some(NS_MONITORING), "netconf-state").with_child(schemas)
    }

    /// `/yang-library` (RFC 8525 §3): a single module set, `complete`.
    fn yang_library(&self) -> NodeXml {
        let field =
            |name: &str, text: &str| NodeXml::element(Some(NS_YANG_LIBRARY), name).with_text(text);
        let mut set = NodeXml::element(Some(NS_YANG_LIBRARY), "module-set")
            .with_child(field("name", "complete"));
        for module in &self.modules {
            set = set.with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "module")
                    .with_child(field("name", &module.name))
                    .with_child(field("revision", &module.revision))
                    .with_child(field("namespace", &module.namespace_names)),
            );
        }
        NodeXml::element(Some(NS_YANG_LIBRARY), "yang-library")
            .with_child(set)
            .with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "schema")
                    .with_child(field("name", "complete"))
                    .with_child(field("module-set", "complete")),
            )
            .with_child(field("content-id", &self.fingerprint_modules()))
    }

    /// `/modules-state` (RFC 7895 §2).
    fn state_modules(&self) -> NodeXml {
        let field =
            |name: &str, text: &str| NodeXml::element(Some(NS_YANG_LIBRARY), name).with_text(text);
        let mut state = NodeXml::element(Some(NS_YANG_LIBRARY), "modules-state")
            .with_child(field("module-set-id", &self.fingerprint_modules()));
        for module in &self.modules {
            state = state.with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "module")
                    .with_child(field("name", &module.name))
                    .with_child(field("revision", &module.revision))
                    .with_child(field("namespace", &module.namespace_names))
                    .with_child(field("conformance-type", "implement")),
            );
        }
        state
    }

    /// Module set identifier: FNV-1a fingerprint of names and revisions.
    fn fingerprint_modules(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for module in &self.modules {
            for byte in module
                .name
                .bytes()
                .chain(std::iter::once(b'@'))
                .chain(module.revision.bytes())
                .chain(std::iter::once(b';'))
            {
                h ^= u64::from(byte);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        format!("{h:016x}")
    }
}

const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const NS_YANG_LIBRARY: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";
const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";

/// Lock of a `Mutex`; a poisoned lock (panic in another thread) remains usable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Content of a `<rpc-reply>` and follow-ups to give the session.
struct Output {
    body: Vec<NodeXml>,
    close: bool,
    kill: Option<u32>,
}

impl Output {
    fn ok() -> Output {
        Output::content(NodeXml::element(Some(NS_NETCONF_BASE), "ok"))
    }

    fn content(node: NodeXml) -> Output {
        Output {
            body: vec![node],
            close: false,
            kill: None,
        }
    }

    fn errors(errors: Vec<RpcError>) -> Output {
        Output {
            body: errors.iter().map(RpcError::to_xml).collect(),
            close: false,
            kill: None,
        }
    }

    fn error(error: RpcError) -> Output {
        Output::errors(vec![error])
    }

    fn since(outcome: Result<(), RpcError>) -> Output {
        match outcome {
            Ok(()) => Output::ok(),
            Err(e) => Output::error(e),
        }
    }
}

fn is_rpc(root: &NodeXml) -> bool {
    root.name == "rpc"
        && matches!(
            root.namespace_names.as_deref(),
            None | Some(NS_NETCONF_BASE)
        )
}

fn named_child<'a>(node: &'a NodeXml, name: &str) -> Option<&'a NodeXml> {
    node.children.iter().find(|e| e.name == name)
}

fn child_text<'a>(node: &'a NodeXml, name: &str) -> Option<&'a str> {
    named_child(node, name)
        .and_then(|e| e.text.as_deref())
        .map(str::trim)
}

fn info_base(name: &str, text: &str) -> NodeXml {
    NodeXml::element(Some(NS_NETCONF_BASE), name).with_text(text)
}

fn element_missing(name: &str) -> RpcError {
    let mut error = protocol_error(
        TagError::MissingElement,
        &format!("<{name}> element missing"),
    );
    error.info.push(info_base("bad-element", name));
    error
}

fn attribute_missing() -> RpcError {
    let mut error = protocol_error(TagError::MissingAttribute, "missing message-id attribute");
    error.error_type = ErrorType::Rpc;
    error.severity = Severity::Error;
    error.info.push(info_base("bad-attribute", "message-id"));
    error.info.push(info_base("bad-element", "rpc"));
    error
}

fn value_invalid(element: &str, value: &str) -> RpcError {
    let mut error = protocol_error(
        TagError::InvalidValue,
        &format!("invalid value '{value}' for <{element}>"),
    );
    error.info.push(info_base("bad-element", element));
    error
}

/// Datastore designated by `<parent><running/></parent>` (`source` or `target`).
fn datastore_of(operation: &NodeXml, parent: &str) -> Result<Datastore, RpcError> {
    let Some(parent_xml) = named_child(operation, parent) else {
        return Err(element_missing(parent));
    };
    match parent_xml.children.first().map(|e| e.name.as_str()) {
        Some("running") => Ok(Datastore::Running),
        Some("candidate") => Ok(Datastore::Candidate),
        Some(other) => Err(protocol_error(
            TagError::OperationNotSupported,
            &format!("unsupported datastore : {other}"),
        )),
        None => Err(element_missing(parent)),
    }
}

/// Subtree filter of the operation, if there is one.
fn filter_of(operation: &NodeXml) -> Result<Option<SubtreeFilter>, RpcError> {
    named_child(operation, "filter")
        .map(SubtreeFilter::parse)
        .transpose()
}

/// Entry point of the SSH + NETCONF server.
#[derive(Debug)]
pub struct Simulator;

impl Simulator {
    /// Starts a simulator: SSH server (`russh`) with the `netconf` subsystem.
    ///
    /// First applies `config.behaviors.quirks` to the configuration
    /// (`Quirks::apply`). Output: the handle used to query it and
    /// stop it.
    ///
    /// # Errors
    ///
    /// [`SimulatorError`]: cannot listen, unreadable host key,
    /// inconsistent configuration (for example `config_initial`
    /// whose root is not `<data>`), internal error.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, Simulator};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let user = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let password = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::Password { user, password },
    /// );
    /// let sim = Simulator::start(config).await?;
    /// println!("listening on {}", sim.address());
    /// sim.stop().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start(config: ConfigSimulator) -> Result<SimulatorHandle, SimulatorError> {
        let mut config = config;
        if config.behaviors.quirks != Quirks::default() {
            let quirks = config.behaviors.quirks.clone();
            quirks.apply(&mut config);
        }
        let key = match &config.host_key {
            HostKey::File(path) => Arc::new(SharedHostKey::do_load(path)?),
            HostKey::Generated => Arc::new(SharedHostKey::generate()?),
            HostKey::Shared(key) => Arc::clone(key),
        };
        let store = SimulatedStore::new(
            config.schema.clone(),
            config.config_initial.clone(),
            config.with_candidate,
        )
        .map_err(|e| SimulatorError::Configuration {
            reason: e.to_string(),
        })?;
        let store = Arc::new(Mutex::new(store));
        let (user, password, authorized_keys) = identifiers(&config.authentication)?;
        let listen = config.listen;
        let listener =
            TcpListener::bind(listen)
                .await
                .map_err(|source| SimulatorError::Listen {
                    address: listen,
                    source,
                })?;
        let address = listener
            .local_addr()
            .map_err(|source| SimulatorError::Listen {
                address: listen,
                source,
            })?;
        let behaviors = &config.behaviors;
        let latency = (behaviors.latency != Latency::default()).then_some(behaviors.latency);
        let active_notifications = config.capabilities_additional.iter().any(|c| {
            c == crate::sim_notifications::CAP_NOTIFICATION
                || c == crate::sim_notifications::CAP_INTERLEAVE
                || c.contains("ietf-subscribed-notifications")
                || c.contains("ietf-yang-push")
        });
        let ctx = Arc::new(Context {
            name: config.name.clone(),
            processor: NetconfProcessor::new(Arc::clone(&store), &config),
            notifications: crate::sim_notifications::SimNotifications::new(
                crate::sim_notifications::ConfigSimulatedNotifications::by_default(),
            )
            .map_err(|e| SimulatorError::Configuration {
                reason: e.to_string(),
            })?,
            active_notifications,
            hello_timeout: config.hello_timeout,
            max_size: config.max_message_size,
            write_log: config.write_log,
            log: Mutex::new(Vec::new()),
            start: Instant::now(),
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            user,
            password,
            authorized_keys,
            latency,
            random: latency.map(|_| Mutex::new(Random::new(behaviors.seed))),
            outages: (!behaviors.outages.is_empty())
                .then(|| Mutex::new(FailuresState::new(&behaviors.outages))),
            #[cfg(test)]
            effect_test: Mutex::new(None),
        });
        let config_ssh = Arc::new(ConfigSsh {
            keys: vec![key.key.clone()],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..ConfigSsh::default()
        });
        let (stopping, observer) = watch::channel(false);
        let task = tokio::spawn(loop_acceptance(
            Arc::clone(&ctx),
            listener,
            config_ssh,
            observer,
        ));
        Ok(SimulatorHandle {
            ctx,
            address,
            fingerprint: key.fingerprint(),
            stopping,
            task,
        })
    }
}

/// Handle of a started simulator.
pub struct SimulatorHandle {
    ctx: Arc<Context>,
    address: SocketAddr,
    fingerprint: String,
    stopping: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl fmt::Debug for SimulatorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoigneeSimulateur")
            .field("nom", &self.ctx.name)
            .field("adresse", &self.address)
            .finish()
    }
}

impl SimulatorHandle {
    /// Returns the shared engine for simulated notifications and subscriptions.
    pub fn notifications(&self) -> crate::sim_notifications::SimNotifications {
        self.ctx.notifications.clone()
    }
    /// Name of the simulator.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _name = sim.name();
    /// # }
    /// ```
    pub fn name(&self) -> &str {
        &self.ctx.name
    }

    /// Actual listen address (the chosen port if the configuration requested port 0).
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _address = sim.address();
    /// # }
    /// ```
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Host key fingerprint, OpenSSH format: `SHA256:<base64 without =>`.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// assert!(sim.fingerprint_host_key().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn fingerprint_host_key(&self) -> String {
        self.fingerprint.clone()
    }

    /// Capabilities announced in the server's `<hello>`.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _capacites = sim.capabilities();
    /// # }
    /// ```
    pub fn capabilities(&self) -> Vec<String> {
        self.ctx.processor.capabilities_announced()
    }

    /// Copy of a datastore's content: element `<data>`. If the datastore is absent
    /// (`candidate` without `with_candidate`), an empty `<data/>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _donnees = sim.config(Datastore::Running);
    /// # }
    /// ```
    pub fn config(&self, ds: Datastore) -> NodeXml {
        lock(&self.ctx.processor.store).snapshot(ds)
    }

    /// Replaces a datastore's content without going through a session; `config` is an
    /// `<data>` element. No effect if the datastore is absent or if the root is not
    /// `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, NodeXml};
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.replace_config(Datastore::Running, NodeXml::element(None, "data"));
    /// # }
    /// ```
    pub fn replace_config(&self, ds: Datastore, config: NodeXml) {
        lock(&self.ctx.processor.store).replace_data(ds, config);
    }

    /// Messages logged since startup (or since the last `clear_log`).
    ///
    /// **Direction from the device's point of view**: `Direction::Received` = received by the simulator.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _messages = sim.log();
    /// # }
    /// ```
    pub fn log(&self) -> Vec<LogMessage> {
        lock(&self.ctx.log).clone()
    }

    /// **J2 (WP203)**: advances the **manual** clock (`manual_clock`) by `duration`: confirmed
    /// commits whose deadline is reached revert to the previous state. Advances
    /// nothing else (no latencies, no failure delays). No effect in real time.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.advance(std::time::Duration::from_secs(601));
    /// # }
    /// ```
    pub fn advance(&self, duration: Duration) {
        self.ctx.processor.advance(duration);
    }

    /// **J2 (WP203)**: restarts the simulated device (`SimulatedStore::restart_server`): forgets
    /// locks and the pending commit, restores the state before a
    /// confirmed commit (`RFC6241-8.4.1-MUST-5`) and closes open sessions.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.restart_server();
    /// # }
    /// ```
    pub fn restart_server(&self) {
        self.ctx.processor.restart_server();
        let sessions = lock(&self.ctx.sessions);
        for signal in sessions.values() {
            signal.notify_one();
        }
    }

    /// **J2 (WP203)**: the pending confirmed commit, if there is one.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// assert!(sim.confirmation_pending().is_none());
    /// # }
    /// ```
    pub fn confirmation_pending(&self) -> Option<crate::sim_store::SimulatedConfirmation> {
        lock(&self.ctx.processor.store)
            .confirmation_pending()
            .cloned()
    }

    /// Clears the log.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.clear_log();
    /// # }
    /// ```
    pub fn clear_log(&self) {
        lock(&self.ctx.log).clear();
    }

    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _n = sim.sessions_open();
    /// # }
    /// ```
    /// Number of NETCONF sessions currently open.
    pub fn sessions_open(&self) -> usize {
        lock(&self.ctx.sessions).len()
    }

    /// Stops the simulator: closes the listener and the sessions.
    ///
    /// ```no_run
    /// # async fn f(sim: nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.stop().await;
    /// # }
    /// ```
    pub async fn stop(self) {
        let _ = self.stopping.send(true);
        let _ = self.task.await;
    }
}

/// Direction of a logged message, **from the device's point
/// of view** (the simulator or a captured protocol endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Message **received by the device**.
    Received,
    /// Message **sent by the device**.
    Sent,
}

/// Message of the exchange log.
///
/// **The direction is the device's**: `Direction::Received` = received by the device.
/// The simulator's log (`SimulatorHandle::log`) and the one produced by the scenario
/// action `capture: log` have this same view, even when the log comes from the
/// test client (the engine then reverses the directions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogMessage {
    /// NETCONF session concerned.
    pub session_id: u32,
    /// Direction of the message, from the device's point of view.
    pub direction: Direction,
    /// Instant, in milliseconds since the log started.
    pub instant_ms: u64,
    /// Text of the message, without frames.
    pub xml: String,
    /// Bytes received or sent as-is, frames included: the log of
    /// received bytes is used to compare exactly what the tool sends.
    pub bytes: Vec<u8>,
}

/// Writes a log in YAML: list of `{session_id, direction, instant_ms, xml, bytes}`.
///
/// **The direction is the device's**: `direction` is `received` (received
/// by the device) or `sent`. `bytes` is written in lowercase
/// hexadecimal, without separator (two digits per byte;
/// empty string for no byte), so that `log_from_yaml(&log_to_yaml(j)) == Ok(j)` for any log.
///
/// ```no_run
/// use nos_testkit::sim_netconf::log_to_yaml;
/// let yaml = log_to_yaml(&[]);
/// assert!(!yaml.is_empty());
/// ```
pub fn log_to_yaml(log: &[LogMessage]) -> String {
    let entries: Vec<LogEntry> = log
        .iter()
        .map(|m| LogEntry {
            session_id: m.session_id,
            direction: match m.direction {
                Direction::Received => "recu".to_string(),
                Direction::Sent => "envoye".to_string(),
            },
            instant_ms: m.instant_ms,
            xml: m.xml.clone(),
            bytes: hex_from_bytes(&m.bytes),
        })
        .collect();
    yaml_serde::to_string(&entries).unwrap_or_else(|_| "[]\n".to_string())
}

/// One log entry as written in YAML.
#[derive(Serialize, Deserialize)]
struct LogEntry {
    session_id: u32,
    direction: String,
    instant_ms: u64,
    xml: String,
    #[serde(default)]
    bytes: String,
}

fn hex_from_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|o| format!("{o:02x}")).collect()
}

fn bytes_from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        })
        .collect()
}

/// Reads a log written by [`log_to_yaml`].
///
/// The `bytes` key is optional when reading (absent:
/// empty), which allows reading logs written by hand;
/// if present, it must be even-length hexadecimal.
///
/// # Errors
///
/// [`LogError::Yaml`] if the YAML is invalid or does not respect the format
/// (missing key, unknown `direction`, invalid hexadecimal).
///
/// ```no_run
/// use nos_testkit::sim_netconf::log_from_yaml;
/// assert!(log_from_yaml("[]").is_ok());
/// ```
pub fn log_from_yaml(text: &str) -> Result<Vec<LogMessage>, LogError> {
    let error = |message: String| LogError::Yaml { message };
    let entries: Vec<LogEntry> = yaml_serde::from_str(text).map_err(|e| error(e.to_string()))?;
    entries
        .into_iter()
        .map(|e| {
            let direction = match e.direction.as_str() {
                "recu" => Direction::Received,
                "envoye" => Direction::Sent,
                other => return Err(error(format!("unknown direction : {other}"))),
            };
            let bytes = bytes_from_hex(&e.bytes)
                .ok_or_else(|| error(format!("bytes: invalid hexadecimal '{}'", e.bytes)))?;
            Ok(LogMessage {
                session_id: e.session_id,
                direction,
                instant_ms: e.instant_ms,
                xml: e.xml,
                bytes,
            })
        })
        .collect()
}

/// Error reading a log.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LogError {
    /// The YAML is invalid.
    #[error("journal : invalid YAML : {message}")]
    Yaml {
        /// YAML parser message.
        message: String,
    },
}

/// Error starting or running the simulator.
#[derive(Debug, Error)]
pub enum SimulatorError {
    /// The listen address could not be opened.
    #[error("cannot listen on {address}: {source}")]
    Listen {
        /// The requested address.
        address: SocketAddr,
        /// The system error.
        source: std::io::Error,
    },
    /// The host key could not be read or generated.
    #[error("host key {path:?}: {reason}")]
    HostKey {
        /// The key file (`None`: key generated).
        path: Option<PathBuf>,
        /// Why it is rejected.
        reason: String,
    },
    /// The configuration is inconsistent.
    #[error("invalid configuration : {reason}")]
    Configuration {
        /// What is inconsistent.
        reason: String,
    },
    /// Unexpected internal error.
    #[error("internal error : {reason}")]
    Internal {
        /// Error description.
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// SSH server: shared context, acceptance, sessions
// ---------------------------------------------------------------------------

/// Shared state for all connections of a simulator.
struct Context {
    name: String,
    processor: NetconfProcessor,
    notifications: crate::sim_notifications::SimNotifications,
    active_notifications: bool,
    hello_timeout: Duration,
    max_size: usize,
    write_log: bool,
    log: Mutex<Vec<LogMessage>>,
    start: Instant,
    /// Open NETCONF sessions: number, close signal (`kill-session`).
    sessions: Mutex<HashMap<u32, Arc<Notify>>>,
    next_id: AtomicU32,
    user: String,
    password: Option<String>,
    authorized_keys: Vec<PublicKey>,
    /// `Some` only if latency is not neutral (otherwise `sim_behaviors` is not called).
    latency: Option<Latency>,
    random: Option<Mutex<Random>>,
    /// `Some` only if there are failures.
    outages: Option<Mutex<FailuresState>>,
    /// Effect imposed on the next message (tests: avoids depending on failure settings).
    #[cfg(test)]
    effect_test: Mutex<Option<Effect>>,
}

impl Context {
    fn write_log(&self, session_id: u32, direction: Direction, xml: &str, bytes: Vec<u8>) {
        if !self.write_log {
            return;
        }
        let instant_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        lock(&self.log).push(LogMessage {
            session_id,
            direction,
            instant_ms,
            xml: xml.to_string(),
            bytes,
        });
    }

    /// Sends a framed message and logs it; false if the channel is closed.
    async fn send(
        &self,
        channel: &mut Channel<Msg>,
        session_id: u32,
        version: VersionBase,
        xml: &str,
    ) -> bool {
        let bytes = encode_frame(version, xml);
        if self.write_log {
            self.write_log(session_id, Direction::Sent, xml, bytes.clone());
        }
        channel.data_bytes(bytes).await.is_ok()
    }

    fn kill(&self, session_id: u32) {
        if let Some(signal) = lock(&self.sessions).get(&session_id) {
            signal.notify_one();
        }
    }

    fn authorized_key(&self, user: &str, key: &PublicKey) -> bool {
        user == self.user
            && self
                .authorized_keys
                .iter()
                .any(|k| k.key_data() == key.key_data())
    }
}

/// Simulator credentials: user, optional password, authorized public keys.
fn identifiers(
    authentication: &Authentication,
) -> Result<(String, Option<String>, Vec<PublicKey>), SimulatorError> {
    match authentication {
        Authentication::Password { user, password } => {
            Ok((user.clone(), Some(password.clone()), Vec::new()))
        }
        Authentication::PublicKeys { user, openssh_keys } => {
            let keys = openssh_keys
                .iter()
                .map(|line| {
                    PublicKey::from_openssh(line.trim()).map_err(|e| {
                        SimulatorError::Configuration {
                            reason: format!("invalid authorized public key: {e}"),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((user.clone(), None, keys))
        }
    }
}

/// Accepts TCP connections until stop, then waits (at most 2 s) for their end.
async fn loop_acceptance(
    ctx: Arc<Context>,
    listener: TcpListener,
    config: Arc<ConfigSsh>,
    mut stopping: watch::Receiver<bool>,
) {
    let mut connections: JoinSet<()> = JoinSet::new();
    let mut timer = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            _ = timer.tick() => ctx.processor.verify_timer(),
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                if connection_refused(&ctx) {
                    drop(socket);
                    continue;
                }
                connections.spawn(serve_connection(
                    Arc::clone(&ctx),
                    Arc::clone(&config),
                    socket,
                    stopping.clone(),
                ));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    let waiting = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(2), waiting).await;
    connections.abort_all();
}

/// Applies connection failures (WP016): true if the connection must be cut.
fn connection_refused(ctx: &Context) -> bool {
    let Some(outages) = &ctx.outages else {
        return false;
    };
    matches!(
        lock(outages).on_connection(),
        Some(Effect::RefuseConnection | Effect::CutConnection)
    )
}

/// State of an SSH connection (to close those that never open `netconf`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    /// Connected, not yet authenticated.
    Opened,
    /// Authenticated, `netconf` subsystem not yet opened.
    Authenticated,
    /// `netconf` subsystem opened.
    Netconf,
}

/// Deadline of a connection that has not progressed; `None` if the timeout overflows.
fn deadline(timeout: Duration) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(timeout)
}

/// Cuts the TCP connection without any SSH message (like a network failure).
fn cut_raw(socket: &std::net::TcpStream) {
    let _ = socket.shutdown(std::net::Shutdown::Both);
}

async fn serve_connection(
    ctx: Arc<Context>,
    config: Arc<ConfigSsh>,
    socket: TcpStream,
    mut stopping: watch::Receiver<bool>,
) {
    // `russh` keeps the stream in a detached task: a copy of the
    // descriptor allows cutting the connection from outside.
    let Ok(socket) = socket.into_std() else {
        return;
    };
    let Ok(cutter) = socket.try_clone() else {
        return;
    };
    let Ok(socket) = TcpStream::from_std(socket) else {
        return;
    };
    let (etat_tx, mut state) = watch::channel(ConnectionState::Opened);
    let do_cut = Arc::new(Notify::new());
    let timeout = ctx.hello_timeout;
    let manager = Manager {
        ctx,
        stopping: stopping.clone(),
        channels: HashMap::new(),
        state: etat_tx,
        do_cut: Arc::clone(&do_cut),
    };
    let Ok(mut session) = run_stream(config, socket, manager).await else {
        return;
    };
    let handle = session.handle();
    let mut limit = deadline(timeout);
    loop {
        tokio::select! {
            _ = stopping.changed() => {
                let _ = handle
                    .disconnect(Disconnect::ByApplication, "simulator shutdown".to_string(), "fr".to_string())
                    .await;
                break;
            }
            _ = &mut session => break,
            () = do_cut.notified() => {
                cut_raw(&cutter);
                break;
            }
            () = async {
                match limit {
                    Some(instant) => tokio::time::sleep_until(instant).await,
                    None => std::future::pending().await,
                }
            } => {
                cut_raw(&cutter);
                break;
            }
            Ok(()) = state.changed() => {
                limit = match *state.borrow_and_update() {
                    ConnectionState::Opened => limit,
                    ConnectionState::Authenticated => deadline(timeout),
                    ConnectionState::Netconf => None,
                };
            }
        }
    }
}

/// `russh` handler of a connection: authentication and `netconf` subsystem.
struct Manager {
    ctx: Arc<Context>,
    stopping: watch::Receiver<bool>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    state: watch::Sender<ConnectionState>,
    /// Raw cut signal for the connection (effect `CutConnection`).
    do_cut: Arc<Notify>,
}

impl Handler for Manager {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let accepted = user == self.ctx.user && self.ctx.password.as_deref() == Some(password);
        Ok(if accepted {
            let _ = self.state.send(ConnectionState::Authenticated);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.authorized_key(user, offer.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.authorized_key(user, key.public_key) {
            let _ = self.state.send(ConnectionState::Authenticated);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        response.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.channels.remove(&channel) {
            Some(is_open) if name == "netconf" => {
                session.channel_success(channel)?;
                let _ = self.state.send(ConnectionState::Netconf);
                tokio::spawn(serve_session(
                    Arc::clone(&self.ctx),
                    is_open,
                    self.stopping.clone(),
                    Arc::clone(&self.do_cut),
                ));
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }
}

/// Removes the session from the simulator's tables at the end of its task, whatever the cause.
struct SessionGuard {
    ctx: Arc<Context>,
    id: u32,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.ctx.processor.forget_session(self.id);
        self.ctx.notifications.close_session(self.id);
        lock(&self.ctx.sessions).remove(&self.id);
    }
}

/// Channel read event.
enum Event {
    Bytes(Vec<u8>),
    End,
}

/// What a session task holds to read the channel and exit it (close, `kill-session`, stop).
struct Link<'a> {
    channel: &'a mut Channel<Msg>,
    kill: &'a Notify,
    stopping: &'a mut watch::Receiver<bool>,
    /// Bytes received during a wait (injected delay), to be decoded afterwards.
    received_list: Vec<u8>,
}

impl Link<'_> {
    /// Waits for bytes from the client, or for the end of the session (close, `kill-session`, stop).
    async fn next(&mut self) -> Event {
        loop {
            tokio::select! {
                message = self.channel.wait() => match message {
                    Some(ChannelMsg::Data { data }) => return Event::Bytes(data.to_vec()),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Event::End,
                    Some(_) => {}
                },
                () = self.kill.notified() => return Event::End,
                _ = self.stopping.changed() => return Event::End,
            }
        }
    }

    /// Waits `duration`. False if the session ends before (channel
    /// closed, `kill-session`, simulator stop): then nothing must be
    /// replied. Bytes received in the meantime are kept in `received_list`.
    async fn wait(&mut self, duration: Duration) -> bool {
        let end = tokio::time::sleep(duration);
        tokio::pin!(end);
        loop {
            tokio::select! {
                () = &mut end => return true,
                message = self.channel.wait() => match message {
                    Some(ChannelMsg::Data { data }) => self.received_list.extend_from_slice(&data),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return false,
                    Some(_) => {}
                },
                () = self.kill.notified() => return false,
                _ = self.stopping.changed() => return false,
            }
        }
    }
}

/// Task of a NETCONF session.
async fn serve_session(
    ctx: Arc<Context>,
    mut channel: Channel<Msg>,
    mut stopping: watch::Receiver<bool>,
    do_cut: Arc<Notify>,
) {
    let id = ctx.next_id.fetch_add(1, Ordering::Relaxed);
    let kill = Arc::new(Notify::new());
    lock(&ctx.sessions).insert(id, Arc::clone(&kill));
    let _guard = SessionGuard {
        ctx: Arc::clone(&ctx),
        id,
    };
    let end = dialoguer(&ctx, &mut channel, id, &kill, &mut stopping).await;
    if end == Some(End::Severed) {
        // Raw cut: no SSH message (nor channel end) must be sent before.
        do_cut.notify_one();
        return;
    }
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

/// Follow-up to give after a message.
#[derive(PartialEq, Eq)]
enum Sequence {
    Continue,
    Terminate,
    /// Cut the TCP connection without a message.
    Cut,
}

/// How a session ends.
#[derive(PartialEq, Eq)]
enum End {
    Normal,
    Severed,
}

/// Exchange of `<hello>` then loop of `<rpc>`. `None`: the session stops
/// before having started (timeout, `<hello>` invalid, invalid frame,
/// channel closed); `Some(_)`: it ended after the exchange.
async fn dialoguer(
    ctx: &Context,
    channel: &mut Channel<Msg>,
    id: u32,
    kill: &Notify,
    stopping: &mut watch::Receiver<bool>,
) -> Option<End> {
    let mut notifications = ctx.notifications.open_session(id);
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, ctx.max_size);
    let hello = ctx.processor.hello_server(id);
    if !ctx.send(channel, id, VersionBase::V1_0, &hello).await {
        return None;
    }
    let mut binding = Link {
        channel,
        kill,
        stopping,
        received_list: Vec::new(),
    };
    let waiting_hello = async {
        loop {
            match binding.next().await {
                Event::End => return None,
                Event::Bytes(bytes) => {
                    let mut messages = decoder.push_raw(&bytes, 1).ok()?;
                    if let Some((xml, raw)) = messages.pop() {
                        ctx.write_log(id, Direction::Received, &xml, raw);
                        return ctx.processor.process_hello_client(&xml).ok();
                    }
                }
            }
        }
    };
    let version = tokio::time::timeout(ctx.hello_timeout, waiting_hello)
        .await
        .ok()??;
    decoder.switch_to(version);
    ctx.processor.record_session(id, version);
    let mut waiting = decoder.push_raw(&[], usize::MAX).ok()?;
    loop {
        for (xml, raw) in std::mem::take(&mut waiting) {
            match process_rpc(ctx, &mut binding, id, version, xml, raw).await {
                Sequence::Continue => {}
                Sequence::Terminate => return Some(End::Normal),
                Sequence::Cut => return Some(End::Severed),
            }
        }
        if !binding.received_list.is_empty() {
            let bytes = std::mem::take(&mut binding.received_list);
            match decoder.push_raw(&bytes, usize::MAX) {
                Ok(messages) => {
                    waiting = messages;
                    continue;
                }
                Err(_) => return Some(End::Normal),
            }
        }
        tokio::select! {
            event = binding.next() => match event {
                Event::End => return Some(End::Normal),
                Event::Bytes(bytes) => match decoder.push_raw(&bytes, usize::MAX) {
                    Ok(messages) => waiting = messages,
                    Err(_) => return Some(End::Normal),
                },
            },
            message = notifications.recv() => if let Some(message) = message
                && !ctx.send(binding.channel, id, version, &message).await { return Some(End::Normal); }
        }
    }
}

/// Local name of a `<rpc>` operation (for per-operation failures).
fn operation_name(xml: &str) -> String {
    NodeXml::parse(xml)
        .ok()
        .and_then(|r| r.children.first().map(|e| e.name.clone()))
        .unwrap_or_default()
}

/// Failure effect to apply to the received message, if there is one.
fn effect_of_message(ctx: &Context, xml: &str) -> Option<Effect> {
    #[cfg(test)]
    if let Some(effect) = lock(&ctx.effect_test).take() {
        return Some(effect);
    }
    let outages = ctx.outages.as_ref()?;
    lock(outages).on_message_content(&operation_name(xml), xml)
}

/// Processes a `<rpc>`: failures, processing, latency, reply.
async fn process_rpc(
    ctx: &Context,
    binding: &mut Link<'_>,
    id: u32,
    version: VersionBase,
    xml: String,
    raw: Vec<u8>,
) -> Sequence {
    ctx.write_log(id, Direction::Received, &xml, raw);
    let mut close_after = false;
    let mut imposed = None;
    match effect_of_message(ctx, &xml) {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RpcError { tag, message }) => {
            imposed = Some(protocol_error(tag, &message));
        }
        Some(Effect::RefuseConnection) | None => {}
    }
    let operation = operation_name(&xml);
    let effect_received = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::Received));
    match effect_received {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => imposed = Some(protocol_error(tag, &message)),
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    let mut response = match imposed {
        Some(error) => ctx.processor.error_response(&xml, error),
        None => process_rpc_notifications(ctx, id, &xml)
            .unwrap_or_else(|| ctx.processor.process(id, &xml)),
    };
    let step = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::Applied));
    match step {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => {
            response = ctx
                .processor
                .error_response(&xml, protocol_error(tag, &message))
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    if let (Some(latency), Some(random)) = (&ctx.latency, &ctx.random) {
        let size = response.xml.as_ref().map_or(0, String::len);
        let duration = latency.compute(size, &mut lock(random));
        if !duration.is_zero() && !binding.wait(duration).await {
            return Sequence::Terminate;
        }
    }
    let step = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::BeforeResponse));
    match step {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => {
            response = ctx
                .processor
                .error_response(&xml, protocol_error(tag, &message))
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    if let Some(text) = &response.xml
        && !ctx.send(binding.channel, id, version, text).await
    {
        return Sequence::Terminate;
    }
    if let Some(target) = response.kill_session {
        ctx.kill(target);
    }
    if response.close || close_after {
        Sequence::Terminate
    } else {
        Sequence::Continue
    }
}

fn process_rpc_notifications(ctx: &Context, id: u32, xml: &str) -> Option<ProcessorResponse> {
    if !ctx.active_notifications {
        return None;
    }
    let rpc = NodeXml::parse(xml).ok()?;
    let capabilities = ctx.processor.capabilities_announced();
    let interleave = capabilities
        .iter()
        .any(|c| c == crate::sim_notifications::CAP_INTERLEAVE);
    let content = ctx
        .notifications
        .process_rpc(id, &rpc, interleave, ctx.start.elapsed())?;
    let mut root = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
    root.attributes = rpc.attributes;
    match content {
        Ok(body) => root.children.push(body),
        Err(error) => root.children.push(error.to_xml()),
    }
    Some(ProcessorResponse {
        xml: Some(root.serialize()),
        close: false,
        kill_session: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client;

    const BASE: &str = NS_NETCONF_BASE;
    const CAP_10: &str = "urn:ietf:params:netconf:base:1.0";
    const CAP_11: &str = "urn:ietf:params:netconf:base:1.1";
    const NS: &str = "urn:test:u";

    fn config() -> ConfigSimulator {
        ConfigSimulator::new_value(
            "t",
            Authentication::Password {
                user: "u".to_string(),
                password: "secret-xyz".to_string(),
            },
        )
    }

    fn processor(config: &ConfigSimulator) -> NetconfProcessor {
        let store = SimulatedStore::new(
            config.schema.clone(),
            config.config_initial.clone(),
            config.with_candidate,
        )
        .unwrap();
        NetconfProcessor::new(Arc::new(Mutex::new(store)), config)
    }

    fn module(name: &str, revision: &str) -> ModuleYang {
        ModuleYang {
            name: name.to_string(),
            revision: revision.to_string(),
            namespace_names: format!("urn:test:{name}"),
            text: format!("module {name} {{}}"),
        }
    }

    fn rpc(p: &NetconfProcessor, session: u32, body: &str) -> NodeXml {
        let r = p.process(
            session,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\">{body}</rpc>"),
        );
        NodeXml::parse(&r.xml.unwrap()).unwrap()
    }

    fn tags(response: &NodeXml) -> Vec<TagError> {
        response
            .named_children(Some(BASE), "rpc-error")
            .iter()
            .map(|e| RpcError::from_xml(e).unwrap().tag)
            .collect()
    }

    fn is_ok(response: &NodeXml) -> bool {
        tags(response).is_empty() && response.child(Some(BASE), "ok").is_some()
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn decoder_block_exact_maximum_size() {
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(d.push(b"\n#10\n0123456789\n##\n").unwrap(), ["0123456789"]);
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(
            d.push(b"\n#6\nabcdef\n#4\nghij\n##\n").unwrap(),
            ["abcdefghij"]
        );
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(
            d.push(b"\n#6\nabcdef\n#5\nghijk\n##\n"),
            Err(FrameError::MessageTooBig { limit: 10 })
        );
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(d.push(b"\n##\n").unwrap(), [""]);
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn decoder_end_mark_cut_and_pending_limit() {
        let mut d = FrameDecoder::new(VersionBase::V1_0, 100);
        assert!(d.push(b"<a/>]").unwrap().is_empty());
        assert!(d.push(b"]>]").unwrap().is_empty());
        assert_eq!(d.push(b"]>").unwrap(), ["<a/>"]);
        // At most taille_max + 6 bytes pending without a marker.
        let mut d = FrameDecoder::new(VersionBase::V1_0, 10);
        assert!(d.push(&[b'a'; 16]).unwrap().is_empty());
        assert_eq!(d.push(b"a"), Err(FrameError::MessageTooBig { limit: 10 }));
        // An empty message is a message.
        let mut d = FrameDecoder::new(VersionBase::V1_0, 10);
        assert_eq!(d.push(b"]]>]]>").unwrap(), [""]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decoder_exact_bytes_and_limit() {
        let mut d = FrameDecoder::new(VersionBase::V1_1, 100);
        let first: &[u8] = b"\n#3\n<a>\n#4\n</a>\n##\n";
        let second: &[u8] = b"\n#4\n<b/>\n##\n";
        let mut everything = first.to_vec();
        everything.extend_from_slice(second);
        let one = d.push_raw(&everything, 1).unwrap();
        assert_eq!(one, vec![("<a></a>".to_string(), first.to_vec())]);
        let two = d.push_raw(&[], usize::MAX).unwrap();
        assert_eq!(two, vec![("<b/>".to_string(), second.to_vec())]);
        assert!(d.push_raw(&[], usize::MAX).unwrap().is_empty());
        let mut d = FrameDecoder::new(VersionBase::V1_0, 100);
        let raw = d.push_raw(b"<a/>]]>]]><b/>", 10).unwrap();
        assert_eq!(raw, vec![("<a/>".to_string(), b"<a/>]]>]]>".to_vec())]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decoder_invalid_headers() {
        let case: [(&[u8], FrameError); 6] = [
            (b"\n#\n", FrameError::InvalidBlockSize),
            (b"\nx", FrameError::InvalidHeader),
            (b"\n##x", FrameError::InvalidHeader),
            (b"\n#12345678901", FrameError::InvalidBlockSize),
            (b"\n#1a", FrameError::InvalidBlockSize),
            (
                b"\n#99999999999999999999999\n",
                FrameError::InvalidBlockSize,
            ),
        ];
        for (bytes, expected) in case {
            let mut d = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
            assert_eq!(d.push(bytes), Err(expected), "{bytes:?}");
        }
        let mut d = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
        let mut ten = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
        assert!(ten.push(b"\n#1234567890").unwrap().is_empty());
        assert!(d.push(b"\n#1234").unwrap().is_empty());
        assert!(d.push(b"\n").unwrap().is_empty());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn encoding_frames() {
        assert_eq!(encode_frame(VersionBase::V1_1, ""), b"\n##\n");
        assert_eq!(encode_frame(VersionBase::V1_0, ""), b"]]>]]>");
        let long = "x".repeat(123);
        let bytes = encode_frame(VersionBase::V1_1, &long);
        assert!(bytes.starts_with(b"\n#123\n"));
        assert!(bytes.ends_with(b"\n##\n"));
        assert_eq!(bytes.len(), 6 + 123 + 4);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn secrets_not_displayed() {
        let c = config();
        let text = format!("{c:?}");
        assert!(!text.contains("secret-xyz"), "{text}");
        assert!(text.contains("***"));
        let a = Authentication::Password {
            user: "alice".to_string(),
            password: "pw-12345".to_string(),
        };
        let text = format!("{a:?}");
        assert!(text.contains("alice") && text.contains("***") && !text.contains("pw-12345"));
        let keys = Authentication::PublicKeys {
            user: "bob".to_string(),
            openssh_keys: vec!["ssh-ed25519 AAAAC3Nza-cle-publique".to_string()],
        };
        let text = format!("{keys:?}");
        assert!(
            text.contains("bob") && !text.contains("AAAAC3Nza"),
            "{text}"
        );
        let key = SharedHostKey::generate().unwrap();
        let text = format!("{key:?}");
        assert!(
            text.contains("SHA256:") && !text.contains("PRIVATE"),
            "{text}"
        );
        assert!(format!("{:?}", HostKey::Shared(Arc::new(key))).contains("SHA256:"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn host_key_generated_loaded_and_denied() {
        let a = SharedHostKey::generate().unwrap();
        let b = SharedHostKey::generate().unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert!(a.fingerprint().starts_with("SHA256:") && !a.fingerprint().ends_with('='));
        let folder = std::env::temp_dir().join(format!("nos-sim-cle-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("cle");
        let pem = a
            .key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&file, pem.as_bytes()).unwrap();
        assert_eq!(
            SharedHostKey::do_load(&file).unwrap().fingerprint(),
            a.fingerprint()
        );
        let bad = folder.join("mauvais");
        std::fs::write(&bad, "not a key").unwrap();
        assert!(matches!(
            SharedHostKey::do_load(&bad),
            Err(SimulatorError::HostKey { path: Some(c), .. }) if c == bad
        ));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn credentials_and_keys_authorized() {
        let (u, password, keys) = identifiers(&Authentication::Password {
            user: "u".to_string(),
            password: "p".to_string(),
        })
        .unwrap();
        assert_eq!(
            (u.as_str(), password.as_deref(), keys.len()),
            ("u", Some("p"), 0)
        );
        let key = SharedHostKey::generate().unwrap();
        let line = format!("  {}  ", key.key.public_key().to_openssh().unwrap());
        let (_, password, keys) = identifiers(&Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec![line],
        })
        .unwrap();
        assert!(password.is_none());
        assert_eq!(keys.len(), 1);
        let error = identifiers(&Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec!["not a key".to_string()],
        });
        assert!(matches!(error, Err(SimulatorError::Configuration { .. })));
    }

    // exigence: RFC6241-8.1-MUST-2
    #[test]
    fn capabilities_in_contract_order() {
        let mut c = config();
        c.modules = vec![module("m", "2024-01-01")];
        c.capabilities_additional = vec!["urn:x".to_string()];
        let caps = processor(&c).capabilities_announced();
        assert_eq!(caps.len(), 6, "{caps:?}");
        assert_eq!((caps[0].as_str(), caps[1].as_str()), (CAP_10, CAP_11));
        assert_eq!(caps[2], "urn:ietf:params:netconf:capability:candidate:1.0");
        assert_eq!(
            caps[3],
            "urn:ietf:params:netconf:capability:writable-running:1.0"
        );
        assert!(caps[4].starts_with(NS_MONITORING), "{}", caps[4]);
        assert_eq!(caps[5], "urn:x");
        c.with_candidate = false;
        c.running_modifiable = false;
        c.versions_base = vec![VersionBase::V1_1];
        let caps = processor(&c).capabilities_announced();
        assert_eq!(caps.len(), 3);
        assert_eq!(caps[0], CAP_11);
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn identifier_of_module_set() {
        let with = |modules: Vec<ModuleYang>| {
            let mut c = config();
            c.modules = modules;
            processor(&c).fingerprint_modules()
        };
        let a = with(vec![module("m", "2024-01-01")]);
        assert_eq!(a, with(vec![module("m", "2024-01-01")]));
        assert_ne!(a, with(vec![module("m", "2024-01-02")]));
        assert_ne!(a, with(vec![module("n", "2024-01-01")]));
        assert_eq!(a.len(), 16);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn out_of_protocol_messages() {
        let p = processor(&config());
        for message in [
            format!("<hello xmlns=\"{BASE}\"/>"),
            "<rpc xmlns=\"urn:autre\" message-id=\"1\"/>".to_string(),
        ] {
            let r = p.process(1, &message);
            let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
            assert_eq!(tags(&response), [TagError::MalformedMessage]);
        }
        let without_operation = rpc(&p, 1, "");
        assert_eq!(tags(&without_operation), [TagError::MissingElement]);
        // The `<rpc>` without namespace is tolerated.
        let r = p.process(1, "<rpc message-id=\"3\"><get/></rpc>");
        assert!(r.xml.unwrap().contains("message-id=\"3\""));
    }

    // exigence: RFC6241-8.1-MUST-3
    #[test]
    fn hello_and_message_id_with_namespaces() {
        let p = processor(&config());
        let hello = format!(
            "<hello xmlns=\"urn:x\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        assert_eq!(p.process_hello_client(&hello), Err(HelloError::XmlInvalid));
        let other = format!("<other xmlns=\"{BASE}\"><capabilities/></other>");
        assert_eq!(p.process_hello_client(&other), Err(HelloError::XmlInvalid));
        let r = p.process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" xmlns:x=\"urn:z\" x:message-id=\"1\"><get/></rpc>"),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&response), [TagError::MissingAttribute]);
        let r = p.process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\" other=\"2\"><get/></rpc>"),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert!(response.child(Some(BASE), "data").is_some());
    }

    // exigence: RFC6241-3-SHOULD-1
    #[test]
    fn session_version_and_unreadable_message() {
        let p = processor(&config());
        p.record_session(7, VersionBase::V1_0);
        let r = p.process(7, "<bad");
        assert!(r.xml.is_none() && r.close && r.kill_session.is_none());
        let r = p.process(8, "<bad");
        assert!(r.xml.is_some() && !r.close);
        p.record_session(9, VersionBase::V1_1);
        assert!(p.process(9, "<bad").xml.is_some());
        p.forget_session(7);
        assert!(p.process(7, "<bad").xml.is_some());
        assert_eq!(p.version_session(9), VersionBase::V1_1);
        let mut c = config();
        c.versions_base = vec![VersionBase::V1_0];
        assert_eq!(processor(&c).version_session(1), VersionBase::V1_0);
    }

    // exigence: RFC6241-4.2-MUST-1
    #[test]
    fn quirks_response() {
        let mut c = config();
        c.behaviors.quirks.prefix_response = Some("nc".to_string());
        c.behaviors.quirks.attributes_response = vec![("x".to_string(), "y".to_string())];
        let p = processor(&c);
        let r = p.process(1, &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><lock><target><running/></target></lock></rpc>"));
        let xml = r.xml.unwrap();
        assert!(
            xml.starts_with(&format!("<nc:rpc-reply xmlns:nc=\"{BASE}\"")),
            "{xml}"
        );
        let tree = NodeXml::parse(&xml).unwrap();
        assert_eq!(tree.name, "rpc-reply");
        assert_eq!(tree.namespace_names.as_deref(), Some(BASE));
        assert_eq!(tree.attributes.len(), 2);
        assert!(tree.child(Some(BASE), "ok").is_some());
        c.behaviors.quirks.prefix_response = Some(String::new());
        c.behaviors.quirks.attributes_response = Vec::new();
        let r = processor(&c).process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><get/></rpc>"),
        );
        assert!(r.xml.unwrap().starts_with("<rpc-reply xmlns="));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn response_imposed_error() {
        let p = processor(&config());
        let error = protocol_error(TagError::ResourceDenied, "refused");
        let r = p.error_response(
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"42\"><get/></rpc>"),
            error.clone(),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&response), [TagError::ResourceDenied]);
        assert_eq!(response.attributes.len(), 1);
        let r = p.error_response("not xml", error);
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert!(response.attributes.is_empty());
        assert_eq!(
            operation_name(&format!("<rpc xmlns=\"{BASE}\"><commit/></rpc>")),
            "commit"
        );
        assert_eq!(operation_name("<rpc/>"), "");
        assert_eq!(operation_name("not xml"), "");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn parameters_get_config_and_get() {
        let p = processor(&config());
        let t = |body: &str| tags(&rpc(&p, 1, body));
        assert_eq!(t("<get-config/>"), [TagError::MissingElement]);
        assert_eq!(
            t("<get-config><source/></get-config>"),
            [TagError::MissingElement]
        );
        assert_eq!(
            t("<get-config><source><startup/></source></get-config>"),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            t("<get><filter type=\"xpath\" select=\"/x\"/></get>"),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            t("<get-config><source><running/></source><filter type=\"xpath\"/></get-config>"),
            [TagError::OperationNotSupported]
        );
    }

    #[test]
    fn strict_sros_get_config_roots_return_the_observed_error_tags() {
        let mut config = config();
        config.reject_unknown_get_config_filter = true;
        config
            .get_config_unknown_namespace_roots
            .push(("interfaces".to_owned(), "urn:ietf:if".to_owned()));
        config.config_initial = Some(Arc::new(
            NodeXml::parse("<data><configure xmlns=\"urn:vendor:conf\"/></data>")
                .expect("valid initial running config"),
        ));
        let processor = processor(&config);
        let request = |root: &str, namespace: &str| {
            format!(
                "<get-config><source><running/></source><filter type=\"subtree\"><{root} xmlns=\"{namespace}\"/></filter></get-config>"
            )
        };

        let configured = rpc(&processor, 1, &request("configure", "urn:vendor:conf"));
        assert!(
            tags(&configured).is_empty(),
            "configure reply: {configured:?}"
        );
        assert!(
            configured
                .serialize()
                .contains("<configure xmlns=\"urn:vendor:conf\"/>")
        );
        assert_eq!(
            tags(&rpc(&processor, 1, &request("interfaces", "urn:ietf:if"))),
            [TagError::UnknownNamespace]
        );
        for (root, namespace) in [
            ("interfaces-state", "urn:ietf:if"),
            ("netconf-state", "urn:ietf:monitoring"),
            ("modules-state", "urn:ietf:library"),
            ("state", "urn:vendor:state"),
            ("openconfig-root", "urn:openconfig:system"),
        ] {
            assert_eq!(
                tags(&rpc(&processor, 1, &request(root, namespace))),
                [TagError::UnknownElement],
                "root {root}"
            );
        }
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn parameters_edit_config() {
        let mut c = config();
        c.running_modifiable = true;
        let p = processor(&c);
        let config_xml = format!("<config><top xmlns=\"{NS}\"/></config>");
        let edit = |extra: &str| {
            format!("<edit-config><target><running/></target>{extra}{config_xml}</edit-config>")
        };
        assert!(is_ok(&rpc(&p, 1, &edit(""))));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<default-operation>other</default-operation>")
            )),
            [TagError::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &edit("<error-option>other</error-option>"))),
            [TagError::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<error-option>rollback-on-error</error-option>")
            )),
            [TagError::OperationNotSupported]
        );
        assert!(is_ok(&rpc(
            &p,
            1,
            &edit("<error-option>continue-on-error</error-option>")
        )));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config>{config_xml}</edit-config>")
            )),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config><target><startup/></target>{config_xml}</edit-config>")
            )),
            [TagError::OperationNotSupported]
        );
    }

    fn edition_rollback(announced: bool) -> NetconfProcessor {
        let mut c = config();
        c.running_modifiable = true;
        if announced {
            c.capabilities_additional = vec![CAP_ROLLBACK_ON_ERROR.to_string()];
        }
        processor(&c)
    }

    fn edit_rollback(body: &str) -> String {
        format!(
            "<edit-config><target><running/></target>             <error-option>rollback-on-error</error-option>             <config><top xmlns=\"{NS}\">{body}</top></config></edit-config>"
        )
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_announces_edition_succeeded() {
        let p = edition_rollback(true);
        assert!(
            p.capabilities_announced()
                .iter()
                .any(|c| c == CAP_ROLLBACK_ON_ERROR)
        );
        assert!(is_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let running = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert!(running.child(Some(NS), "top").is_some(), "edit applied");
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_announces_failure_leaves_config_unchanged() {
        let p = edition_rollback(true);
        assert!(is_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let prior = p.store.lock().unwrap().snapshot(Datastore::Running);
        // <a/> would be added, then <x/> in `create` fails (data-exists): nothing must remain.
        let body =
            "<a/><x xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" nc:operation=\"create\"/>";
        let response = rpc(&p, 1, &edit_rollback(body));
        assert_eq!(tags(&response), [TagError::DataExists]);
        let after = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert_eq!(
            after, prior,
            "the target returns to its state before the edit"
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_not_announced_is_refused() {
        let p = edition_rollback(false);
        assert_eq!(
            tags(&rpc(&p, 1, &edit_rollback("<x/>"))),
            [TagError::OperationNotSupported]
        );
        let running = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert!(running.child(Some(NS), "top").is_none(), "nothing applied");
    }

    // exigence: RFC6241-7.3-MUST-1
    #[test]
    fn parameters_copy_config_and_delete_config() {
        let mut c = config();
        c.running_modifiable = false;
        let p = processor(&c);
        let inline = format!("<config><top xmlns=\"{NS}\"><x/></top></config>");
        let copy = |target: &str, source: &str| {
            format!(
                "<copy-config><target><{target}/></target><source>{source}</source></copy-config>"
            )
        };
        assert!(is_ok(&rpc(&p, 1, &copy("candidate", &inline))));
        let candidate = p.store.lock().unwrap().snapshot(Datastore::Candidate);
        assert_eq!(candidate.children[0].name, "top");
        assert_eq!(
            tags(&rpc(&p, 1, &copy("running", "<candidate/>"))),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copy("candidate", "<url>x</url>"))),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copy("candidate", ""))),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<copy-config><target><candidate/></target></copy-config>"
            )),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<copy-config/>")),
            [TagError::MissingElement]
        );
        assert!(is_ok(&rpc(
            &p,
            1,
            "<delete-config><target><candidate/></target></delete-config>"
        )));
        assert!(
            p.store
                .lock()
                .unwrap()
                .snapshot(Datastore::Candidate)
                .children
                .is_empty()
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<delete-config><target><startup/></target></delete-config>"
            )),
            [TagError::OperationNotSupported]
        );
        assert_eq!(tags(&rpc(&p, 1, "<lock/>")), [TagError::MissingElement]);
        assert_eq!(
            tags(&rpc(&p, 1, "<lock><target><startup/></target></lock>")),
            [TagError::OperationNotSupported]
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn sessions_killed_and_closed_release_locks() {
        let p = processor(&config());
        let lock_running = "<lock><target><running/></target></lock>";
        assert!(is_ok(&rpc(&p, 5, lock_running)));
        let kill = rpc(
            &p,
            2,
            "<kill-session><session-id>5</session-id></kill-session>",
        );
        assert!(is_ok(&kill));
        assert_eq!(
            p.store.lock().unwrap().lock_holder(Datastore::Running),
            None
        );
        assert_eq!(
            tags(&rpc(&p, 2, "<kill-session/>")),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                2,
                "<kill-session><session-id>abc</session-id></kill-session>"
            )),
            [TagError::InvalidValue]
        );
        assert!(is_ok(&rpc(&p, 3, lock_running)));
        let r = p.process(
            3,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"9\"><close-session/></rpc>"),
        );
        assert!(r.close);
        assert_eq!(
            p.store.lock().unwrap().lock_holder(Datastore::Running),
            None
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[test]
    fn commit_confirmed_and_discard_locked() {
        let p = processor(&config());
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><confirmed/></commit>")),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><persist>x</persist></commit>")),
            [TagError::OperationNotSupported]
        );
        assert!(is_ok(&rpc(
            &p,
            2,
            "<lock><target><candidate/></target></lock>"
        )));
        assert_eq!(tags(&rpc(&p, 1, "<discard-changes/>")), [TagError::InUse]);
        assert!(is_ok(&rpc(&p, 2, "<discard-changes/>")));
    }

    // exigence: RFC6022-5-MUST-2
    #[test]
    fn parameters_get_schema() {
        let mut c = config();
        c.modules = vec![
            module("m", "2023-01-01"),
            module("m", "2024-01-01"),
            module("n", "2022-02-02"),
        ];
        let p = processor(&c);
        let gs = |inner: &str| {
            tags(&rpc(
                &p,
                1,
                &format!("<get-schema xmlns=\"{NS_MONITORING}\">{inner}</get-schema>"),
            ))
        };
        assert_eq!(gs(""), [TagError::MissingElement]);
        assert_eq!(
            gs("<identifier>n</identifier><format>yin</format>"),
            [TagError::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>n</identifier><version>2000-01-01</version>"),
            [TagError::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>m</identifier>"),
            [TagError::OperationFailed]
        );
        assert!(gs("<identifier>n</identifier>").is_empty());
        assert!(gs("<identifier>n</identifier><version></version>").is_empty());
        assert!(
            gs("<identifier>m</identifier><version>2024-01-01</version><format>yang</format>")
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn log_yaml_edge_cases() {
        assert_eq!(bytes_from_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(bytes_from_hex(""), Some(vec![]));
        for bad in ["abc", "zz", "+1", "0g"] {
            assert_eq!(bytes_from_hex(bad), None, "{bad}");
        }
        assert_eq!(hex_from_bytes(&[0, 15, 255]), "000fff");
        let message =
            log_from_yaml("- {session_id: 1, direction: elsewhere, instant_ms: 5, xml: x}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("unknown direction"), "{message}");
        let message =
            log_from_yaml("- {session_id: 1, direction: recu, instant_ms: 5, xml: x, bytes: zz}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("hexadecimal"), "{message}");
        let log = vec![LogMessage {
            session_id: 4,
            direction: Direction::Sent,
            instant_ms: 9,
            xml: "<a>\n\"quoted\": &</a>".to_string(),
            bytes: vec![1, 2, 3],
        }];
        assert_eq!(log_from_yaml(&log_to_yaml(&log)), Ok(log));
    }

    struct AcceptAll;

    impl client::Handler for AcceptAll {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Reads messages until `buffer` contains the end marker `]]>]]>`.
    async fn read_message(channel: &mut Channel<client::Msg>, buffer: &mut Vec<u8>) -> String {
        let brand = b"]]>]]>";
        loop {
            if let Some(position) = buffer.windows(brand.len()).position(|w| w == brand) {
                let message: Vec<u8> = buffer.drain(..position + brand.len()).collect();
                return String::from_utf8(message[..position].to_vec()).unwrap();
            }
            let message = tokio::time::timeout(Duration::from_secs(5), channel.wait())
                .await
                .expect("timeout");
            if let Some(ChannelMsg::Data { data }) = message {
                buffer.extend_from_slice(&data);
            }
        }
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_abrupt_connection_releases_locks() {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        let sim = Simulator::start(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "netconf").await.unwrap();
        let mut buffer = Vec::new();
        let hello = read_message(&mut channel, &mut buffer).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        let lock = format!(
            "<rpc xmlns=\"{BASE}\" message-id=\"1\"><lock><target><running/></target></lock></rpc>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &lock).as_slice())
            .await
            .unwrap();
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<ok"), "{response}");
        assert_eq!(sim.sessions_open(), 1);
        assert_eq!(
            sim.ctx
                .processor
                .store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running),
            Some(1)
        );
        // Cut without `close-session` nor clean SSH close.
        drop(channel);
        drop(handle);
        let limit = tokio::time::Instant::now() + Duration::from_secs(5);
        while sim.sessions_open() != 0
            || sim
                .ctx
                .processor
                .store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running)
                .is_some()
        {
            assert!(tokio::time::Instant::now() < limit, "lock never released");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_with_invalid_authorized_key() {
        let mut c = config();
        c.authentication = Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec!["not a key".to_string()],
        };
        let outcome = Simulator::start(c).await;
        assert!(matches!(outcome, Err(SimulatorError::Configuration { .. })));
    }

    // exigence: RFC6242-3-SHOULD-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sub_system_unknown_rejected() {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        let sim = Simulator::start(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "other").await.unwrap();
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), channel.wait())
                .await
                .expect("timeout");
            match message {
                Some(ChannelMsg::Failure) => break,
                Some(ChannelMsg::Success) | None => panic!("refusal expected"),
                Some(_) => {}
            }
        }
        assert_eq!(sim.sessions_open(), 0);
        sim.stop().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_rejection_fast_and_debug() {
        let sim = Simulator::start(config()).await.unwrap();
        assert!(format!("{sim:?}").contains("\"t\""));
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        let start = Instant::now();
        let outcome = handle.authenticate_password("u", "wrong").await.unwrap();
        assert!(!outcome.success());
        assert!(start.elapsed() < Duration::from_millis(600));
        sim.stop().await;
    }

    /// Test client that notes how the connection ended.
    #[derive(Clone, Default)]
    struct Tracking {
        closed: Arc<std::sync::atomic::AtomicBool>,
        disconnect_received: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Tracking {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        async fn wait_closed(&self, limit: Duration) -> bool {
            let end = tokio::time::Instant::now() + limit;
            while !self.is_closed() {
                if tokio::time::Instant::now() >= end {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        }
    }

    impl client::Handler for Tracking {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn disconnected(
            &mut self,
            reason: client::DisconnectReason<Self::Error>,
        ) -> Result<(), Self::Error> {
            if matches!(reason, client::DisconnectReason::ReceivedDisconnect(_)) {
                self.disconnect_received.store(true, Ordering::SeqCst);
            }
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn config_password(hello_timeout: Duration) -> ConfigSimulator {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        c.hello_timeout = hello_timeout;
        c
    }

    async fn connect_ssh(sim: &SimulatorHandle) -> (client::Handle<Tracking>, Tracking) {
        let tracked = Tracking::default();
        let handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            tracked.clone(),
        )
        .await
        .unwrap();
        (handle, tracked)
    }

    async fn authenticate(handle: &mut client::Handle<Tracking>) {
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
    }

    /// Complete connection: authenticated, subsystem opened, `<hello>` exchanged.
    async fn session_netconf(
        sim: &SimulatorHandle,
    ) -> (
        client::Handle<Tracking>,
        Tracking,
        Channel<client::Msg>,
        Vec<u8>,
    ) {
        let (mut handle, tracked) = connect_ssh(sim).await;
        authenticate(&mut handle).await;
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "netconf").await.unwrap();
        let mut buffer = Vec::new();
        let hello = read_message(&mut channel, &mut buffer).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        (handle, tracked, channel, buffer)
    }

    async fn send_rpc(channel: &mut Channel<client::Msg>, id: u32, body: &str) {
        let rpc = format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{body}</rpc>");
        channel
            .data(encode_frame(VersionBase::V1_0, &rpc).as_slice())
            .await
            .unwrap();
    }

    async fn wait_sessions(sim: &SimulatorHandle, expected: usize, limit: Duration) -> bool {
        let end = tokio::time::Instant::now() + limit;
        while sim.sessions_open() != expected {
            if tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    fn impose(sim: &SimulatorHandle, effect: Effect) {
        *lock(&sim.ctx.effect_test) = Some(effect);
    }

    const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_channel_close() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        assert!(wait_sessions(&sim, 1, Duration::from_secs(5)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        channel.eof().await.unwrap();
        channel.close().await.unwrap();
        assert!(
            wait_sessions(&sim, 0, Duration::from_secs(5)).await,
            "the session stays blocked within the timeout"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_kill_session() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_h1, _s1, mut canal1, _t1) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut canal1, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_h2, _s2, mut canal2, mut tampon2) = session_netconf(&sim).await;
        assert_eq!(sim.sessions_open(), 2);
        send_rpc(
            &mut canal2,
            2,
            "<kill-session><session-id>1</session-id></kill-session>",
        )
        .await;
        let response = read_message(&mut canal2, &mut tampon2).await;
        assert!(response.contains("<ok"), "{response}");
        assert!(
            wait_sessions(&sim, 1, Duration::from_secs(5)).await,
            "the killed session stays blocked within the timeout"
        );
        // No reply is sent to the killed session.
        let mut received = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), canal1.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                received = true;
            }
        }
        assert!(!received, "response received after kill-session");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_stop_without_response() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sim_ctx = Arc::clone(&sim.ctx);
        let start = Instant::now();
        sim.stop().await;
        assert!(start.elapsed() < Duration::from_millis(1500));
        assert!(
            wait_sessions_ctx(&sim_ctx, Duration::from_secs(2)).await,
            "the session task does not end at shutdown"
        );
        let mut received = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), channel.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                received = true;
            }
        }
        assert!(!received, "response received after shutdown");
    }

    async fn wait_sessions_ctx(ctx: &Context, limit: Duration) -> bool {
        let end = tokio::time::Instant::now() + limit;
        while !lock(&ctx.sessions).is_empty() {
            if tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_guards_received_messages_during_wait() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, mut buffer) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_millis(400)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_rpc(&mut channel, 2, GET_CONFIG).await;
        let first_one = read_message(&mut channel, &mut buffer).await;
        let second = read_message(&mut channel, &mut buffer).await;
        assert!(first_one.contains("message-id=\"1\""), "{first_one}");
        assert!(second.contains("message-id=\"2\""), "{second}");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn short_timeout_terminated_normally() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, mut buffer) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_millis(300)));
        let start = Instant::now();
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<data"), "{response}");
        assert!(start.elapsed() >= Duration::from_millis(250));
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_without_authentication_closed_after_hello_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, tracked) = connect_ssh(&sim).await;
        assert!(!tracked.is_closed());
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "idle connection never closed"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_authenticated_without_netconf_closed_after_hello_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(500)))
            .await
            .unwrap();
        let (mut handle, tracked) = connect_ssh(&sim).await;
        authenticate(&mut handle).await;
        assert!(!tracked.is_closed());
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "authenticated idle connection never closed"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_counts_from_authentication() {
        let sim = Simulator::start(config_password(Duration::from_millis(1500)))
            .await
            .unwrap();
        let (mut handle, tracked) = connect_ssh(&sim).await;
        tokio::time::sleep(Duration::from_millis(1000)).await;
        authenticate(&mut handle).await;
        // 2.0 s since the connection but only 1.0 s since authentication.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(
            !tracked.is_closed(),
            "closed before the timeout counted from authentication ends"
        );
        assert!(tracked.wait_closed(Duration::from_secs(5)).await);
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_with_netconf_is_not_closed_by_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, tracked, mut channel, mut buffer) = session_netconf(&sim).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!tracked.is_closed());
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<data"), "{response}");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cut_connection_closes_socket_without_ssh_message() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, tracked, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::CutConnection);
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "connection not cut"
        );
        assert!(
            !tracked.disconnect_received.load(Ordering::SeqCst),
            "an SSH disconnect message was sent"
        );
        assert!(wait_sessions(&sim, 0, Duration::from_secs(5)).await);
        sim.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn configuration_j2_announces_confirmed_commit_11_and_validate() {
        let c = ConfigSimulator::new_j2(
            "t",
            Authentication::Password {
                user: "u".into(),
                password: "m".into(),
            },
        );
        let capabilities = processor(&c).capabilities_announced();
        assert!(capabilities.contains(&CAP_CONFIRMED_11.to_string()));
        assert!(capabilities.contains(&CAP_VALIDATE_11.to_string()));
    }
}
