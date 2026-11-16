//! Locked acceptance tests (WP015T): NETCONF frames, `NetconfProcessor` (without
//! network) and `Simulator` end to end over SSH, with an SSH client written here.
//!
//! Written against the public signatures of the contract `contrats/nos-testkit/testkit.md`
//! (§13 prevails). The SSH client of this file uses neither `client_netconf` nor the
//! frame functions of the simulator: it splits and encodes the frames itself, to
//! stay independent of the code under test. Identifiers are drawn at random at run time.
//!
//! Choice of this file where the RFC and the contract leave the tag free (see the report,
//! section "Question"): an unknown operation gives `operation-not-supported`
//! (type `protocol`); a write to `running` without `:writable-running` gives
//! `operation-not-supported`.
//
// exigence-na: RFC6241-4.1-MUST-1 requirement of the sender of the <rpc>: the simulator does not send any, the test client is covered by WP017T
// exigence-na: RFC6241-4.3-MUST-2 no access control (NACM) in the J0 simulator: no client has restricted rights
// exigence-na: RFC6241-4.3-MUST-3 the simulator has no data model of its own; only the get-schema app-tag data-not-unique exists
// exigence-na: RFC6241-7.5-MUST-3 the simulator has neither SNMP access nor CLI access
// exigence-na: RFC6241-7.9-MUST-1 no :confirmed-commit in J0 (capability not announced)
// exigence-na: RFC6241-8.1-MUST-7 NETCONF client requirement: covered by the client tests (WP017T)
// exigence-na: RFC6241-8.1-MUST-9 NETCONF client requirement: covered by the client tests (WP017T)
// exigence-na: RFC6241-8.3.1-MUST-1 NETCONF client requirement (assumption on the shared candidate): WP017T
// exigence-na: RFC6242-3-MUST-1 only the configured user is accepted and it is representable in XML; another name fails authentication (ssh_mauvais_mot_de_passe)
// exigence-na: RFC6242-3-MUST-2 the simulator listens on a system-chosen port and serves the subsystem on any port (RFC6242-3-SHOULD-1); the default port 830 rule concerns an external target

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_testkit::sim_netconf::{
    Authentication, HostKey, SharedHostKey, ConfigSimulator, FrameDecoder, HelloError,
    LogError, SimulatorError, FrameError, LogMessage, ModuleYang, SimulatorHandle,
    NetconfProcessor, ProcessorResponse, Direction, Simulator, VersionBase, encode_frame,
    log_from_yaml, log_to_yaml,
};
use nos_testkit::sim_store::{
    XmlAttribute, LightPath, Datastore, ListDefinition, RpcError, SimulatedStore,
    NS_NETCONF_BASE, NodeXml, LightSchema, Severity, TagError, ErrorType,
};
use proptest::prelude::*;
use russh::client::{self, Msg};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg};

const BASE: &str = NS_NETCONF_BASE;
const NS_IF: &str = "urn:nosopensource:test:if";
const NS_MY: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const NS_YL: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const CAP_10: &str = "urn:ietf:params:netconf:base:1.0";
const CAP_11: &str = "urn:ietf:params:netconf:base:1.1";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_WRITABLE: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
const TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
mod help {
    use super::*;

    // ------------------------------------------------------------------ data

    pub const INTERFACES_XML: &str = "<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface><name>e1</name><mtu>1500</mtu><description>un</description></interface>\
<interface><name>e2</name><mtu>9000</mtu><description>deux</description></interface>\
</interfaces>";

    pub const SYSTEM_XML: &str =
        "<systeme xmlns=\"urn:nosopensource:test:if\"><dns>1.1.1.1</dns></systeme>";

    pub fn config_initial() -> NodeXml {
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE}\">{INTERFACES_XML}{SYSTEM_XML}</data>"
        ))
        .unwrap()
    }

    pub fn schema() -> LightSchema {
        let path = |segments: &[&str]| LightPath {
            segments: segments
                .iter()
                .map(|s| (Some(NS_IF.to_string()), (*s).to_string()))
                .collect(),
        };
        LightSchema {
            lists: vec![ListDefinition {
                path: path(&["interfaces", "interface"]),
                keys: vec!["name".to_string()],
            }],
            leaf_lists: vec![path(&["systeme", "dns"])],
        }
    }

    pub fn module(name: &str, revision: &str) -> ModuleYang {
        ModuleYang {
            name: name.to_string(),
            revision: revision.to_string(),
            namespace_names: format!("urn:test:{name}"),
            text: format!(
                "module {name} {{\n  namespace \"urn:test:{name}\";\n  prefix t;\n  revision {revision};\n  description \"a < b & c\";\n}}\n"
            ),
        }
    }

    // ------------------------------------------------------------- identifiers

    /// Hexadecimal string drawn at random (system random state and time).
    pub fn random() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    /// Random user and password.
    pub fn identifiers() -> (String, String) {
        (
            format!("u{}", random()),
            format!("p{}{}", random(), random()),
        )
    }

    /// Neutral configuration with a random password.
    pub fn config_password() -> (ConfigSimulator, String, String) {
        let (user, password) = identifiers();
        let mut config = ConfigSimulator::new_value(
            "sim-test",
            Authentication::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        config.config_initial = Some(Arc::new(config_initial()));
        config.schema = schema();
        (config, user, password)
    }

    pub fn config_with(f: impl FnOnce(&mut ConfigSimulator)) -> ConfigSimulator {
        let (mut config, _, _) = config_password();
        f(&mut config);
        config
    }

    // ----------------------------------------------------- network-free processor

    pub struct Bench {
        pub proc: NetconfProcessor,
        pub store: Arc<Mutex<SimulatedStore>>,
    }

    pub fn bench(config: &ConfigSimulator) -> Bench {
        let store = SimulatedStore::new(
            config.schema.clone(),
            config.config_initial.clone(),
            config.with_candidate,
        )
        .unwrap();
        let store = Arc::new(Mutex::new(store));
        let proc = NetconfProcessor::new(Arc::clone(&store), config);
        Bench { proc, store }
    }

    impl Bench {
        /// Sends `<rpc message-id=id>body</rpc>` and returns the parsed response.
        pub fn rpc(&self, session: u32, id: &str, body: &str) -> (NodeXml, ProcessorResponse) {
            let message = format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{body}</rpc>");
            self.raw(session, &message)
        }

        /// Sends a message as is.
        pub fn raw(&self, session: u32, message: &str) -> (NodeXml, ProcessorResponse) {
            let r = self.proc.process(session, message);
            let xml = r.xml.clone().expect("une réponse est attendue");
            (NodeXml::parse(&xml).unwrap(), r)
        }

        /// Response to a `rpc` of session 1.
        pub fn response(&self, body: &str) -> NodeXml {
            self.rpc(1, "1", body).0
        }

        pub fn running(&self) -> NodeXml {
            self.store.lock().unwrap().snapshot(Datastore::Running)
        }

        pub fn candidate(&self) -> NodeXml {
            self.store
                .lock()
                .unwrap()
                .snapshot(Datastore::Candidate)
        }
    }

    pub fn errors(response: &NodeXml) -> Vec<RpcError> {
        response
            .named_children(Some(BASE), "rpc-error")
            .iter()
            .map(|n| RpcError::from_xml(n).unwrap())
            .collect()
    }

    /// `<ok/>` response without any error.
    pub fn verify_ok(response: &NodeXml) {
        assert_eq!(response.name, "rpc-reply");
        assert_eq!(response.namespace_names.as_deref(), Some(BASE));
        assert!(errors(response).is_empty(), "aucune erreur attendue");
        assert!(response.child(Some(BASE), "ok").is_some(), "<ok/> attendu");
    }

    /// Response made of a single `<rpc-error>` with this tag, without `<ok/>` or `<data>`.
    pub fn verify_error(response: &NodeXml, tag: TagError) -> RpcError {
        assert_eq!(response.name, "rpc-reply");
        let mut list = errors(response);
        assert_eq!(list.len(), 1, "une seule rpc-error attendue");
        assert!(response.child(Some(BASE), "ok").is_none());
        assert!(response.child(Some(BASE), "data").is_none());
        let error = list.remove(0);
        assert_eq!(error.tag, tag);
        assert_eq!(error.severity, Severity::Error);
        // Types fixed by Annex A of RFC 6241.
        match tag {
            TagError::LockDenied => assert_eq!(error.error_type, ErrorType::Protocol),
            TagError::DataExists | TagError::DataMissing => {
                assert_eq!(error.error_type, ErrorType::Application)
            }
            _ => {}
        }
        error
    }

    pub fn data_of(response: &NodeXml) -> &NodeXml {
        assert!(errors(response).is_empty(), "aucune erreur attendue");
        response.child(Some(BASE), "data").expect("<data> attendu")
    }

    pub fn attribute(n: &NodeXml, name: &str) -> Option<String> {
        n.attributes
            .iter()
            .find(|a| a.namespace_names.is_none() && a.name == name)
            .map(|a| a.value.clone())
    }

    pub fn capabilities(hello: &NodeXml) -> Vec<String> {
        hello
            .child(Some(BASE), "capabilities")
            .expect("<capabilities>")
            .named_children(Some(BASE), "capability")
            .iter()
            .map(|c| c.text.clone().unwrap_or_default())
            .collect()
    }

    /// `<hello>` of a client.
    pub fn hello_xml(capabilities: &[&str], session_id: Option<&str>) -> String {
        let caps: String = capabilities
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let session = session_id
            .map(|s| format!("<session-id>{s}</session-id>"))
            .unwrap_or_default();
        format!("<hello xmlns=\"{BASE}\"><capabilities>{caps}</capabilities>{session}</hello>")
    }

    /// Names (sorted) of the entries of the `interface` list.
    pub fn interface_names(data: &NodeXml) -> Vec<String> {
        let mut names: Vec<String> = data
            .named_children(Some(NS_IF), "interfaces")
            .iter()
            .flat_map(|i| i.named_children(Some(NS_IF), "interface"))
            .filter_map(|e| e.child(Some(NS_IF), "name").and_then(|n| n.text.clone()))
            .collect();
        names.sort();
        names
    }

    /// Text of the `leaf` leaf of the `name` entry.
    pub fn leaf_of(data: &NodeXml, name: &str, leaf: &str) -> Option<String> {
        data.named_children(Some(NS_IF), "interfaces")
            .iter()
            .flat_map(|i| i.named_children(Some(NS_IF), "interface"))
            .find(|e| {
                e.child(Some(NS_IF), "name")
                    .and_then(|n| n.text.as_deref())
                    == Some(name)
            })
            .and_then(|e| e.child(Some(NS_IF), leaf))
            .and_then(|f| f.text.clone())
    }

    pub fn descendants<'a>(n: &'a NodeXml, name: &str, output: &mut Vec<&'a NodeXml>) {
        for e in &n.children {
            if e.name == name {
                output.push(e);
            }
            descendants(e, name, output);
        }
    }

    /// Text of the first direct child with this local name (any namespace).
    pub fn text_of(n: &NodeXml, name: &str) -> String {
        n.children
            .iter()
            .find(|e| e.name == name)
            .and_then(|e| e.text.clone())
            .unwrap_or_default()
    }

    pub const EDIT_E3: &str = "<edit-config><target><running/></target><config>\
<interfaces xmlns=\"urn:nosopensource:test:if\"><interface><name>e3</name><mtu>1200</mtu></interface></interfaces>\
</config></edit-config>";

    pub const GET_CONFIG_RUNNING: &str = "<get-config><source><running/></source></get-config>";

    // ------------------------------------------------------------ client frames

    /// Frame encoding specific to this file (independent of the simulator).
    pub fn encoder(version: VersionBase, message: &str) -> Vec<u8> {
        match version {
            VersionBase::V1_0 => format!("{message}]]>]]>").into_bytes(),
            VersionBase::V1_1 => format!("\n#{}\n{}\n##\n", message.len(), message).into_bytes(),
        }
    }

    /// Extracts a complete message from the buffer (`None` if it is not complete).
    pub fn extract(version: VersionBase, buffer: &mut Vec<u8>) -> Option<String> {
        match version {
            VersionBase::V1_0 => {
                let brand = b"]]>]]>";
                let position = buffer.windows(brand.len()).position(|w| w == brand)?;
                let message = buffer[..position].to_vec();
                buffer.drain(..position + brand.len());
                Some(String::from_utf8(message).expect("UTF-8"))
            }
            VersionBase::V1_1 => {
                let mut position = 0;
                let mut message = Vec::new();
                loop {
                    if buffer.len() < position + 3 {
                        return None;
                    }
                    assert_eq!(
                        &buffer[position..position + 2],
                        b"\n#",
                        "trame 1.1 invalide reçue du serveur"
                    );
                    if buffer[position + 2] == b'#' {
                        if buffer.len() < position + 4 {
                            return None;
                        }
                        assert_eq!(buffer[position + 3], b'\n', "fin de trame invalide");
                        buffer.drain(..position + 4);
                        return Some(String::from_utf8(message).expect("UTF-8"));
                    }
                    let end = buffer[position + 2..].iter().position(|b| *b == b'\n')?;
                    let size: usize =
                        std::str::from_utf8(&buffer[position + 2..position + 2 + end])
                            .expect("ASCII")
                            .parse()
                            .expect("taille de bloc numérique");
                    let start = position + 2 + end + 1;
                    if buffer.len() < start + size {
                        return None;
                    }
                    message.extend_from_slice(&buffer[start..start + size]);
                    position = start + size;
                }
            }
        }
    }

    // --------------------------------------------------------------- client SSH

    pub struct Observer {
        pub fingerprint: Arc<Mutex<Option<String>>>,
    }

    impl client::Handler for Observer {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
                *self.fingerprint.lock().unwrap() =
                    Some(key.fingerprint(HashAlg::Sha256).to_string());
            }
            Ok(true)
        }
    }

    pub struct Connection {
        pub handle: client::Handle<Observer>,
        pub fingerprint: Arc<Mutex<Option<String>>>,
    }

    impl Connection {
        /// Fingerprint of the host key seen by the client.
        pub fn fingerprint_view(&self) -> String {
            self.fingerprint
                .lock()
                .unwrap()
                .clone()
                .expect("clé d'hôte vue")
        }
    }

    /// Opens the SSH connection, without authenticating.
    pub async fn connect(address: SocketAddr) -> Connection {
        let fingerprint = Arc::new(Mutex::new(None));
        let observer = Observer {
            fingerprint: Arc::clone(&fingerprint),
        };
        let handle = tokio::time::timeout(
            TIMEOUT,
            client::connect(Arc::new(client::Config::default()), address, observer),
        )
        .await
        .expect("délai de connexion")
        .unwrap();
        Connection { handle, fingerprint }
    }

    /// Connection authenticated by password.
    pub async fn connection_password(address: SocketAddr, user: &str, password: &str) -> Connection {
        let mut connection = connect(address).await;
        let outcome = connection
            .handle
            .authenticate_password(user, password)
            .await
            .unwrap();
        assert!(outcome.success(), "authentification attendue");
        connection
    }

    #[derive(Debug)]
    pub enum Read {
        Message(String),
        Closed,
        Timeout,
    }

    /// Stream of the `netconf` subsystem, with its buffer of received bytes.
    pub struct Flow {
        channel: Channel<Msg>,
        pub buffer: Vec<u8>,
        pub closed: bool,
        confirmed: bool,
    }

    impl Flow {
        pub async fn open(handle: &client::Handle<Observer>) -> Flow {
            let channel = handle.channel_open_session().await.unwrap();
            channel.request_subsystem(true, "netconf").await.unwrap();
            let mut flow = Flow {
                channel,
                buffer: Vec::new(),
                closed: false,
                confirmed: false,
            };
            while !flow.confirmed {
                assert!(
                    !flow.closed,
                    "canal fermé avant la confirmation du sous-système"
                );
                assert!(flow.wait().await, "délai : sous-système non confirmé");
            }
            flow
        }

        /// Waits for an event on the channel; `false` if the timeout is exceeded.
        pub async fn wait(&mut self) -> bool {
            match tokio::time::timeout(TIMEOUT, self.channel.wait()).await {
                Err(_) => false,
                Ok(None) => {
                    self.closed = true;
                    true
                }
                Ok(Some(ChannelMsg::Data { data })) => {
                    self.buffer.extend_from_slice(&data);
                    true
                }
                Ok(Some(ChannelMsg::Success)) => {
                    self.confirmed = true;
                    true
                }
                Ok(Some(ChannelMsg::Failure)) => panic!("sous-système netconf refusé"),
                Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) => {
                    self.closed = true;
                    true
                }
                Ok(Some(_)) => true,
            }
        }

        pub async fn read(&mut self, version: VersionBase) -> Read {
            loop {
                if let Some(m) = extract(version, &mut self.buffer) {
                    return Read::Message(m);
                }
                if self.closed {
                    return Read::Closed;
                }
                if !self.wait().await {
                    return Read::Timeout;
                }
            }
        }

        pub async fn send(&self, bytes: &[u8]) -> bool {
            self.channel.data(bytes).await.is_ok()
        }

        /// Waits for the server to close the channel; `false` if the timeout is exceeded.
        pub async fn wait_close(&mut self) -> bool {
            while !self.closed {
                if !self.wait().await {
                    return false;
                }
            }
            true
        }
    }

    /// NETCONF session opened by the raw client (hello exchanged).
    pub struct RawSession {
        pub flow: Flow,
        handle: client::Handle<Observer>,
        pub version: VersionBase,
        pub id: u32,
        pub caps: Vec<String>,
        counter: u32,
    }

    /// Opens the subsystem, reads the server's `<hello>`, sends the client's one.
    pub async fn open_session(connection: Connection, caps_client: &[&str]) -> RawSession {
        let Connection { handle, .. } = connection;
        let mut flow = Flow::open(&handle).await;
        let hello = match flow.read(VersionBase::V1_0).await {
            Read::Message(m) => m,
            other => panic!("hello du serveur absent : {other:?}"),
        };
        // Guards on the raw text, before any parsing.
        assert!(
            hello.contains("urn:ietf:params:netconf:base:1.0"),
            "base:1.0 attendu dans le hello : {hello}"
        );
        assert!(
            hello.contains("<session-id>"),
            "session-id attendu dans le hello : {hello}"
        );
        let tree = NodeXml::parse(&hello).unwrap();
        assert_eq!(tree.name, "hello");
        let id: u32 = tree
            .child(Some(BASE), "session-id")
            .and_then(|n| n.text.clone())
            .expect("session-id")
            .parse()
            .expect("session-id numérique");
        let caps = capabilities(&tree);
        let hello_client = hello_xml(caps_client, None);
        assert!(
            flow.send(&encoder(VersionBase::V1_0, &hello_client))
                .await,
            "envoi du hello"
        );
        let version = if caps.iter().any(|c| c == CAP_11) && caps_client.contains(&CAP_11) {
            VersionBase::V1_1
        } else {
            VersionBase::V1_0
        };
        RawSession {
            flow,
            handle,
            version,
            id,
            caps,
            counter: 0,
        }
    }

    impl RawSession {
        /// Complete `<rpc>` message for this body (the `message-id` is given).
        pub fn message_rpc(id: &str, body: &str) -> String {
            format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{body}</rpc>")
        }

        /// Sends a `<rpc>` and returns the raw text of the response.
        pub async fn rpc_raw(&mut self, body: &str) -> (String, String) {
            self.counter += 1;
            let id = self.counter.to_string();
            let message = Self::message_rpc(&id, body);
            assert!(self.flow.send(&encoder(self.version, &message)).await);
            let response = match self.flow.read(self.version).await {
                Read::Message(m) => m,
                other => panic!("réponse attendue, obtenu {other:?}"),
            };
            (id, response)
        }

        /// Sends a `<rpc>` and reads its response (identifier verified).
        pub async fn rpc(&mut self, body: &str) -> NodeXml {
            let (id, response) = self.rpc_raw(body).await;
            let tree = NodeXml::parse(&response).unwrap();
            assert_eq!(tree.name, "rpc-reply");
            assert_eq!(attribute(&tree, "message-id"), Some(id));
            tree
        }

        /// Cuts the connection.
        pub async fn disconnect(self) {
            let _ = self.flow.channel.close().await;
            let _ = self
                .handle
                .disconnect(russh::Disconnect::ByApplication, "fin du test", "fr")
                .await;
        }
    }

    /// Waits (with timeout) for the simulator to count `n` open sessions.
    pub async fn wait_sessions(sim: &SimulatorHandle, n: usize) {
        let limit = tokio::time::Instant::now() + TIMEOUT;
        while sim.sessions_open() != n {
            assert!(
                tokio::time::Instant::now() < limit,
                "sessions_open() = {} au lieu de {n}",
                sim.sessions_open()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits (with timeout) for a log entry to verify `condition`.
    pub async fn wait_log(
        sim: &SimulatorHandle,
        condition: impl Fn(&[LogMessage]) -> bool,
    ) -> Vec<LogMessage> {
        let limit = tokio::time::Instant::now() + TIMEOUT;
        loop {
            let log = sim.log();
            if condition(&log) {
                return log;
            }
            assert!(tokio::time::Instant::now() < limit, "journal incomplet");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Private Ed25519 key drawn at random (generated by `rcgen`).
    pub fn ed25519_key() -> PrivateKey {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        russh::keys::decode_secret_key(&pair.serialize_pem(), None).unwrap()
    }

    pub fn with_hash(key: PrivateKey) -> PrivateKeyWithHashAlg {
        PrivateKeyWithHashAlg::new(Arc::new(key), None)
    }

    pub async fn start(config: ConfigSimulator) -> SimulatorHandle {
        Simulator::start(config).await.unwrap()
    }
}
use help::*;

// ===========================================================================
// Settings and small functions
// ===========================================================================

// exigence: RFC6241-8.1-MUST-2
#[test]
fn version_base_urn() {
    assert_eq!(VersionBase::V1_0.urn(), CAP_10);
    assert_eq!(VersionBase::V1_1.urn(), CAP_11);
}

// exigence: BRIEF-BANC-2
#[test]
fn config_default() {
    let (user, password) = identifiers();
    let config = ConfigSimulator::new_value(
        "sim-00001",
        Authentication::Password {
            user,
            password,
        },
    );
    assert_eq!(config.name, "sim-00001");
    assert_eq!(config.listen, "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    assert!(matches!(config.host_key, HostKey::Generated));
    assert_eq!(config.versions_base.len(), 2);
    assert!(config.versions_base.contains(&VersionBase::V1_0));
    assert!(config.versions_base.contains(&VersionBase::V1_1));
    assert!(config.with_candidate);
    assert!(config.running_modifiable);
    assert!(config.write_log);
    assert_eq!(config.hello_timeout, Duration::from_secs(30));
    assert_eq!(config.max_message_size, 64 * 1024 * 1024);
    assert!(config.modules.is_empty());
    assert!(config.capabilities_additional.is_empty());
}

// ===========================================================================
// Frames (RFC 6242 §4)
// ===========================================================================

// exigence: RFC6242-4.3-MUST-1
#[test]
fn frame_10_encoded() {
    assert_eq!(
        encode_frame(VersionBase::V1_0, "<a/>"),
        b"<a/>]]>]]>".to_vec()
    );
    assert_eq!(
        encode_frame(VersionBase::V1_0, "<a>é</a>"),
        "<a>é</a>]]>]]>".as_bytes().to_vec()
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn frame_11_encoded() {
    // RFC 6242 §4.2: the chunk size is in bytes, not in characters.
    assert_eq!(
        encode_frame(VersionBase::V1_1, "<a/>"),
        b"\n#4\n<a/>\n##\n".to_vec()
    );
    assert_eq!(
        encode_frame(VersionBase::V1_1, "<a>é</a>"),
        "\n#9\n<a>é</a>\n##\n".as_bytes().to_vec()
    );
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn frame_10_split() {
    let message = "<rpc-reply/>";
    let flow = encoder(VersionBase::V1_0, message);
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 1024);
    for (i, byte) in flow.iter().enumerate() {
        let messages = decoder.push(&[*byte]).unwrap();
        if i + 1 < flow.len() {
            assert!(
                messages.is_empty(),
                "message complet trop tôt à l'octet {i}"
            );
        } else {
            assert_eq!(messages, vec![message.to_string()]);
        }
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn frame_11_split() {
    // RFC 6242 §4.2: a message delivered byte by byte appears only at its last byte.
    let message = "<rpc-reply>é</rpc-reply>";
    let flow = encoder(VersionBase::V1_1, message);
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1024);
    for (i, byte) in flow.iter().enumerate() {
        let messages = decoder.push(&[*byte]).unwrap();
        if i + 1 < flow.len() {
            assert!(
                messages.is_empty(),
                "message complet trop tôt à l'octet {i}"
            );
        } else {
            assert_eq!(messages, vec![message.to_string()]);
        }
    }
    // Incomplete header: no error, the rest is kept.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1024);
    assert_eq!(decoder.push(b"\n#").unwrap(), Vec::<String>::new());
    assert_eq!(
        decoder.push(b"4\n<a/>\n##\n").unwrap(),
        vec!["<a/>".to_string()]
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn frame_11_multiple_blocks() {
    // RFC 6242 §4.2: a message in three chunks is reassembled.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1024);
    let messages = decoder
        .push(b"\n#3\n<a>\n#4\n<b/>\n#4\n</a>\n##\n")
        .unwrap();
    assert_eq!(messages, vec!["<a><b/></a>".to_string()]);
}

// exigence: BRIEF-BANC-2
#[test]
fn frame_multiple_messages_in_send() {
    // `push` returns the complete messages in order and keeps the rest.
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 1024);
    assert_eq!(
        decoder.push(b"<a/>]]>]]><b/>]]>]]><c/>]]").unwrap(),
        vec!["<a/>".to_string(), "<b/>".to_string()]
    );
    assert_eq!(decoder.push(b">]]>").unwrap(), vec!["<c/>".to_string()]);

    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1024);
    let mut bytes = encoder(VersionBase::V1_1, "<a/>");
    bytes.extend(encoder(VersionBase::V1_1, "<b/>"));
    let third = encoder(VersionBase::V1_1, "<c/>");
    bytes.extend_from_slice(&third[..5]);
    assert_eq!(
        decoder.push(&bytes).unwrap(),
        vec!["<a/>".to_string(), "<b/>".to_string()]
    );
    assert_eq!(
        decoder.push(&third[5..]).unwrap(),
        vec!["<c/>".to_string()]
    );
}

// exigence: RFC6242-4.1-MUST-1
#[test]
fn frame_pass_to_11() {
    // RFC 6242 §4.1: the <hello> is terminated by ]]>]]>; then both sides switch to chunked frames
    // if both announce base:1.1. The decoder keeps the bytes
    // that follow the hello and reads them again in 1.1 after `switch_to`.
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 1024);
    let mut bytes = b"<hello/>]]>]]>".to_vec();
    bytes.extend(encoder(VersionBase::V1_1, "<rpc/>"));
    assert_eq!(
        decoder.push(&bytes).unwrap(),
        vec!["<hello/>".to_string()]
    );
    decoder.switch_to(VersionBase::V1_1);
    assert_eq!(
        decoder
            .push(&encoder(VersionBase::V1_1, "<b/>"))
            .unwrap(),
        vec!["<rpc/>".to_string(), "<b/>".to_string()]
    );
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn frame_11_invalid_header() {
    // Chunk size zero or non-numeric: TailleBlocInvalide.
    for header in [&b"\n#0\n"[..], b"\n#abc\n"] {
        let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
        assert_eq!(
            decoder.push(header),
            Err(FrameError::InvalidBlockSize),
            "en-tête {header:?}"
        );
    }
    // Size beyond 4294967295: invalid header or size.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
    let outcome = decoder.push(b"\n#4294967296\n");
    assert!(
        matches!(
            outcome,
            Err(FrameError::InvalidHeader | FrameError::InvalidBlockSize)
        ),
        "obtenu {outcome:?}"
    );
    // Does not start with \n#: EnTeteInvalide.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
    assert_eq!(decoder.push(b"<a/>"), Err(FrameError::InvalidHeader));
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn frame_too_big() {
    // A chunk announced larger than the limit is refused right from the header, without waiting for
    // (or allocating) the data.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1000);
    assert_eq!(
        decoder.push(b"\n#2000\n"),
        Err(FrameError::MessageTooBig { limit: 1000 })
    );
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1000);
    assert_eq!(
        decoder.push(b"\n#4294967295\n"),
        Err(FrameError::MessageTooBig { limit: 1000 })
    );
    // The limit applies to the whole message, not to each chunk.
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 10);
    assert_eq!(
        decoder.push(b"\n#6\nabcdef\n#6\nghijkl\n##\n"),
        Err(FrameError::MessageTooBig { limit: 10 })
    );
    // In 1.0, without an end marker, the buffer does not grow indefinitely: the rejection happens
    // only beyond max_size + 6 bytes pending (contract §16.5, an incomplete end marker
    // may already be in the buffer).
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 10);
    assert_eq!(decoder.push(&[b'a'; 6]), Ok(Vec::new()));
    assert_eq!(
        decoder.push(&[b'a'; 20]),
        Err(FrameError::MessageTooBig { limit: 10 })
    );
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn frame_size_limit() {
    // A message of exactly `max_size` bytes passes, one byte more is refused.
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 10);
    assert_eq!(
        decoder.push(b"0123456789]]>]]>"),
        Ok(vec!["0123456789".to_string()])
    );
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 10);
    assert_eq!(
        decoder.push(b"0123456789a]]>]]>"),
        Err(FrameError::MessageTooBig { limit: 10 })
    );
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 10);
    assert_eq!(
        decoder.push(b"\n#10\n0123456789\n##\n"),
        Ok(vec!["0123456789".to_string()])
    );
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 10);
    assert_eq!(
        decoder.push(b"\n#11\n0123456789a\n##\n"),
        Err(FrameError::MessageTooBig { limit: 10 })
    );
}

// exigence: RFC6241-3-MUST-1
#[test]
fn frame_utf8_invalid() {
    // RFC 6241 §3: messages are in UTF-8.
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, 1024);
    assert_eq!(
        decoder.push(b"\xff\xfe]]>]]>"),
        Err(FrameError::Utf8Invalid)
    );
    let mut decoder = FrameDecoder::new(VersionBase::V1_1, 1024);
    assert_eq!(
        decoder.push(b"\n#2\n\xff\xfe\n##\n"),
        Err(FrameError::Utf8Invalid)
    );
}

fn random_message() -> impl Strategy<Value = String> {
    // 1 to 3,000 characters (up to 9,000 bytes), without the 1.0 end marker.
    "[ -~éà€\n]{1,3000}".prop_filter("pas de marque de fin", |s| {
        !s.contains("]]>]]>") && !s.ends_with("]]>")
    })
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 48, ..ProptestConfig::default() })]

    // exigence: RFC6242-4.3-MUST-1, BRIEF-BANC-2
    #[test]
    fn prop_trames_aller_retour(
        messages in proptest::collection::vec(random_message(), 1..4),
        cuts in proptest::collection::vec(1usize..64, 1..32),
        in_11 in any::<bool>(),
    ) {
        let version = if in_11 { VersionBase::V1_1 } else { VersionBase::V1_0 };
        let mut flow = Vec::new();
        for m in &messages {
            flow.extend(encode_frame(version, m));
        }
        let mut decoder = FrameDecoder::new(version, 64 * 1024);
        let mut received_list = Vec::new();
        let mut position = 0;
        let mut i = 0;
        while position < flow.len() {
            let n = cuts[i % cuts.len()].min(flow.len() - position);
            let batch = decoder
                .push(&flow[position..position + n])
                .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
            received_list.extend(batch);
            position += n;
            i += 1;
        }
        prop_assert_eq!(received_list, messages);
    }
}

// ===========================================================================
// Log: YAML
// ===========================================================================

// exigence: BRIEF-BANC-3
#[test]
fn log_yaml_round_trip() {
    let log = vec![
        LogMessage {
            session_id: 3,
            direction: Direction::Received,
            instant_ms: 12,
            xml: "<rpc message-id=\"1\"><get/></rpc>".to_string(),
            bytes: vec![0, 255, 10, 35],
        },
        LogMessage {
            session_id: 3,
            direction: Direction::Sent,
            instant_ms: 15,
            xml: "<rpc-reply message-id=\"1\"><data/></rpc-reply>".to_string(),
            bytes: Vec::new(),
        },
    ];
    let yaml = log_to_yaml(&log);
    assert!(yaml.contains("recu"));
    assert!(yaml.contains("envoye"));
    assert!(yaml.contains("00ff0a23"), "octets en hexadécimal minuscule");
    assert_eq!(log_from_yaml(&yaml), Ok(log));
    assert_eq!(log_from_yaml(&log_to_yaml(&[])), Ok(Vec::new()));
}

// exigence: BRIEF-BANC-3
#[test]
fn log_yaml_read_and_errors() {
    // The `bytes` key is optional on reading.
    let lu = log_from_yaml("- {session_id: 1, direction: recu, instant_ms: 5, xml: '<a/>'}");
    assert_eq!(
        lu,
        Ok(vec![LogMessage {
            session_id: 1,
            direction: Direction::Received,
            instant_ms: 5,
            xml: "<a/>".to_string(),
            bytes: Vec::new(),
        }])
    );
    // Unknown direction, odd or invalid hexadecimal, missing key, invalid YAML.
    for bad in [
        "- {session_id: 1, direction: ailleurs, instant_ms: 5, xml: '<a/>'}",
        "- {session_id: 1, direction: recu, instant_ms: 5, xml: '<a/>', bytes: abc}",
        "- {session_id: 1, direction: recu, instant_ms: 5, xml: '<a/>', bytes: zz}",
        "- {session_id: 1, direction: recu, instant_ms: 5}",
        "- [: :",
    ] {
        assert!(
            matches!(
                log_from_yaml(bad),
                Err(LogError::Yaml { .. })
            ),
            "devrait être refusé : {bad}"
        );
    }
}

// ===========================================================================
// <hello> (RFC 6241 §8.1)
// ===========================================================================

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-6
#[test]
fn hello_server_session_id() {
    let b = bench(&config_with(|_| {}));
    let hello = NodeXml::parse(&b.proc.hello_server(7)).unwrap();
    assert_eq!(hello.name, "hello");
    assert_eq!(hello.namespace_names.as_deref(), Some(BASE));
    assert!(
        b.proc
            .hello_server(7)
            .contains("<session-id>7</session-id>"),
        "le session-id est écrit en clair"
    );
    assert_eq!(text_of(&hello, "session-id"), "7");
    let mut caps = capabilities(&hello);
    caps.sort();
    let mut expected_values = vec![
        CAP_10.to_string(),
        CAP_11.to_string(),
        CAP_CANDIDATE.to_string(),
        CAP_WRITABLE.to_string(),
    ];
    expected_values.sort();
    assert_eq!(caps, expected_values);
    // A different session number.
    let other = NodeXml::parse(&b.proc.hello_server(4242)).unwrap();
    assert_eq!(text_of(&other, "session-id"), "4242");
}

// exigence: RFC6241-8.1-MUST-2
#[test]
fn hello_server_base_11_announced() {
    // RFC 6241 §8.1: each peer sends at least base:1.1 (default configuration).
    let b = bench(&config_with(|_| {}));
    let hello = NodeXml::parse(&b.proc.hello_server(1)).unwrap();
    assert!(capabilities(&hello).iter().any(|c| c == CAP_11));
}

// exigence: BRIEF-BANC-2
#[test]
fn hello_capabilities_order() {
    // Contract: bases, then candidate, then writable-running, then the additional capabilities,
    // in that order.
    let b = bench(&config_with(|c| {
        c.capabilities_additional =
            vec!["urn:test:cap-a".to_string(), "urn:test:cap-b".to_string()];
    }));
    let hello = NodeXml::parse(&b.proc.hello_server(1)).unwrap();
    let caps = capabilities(&hello);
    assert_eq!(caps.len(), 6);
    let place = |c: &str| caps.iter().position(|x| x == c).unwrap();
    assert!(place(CAP_10) < place(CAP_CANDIDATE));
    assert!(place(CAP_11) < place(CAP_CANDIDATE));
    assert!(place(CAP_CANDIDATE) < place(CAP_WRITABLE));
    assert_eq!(caps[4], "urn:test:cap-a");
    assert_eq!(caps[5], "urn:test:cap-b");
}

// exigence: RFC6241-8.1-MUST-8
#[test]
fn hello_client_with_session_id() {
    let b = bench(&config_with(|_| {}));
    let hello = hello_xml(&[CAP_10, CAP_11], Some("4"));
    assert_eq!(
        b.proc.process_hello_client(&hello),
        Err(HelloError::SessionIdPresent)
    );
    // Without session-id, the same hello is accepted.
    assert_eq!(
        b.proc
            .process_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[test]
fn hello_without_common_version() {
    let b = bench(&config_with(|_| {}));
    let base_2 = "urn:ietf:params:netconf:base:2.0";
    assert_eq!(
        b.proc.process_hello_client(&hello_xml(&[base_2], None)),
        Err(HelloError::WithoutCommonVersion)
    );
    // A server that announces only 1.0 facing a client that announces only 1.1.
    let b10 = bench(&config_with(|c| c.versions_base = vec![VersionBase::V1_0]));
    assert_eq!(
        b10.proc.process_hello_client(&hello_xml(&[CAP_11], None)),
        Err(HelloError::WithoutCommonVersion)
    );
}

// exigence: RFC6241-8.1-MUST-5, RFC6241-8-MUST-1
#[test]
fn hello_highest_version() {
    let b = bench(&config_with(|_| {}));
    assert_eq!(
        b.proc
            .process_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
    // The announcement order changes nothing.
    assert_eq!(
        b.proc
            .process_hello_client(&hello_xml(&[CAP_11, CAP_10], None)),
        Ok(VersionBase::V1_1)
    );
    assert_eq!(
        b.proc.process_hello_client(&hello_xml(&[CAP_10], None)),
        Ok(VersionBase::V1_0)
    );
    // Capabilities unknown to the client: ignored (RFC 6241 §8).
    assert_eq!(
        b.proc.process_hello_client(&hello_xml(
            &["urn:exemple:capacite-inconnue", CAP_10, CAP_11],
            None
        )),
        Ok(VersionBase::V1_1)
    );
    // Server side: the highest common version, not the highest announced.
    let b10 = bench(&config_with(|c| c.versions_base = vec![VersionBase::V1_0]));
    assert_eq!(
        b10.proc
            .process_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_0)
    );
    let b11 = bench(&config_with(|c| c.versions_base = vec![VersionBase::V1_1]));
    assert_eq!(
        b11.proc
            .process_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
}

// exigence: RFC6241-8.1-MUST-3
#[test]
fn hello_xml_invalid() {
    let b = bench(&config_with(|_| {}));
    assert_eq!(
        b.proc.process_hello_client("<hello"),
        Err(HelloError::XmlInvalid)
    );
    assert_eq!(
        b.proc
            .process_hello_client(&format!("<rpc xmlns=\"{BASE}\"/>")),
        Err(HelloError::XmlInvalid)
    );
}

// ===========================================================================
// <rpc> et <rpc-reply> (RFC 6241 §4)
// ===========================================================================

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.2-MUST-1
#[test]
fn rpc_attributes_returned() {
    let b = bench(&config_with(|_| {}));
    let message = format!(
        "<rpc xmlns=\"{BASE}\" xmlns:x=\"urn:z\" message-id=\"5\" x:a=\"b\">{GET_CONFIG_RUNNING}</rpc>"
    );
    let (response, brute) = b.raw(1, &message);
    assert_eq!(response.name, "rpc-reply");
    assert_eq!(response.namespace_names.as_deref(), Some(BASE));
    assert_eq!(attribute(&response, "message-id").as_deref(), Some("5"));
    assert!(response.attributes.contains(&XmlAttribute {
        namespace_names: Some("urn:z".to_string()),
        name: "a".to_string(),
        value: "b".to_string()
    }));
    assert_eq!(response.attributes.len(), 2);
    assert!(!brute.close);
    assert_eq!(brute.kill_session, None);
}

// exigence: RFC6241-4.2-MUST-1
#[test]
fn rpc_attribute_escaped() {
    // Attribute values are returned unaltered.
    let b = bench(&config_with(|_| {}));
    let (response, _) = b.rpc(1, "m&amp;1 &lt;x&gt;", GET_CONFIG_RUNNING);
    assert_eq!(attribute(&response, "message-id").as_deref(), Some("m&1 <x>"));
}

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.3-MUST-1
#[test]
fn rpc_without_message_id() {
    let b = bench(&config_with(|_| {}));
    let message = format!("<rpc xmlns=\"{BASE}\">{GET_CONFIG_RUNNING}</rpc>");
    let (response, _) = b.raw(1, &message);
    // RFC 6241 §4.1 and Annex A: mandatory attribute missing.
    let received_errors = errors(&response);
    assert_eq!(received_errors.len(), 1);
    assert_eq!(received_errors[0].tag, TagError::MissingAttribute);
    assert_eq!(received_errors[0].severity, Severity::Error);
    assert_eq!(received_errors[0].error_type, ErrorType::Rpc);
    assert!(
        received_errors[0]
            .info
            .iter()
            .any(|n| n.name == "bad-attribute" && n.text.as_deref() == Some("message-id")),
        "error-info doit porter bad-attribute = message-id"
    );
    assert!(response.child(Some(BASE), "ok").is_none());
    assert!(response.child(Some(BASE), "data").is_none());
    verify_error(&response, TagError::MissingAttribute);
}

// exigence: RFC6241-3-SHOULD-1, RFC6241-4.3-MUST-1
#[test]
fn rpc_unreadable() {
    let b = bench(&config_with(|_| {}));
    for letter_case in [
        "<rpc message-id=\"1\"",
        "<rpc><get></rpc>",
        "pas du xml",
        "",
    ] {
        let (response, brute) = b.raw(1, letter_case);
        let error = verify_error(&response, TagError::MalformedMessage);
        assert_eq!(
            error.error_type,
            ErrorType::Rpc,
            "annexe A : malformed-message"
        );
        assert!(!brute.close);
    }
}

// exigence: RFC6241-3.2-MUST-1
#[test]
fn rpc_dtd_refused() {
    // A document type declaration inside an <rpc> is refused.
    let b = bench(&config_with(|_| {}));
    let message = format!(
        "<!DOCTYPE rpc [<!ENTITY x \"y\">]><rpc xmlns=\"{BASE}\" message-id=\"1\">{GET_CONFIG_RUNNING}</rpc>"
    );
    let (response, brute) = b.raw(1, &message);
    let received_errors = errors(&response);
    assert_eq!(received_errors.len(), 1);
    assert_eq!(received_errors[0].tag, TagError::MalformedMessage);
    assert_eq!(received_errors[0].error_type, ErrorType::Rpc);
    assert!(response.child(Some(BASE), "data").is_none());
    assert!(!brute.close);
    verify_error(&response, TagError::MalformedMessage);
}

// exigence: RFC6241-3-SHOULD-1
#[test]
fn rpc_unreadable_base_10_only() {
    // Contract §16.4: in base 1.0 only, no malformed-message; the session is closed
    // without rpc-error.
    let b = bench(&config_with(|c| c.versions_base = vec![VersionBase::V1_0]));
    for letter_case in ["<rpc message-id=\"1\"", "pas du xml"] {
        let r = b.proc.process(1, letter_case);
        assert_eq!(r.xml, None, "aucune rpc-error pour {letter_case:?}");
        assert!(r.close);
        assert_eq!(r.kill_session, None);
    }
    // A readable message is processed normally.
    let (response, brute) = b.rpc(1, "1", GET_CONFIG_RUNNING);
    assert!(errors(&response).is_empty());
    assert!(!brute.close);
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn rpc_unknown_operation() {
    // Choice (Annex A of RFC 6241): `operation-not-supported` (protocol type) for an
    // operation the server does not implement; `unknown-element` designates an
    // unexpected element inside a known structure. It is also the tag that the contract
    // gives to absent operations (commit without candidate, get-schema without module).
    let b = bench(&config_with(|_| {}));
    let (response, brute) = b.rpc(1, "9", "<frobnicate/>");
    assert_eq!(attribute(&response, "message-id").as_deref(), Some("9"));
    let error = verify_error(&response, TagError::OperationNotSupported);
    assert_eq!(error.error_type, ErrorType::Protocol);
    assert!(!brute.close);
    assert_eq!(brute.kill_session, None);
}

// ===========================================================================
// get-config, get (RFC 6241 §7.1, §7.7)
// ===========================================================================

// exigence: BRIEF-BANC-2
#[test]
fn get_config_running() {
    // RFC 6241 §7.1: the initial configuration is returned in <data>.
    let b = bench(&config_with(|_| {}));
    let response = b.response(GET_CONFIG_RUNNING);
    assert_eq!(response.name, "rpc-reply");
    assert_eq!(response.children.len(), 1, "seul <data> dans la réponse");
    let data = data_of(&response);
    assert_eq!(data.children, config_initial().children);
}

// exigence: BRIEF-BANC-2
#[test]
fn get_config_filtered() {
    // RFC 6241 §7.1 and §6: only the filtered part.
    let b = bench(&config_with(|_| {}));
    let response = b.response(&format!(
        "<get-config><source><running/></source><filter type=\"subtree\">\
<interfaces xmlns=\"{NS_IF}\"><interface><name>e1</name></interface></interfaces></filter></get-config>"
    ));
    let data = data_of(&response);
    assert_eq!(interface_names(data), vec!["e1".to_string()]);
    assert_eq!(leaf_of(data, "e1", "mtu").as_deref(), Some("1500"));
    assert!(data.child(Some(NS_IF), "systeme").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn get_config_candidate() {
    // RFC 6241 §7.1: reading the candidate when it exists, error when it does not exist.
    let b = bench(&config_with(|_| {}));
    let response = b.response("<get-config><source><candidate/></source></get-config>");
    assert_eq!(data_of(&response).children, config_initial().children);
    let without = bench(&config_with(|c| c.with_candidate = false));
    let response = without.response("<get-config><source><candidate/></source></get-config>");
    verify_error(&response, TagError::OperationNotSupported);
}

// exigence: BRIEF-BANC-2
#[test]
fn get_without_state() {
    // RFC 6241 §7.7: <get> returns the configuration; without a module, no state data.
    let b = bench(&config_with(|_| {}));
    let response = b.response("<get/>");
    let data = data_of(&response);
    assert_eq!(data.children, config_initial().children);
    // A monitoring filter selects nothing when no module is configured.
    let filtered = b.response(&format!(
        "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MY}\"/></filter></get>"
    ));
    assert!(data_of(&filtered).children.is_empty());
}

// ===========================================================================
// edit-config, copy-config, delete-config (RFC 6241 §7.2 to §7.4, §8.2)
// ===========================================================================

// exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
#[test]
fn edit_config_ok() {
    let b = bench(&config_with(|_| {}));
    let response = b.response(EDIT_E3);
    verify_ok(&response);
    let after = b.response(GET_CONFIG_RUNNING);
    let data = data_of(&after);
    assert_eq!(
        interface_names(data),
        vec!["e1".to_string(), "e2".to_string(), "e3".to_string()]
    );
    assert_eq!(leaf_of(data, "e3", "mtu").as_deref(), Some("1200"));
    // Existing entries did not move.
    assert_eq!(leaf_of(data, "e1", "description").as_deref(), Some("un"));
    // Candidate neither (the write is on running).
    assert_eq!(b.candidate(), config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_options() {
    // RFC 6241 §7.2 : default-operation et error-option.
    let b = bench(&config_with(|_| {}));
    let prior = b.running();
    // Contract §16.6: under `none`, an existing location is not modified ...
    let existing = "<edit-config><target><running/></target>\
<default-operation>none</default-operation><config>\
<interfaces xmlns=\"urn:nosopensource:test:if\"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>\
</config></edit-config>";
    verify_ok(&b.response(existing));
    assert_eq!(b.running(), prior, "default-operation none ne modifie rien");
    assert_eq!(
        leaf_of(&b.running(), "e1", "mtu").as_deref(),
        Some("1500")
    );
    // ... and a missing location gives data-missing (application type).
    let none_one = EDIT_E3.replace(
        "<config>",
        "<default-operation>none</default-operation><config>",
    );
    let response = b.response(&none_one);
    let list = errors(&response);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].tag, TagError::DataMissing);
    assert_eq!(list[0].error_type, ErrorType::Application);
    assert!(response.child(Some(BASE), "ok").is_none());
    assert_eq!(b.running(), prior, "rien n'est créé");

    // continue-on-error: the error of the first entry does not prevent the second.
    let continuing = "<edit-config><target><running/></target>\
<error-option>continue-on-error</error-option><config xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\
<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface nc:operation=\"create\"><name>e1</name></interface>\
<interface nc:operation=\"create\"><name>e3</name></interface>\
</interfaces></config></edit-config>";
    let response = b.response(continuing);
    assert_eq!(response.name, "rpc-reply");
    let list = errors(&response);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].tag, TagError::DataExists);
    assert!(response.child(Some(BASE), "ok").is_none());
    assert!(interface_names(&b.running()).contains(&"e3".to_string()));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_invalid_root() {
    // RFC 6241 §7.2: <config> is mandatory; Annex A: missing-element.
    // Content that is not inside a valid <config>: the error is returned, running intact.
    let b = bench(&config_with(|_| {}));
    let prior = b.running();
    let response = b.response("<edit-config><target><running/></target></edit-config>");
    let list = errors(&response);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].tag, TagError::MissingElement);
    assert_eq!(b.running(), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_candidate() {
    // RFC 6241 §8.3: write into candidate, running does not move.
    let b = bench(&config_with(|_| {}));
    let on_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verify_ok(&b.response(&on_candidate));
    assert_eq!(b.running(), config_initial());
    assert!(interface_names(&b.candidate()).contains(&"e3".to_string()));
    // Sans candidate : operation-not-supported.
    let without = bench(&config_with(|c| c.with_candidate = false));
    let response = without.response(&on_candidate);
    verify_error(&response, TagError::OperationNotSupported);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_running_not_modifiable() {
    // RFC 6241 §8.2: without :writable-running, <edit-config> on running is refused.
    // Test choice: operation-not-supported (the contract does not fix the tag).
    let b = bench(&config_with(|c| c.running_modifiable = false));
    let response = b.response(EDIT_E3);
    verify_error(&response, TagError::OperationNotSupported);
    assert_eq!(b.running(), config_initial());
    // Reading remains possible.
    let reading = b.response(GET_CONFIG_RUNNING);
    assert_eq!(data_of(&reading).children, config_initial().children);
}

// exigence: BRIEF-BANC-2
#[test]
fn copy_config_rpc() {
    // RFC 6241 §7.3: copy of running to candidate after a change to running.
    let b = bench(&config_with(|_| {}));
    verify_ok(&b.response(EDIT_E3));
    let response = b.response(
        "<copy-config><target><candidate/></target><source><running/></source></copy-config>",
    );
    verify_ok(&response);
    assert_eq!(b.candidate(), b.running());
    assert!(interface_names(&b.candidate()).contains(&"e3".to_string()));
}

// exigence: RFC6241-7.3-MUST-1
#[test]
fn copy_config_same_source_target() {
    let b = bench(&config_with(|_| {}));
    let response = b.response(
        "<copy-config><target><running/></target><source><running/></source></copy-config>",
    );
    verify_error(&response, TagError::InvalidValue);
    assert_eq!(b.running(), config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn delete_config_running() {
    // RFC 6241 §7.4: running cannot be deleted.
    let b = bench(&config_with(|_| {}));
    let response = b.response("<delete-config><target><running/></target></delete-config>");
    verify_error(&response, TagError::OperationNotSupported);
    assert_eq!(b.running(), config_initial());
}

// ===========================================================================
// Capabilities (RFC 6241 §8.2, §8.3; RFC 6022 §2)
// ===========================================================================

// exigence: BRIEF-BANC-2
#[test]
fn capabilities_announced() {
    // RFC 6241 §8.2 (:writable-running) et §8.3 (:candidate)
    for (candidate, modifiable) in [(true, true), (true, false), (false, true), (false, false)] {
        let b = bench(&config_with(|c| {
            c.with_candidate = candidate;
            c.running_modifiable = modifiable;
        }));
        let hello = NodeXml::parse(&b.proc.hello_server(1)).unwrap();
        let caps = capabilities(&hello);
        assert_eq!(
            caps.iter().any(|c| c == CAP_CANDIDATE),
            candidate,
            "candidate={candidate} writable-running={modifiable}"
        );
        assert_eq!(
            caps.iter().any(|c| c == CAP_WRITABLE),
            modifiable,
            "candidate={candidate} writable-running={modifiable}"
        );
        // Capabilities never announced in J0.
        for interdite in [
            "confirmed-commit",
            ":validate",
            ":url",
            ":startup",
            ":xpath",
            "rollback-on-error",
        ] {
            assert!(
                !caps.iter().any(|c| c.contains(interdite)),
                "capacité non prévue annoncée : {interdite}"
            );
        }
        assert_eq!(
            caps.len(),
            2 + usize::from(candidate) + usize::from(modifiable)
        );
    }
}

// exigence: RFC6022-2-MUST-1
#[test]
fn capability_supervision_per_module() {
    let without = bench(&config_with(|_| {}));
    let hello = NodeXml::parse(&without.proc.hello_server(1)).unwrap();
    assert!(!capabilities(&hello).iter().any(|c| c.starts_with(NS_MY)));

    let with = bench(&config_with(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let hello = NodeXml::parse(&with.proc.hello_server(1)).unwrap();
    let supervision: Vec<_> = capabilities(&hello)
        .into_iter()
        .filter(|c| c.starts_with(NS_MY))
        .collect();
    assert_eq!(
        supervision.len(),
        1,
        "ietf-netconf-monitoring annoncé une fois"
    );
}

// ===========================================================================
// lock, unlock, commit, close-session, kill-session (RFC 6241 §7.5 to §7.9, §8.3)
// ===========================================================================

// exigence: RFC6241-7.5-MUST-5, RFC6241-7.6-MUST-1
#[test]
fn lock_unlock_ok() {
    let b = bench(&config_with(|_| {}));
    verify_ok(&b.response("<lock><target><running/></target></lock>"));
    assert_eq!(
        b.store
            .lock()
            .unwrap()
            .lock_holder(Datastore::Running),
        Some(1)
    );
    verify_ok(&b.response("<unlock><target><running/></target></unlock>"));
    assert_eq!(
        b.store
            .lock()
            .unwrap()
            .lock_holder(Datastore::Running),
        None
    );
    // Unlock without a lock: an rpc-error.
    let response = b.response("<unlock><target><running/></target></unlock>");
    verify_error(&response, TagError::OperationFailed);
}

// exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-5
#[test]
fn lock_refused_other_session() {
    let b = bench(&config_with(|_| {}));
    verify_ok(&b.rpc(1, "1", "<lock><target><running/></target></lock>").0);
    let (response, _) = b.rpc(2, "2", "<lock><target><running/></target></lock>");
    let error = verify_error(&response, TagError::LockDenied);
    assert!(
        error
            .info
            .iter()
            .any(|n| n.name == "session-id" && n.text.as_deref() == Some("1"))
    );
    // Session 2 cannot write to running; session 1 can.
    let (response, _) = b.rpc(2, "3", EDIT_E3);
    verify_error(&response, TagError::InUse);
    assert_eq!(b.running(), config_initial());
    verify_ok(&b.rpc(1, "4", EDIT_E3).0);
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[test]
fn commit_and_discard() {
    // RFC 6241 §8.3.4: commit validates candidate into running; discard-changes abandons it.
    let b = bench(&config_with(|_| {}));
    let on_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verify_ok(&b.response(&on_candidate));
    assert_eq!(b.running(), config_initial());
    verify_ok(&b.response("<commit/>"));
    assert!(interface_names(&b.running()).contains(&"e3".to_string()));
    assert_eq!(b.running(), b.candidate());

    // discard-changes
    let b = bench(&config_with(|_| {}));
    verify_ok(&b.response(&on_candidate));
    verify_ok(&b.response("<discard-changes/>"));
    assert_eq!(b.candidate(), config_initial());
    assert_eq!(b.running(), config_initial());

    // Without candidate: operation-not-supported for both.
    let without = bench(&config_with(|c| c.with_candidate = false));
    verify_error(&without.response("<commit/>"), TagError::OperationNotSupported);
    verify_error(
        &without.response("<discard-changes/>"),
        TagError::OperationNotSupported,
    );
}

// exigence: RFC6241-8.3.4.1-MUST-1, RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_refused_if_lock() {
    let b = bench(&config_with(|_| {}));
    let on_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verify_ok(&b.rpc(1, "1", &on_candidate).0);
    verify_ok(&b.rpc(2, "2", "<lock><target><running/></target></lock>").0);
    let (response, _) = b.rpc(1, "3", "<commit/>");
    verify_error(&response, TagError::InUse);
    assert_eq!(b.running(), config_initial(), "running reste inchangé");
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_refused_if_candidate_locked() {
    // Contract §16.2: commit refused with in-use (protocol type) if candidate is locked
    // by another session.
    let b = bench(&config_with(|_| {}));
    let on_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verify_ok(&b.rpc(1, "1", &on_candidate).0);
    let (r, _) = b.rpc(2, "2", "<lock><target><candidate/></target></lock>");
    // candidate already contains changes: the lock is refused, they must be discarded first.
    assert_eq!(errors(&r).len(), 1);
    verify_ok(&b.rpc(1, "3", "<discard-changes/>").0);
    verify_ok(
        &b.rpc(2, "4", "<lock><target><candidate/></target></lock>")
            .0,
    );
    let (response, _) = b.rpc(1, "5", "<commit/>");
    let error = verify_error(&response, TagError::InUse);
    assert_eq!(error.error_type, ErrorType::Protocol);
    assert_eq!(b.running(), config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn close_session() {
    // RFC 6241 §7.8
    let b = bench(&config_with(|_| {}));
    let (response, brute) = b.rpc(1, "7", "<close-session/>");
    verify_ok(&response);
    assert_eq!(attribute(&response, "message-id").as_deref(), Some("7"));
    assert!(brute.close);
    assert_eq!(brute.kill_session, None);
}

// exigence: BRIEF-BANC-2
#[test]
fn kill_session() {
    // RFC 6241 §7.9: session 2 asks to kill session 1.
    let b = bench(&config_with(|_| {}));
    let (response, brute) = b.rpc(
        2,
        "1",
        "<kill-session><session-id>1</session-id></kill-session>",
    );
    verify_ok(&response);
    assert_eq!(brute.kill_session, Some(1));
    assert!(!brute.close);
}

// exigence: BRIEF-BANC-2
#[test]
fn kill_session_self() {
    // RFC 6241 §7.9: a session does not kill itself (use close-session).
    let b = bench(&config_with(|_| {}));
    let (response, brute) = b.rpc(
        1,
        "1",
        "<kill-session><session-id>1</session-id></kill-session>",
    );
    verify_error(&response, TagError::InvalidValue);
    assert_eq!(brute.kill_session, None);
    assert!(!brute.close);
}

// ===========================================================================
// get-schema, supervision, YANG library (RFC 6022, RFC 7895, RFC 8525)
// ===========================================================================

fn get_schema(identifier: &str, complement: &str) -> String {
    format!(
        "<get-schema xmlns=\"{NS_MY}\"><identifier>{identifier}</identifier>{complement}</get-schema>"
    )
}

fn data_schema(response: &NodeXml) -> Option<String> {
    response
        .children
        .iter()
        .find(|n| n.name == "data")
        .and_then(|n| n.text.clone())
}

// exigence: RFC6022-5-MUST-2, RFC6022-5-MUST-4
#[test]
fn get_schema_known_module() {
    let attempt = module("essai", "2024-01-01");
    let b = bench(&config_with(|c| {
        c.modules = vec![attempt.clone(), module("autre", "2023-05-05")];
    }));
    let response = b.response(&get_schema("essai", ""));
    assert!(errors(&response).is_empty());
    assert_eq!(data_schema(&response), Some(attempt.text.clone()));
    // With the explicit version and format.
    let response = b.response(&get_schema(
        "essai",
        "<version>2024-01-01</version><format>yang</format>",
    ));
    assert_eq!(data_schema(&response), Some(attempt.text));
    let other = b.response(&get_schema("autre", ""));
    assert_eq!(
        data_schema(&other),
        Some(module("autre", "2023-05-05").text)
    );
}

// exigence: RFC6022-5-MUST-2
#[test]
fn get_schema_unknown() {
    let b = bench(&config_with(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let requests = [
        get_schema("absent", ""),
        // Unknown version of a known module.
        get_schema("essai", "<version>1999-01-01</version>"),
        // Format other than yang.
        get_schema("essai", "<format>yin</format>"),
    ];
    for request in &requests {
        let response = b.response(request);
        let list = errors(&response);
        assert_eq!(list.len(), 1, "{request}");
        assert_eq!(list[0].tag, TagError::InvalidValue, "{request}");
        assert_eq!(data_schema(&response), None, "{request}");
        verify_error(&response, TagError::InvalidValue);
    }
}

// exigence: RFC6022-2.1.3-MUST-1
#[test]
fn get_schema_revision_ambiguous() {
    // Contract §13: without `version` although the module has several revisions,
    // operation-failed with the app-tag data-not-unique (RFC 6022 §3.1).
    let old = module("essai", "2023-05-05");
    let recent = module("essai", "2024-01-01");
    let b = bench(&config_with(|c| {
        c.modules = vec![old.clone(), recent.clone()];
    }));
    let error = verify_error(
        &b.response(&get_schema("essai", "")),
        TagError::OperationFailed,
    );
    assert_eq!(error.app_tag.as_deref(), Some("data-not-unique"));
    let r1 = b.response(&get_schema("essai", "<version>2023-05-05</version>"));
    assert_eq!(data_schema(&r1), Some(old.text));
    let r2 = b.response(&get_schema("essai", "<version>2024-01-01</version>"));
    assert_eq!(data_schema(&r2), Some(recent.text));
}

// exigence: BRIEF-BANC-2
#[test]
fn get_schema_without_modules() {
    // Contract: without a configured module, the operation does not exist.
    let b = bench(&config_with(|_| {}));
    let response = b.response(&get_schema("essai", ""));
    let list = errors(&response);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].tag, TagError::OperationNotSupported);
    assert_eq!(data_schema(&response), None);
    verify_error(&response, TagError::OperationNotSupported);
}

// exigence: RFC6022-2.1.3-MUST-1, RFC6022-5-MUST-2, RFC6022-5-MUST-4
#[test]
fn netconf_state_schemas() {
    // RFC 6022 §2: one entry per version of each module (identifier, version, format,
    // namespace, location).
    let b = bench(&config_with(|c| {
        c.modules = vec![
            module("essai", "2024-01-01"),
            module("essai", "2023-05-05"),
            module("autre", "2022-02-02"),
        ];
    }));
    let response = b.response(&format!(
        "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MY}\"><schemas/></netconf-state></filter></get>"
    ));
    let data = data_of(&response);
    let mut schemas = Vec::new();
    descendants(data, "schema", &mut schemas);
    let mut obtained: Vec<(String, String, String, String, String)> = schemas
        .iter()
        .map(|s| {
            (
                text_of(s, "identifier"),
                text_of(s, "version"),
                text_of(s, "format"),
                text_of(s, "namespace"),
                text_of(s, "location"),
            )
        })
        .collect();
    obtained.sort();
    let entry = |name: &str, version: &str| {
        (
            name.to_string(),
            version.to_string(),
            "yang".to_string(),
            format!("urn:test:{name}"),
            "NETCONF".to_string(),
        )
    };
    let mut expected = vec![
        entry("essai", "2024-01-01"),
        entry("essai", "2023-05-05"),
        entry("autre", "2022-02-02"),
    ];
    expected.sort();
    assert_eq!(obtained, expected);
    let netconf_state = data.child(Some(NS_MY), "netconf-state").unwrap();
    assert_eq!(netconf_state.children.len(), 1);
    assert!(data.child(Some(NS_IF), "interfaces").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn yang_library_8525() {
    // RFC 8525 §3: the module set, with name, revision and namespace of each.
    let b = bench(&config_with(|c| {
        c.modules = vec![module("essai", "2024-01-01"), module("autre", "2022-02-02")];
    }));
    let response = b.response(&format!(
        "<get><filter type=\"subtree\"><yang-library xmlns=\"{NS_YL}\"/></filter></get>"
    ));
    let data = data_of(&response);
    let library = data
        .child(Some(NS_YL), "yang-library")
        .expect("yang-library");
    let mut modules = Vec::new();
    descendants(library, "module", &mut modules);
    let mut obtained: Vec<(String, String, String)> = modules
        .iter()
        .map(|m| {
            (
                text_of(m, "name"),
                text_of(m, "revision"),
                text_of(m, "namespace"),
            )
        })
        .collect();
    obtained.sort();
    assert_eq!(
        obtained,
        vec![
            (
                "autre".to_string(),
                "2022-02-02".to_string(),
                "urn:test:autre".to_string()
            ),
            (
                "essai".to_string(),
                "2024-01-01".to_string(),
                "urn:test:essai".to_string()
            ),
        ]
    );
    assert!(data.child(Some(NS_IF), "interfaces").is_none());
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn modules_state_7895() {
    // RFC 7895 §2: module-set-id and one entry per revision of each module.
    let b = bench(&config_with(|c| {
        c.modules = vec![module("essai", "2024-01-01"), module("essai", "2023-05-05")];
    }));
    let response = b.response(&format!(
        "<get><filter type=\"subtree\"><modules-state xmlns=\"{NS_YL}\"/></filter></get>"
    ));
    let data = data_of(&response);
    let state = data
        .child(Some(NS_YL), "modules-state")
        .expect("modules-state");
    assert!(
        !text_of(state, "module-set-id").is_empty(),
        "module-set-id présent et non vide"
    );
    let mut modules = state.named_children(Some(NS_YL), "module");
    assert_eq!(modules.len(), 2);
    modules.sort_by_key(|m| text_of(m, "revision"));
    assert_eq!(text_of(modules[0], "name"), "essai");
    assert_eq!(text_of(modules[0], "revision"), "2023-05-05");
    assert_eq!(text_of(modules[1], "revision"), "2024-01-01");
    for m in &modules {
        assert_eq!(text_of(m, "namespace"), "urn:test:essai");
        assert_eq!(text_of(m, "conformance-type"), "implement");
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn get_with_modules_adds_states() {
    // Contract: with modules, <get> additionally returns the three computed subtrees.
    let b = bench(&config_with(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let response = b.response("<get/>");
    let data = data_of(&response);
    assert!(data.child(Some(NS_MY), "netconf-state").is_some());
    assert!(data.child(Some(NS_YL), "yang-library").is_some());
    assert!(data.child(Some(NS_YL), "modules-state").is_some());
    assert_eq!(
        interface_names(data),
        vec!["e1".to_string(), "e2".to_string()]
    );
    // get-config, for its part, returns only the configuration.
    let config = b.response(GET_CONFIG_RUNNING);
    assert_eq!(data_of(&config).children, config_initial().children);
}

// ===========================================================================
// End-to-end simulator over SSH
// ===========================================================================

// exigence: RFC6242-4.1-MUST-1, RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-10, RFC6242-3-SHOULD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_and_get_config() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    assert_eq!(sim.name(), "sim-test");
    assert_eq!(sim.address().ip().to_string(), "127.0.0.1");
    assert_ne!(sim.address().port(), 0, "le port réel est rendu");
    let connection = connection_password(sim.address(), &user, &password).await;
    // The client reads the server's <hello> (terminated by ]]>]]>) before sending its own:
    // the server does not wait for the client's one.
    let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
    assert_eq!(session.version, VersionBase::V1_1);
    assert!(session.id > 0);
    assert!(session.caps.iter().any(|c| c == CAP_11));
    assert_eq!(session.caps, sim.capabilities());
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(data_of(&response).children, config_initial().children);
    assert_eq!(sim.sessions_open(), 1);
    session.disconnect().await;
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: RFC6242-4.1-MUST-1, RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_base_10_only() {
    let (mut config, user, password) = config_password();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = start(config).await;
    assert!(!sim.capabilities().iter().any(|c| c == CAP_11));
    assert!(sim.capabilities().iter().any(|c| c == CAP_10));
    let connection = connection_password(sim.address(), &user, &password).await;
    // The client announces both versions; the common version is 1.0.
    let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
    assert!(!session.caps.iter().any(|c| c == CAP_11));
    assert_eq!(session.version, VersionBase::V1_0);
    // The exchange is done in ]]>]]>: the test reader understands nothing else.
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(data_of(&response).children, config_initial().children);
    session.disconnect().await;
    sim.stop().await;
}

// exigence: RFC6242-6-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_bad_password() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    // Wrong password.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_password(&user, format!("{password}x"))
        .await
        .unwrap();
    assert!(!outcome.success());
    // Wrong user, right password.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_password(format!("{user}x"), &password)
        .await
        .unwrap();
    assert!(!outcome.success());
    // No NETCONF session was opened, no message was logged.
    assert_eq!(sim.sessions_open(), 0);
    assert!(sim.log().is_empty());
    // The right pair, for its part, passes.
    let _correct = connection_password(sim.address(), &user, &password).await;
    sim.stop().await;
}

// exigence: RFC6242-6-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_public_key() {
    let authorized_value = ed25519_key();
    let other = ed25519_key();
    let (user, _) = identifiers();
    let config = {
        let (mut config, _, _) = config_password();
        config.authentication = Authentication::PublicKeys {
            user: user.clone(),
            openssh_keys: vec![authorized_value.public_key().to_openssh().unwrap()],
        };
        config
    };
    let sim = start(config).await;
    // Authorized key.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_publickey(&user, with_hash(authorized_value.clone()))
        .await
        .unwrap();
    assert!(outcome.success());
    let mut session = open_session(connection, &[CAP_11]).await;
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(data_of(&response).children, config_initial().children);
    session.disconnect().await;
    // Other key: refused.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_publickey(&user, with_hash(other))
        .await
        .unwrap();
    assert!(!outcome.success());
    // Right key, wrong user: refused.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_publickey(format!("{user}x"), with_hash(authorized_value))
        .await
        .unwrap();
    assert!(!outcome.success());
    // The password is not a way in with this configuration.
    let mut connection = connect(sim.address()).await;
    let outcome = connection
        .handle
        .authenticate_password(&user, "nimporte-quoi")
        .await
        .unwrap();
    assert!(!outcome.success());
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_fingerprint() {
    let (config, _, _) = config_password();
    let sim = start(config).await;
    let fingerprint = sim.fingerprint_host_key();
    assert!(fingerprint.starts_with("SHA256:"));
    assert!(!fingerprint.contains('='), "base64 sans remplissage");
    assert_eq!(fingerprint, sim.fingerprint_host_key());
    let connection = connect(sim.address()).await;
    assert_eq!(connection.fingerprint_view(), fingerprint);
    // Another simulator with a generated key has another fingerprint.
    let (config, _, _) = config_password();
    let other = start(config).await;
    assert_ne!(other.fingerprint_host_key(), fingerprint);
    other.stop().await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_host_key_shared() {
    let key = Arc::new(SharedHostKey::generate().unwrap());
    let fingerprint = key.fingerprint();
    assert!(fingerprint.starts_with("SHA256:"));
    let mut sims = Vec::new();
    for _ in 0..2 {
        let (mut config, _, _) = config_password();
        config.host_key = HostKey::Shared(Arc::clone(&key));
        sims.push(start(config).await);
    }
    for sim in &sims {
        assert_eq!(sim.fingerprint_host_key(), fingerprint);
        let connection = connect(sim.address()).await;
        assert_eq!(connection.fingerprint_view(), fingerprint);
    }
    assert_ne!(sims[0].address(), sims[1].address());
    for sim in sims {
        sim.stop().await;
    }
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_host_key_unreadable() {
    let path: PathBuf = std::env::temp_dir().join(format!("nos-cle-absente-{}", random()));
    let load = SharedHostKey::do_load(&path);
    assert!(matches!(
        load,
        Err(SimulatorError::HostKey { path: Some(ref c), .. }) if *c == path
    ));
    let (mut config, _, _) = config_password();
    config.host_key = HostKey::File(path.clone());
    let outcome = Simulator::start(config).await;
    assert!(matches!(
        outcome,
        Err(SimulatorError::HostKey { path: Some(ref c), .. }) if *c == path
    ));
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_invalid_configuration() {
    // Contract §13: an initial configuration whose root is not <data>.
    let (mut config, _, _) = config_password();
    config.config_initial = Some(Arc::new(
        NodeXml::parse(&format!("<config xmlns=\"{BASE}\"/>")).unwrap(),
    ));
    let outcome = Simulator::start(config).await;
    assert!(matches!(
        outcome,
        Err(SimulatorError::Configuration { .. })
    ));
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_listen_failure() {
    let (config, _, _) = config_password();
    let first = start(config).await;
    let (mut config, _, _) = config_password();
    config.listen = first.address();
    let outcome = Simulator::start(config).await;
    assert!(matches!(
        outcome,
        Err(SimulatorError::Listen { address, .. }) if address == first.address()
    ));
    first.stop().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_frame_invalid_closed() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
    assert_eq!(session.version, VersionBase::V1_1);
    // The session works, then an invalid chunk header arrives.
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(errors(&response).is_empty());
    assert!(session.flow.send(b"\n#xyz\n").await);
    assert!(
        session.flow.wait_close().await,
        "le simulateur doit fermer le canal"
    );
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: RFC6242-5-MUST-1, RFC6242-5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_close_session_closed() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
    // close-session and, in the same send, another rpc: it must not be processed.
    let version = session.version;
    let close = RawSession::message_rpc("1", "<close-session/>");
    let next = RawSession::message_rpc("2", GET_CONFIG_RUNNING);
    let mut bytes = encoder(version, &close);
    bytes.extend(encoder(version, &next));
    assert!(session.flow.send(&bytes).await);
    let first = match session.flow.read(version).await {
        Read::Message(m) => NodeXml::parse(&m).unwrap(),
        other => panic!("réponse à close-session attendue : {other:?}"),
    };
    verify_ok(&first);
    assert_eq!(attribute(&first, "message-id").as_deref(), Some("1"));
    // Then the channel is closed, with no response to the second rpc.
    match session.flow.read(version).await {
        Read::Closed => {}
        other => panic!("canal fermé attendu, obtenu {other:?}"),
    }
    wait_sessions(&sim, 0).await;
    let log = sim.log();
    assert!(
        !log.iter().any(|m| m.direction == Direction::Sent
            && m.session_id == session.id
            && attribute(&NodeXml::parse(&m.xml).unwrap(), "message-id").as_deref()
                == Some("2")),
        "le rpc suivant close-session ne doit pas recevoir de réponse"
    );
    sim.stop().await;
}

// exigence: RFC6241-7.5-MUST-1, RFC6241-2.1-MUST-2
// RFC 6241 §7.9 (kill-session): the locks of the killed session are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_kill_session() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let mut first_one = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_11],
    )
    .await;
    let mut second = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_11],
    )
    .await;
    assert_ne!(first_one.id, second.id);
    // The first holds the lock on running; the second does not get it.
    let lock = "<lock><target><running/></target></lock>";
    verify_ok(&first_one.rpc(lock).await);
    let denial = second.rpc(lock).await;
    let error = verify_error(&denial, TagError::LockDenied);
    let id_first = first_one.id.to_string();
    assert!(
        error
            .info
            .iter()
            .any(|n| n.name == "session-id" && n.text.as_deref() == Some(id_first.as_str()))
    );
    // The second kills the first.
    let kill = format!("<kill-session><session-id>{id_first}</session-id></kill-session>");
    verify_ok(&second.rpc(&kill).await);
    assert!(
        first_one.flow.wait_close().await,
        "la session tuée doit être fermée"
    );
    // Its locks are released: the lock of the second succeeds (with short retries
    // while the simulator finishes the cleanup).
    let limit = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let response = second.rpc(lock).await;
        if errors(&response).is_empty() {
            verify_ok(&response);
            break;
        }
        assert!(tokio::time::Instant::now() < limit, "verrou jamais libéré");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_sessions(&sim, 1).await;
    second.disconnect().await;
    sim.stop().await;
}

// exigence: RFC6241-8.1-MUST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_session_ids_distinct() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let connection = connection_password(sim.address(), &user, &password).await;
        let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
        // A first operation ensures that the session is indeed established.
        verify_ok_or_data(&session.rpc(GET_CONFIG_RUNNING).await);
        sessions.push(session);
    }
    let mut ids: Vec<u32> = sessions.iter().map(|s| s.id).collect();
    assert!(ids.iter().all(|id| *id > 0), "identifiants non nuls");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "trois identifiants différents");
    assert_eq!(sim.sessions_open(), 3);
    // A session that closes drops out of the count.
    let latest = sessions.pop().unwrap();
    latest.disconnect().await;
    wait_sessions(&sim, 2).await;
    for s in sessions {
        s.disconnect().await;
    }
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

fn verify_ok_or_data(response: &NodeXml) {
    assert!(errors(response).is_empty());
    assert!(response.child(Some(BASE), "data").is_some());
}

// exigence: RFC6241-8.1-MUST-8
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_client_session_id() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut flow = Flow::open(&connection.handle).await;
    assert!(matches!(
        flow.read(VersionBase::V1_0).await,
        Read::Message(_)
    ));
    let hello = hello_xml(&[CAP_10, CAP_11], Some("5"));
    assert!(flow.send(&encoder(VersionBase::V1_0, &hello)).await);
    assert!(
        flow.wait_close().await,
        "le serveur doit terminer la session"
    );
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_without_common_version() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut flow = Flow::open(&connection.handle).await;
    assert!(matches!(
        flow.read(VersionBase::V1_0).await,
        Read::Message(_)
    ));
    let hello = hello_xml(&["urn:ietf:params:netconf:base:2.0"], None);
    assert!(flow.send(&encoder(VersionBase::V1_0, &hello)).await);
    assert!(
        flow.wait_close().await,
        "le serveur ne continue pas sans version commune"
    );
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_timeout_hello() {
    let (mut config, user, password) = config_password();
    // The timeout runs from the opening of the subsystem (contract §16.3).
    config.hello_timeout = Duration::from_secs(1);
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut flow = Flow::open(&connection.handle).await;
    assert!(matches!(
        flow.read(VersionBase::V1_0).await,
        Read::Message(_)
    ));
    // The client does not respond: the server closes after the <hello> timeout.
    assert!(flow.wait_close().await);
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_message_too_large_closed() {
    // Contract §16.5: a message larger than max_message_size closes the session,
    // in 1.0 as in 1.1.
    for versions in [
        vec![VersionBase::V1_0],
        vec![VersionBase::V1_0, VersionBase::V1_1],
    ] {
        let in_11 = versions.contains(&VersionBase::V1_1);
        let (mut config, user, password) = config_password();
        config.versions_base = versions;
        config.max_message_size = 2000;
        let sim = start(config).await;
        let connection = connection_password(sim.address(), &user, &password).await;
        let mut session = open_session(connection, &[CAP_10, CAP_11]).await;
        assert_eq!(session.version == VersionBase::V1_1, in_11);
        // A small message passes.
        let response = session.rpc(GET_CONFIG_RUNNING).await;
        assert!(errors(&response).is_empty());
        // A message of more than 2,000 bytes closes the session, with no response.
        let big = RawSession::message_rpc(
            "99",
            &format!("{GET_CONFIG_RUNNING}<!-- {} -->", "a".repeat(3000)),
        );
        assert!(big.len() > 2000);
        let version = session.version;
        assert!(session.flow.send(&encoder(version, &big)).await);
        assert!(
            session.flow.wait_close().await,
            "le simulateur doit fermer la session (1.1 : {in_11})"
        );
        wait_sessions(&sim, 0).await;
        sim.stop().await;
    }
}

// exigence: RFC6241-3-SHOULD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_base_10_message_unreadable_closed() {
    // Contract §16.4: in base 1.0 only, malformed-message is forbidden (Annex A);
    // an unreadable message closes the session without rpc-error.
    let (mut config, user, password) = config_password();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = start(config).await;
    let connection = connection_password(sim.address(), &user, &password).await;
    let mut session = open_session(connection, &[CAP_10]).await;
    assert_eq!(session.version, VersionBase::V1_0);
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(errors(&response).is_empty());
    assert!(
        session
            .flow
            .send(&encoder(VersionBase::V1_0, "<rpc message-id=\"2\""))
            .await
    );
    assert!(
        session.flow.wait_close().await,
        "la session doit être fermée"
    );
    assert!(
        session.flow.buffer.is_empty(),
        "aucune rpc-error ne doit être envoyée"
    );
    wait_sessions(&sim, 0).await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_messages() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    assert!(sim.log().is_empty());
    let mut session = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_10, CAP_11],
    )
    .await;
    let id = session.id;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    let log = wait_log(&sim, |j| {
        j.iter()
            .any(|m| m.direction == Direction::Sent && m.xml.contains("rpc-reply"))
    })
    .await;
    let received = log
        .iter()
        .find(|m| m.direction == Direction::Received && m.xml.contains("get-config"))
        .expect("le rpc reçu est journalisé");
    let sent = log
        .iter()
        .find(|m| m.direction == Direction::Sent && m.xml.contains("rpc-reply"))
        .expect("la réponse envoyée est journalisée");
    assert_eq!(received.session_id, id);
    assert_eq!(sent.session_id, id);
    let tree_received = NodeXml::parse(&received.xml).unwrap();
    let tree_sent = NodeXml::parse(&sent.xml).unwrap();
    assert_eq!(tree_received.name, "rpc");
    assert_eq!(attribute(&tree_received, "message-id").as_deref(), Some("1"));
    assert_eq!(tree_sent.name, "rpc-reply");
    assert_eq!(attribute(&tree_sent, "message-id").as_deref(), Some("1"));
    assert!(received.instant_ms <= sent.instant_ms);
    // The log goes through YAML without loss.
    let yaml = log_to_yaml(&log);
    assert_eq!(log_from_yaml(&yaml), Ok(log.clone()));
    // clear_log erases everything.
    sim.clear_log();
    assert!(sim.log().is_empty());
    session.disconnect().await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_deactivated() {
    let (mut config, user, password) = config_password();
    config.write_log = false;
    let sim = start(config).await;
    let mut session = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_11],
    )
    .await;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(sim.log().is_empty());
    session.disconnect().await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_bytes_received() {
    // The received message carries in `bytes` the exact frame sent by the client.
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let mut session = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_10, CAP_11],
    )
    .await;
    assert_eq!(session.version, VersionBase::V1_1);
    let message = RawSession::message_rpc("77", GET_CONFIG_RUNNING);
    let frame = encoder(VersionBase::V1_1, &message);
    assert!(frame.starts_with(b"\n#"));
    assert!(session.flow.send(&frame).await);
    let response = match session.flow.read(VersionBase::V1_1).await {
        Read::Message(m) => m,
        other => panic!("réponse attendue : {other:?}"),
    };
    let log = wait_log(&sim, |j| {
        j.iter().any(|m| m.direction == Direction::Sent && m.xml == response)
    })
    .await;
    let received = log
        .iter()
        .find(|m| m.direction == Direction::Received && m.xml == message)
        .expect("message reçu journalisé tel quel");
    assert_eq!(received.bytes, frame, "octets reçus, trames comprises");
    let sent = log
        .iter()
        .find(|m| m.direction == Direction::Sent && m.xml == response)
        .expect("réponse journalisée");
    let mut buffer = sent.bytes.clone();
    assert!(sent.bytes.starts_with(b"\n#"));
    assert!(sent.bytes.ends_with(b"\n##\n"));
    assert_eq!(extract(VersionBase::V1_1, &mut buffer), Some(response));
    assert!(buffer.is_empty());
    session.disconnect().await;
    sim.stop().await;
}

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_bytes_received_10() {
    // Same thing in 1.0 frames: the message followed by ]]>]]>.
    let (mut config, user, password) = config_password();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = start(config).await;
    let mut session = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_10],
    )
    .await;
    let message = RawSession::message_rpc("78", GET_CONFIG_RUNNING);
    assert!(
        session
            .flow
            .send(&encoder(VersionBase::V1_0, &message))
            .await
    );
    let response = match session.flow.read(VersionBase::V1_0).await {
        Read::Message(m) => m,
        other => panic!("réponse attendue : {other:?}"),
    };
    let log = wait_log(&sim, |j| {
        j.iter().any(|m| m.direction == Direction::Sent && m.xml == response)
    })
    .await;
    let received = log
        .iter()
        .find(|m| m.direction == Direction::Received && m.xml == message)
        .expect("message reçu journalisé");
    assert_eq!(received.bytes, format!("{message}]]>]]>").into_bytes());
    let sent = log
        .iter()
        .find(|m| m.direction == Direction::Sent && m.xml == response)
        .expect("réponse journalisée");
    assert_eq!(sent.bytes, format!("{response}]]>]]>").into_bytes());
    session.disconnect().await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_config() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    assert_eq!(
        sim.config(Datastore::Running).children,
        config_initial().children
    );
    let new_value = NodeXml::parse(&format!(
        "<data xmlns=\"{BASE}\"><interfaces xmlns=\"{NS_IF}\"><interface><name>e7</name><mtu>77</mtu></interface></interfaces></data>"
    ))
    .unwrap();
    sim.replace_config(Datastore::Running, new_value.clone());
    assert_eq!(sim.config(Datastore::Running), new_value);
    // A session sees the new configuration.
    let mut session = open_session(
        connection_password(sim.address(), &user, &password).await,
        &[CAP_11],
    )
    .await;
    let response = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(data_of(&response).children, new_value.children);
    // A root that is not <data> has no effect.
    sim.replace_config(Datastore::Running, NodeXml::element(Some(BASE), "config"));
    assert_eq!(sim.config(Datastore::Running), new_value);
    // candidate has not changed.
    assert_eq!(
        sim.config(Datastore::Candidate).children,
        config_initial().children
    );
    session.disconnect().await;
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_config_without_candidate() {
    let (mut config, _, _) = config_password();
    config.with_candidate = false;
    let sim = start(config).await;
    let empty = sim.config(Datastore::Candidate);
    assert_eq!(empty.name, "data");
    assert!(empty.children.is_empty());
    sim.replace_config(
        Datastore::Candidate,
        NodeXml::element(Some(BASE), "data").with_child(NodeXml::element(Some(NS_IF), "x")),
    );
    assert!(sim.config(Datastore::Candidate).children.is_empty());
    assert!(!sim.capabilities().iter().any(|c| c == CAP_CANDIDATE));
    sim.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_close_listen_and_sessions() {
    let (config, user, password) = config_password();
    let sim = start(config).await;
    let address = sim.address();
    let mut session =
        open_session(connection_password(address, &user, &password).await, &[CAP_11]).await;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    sim.stop().await;
    // Open sessions are closed.
    assert!(session.flow.wait_close().await);
    // The port no longer accepts connections (wait up to 1 s).
    let limit = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut refused = false;
    while tokio::time::Instant::now() < limit {
        let attempt = tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(address))
            .await
            .expect("délai de connexion");
        if attempt.is_err() {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refused, "le port doit être fermé");
}
