//! Tests d'acceptation (WP017T) du client NETCONF de test (`client_netconf`).
//!
//! Le client est essayé contre le simulateur (WP015) et contre de faux serveurs SSH écrits
//! ici (`russh`) pour les cas que le simulateur ne sait pas produire : `<hello>` sans
//! `<session-id>`, mauvais `message-id`, serveur muet, trames découpées de façon hostile.
//!
//! Consigne du contrat (§13) : tant que les WP de code ne sont pas livrés, le `Debug` de
//! `Authentication`, de `Secret`, de `ConnectionParameters` et de `ConfigSimulator`
//! panique. Aucun de ces types n'est formaté hors du test `secret_masked`.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, ClientError, OptionsEdition, ConnectionParameters, HostKeyPolicy, RpcResponse,
    Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, LogMessage, SimulatorHandle, Direction, Simulator,
    VersionBase,
};
use nos_testkit::sim_store::{
    Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, Severity, TagError, ErrorType,
};
use proptest::prelude::*;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};

const NS_IF: &str = "urn:nos:test:ifs";
const BASE_10: &str = "urn:ietf:params:netconf:base:1.0";
const BASE_11: &str = "urn:ietf:params:netconf:base:1.1";
const END_10: &[u8] = b"]]>]]>";

const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "lists:\n  - path: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    keys: [name]\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les fonctions
// d'aide d'un fichier de tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, context: &str) -> T {
    option.unwrap_or_else(|| panic!("{context} : valeur absente"))
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Chaîne aléatoire (hexadécimale, 32 chiffres) précédée de `path_prefix`, générée à l'exécution.
fn random(path_prefix: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Graine de 32 octets pour une clé d'hôte éphémère.
fn seed() -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(1 << 40);
    let mut bytes = [0u8; 32];
    for chunk in bytes.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    bytes
}

/// Un port TCP qui ne répond pas (libéré aussitôt après l'avoir réservé).
fn port_closed() -> u16 {
    let listen = ok(
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        "réservation d'un port",
    );
    ok(listen.local_addr(), "adresse locale").port()
}

/// Valeur d'un attribut sans espace de noms.
fn attribute(node: &NodeXml, name: &str) -> Option<String> {
    node
        .attributes
        .iter()
        .find(|a| a.name == name)
        .map(|a| a.value.clone())
}

/// Identifiant `message-id="..."` d'un message brut.
fn id_of(message: &str) -> String {
    let start =
        some(message.find("message-id="), "message-id dans la requête") + "message-id=".len();
    let remains = &message[start..];
    let quote = some(remains.chars().next(), "guillemet du message-id");
    let body = &remains[quote.len_utf8()..];
    let end = some(body.find(quote), "fin du message-id");
    body[..end].to_string()
}

/// Interfaces (nom, mtu) d'une réponse à `get` / `get-config`, triées.
fn interfaces(response: &RpcResponse) -> Vec<(String, String)> {
    let data = some(response.data.as_ref(), "élément <data> de la réponse");
    assert_eq!(data.name, "data");
    let mut found_items = Vec::new();
    if let Some(container) = data.child(Some(NS_IF), "interfaces") {
        for interface in container.named_children(Some(NS_IF), "interface") {
            let text = |name: &str| {
                interface
                    .child(Some(NS_IF), name)
                    .and_then(|n| n.text.clone())
                    .unwrap_or_default()
            };
            found_items.push((text("name"), text("mtu")));
        }
    }
    found_items.sort();
    found_items
}

fn pairs(values: &[(&str, &str)]) -> Vec<(String, String)> {
    values
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn interface_xml(name: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{name}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

fn parameters(port: u16, user: &str, password: &str) -> ConnectionParameters {
    ConnectionParameters {
        host: "127.0.0.1".to_string(),
        port,
        user: user.to_string(),
        secret: Secret::Password(password.to_string()),
        host_key: HostKeyPolicy::AcceptEverything,
        timeout: Duration::from_secs(10),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    }
}

/// Messages du journal du simulateur qui ne sont pas des `<hello>`, reçus par l'équipement.
fn requests_received(sim: &SimulatorHandle) -> Vec<LogMessage> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && !m.xml.contains("hello"))
        .collect()
}

// ---------------------------------------------------------------------------------------
// SimTest : un simulateur avec des identifiants aléatoires
// ---------------------------------------------------------------------------------------

struct SimTest {
    sim: SimulatorHandle,
    user: String,
    password: String,
}

impl SimTest {
    async fn start(setting: impl FnOnce(&mut ConfigSimulator)) -> SimTest {
        let user = random("u");
        let password = random("m");
        let mut config = ConfigSimulator::new_value(
            "sim-00001",
            Authentication::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        config.schema = ok(LightSchema::from_yaml(SCHEMA), "schéma léger de test");
        config.config_initial = Some(Arc::new(ok(
            NodeXml::parse(CONFIG_E1),
            "config de test",
        )));
        setting(&mut config);
        let sim = ok(
            Simulator::start(config).await,
            "démarrage du simulateur",
        );
        SimTest {
            sim,
            user,
            password,
        }
    }

    fn params(&self) -> ConnectionParameters {
        parameters(
            self.sim.address().port(),
            &self.user,
            &self.password,
        )
    }

    async fn session(&self) -> SessionNetconf {
        ok(
            bound(ClientNetconf::connect(self.params())).await,
            "connexion au simulateur",
        )
    }

    async fn stop(self) {
        self.sim.stop().await;
    }
}

/// Attend que le simulateur compte exactement `n` sessions ouvertes (au plus 5 s).
async fn wait_sessions(sim: &SimulatorHandle, n: usize) {
    let start = Instant::now();
    while sim.sessions_open() != n {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "le simulateur compte {} session(s), {n} attendue(s)",
            sim.sessions_open()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Faux serveur NETCONF sur SSH (russh)
// ---------------------------------------------------------------------------------------

/// Pour la requête numéro `i` (à partir de 0, hors `<hello>`), les écritures SSH à faire,
/// trames comprises. Une écriture = un message SSH distinct.
type Script = Arc<dyn Fn(usize, &str) -> Vec<Vec<u8>> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhenHello {
    /// Le faux serveur envoie son `<hello>` dès l'ouverture du sous-système.
    Immediate,
    /// Le faux serveur attend le `<hello>` du client.
    AfterClient,
}

#[derive(Clone)]
struct ConfigFake {
    password: String,
    hello_server: String,
    when: WhenHello,
    script: Script,
}

fn frame_10(message: &str) -> Vec<u8> {
    let mut bytes = message.as_bytes().to_vec();
    bytes.extend_from_slice(END_10);
    bytes
}

fn frame_11(message: &str) -> Vec<u8> {
    format!("\n#{}\n{}\n##\n", message.len(), message).into_bytes()
}

/// Un bloc par octet, une écriture SSH par bloc, puis la fin de message.
fn frame_11_blocks_of_one(message: &str) -> Vec<Vec<u8>> {
    let mut writes: Vec<Vec<u8>> = message
        .bytes()
        .map(|byte| {
            let mut block = b"\n#1\n".to_vec();
            block.push(byte);
            block
        })
        .collect();
    writes.push(b"\n##\n".to_vec());
    writes
}

/// Une écriture SSH par octet.
fn byte_per_write(bytes: Vec<u8>) -> Vec<Vec<u8>> {
    bytes.into_iter().map(|o| vec![o]).collect()
}

fn hello_server(session_id: Option<u32>, bases: &[&str]) -> String {
    let capabilities: String = bases
        .iter()
        .map(|b| format!("<capability>{b}</capability>"))
        .collect();
    let session = session_id
        .map(|s| format!("<session-id>{s}</session-id>"))
        .unwrap_or_default();
    format!(
        "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities>{capabilities}</capabilities>{session}</hello>"
    )
}

fn response_ok(id: &str) -> String {
    format!("<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\"><ok/></rpc-reply>")
}

/// Script de base : `<ok/>` avec le bon `message-id`, en trames 1.1.
fn script_ok() -> Script {
    Arc::new(|_, request| vec![frame_11(&response_ok(&id_of(request)))])
}

/// Extrait un message complet du tampon (fin `]]>]]>`), s'il y en a un.
fn extract_10(buffer: &mut Vec<u8>) -> Option<String> {
    let position = buffer.windows(END_10.len()).position(|w| w == END_10)?;
    let message = String::from_utf8_lossy(&buffer[..position]).into_owned();
    buffer.drain(..position + END_10.len());
    Some(message)
}

/// Extrait un message complet du tampon (blocs de RFC 6242 §4.2), s'il y en a un.
fn extract_11(buffer: &mut Vec<u8>) -> Option<String> {
    let mut position = 0usize;
    let mut message: Vec<u8> = Vec::new();
    loop {
        if buffer.len() < position + 3 || &buffer[position..position + 2] != b"\n#" {
            return None;
        }
        if buffer[position + 2] == b'#' {
            if buffer.len() < position + 4 || buffer[position + 3] != b'\n' {
                return None;
            }
            buffer.drain(..position + 4);
            return Some(String::from_utf8_lossy(&message).into_owned());
        }
        let mut size_end = position + 2;
        while size_end < buffer.len() && buffer[size_end] != b'\n' {
            size_end += 1;
        }
        if size_end >= buffer.len() {
            return None;
        }
        let size: usize = std::str::from_utf8(&buffer[position + 2..size_end])
            .ok()?
            .parse()
            .ok()?;
        let start = size_end + 1;
        if buffer.len() < start + size {
            return None;
        }
        message.extend_from_slice(&buffer[start..start + size]);
        position = start + size;
    }
}

#[derive(Clone)]
struct BogusServer {
    config: ConfigFake,
    received_list: Arc<Mutex<Vec<String>>>,
}

struct FakeSession {
    config: ConfigFake,
    received_list: Arc<Mutex<Vec<String>>>,
    buffer: Vec<u8>,
    hello_received: bool,
    in_blocks: bool,
    request_count: usize,
}

impl russh::server::Server for BogusServer {
    type Handler = FakeSession;

    fn new_client(&mut self, _address: Option<std::net::SocketAddr>) -> FakeSession {
        FakeSession {
            config: self.config.clone(),
            received_list: self.received_list.clone(),
            buffer: Vec::new(),
            hello_received: false,
            in_blocks: false,
            request_count: 0,
        }
    }
}

impl russh::server::Handler for FakeSession {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        if password == self.config.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        response.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "netconf" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        if self.config.when == WhenHello::Immediate {
            session.data(channel, frame_10(&self.config.hello_server))?;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.buffer.extend_from_slice(data);
        loop {
            let message = if self.in_blocks {
                extract_11(&mut self.buffer)
            } else {
                extract_10(&mut self.buffer)
            };
            let Some(message) = message else { break };
            if let Ok(mut received_list) = self.received_list.lock() {
                received_list.push(message.clone());
            }
            if !self.hello_received {
                self.hello_received = true;
                self.in_blocks =
                    message.contains(BASE_11) && self.config.hello_server.contains(BASE_11);
                if self.config.when == WhenHello::AfterClient {
                    session.data(channel, frame_10(&self.config.hello_server))?;
                }
            } else {
                let rank = self.request_count;
                self.request_count += 1;
                for writing in (self.config.script)(rank, &message) {
                    session.data(channel, writing)?;
                }
            }
        }
        Ok(())
    }
}

/// Un faux serveur en marche ; il s'arrête quand l'objet est détruit.
struct Fake {
    port: u16,
    user: String,
    password: String,
    received_list: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    async fn start(hello: String, when: WhenHello, script: Script) -> Fake {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        let listen = ok(
            tokio::net::TcpListener::bind(("127.0.0.1", 0)).await,
            "écoute du faux serveur",
        );
        let port = ok(listen.local_addr(), "adresse du faux serveur").port();
        let key = ok(
            russh::keys::PrivateKey::new(
                KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed())),
                "",
            ),
            "clé d'hôte du faux serveur",
        );
        let configuration = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let password = random("m");
        let received_list = Arc::new(Mutex::new(Vec::new()));
        let mut server = BogusServer {
            config: ConfigFake {
                password: password.clone(),
                hello_server: hello,
                when,
                script,
            },
            received_list: received_list.clone(),
        };
        let task = tokio::spawn(async move {
            let _ = server.run_on_socket(configuration, &listen).await;
        });
        Fake {
            port,
            user: random("u"),
            password,
            received_list,
            task,
        }
    }

    fn params(&self) -> ConnectionParameters {
        parameters(self.port, &self.user, &self.password)
    }

    fn received_messages(&self) -> Vec<String> {
        self.received_list.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------
// Négociation et trames, contre le simulateur
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_base_11() {
    let bench = SimTest::start(|_| {}).await;
    let session = bench.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_1);
    assert!(session.id_session() > 0);
    let capabilities = session.capabilities_server();
    assert!(
        capabilities.iter().any(|c| c == BASE_11),
        "base:1.1 absente des capacités du serveur"
    );
    assert!(
        capabilities.iter().any(|c| c == BASE_10),
        "base:1.0 absente des capacités du serveur"
    );
    bench.stop().await;
}

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_base_10() {
    let bench = SimTest::start(|config| config.versions_base = vec![VersionBase::V1_0]).await;
    let mut session = bench.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_0);
    assert!(
        !session.capabilities_server().iter().any(|c| c == BASE_11),
        "le serveur n'a pas annoncé base:1.1"
    );
    let response = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config en 1.0",
    );
    assert!(response.ok);
    let requests = requests_received(&bench.sim);
    let get_config: Vec<&LogMessage> = requests
        .iter()
        .filter(|m| m.xml.contains("get-config"))
        .collect();
    assert_eq!(get_config.len(), 1);
    assert!(
        get_config[0].bytes.ends_with(END_10),
        "message client sans ]]>]]>"
    );
    assert!(
        !get_config[0].bytes.starts_with(b"\n#"),
        "message client découpé en blocs alors que la base négociée est 1.0"
    );
    bench.stop().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_emitted_base_11() {
    let bench = SimTest::start(|_| {}).await;
    let mut session = bench.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_1);
    let response = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config en 1.1",
    );
    assert!(response.ok);
    let requests = requests_received(&bench.sim);
    let get_config: Vec<&LogMessage> = requests
        .iter()
        .filter(|m| m.xml.contains("get-config"))
        .collect();
    assert_eq!(get_config.len(), 1);
    assert!(
        get_config[0].bytes.starts_with(b"\n#"),
        "en-tête de bloc absent"
    );
    assert!(
        get_config[0].bytes.ends_with(b"\n##\n"),
        "fin de message absente"
    );
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-2, RFC6241-8.1-MUST-7, RFC6242-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_client_conformant() {
    let bench = SimTest::start(|_| {}).await;
    let mut session = bench.session().await;
    // un échange complet garantit que le simulateur a traité le <hello> du client
    let response = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config",
    );
    assert!(response.ok);
    let received_list: Vec<LogMessage> = bench
        .sim
        .log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .collect();
    let first = some(received_list.first(), "premier message reçu par le simulateur");
    let hello = ok(NodeXml::parse(&first.xml), "<hello> du client");
    assert_eq!(hello.name, "hello");
    assert_eq!(hello.namespace_names.as_deref(), Some(NS_NETCONF_BASE));
    let capabilities = some(
        hello.child(Some(NS_NETCONF_BASE), "capabilities"),
        "<capabilities>",
    );
    let urns: Vec<String> = capabilities
        .named_children(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.text.clone())
        .collect();
    assert!(
        urns.iter().any(|u| u == BASE_11),
        "base:1.1 absente du <hello> du client"
    );
    assert!(
        urns.iter().any(|u| u == BASE_10),
        "base:1.0 absente du <hello> du client"
    );
    assert!(
        !first.xml.contains("session-id"),
        "le <hello> du client porte un <session-id>"
    );
    assert!(
        first.bytes.ends_with(END_10),
        "le <hello> du client doit être suivi de ]]>]]> (RFC 6242 §4.1)"
    );
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Négociation, contre de faux serveurs
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-10
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_without_wait() {
    let bogus = Fake::start(
        hello_server(Some(77), &[BASE_10, BASE_11]),
        WhenHello::AfterClient,
        script_ok(),
    )
    .await;
    let session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion à un serveur qui attend le <hello> du client",
    );
    assert_eq!(session.id_session(), 77);
    assert_eq!(session.version_base(), VersionBase::V1_1);
}

// exigence: RFC6241-8.1-MUST-9
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_server_without_session_id() {
    let bogus = Fake::start(
        hello_server(None, &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script_ok(),
    )
    .await;
    let outcome = bound(ClientNetconf::connect(bogus.params())).await;
    assert!(
        matches!(outcome.err(), Some(ClientError::Hello { .. })),
        "un <hello> sans <session-id> doit donner ErreurClient::Hello"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    for message in bogus.received_messages() {
        assert!(
            !message.contains("close-session"),
            "le client ne doit pas envoyer de <close-session> : {message}"
        );
    }
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_without_common_version() {
    let bogus = Fake::start(
        hello_server(Some(5), &["urn:ietf:params:netconf:base:2.0"]),
        WhenHello::Immediate,
        script_ok(),
    )
    .await;
    let outcome = bound(ClientNetconf::connect(bogus.params())).await;
    assert!(
        matches!(outcome.err(), Some(ClientError::Hello { .. })),
        "aucune version commune doit donner ErreurClient::Hello"
    );
}

// ---------------------------------------------------------------------------------------
// message-id
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_id_increasing() {
    let bench = SimTest::start(|_| {}).await;
    let mut session = bench.session().await;
    let mut identifiers = Vec::new();
    for _ in 0..3 {
        let response = ok(
            session
                .rpc("<get-config><source><running/></source></get-config>")
                .await,
            "rpc",
        );
        assert!(response.ok);
        assert!(response.errors.is_empty());
        identifiers.push(response.message_id);
    }
    let distinct_items: std::collections::BTreeSet<&String> = identifiers.iter().collect();
    assert_eq!(
        distinct_items.len(),
        3,
        "trois message-id distincts attendus : {identifiers:?}"
    );
    assert!(identifiers.iter().all(|i| !i.is_empty()));
    // les réponses sont associées aux requêtes réellement envoyées
    let sent_all: Vec<String> = session
        .log()
        .into_iter()
        .filter(|m| m.direction == Direction::Sent && !m.xml.contains("hello"))
        .map(|m| {
            some(
                attribute(&ok(NodeXml::parse(&m.xml), "rpc envoyé"), "message-id"),
                "message-id envoyé",
            )
        })
        .collect();
    assert_eq!(sent_all, identifiers);
    bench.stop().await;
}

// exigence: RFC6241-4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_id_incoherent() {
    let script: Script = Arc::new(|_, _| vec![frame_11(&response_ok("zzz-autre"))]);
    let bogus = Fake::start(
        hello_server(Some(9), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script,
    )
    .await;
    let mut session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion",
    );
    let outcome = bound(session.rpc("<get/>")).await;
    let sent = id_of(&some(
        bogus.received_messages().get(1).cloned(),
        "requête reçue par le faux serveur",
    ));
    match outcome {
        Err(ClientError::MessageIdIncoherent { expected, received }) => {
            assert_eq!(expected, sent);
            assert_eq!(received, "zzz-autre");
        }
        other => panic!(
            "ErreurClient::MessageIdIncoherent attendue, obtenu ok={}",
            other.is_ok()
        ),
    }
}

// ---------------------------------------------------------------------------------------
// Trames hostiles
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_frames() {
    let script: Script = Arc::new(|rank, request| match rank {
        // réponse découpée en blocs d'un octet, un bloc par écriture
        0 => frame_11_blocks_of_one(&response_ok(&id_of(request))),
        // deux messages complets collés dans une seule écriture
        1 => {
            let mut glued = frame_11(&response_ok("glue-1"));
            glued.extend(frame_11(&response_ok("glue-2")));
            vec![glued]
        }
        // la réponse a déjà été envoyée avec la précédente
        2 => Vec::new(),
        // un octet par écriture, en-têtes de bloc compris
        _ => byte_per_write(frame_11(&response_ok(&id_of(request)))),
    });
    let bogus = Fake::start(
        hello_server(Some(3), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script,
    )
    .await;
    let mut session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion",
    );
    assert_eq!(session.version_base(), VersionBase::V1_1);

    let first_one = ok(
        bound(session.rpc("<get/>")).await,
        "réponse en blocs d'un octet",
    );
    assert!(first_one.ok);
    assert!(first_one.errors.is_empty());
    let sent = id_of(&some(
        bogus.received_messages().get(1).cloned(),
        "première requête",
    ));
    assert_eq!(first_one.message_id, sent);

    let request =
        |id: &str| format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\"><get/></rpc>");
    let second = ok(
        bound(session.rpc_raw(&request("glue-1"))).await,
        "premier message collé",
    );
    assert!(
        second.contains("glue-1"),
        "réponse inattendue : {second}"
    );
    let third = ok(
        bound(session.rpc_raw(&request("glue-2"))).await,
        "second message collé",
    );
    assert!(
        third.contains("glue-2"),
        "réponse inattendue : {third}"
    );

    let latest = ok(
        bound(session.rpc("<get/>")).await,
        "réponse octet par octet",
    );
    assert!(latest.ok);
    assert!(latest.errors.is_empty());
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frame_server_invalid() {
    let script: Script = Arc::new(|_, _| vec![b"\n#zz\n".to_vec()]);
    let bogus = Fake::start(
        hello_server(Some(4), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script,
    )
    .await;
    let mut session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion",
    );
    let outcome = bound(session.rpc("<get/>")).await;
    assert!(
        matches!(outcome, Err(ClientError::Frame { .. })),
        "une trame invalide doit donner ErreurClient::Trame"
    );
}

// ---------------------------------------------------------------------------------------
// Contenu des réponses
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ok_with_warning() {
    let script: Script = Arc::new(|_, request| {
        let response = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{}\"><rpc-error><error-type>application</error-type><error-tag>operation-failed</error-tag><error-severity>warning</error-severity><error-message>attention</error-message></rpc-error><ok/></rpc-reply>",
            id_of(request)
        );
        vec![frame_11(&response)]
    });
    let bogus = Fake::start(
        hello_server(Some(6), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script,
    )
    .await;
    let mut session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion",
    );
    let response = ok(bound(session.rpc("<get/>")).await, "rpc");
    assert!(response.ok, "un avertissement ne rend pas la réponse fausse");
    assert_eq!(response.errors.len(), 1);
    assert_eq!(response.errors[0].severity, Severity::Warning);
    assert_eq!(response.errors[0].tag, TagError::OperationFailed);
    assert_eq!(response.errors[0].error_type, ErrorType::Application);
    assert_eq!(response.errors[0].message.as_deref(), Some("attention"));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_response_is_ok() {
    let script: Script = Arc::new(|_, request| {
        let response = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{}\"/>",
            id_of(request)
        );
        vec![frame_11(&response)]
    });
    let bogus = Fake::start(
        hello_server(Some(8), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        script,
    )
    .await;
    let mut session = ok(
        bound(ClientNetconf::connect(bogus.params())).await,
        "connexion",
    );
    let response = ok(bound(session.rpc("<get/>")).await, "rpc");
    assert!(
        response.ok,
        "une réponse sans <rpc-error> est ok, même sans <ok/> ni <data>"
    );
    assert!(response.errors.is_empty());
    assert!(response.data.is_none());
    assert!(response.raw.contains("rpc-reply"));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_simulator() {
    let bench = SimTest::start(|_| {}).await;
    let mut s = bench.session().await;
    let default_value = OptionsEdition::default();

    let r = ok(s.get_config(Datastore::Running, None).await, "get-config");
    assert!(r.ok);
    assert!(r.errors.is_empty());
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500")]));

    let r = ok(s.get(None).await, "get");
    assert!(r.ok);
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500")]));

    let filter_e1 = format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>e1</name></interface></interfaces>"
    );
    let r = ok(
        s.get_config(Datastore::Running, Some(&filter_e1)).await,
        "get-config filtré",
    );
    assert!(r.ok);
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500")]));
    let filter_absent = format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>zzz</name></interface></interfaces>"
    );
    let r = ok(
        s.get_config(Datastore::Running, Some(&filter_absent)).await,
        "get-config filtré",
    );
    assert!(r.ok);
    assert!(
        interfaces(&r).is_empty(),
        "le filtre doit être transmis au serveur"
    );

    let r = ok(s.lock(Datastore::Candidate).await, "lock");
    assert!(r.ok);
    let r = ok(
        s.copy_config(Datastore::Candidate, "<running/>").await,
        "copy-config",
    );
    assert!(r.ok);
    let r = ok(
        s.edit_config(Datastore::Candidate, &interface_xml("e2", 9000), default_value)
            .await,
        "edit-config",
    );
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500"), ("e2", "9000")]));
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500")]));

    let r = ok(s.commit().await, "commit");
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500"), ("e2", "9000")]));

    let r = ok(
        s.edit_config(Datastore::Candidate, &interface_xml("e3", 1), default_value)
            .await,
        "edit-config",
    );
    assert!(r.ok);
    let r = ok(s.discard_changes().await, "discard-changes");
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&r), pairs(&[("e1", "1500"), ("e2", "9000")]));

    let r = ok(s.unlock(Datastore::Candidate).await, "unlock");
    assert!(r.ok);
    let r = ok(
        s.edit_config(Datastore::Running, &interface_xml("e4", 576), default_value)
            .await,
        "edit-config running",
    );
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(
        interfaces(&r),
        pairs(&[("e1", "1500"), ("e2", "9000"), ("e4", "576")])
    );
    let r = ok(s.delete_config(Datastore::Candidate).await, "delete-config");
    assert!(r.ok);
    bench.stop().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_error_is_not_client_error() {
    let bench = SimTest::start(|_| {}).await;
    let mut first_one = bench.session().await;
    let mut second = bench.session().await;
    let r = ok(first_one.lock(Datastore::Running).await, "premier lock");
    assert!(r.ok);
    let r = ok(
        second.lock(Datastore::Running).await,
        "second lock : Ok(ReponseRpc), pas une ErreurClient",
    );
    assert!(!r.ok);
    assert_eq!(r.errors.len(), 1);
    let error = &r.errors[0];
    assert_eq!(error.tag, TagError::LockDenied);
    assert_eq!(error.error_type, ErrorType::Protocol);
    assert_eq!(error.severity, Severity::Error);
    let holder = first_one.id_session().to_string();
    assert!(
        error
            .info
            .iter()
            .any(|e| e.name == "session-id" && e.text.as_deref() == Some(holder.as_str())),
        "error-info doit porter le session-id du détenteur du verrou"
    );
    bench.stop().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_session() {
    let bench = SimTest::start(|_| {}).await;
    let mut first_one = bench.session().await;
    let mut second = bench.session().await;
    wait_sessions(&bench.sim, 2).await;
    let r = ok(
        second.kill_session(first_one.id_session()).await,
        "kill-session",
    );
    assert!(r.ok);
    wait_sessions(&bench.sim, 1).await;
    let sequence = bound(first_one.get_config(Datastore::Running, None)).await;
    assert!(
        matches!(sequence, Err(ClientError::ClosedSession)),
        "la session tuée doit répondre ErreurClient::SessionFermee, ok={}",
        sequence.is_ok()
    );
    bench.stop().await;
}

// exigence: RFC6242-5-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_session() {
    let bench = SimTest::start(|_| {}).await;
    let session = bench.session().await;
    wait_sessions(&bench.sim, 1).await;
    let response = ok(bound(session.close_session()).await, "close-session");
    assert!(response.ok);
    let raw = ok(NodeXml::parse(&response.raw), "réponse brute");
    assert_eq!(raw.name, "rpc-reply");
    assert!(
        raw.children.iter().any(|e| e.name == "ok"),
        "<ok/> attendu : {}",
        response.raw
    );
    wait_sessions(&bench.sim, 0).await;
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Connexion
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_refused() {
    let bench = SimTest::start(|_| {}).await;
    let mut params = bench.params();
    params.secret = Secret::Password(random("faux"));
    let outcome = bound(ClientNetconf::connect(params)).await;
    match outcome {
        Err(ClientError::Authentication { user }) => {
            assert_eq!(user, bench.user);
        }
        other => panic!(
            "ErreurClient::Authentification attendue, obtenu ok={}",
            other.is_ok()
        ),
    }
    bench.stop().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_key_fingerprint() {
    let bench = SimTest::start(|_| {}).await;
    let true_value = bench.sim.fingerprint_host_key();
    assert!(true_value.starts_with("SHA256:"));

    let mut params = bench.params();
    params.host_key = HostKeyPolicy::Fingerprint(true_value.clone());
    let session = ok(
        bound(ClientNetconf::connect(params)).await,
        "empreinte correcte",
    );
    assert!(session.id_session() > 0);

    let spurious = format!("SHA256:{}", "A".repeat(43));
    assert_ne!(spurious, true_value);
    let mut params = bench.params();
    params.host_key = HostKeyPolicy::Fingerprint(spurious.clone());
    match bound(ClientNetconf::connect(params)).await {
        Err(ClientError::HostKeyRefused { expected_value, received_entry }) => {
            assert_eq!(expected_value, spurious);
            assert_eq!(received_entry, true_value);
        }
        other => panic!(
            "ErreurClient::CleHoteRefusee attendue, obtenu ok={}",
            other.is_ok()
        ),
    }
    bench.stop().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_impossible() {
    let port = port_closed();
    let outcome = bound(ClientNetconf::connect(parameters(port, "u", "m"))).await;
    match outcome {
        Err(ClientError::Connection {
            host,
            port: port_vise,
            ..
        }) => {
            assert_eq!(host, "127.0.0.1");
            assert_eq!(port_vise, port);
        }
        other => panic!(
            "ErreurClient::Connexion attendue, obtenu ok={}",
            other.is_ok()
        ),
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_exceeded() {
    let silent: Script = Arc::new(|_, _| Vec::new());
    let bogus = Fake::start(
        hello_server(Some(11), &[BASE_10, BASE_11]),
        WhenHello::Immediate,
        silent,
    )
    .await;
    let mut params = bogus.params();
    // 1 s : le délai s'applique séparément à la connexion et à chaque échange (contrat §15.7) ;
    // cette marge évite un faux échec de la connexion en debug, sous couverture ou mutation
    params.timeout = Duration::from_secs(1);
    let mut session = ok(bound(ClientNetconf::connect(params)).await, "connexion");
    let start = Instant::now();
    let outcome = bound(session.rpc("<get/>")).await;
    let elapsed = start.elapsed();
    match outcome {
        Err(ClientError::Timeout { duration, .. }) => assert_eq!(duration, Duration::from_secs(1)),
        other => panic!("ErreurClient::Delai attendue, obtenu ok={}", other.is_ok()),
    }
    assert!(
        elapsed >= Duration::from_millis(900),
        "délai trop court : {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "délai trop long : {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Journal et secrets
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_log() {
    let bench = SimTest::start(|_| {}).await;
    let mut session = bench.session().await;
    for _ in 0..2 {
        let r = ok(
            session
                .rpc("<get-config><source><running/></source></get-config>")
                .await,
            "rpc",
        );
        assert!(r.ok);
    }
    let exchanges: Vec<LogMessage> = session
        .log()
        .into_iter()
        .filter(|m| !m.xml.contains("hello"))
        .collect();
    assert_eq!(exchanges.len(), 4, "deux envoyés et deux reçus attendus");
    let direction: Vec<Direction> = exchanges.iter().map(|m| m.direction).collect();
    // vue client : Envoye = envoyé par le client
    assert_eq!(
        direction,
        vec![Direction::Sent, Direction::Received, Direction::Sent, Direction::Received]
    );
    let roots: Vec<NodeXml> = exchanges
        .iter()
        .map(|m| ok(NodeXml::parse(&m.xml), "message du journal"))
        .collect();
    let names: Vec<&str> = roots.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["rpc", "rpc-reply", "rpc", "rpc-reply"]);
    let ids: Vec<String> = roots
        .iter()
        .map(|r| some(attribute(r, "message-id"), "message-id"))
        .collect();
    assert_eq!(ids[0], ids[1]);
    assert_eq!(ids[2], ids[3]);
    assert_ne!(ids[0], ids[2]);
    assert!(
        exchanges
            .iter()
            .all(|m| m.session_id == session.id_session())
    );
    bench.stop().await;
}

// exigence: BRIEF-SEC-5
#[test]
fn secret_masked() {
    let password = random("secret");
    let text = format!("{:?}", Secret::Password(password.clone()));
    assert!(
        !text.contains(&password),
        "le mot de passe apparaît dans Debug"
    );
    assert!(text.contains("***"));

    let path = random("cle-privee-");
    let text = format!("{:?}", Secret::PrivateKey(std::path::PathBuf::from(&path)));
    assert!(
        !text.contains(&path),
        "le chemin de la clé privée apparaît dans Debug"
    );
    assert!(text.contains("***"));

    let params = parameters(830, "utilisateur", &password);
    let text = format!("{params:?}");
    assert!(
        !text.contains(&password),
        "le mot de passe apparaît dans le Debug des paramètres"
    );
}

// ---------------------------------------------------------------------------------------
// Propriété : ce qui est envoyé est relu
// ---------------------------------------------------------------------------------------

fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

async fn round_trip(interfaces_sent: BTreeMap<String, (u32, String)>) -> Result<(), String> {
    let bench = SimTest::start(|config| config.config_initial = None).await;
    let mut session = bench.session().await;
    let mut container = NodeXml::element(Some(NS_IF), "interfaces");
    for (name, (mtu, description)) in &interfaces_sent {
        container = container.with_child(
            NodeXml::element(Some(NS_IF), "interface")
                .with_child(NodeXml::element(Some(NS_IF), "name").with_text(name))
                .with_child(NodeXml::element(Some(NS_IF), "mtu").with_text(&mtu.to_string()))
                .with_child(NodeXml::element(Some(NS_IF), "description").with_text(description)),
        );
    }
    let send = bound(session.edit_config(
        Datastore::Running,
        &container.serialize(),
        OptionsEdition::default(),
    ))
    .await
    .map_err(|e| format!("edit-config : {e:?}"))?;
    if !send.ok {
        return Err(format!("edit-config refusé : {:?}", send.errors));
    }
    let reread = bound(session.get_config(Datastore::Running, None))
        .await
        .map_err(|e| format!("get-config : {e:?}"))?;
    let data = reread.data.ok_or("get-config sans <data>")?;
    let mut obtained: BTreeMap<String, (u32, String)> = BTreeMap::new();
    if let Some(container) = data.child(Some(NS_IF), "interfaces") {
        for interface in container.named_children(Some(NS_IF), "interface") {
            let text = |name: &str| {
                interface
                    .child(Some(NS_IF), name)
                    .and_then(|n| n.text.clone())
                    .unwrap_or_default()
            };
            let mtu = text("mtu")
                .parse::<u32>()
                .map_err(|e| format!("mtu : {e}"))?;
            obtained.insert(text("name"), (mtu, normalize(&text("description"))));
        }
    }
    bench.stop().await;
    let expected: BTreeMap<String, (u32, String)> = interfaces_sent
        .into_iter()
        .map(|(name, (mtu, description))| (name, (mtu, normalize(&description))))
        .collect();
    if obtained == expected {
        Ok(())
    } else {
        Err(format!("relu {obtained:?} au lieu de {expected:?}"))
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20,
        max_shrink_iters: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_messages_varies(
        interfaces_sent in proptest::collection::btree_map(
            "[a-z][a-z0-9]{0,5}",
            (64u32..9000, "[a-z&<>]{1,5}( [a-z&<>]{1,5}){0,2}"),
            1..4,
        )
    ) {
        let executor = ok(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build(),
            "exécuteur tokio",
        );
        let outcome = executor.block_on(round_trip(interfaces_sent));
        prop_assert!(outcome.is_ok(), "{:?}", outcome);
    }
}
