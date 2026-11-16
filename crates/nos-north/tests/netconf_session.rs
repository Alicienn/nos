//! Tests d'acceptation verrouillés (WP415T) : serveur NETCONF au niveau session (SSH, `hello`,
//! trames 1.0 et 1.1, ordre des réponses, fermeture), jalon J4 de `nos-north`.
//!
//! Écrits contre le CONTRAT FINAL de WP402 (`netconf_server/session.rs`, `tls.rs`, `errors.rs` et
//! `agentwork/proposals/contrats/WP402-contrat-j4-north.md`, § 4). Le serveur de test est démarré
//! par `start_ssh_server` sur 127.0.0.1, port libre, avec :
//! - un `Authenticator` de test (mot de passe tiré au hasard à l'exécution, clés publiques
//!   générées par le test) qui note chaque appel ;
//! - un `RpcProcessing` de test, **volontairement bête** : il répond `<ok/>` à tout (en recopiant les
//!   attributs de `<rpc>`), note ce qu'il reçoit, tient un verrou unique (`<lock>`) libéré par
//!   `session_closed`, et attend 300 ms sur `<slow/>`. Il ne valide rien : tout refus (XML mal formé,
//!   racine inconnue, `message-id` absent, DOCTYPE, trame fausse) vient donc de la couche session ;
//! - une clé d'hôte `ssh-ed25519` générée pendant le test (le serveur est restreint à cet
//!   algorithme par `SshAlgorithms::restrict`, car `host_keys` exige un fichier par algorithme).
//!
//! Deux clients indépendants du code testé : celui de `nos-testkit` (cas normaux) et un client SSH
//! brut (`russh`) avec son propre décodeur de trames, pour envoyer des octets choisis.
//!
//! Interprétations du contrat (voir `agentwork/reports/wp415t.md`) : les cas où la spec laisse le
//! choix (`rpc-error` ou fermeture) acceptent les deux ; ils exigent seulement que rien ne soit
//! traité (`<ok/>` absent, `RpcProcessing` non appelé) et, quand la RFC l'impose (`MUST` de fermeture),
//! que le canal se ferme.

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_north::errors::{NorthError, ErrorLabel};
use nos_north::netconf_server::operations::capabilities_announced;
use nos_north::netconf_server::session::{
    SshAlgorithms, HostKey, ConfigSsh, FutureRpc, Hello, FrameReader, RpcResponse, SshServer,
    Subsystem, RpcProcessing, VersionBase, parse_hello, build_server_hello,
    start_ssh_server, write_frame, negotiated_version,
};
use nos_north::tls::{
    Authenticator, Identity, InfoSession, ListenerLimits, Method, PORT_NETCONF, Listener,
    SessionRegistry,
};
use nos_testkit::client_netconf::{
    ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::VersionBase as VersionClient;
use nos_testkit::sim_store::Datastore;
use proptest::prelude::*;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Preferred, cipher, client, kex};

const NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const BASE10: &str = "urn:ietf:params:netconf:base:1.0";
const BASE11: &str = "urn:ietf:params:netconf:base:1.1";
const END_10: &[u8] = b"]]>]]>";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, context: &str) -> T {
    option.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Prend un verrou même s'il est empoisonné.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`, générée à l'exécution.
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Graine de 32 octets pour une clé SSH de test.
fn seed() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u64(KEY_COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    bytes
}

static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Une clé ed25519 neuve (jamais une vraie clé).
fn ed25519_key() -> PrivateKey {
    ok(
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed())),
            "",
        ),
        "génération de clé de test",
    )
}

/// Attend (au plus 10 s) qu'une condition devienne vraie ; rend sa dernière valeur.
async fn wait(condition: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    condition()
}

fn find(boot: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || boot.len() < needle.len() {
        return None;
    }
    boot.windows(needle.len()).position(|f| f == needle)
}

fn count_items(boot: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || boot.len() < needle.len() {
        return 0;
    }
    boot
        .windows(needle.len())
        .filter(|f| *f == needle)
        .count()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Dossier temporaire unique, supprimé à la fin.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-415t-"));
        ok(std::fs::create_dir_all(&path), "dossier temporaire");
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------------------
// XML de test et décodeur de trames INDÉPENDANT du code testé
// ---------------------------------------------------------------------------------------

fn hello_client(capabilities: &[&str], id_session: Option<u32>) -> String {
    let caps: String = capabilities
        .iter()
        .map(|c| format!("<capability>{}</capability>", escape_xml(c)))
        .collect();
    let sid = id_session
        .map(|i| format!("<session-id>{i}</session-id>"))
        .unwrap_or_default();
    format!("<hello xmlns=\"{NS}\"><capabilities>{caps}</capabilities>{sid}</hello>")
}

/// Texte d'élément XML : `&`, `<` et `>` échappés (RFC 6241 §3 : messages bien formés).
fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Inverse de `escape_xml` (entités prédéfinies seulement).
fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn rpc(id: &str, body: &str) -> String {
    format!("<rpc xmlns=\"{NS}\" message-id=\"{id}\">{body}</rpc>")
}

/// Les `<capability>` d'un `hello`, dans l'ordre.
fn capabilities_of_hello(xml: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut remains = xml;
    while let Some(d) = remains.find("<capability>") {
        let after = &remains[d + "<capability>".len()..];
        let Some(f) = after.find("</capability>") else {
            break;
        };
        output.push(unescape_xml(&after[..f]));
        remains = &after[f + "</capability>".len()..];
    }
    output
}

fn session_id_of_hello(xml: &str) -> Option<u32> {
    let d = xml.find("<session-id>")? + "<session-id>".len();
    let f = xml[d..].find("</session-id>")?;
    xml[d..d + f].trim().parse().ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Framing {
    End,
    Chunks,
}

/// Enveloppe un message (un seul morceau en 1.1).
fn apply_frame(framing: Framing, message: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    match framing {
        Framing::End => {
            output.extend_from_slice(message);
            output.extend_from_slice(END_10);
        }
        Framing::Chunks => {
            output.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
            output.extend_from_slice(message);
            output.extend_from_slice(b"\n##\n");
        }
    }
    output
}

/// Extrait un message complet du tampon (sans toucher au tampon s'il est incomplet).
fn extract_frame(buffer: &mut Vec<u8>, framing: Framing) -> Option<Vec<u8>> {
    match framing {
        Framing::End => {
            let pos = find(buffer, END_10)?;
            let message = buffer[..pos].to_vec();
            buffer.drain(..pos + END_10.len());
            Some(message)
        }
        Framing::Chunks => {
            let mut pos = 0;
            let mut message = Vec::new();
            loop {
                if buffer.len() < pos + 4 || &buffer[pos..pos + 2] != b"\n#" {
                    return None;
                }
                if buffer[pos + 2] == b'#' {
                    if buffer[pos + 3] != b'\n' {
                        return None;
                    }
                    buffer.drain(..pos + 4);
                    return Some(message);
                }
                let count_end = buffer[pos + 2..].iter().position(|b| *b == b'\n')?;
                let n: usize = std::str::from_utf8(&buffer[pos + 2..pos + 2 + count_end])
                    .ok()?
                    .parse()
                    .ok()?;
                let start = pos + 2 + count_end + 1;
                if buffer.len() < start + n {
                    return None;
                }
                message.extend_from_slice(&buffer[start..start + n]);
                pos = start + n;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Authentificateur de test
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AuthCall {
    name: String,
    method: Method,
    address: IpAddr,
    listener: Listener,
}

/// Accepte tout nom avec le bon mot de passe, ou une clé publique connue ; note chaque appel.
struct AuthTest {
    password: String,
    keys: Mutex<Vec<String>>,
    calls: Mutex<Vec<AuthCall>>,
}

impl AuthTest {
    fn new() -> AuthTest {
        AuthTest {
            password: random("mdp-"),
            keys: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Autorise une clé publique (deux premiers mots de la ligne `authorized_keys`).
    fn authorize_key(&self, key: &PrivateKey) {
        let line = ok(key.public_key().to_openssh(), "clé publique OpenSSH");
        lock(&self.keys).push(two_words(&line));
    }

    fn calls(&self) -> Vec<AuthCall> {
        lock(&self.calls).clone()
    }
}

fn two_words(line: &str) -> String {
    line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

impl Authenticator for AuthTest {
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        lock(&self.calls).push(AuthCall {
            name: name.to_owned(),
            method: Method::Password,
            address,
            listener,
        });
        if password == self.password {
            Ok(Identity::new_value(name, Method::Password, address, listener))
        } else {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }
    }

    fn verify_public_key(
        &self,
        name: &str,
        openssh_key: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        lock(&self.calls).push(AuthCall {
            name: name.to_owned(),
            method: Method::PublicKey,
            address,
            listener,
        });
        if lock(&self.keys).contains(&two_words(openssh_key)) {
            Ok(Identity::new_value(
                name,
                Method::PublicKey,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "pas de certificat sur SSH".to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------------
// TraitementRpc de test
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
struct RpcReceived {
    bytes: Vec<u8>,
    info: InfoSession,
}

#[derive(Default)]
struct TestProcessing {
    received_list: Mutex<Vec<RpcReceived>>,
    closed_ones: Mutex<Vec<u32>>,
    lock_unique: Mutex<Option<u32>>,
    events: Mutex<Vec<String>>,
}

impl TestProcessing {
    fn received_list(&self) -> Vec<RpcReceived> {
        lock(&self.received_list).clone()
    }

    fn rpc_count(&self) -> usize {
        lock(&self.received_list).len()
    }

    fn closed_ones(&self) -> Vec<u32> {
        lock(&self.closed_ones).clone()
    }

    fn events(&self) -> Vec<String> {
        lock(&self.events).clone()
    }

    /// Corps de la réponse et drapeau de fermeture.
    fn decide(&self, message: &str, session: u32) -> (String, bool) {
        if message.contains("<close-session") {
            return ("<ok/>".to_owned(), true);
        }
        if message.contains("<lock>") {
            let mut is_held = lock(&self.lock_unique);
            return match *is_held {
                Some(other) if other != session => (
                    format!(
                        "<rpc-error><error-type>protocol</error-type><error-tag>lock-denied</error-tag><error-severity>error</error-severity><error-info><session-id>{other}</session-id></error-info></rpc-error>"
                    ),
                    false,
                ),
                _ => {
                    *is_held = Some(session);
                    ("<ok/>".to_owned(), false)
                }
            };
        }
        ("<ok/>".to_owned(), false)
    }
}

/// Position du `>` qui ferme la balise ouvrante (les `>` entre guillemets sont ignorés).
fn end_of_tag(s: &str) -> usize {
    let mut quote: Option<u8> = None;
    for (i, b) in s.bytes().enumerate() {
        match (quote, b) {
            (None, b'"' | b'\'') => quote = Some(b),
            (Some(g), c) if c == g => quote = None,
            (None, b'>') => return i,
            _ => {}
        }
    }
    s.len()
}

/// `<rpc-reply>` qui recopie tous les attributs de `<rpc>` autour de `body`.
fn response_a(message: &str, body: &str) -> String {
    let attributes = match message.find("<rpc") {
        Some(d) => {
            let after = &message[d + 4..];
            after[..end_of_tag(after)]
                .trim_end_matches('/')
                .to_owned()
        }
        None => String::new(),
    };
    format!("<rpc-reply{attributes}>{body}</rpc-reply>")
}

fn id_of_message(message: &str) -> String {
    let Some(d) = message.find("message-id=\"") else {
        return String::new();
    };
    let after = &message[d + "message-id=\"".len()..];
    after.split('"').next().unwrap_or("").to_owned()
}

impl RpcProcessing for TestProcessing {
    fn process_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FutureRpc<'a> {
        Box::pin(async move {
            let message = text(rpc);
            let id = id_of_message(&message);
            lock(&self.received_list).push(RpcReceived {
                bytes: rpc.to_vec(),
                info: session.clone(),
            });
            lock(&self.events).push(format!("debut {id}"));
            if message.contains("<slow/>") {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let (body, close_session) = self.decide(&message, session.id);
            lock(&self.events).push(format!("fin {id}"));
            RpcResponse {
                xml: response_a(&message, &body).into_bytes(),
                close_session,
            }
        })
    }

    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            lock(&self.closed_ones).push(session.id);
            let mut is_held = lock(&self.lock_unique);
            if *is_held == Some(session.id) {
                *is_held = None;
            }
        })
    }
}

// ---------------------------------------------------------------------------------------
// Banc : le serveur de test
// ---------------------------------------------------------------------------------------

struct Bench {
    server: SshServer,
    port: u16,
    auth: Arc<AuthTest>,
    processing: Arc<TestProcessing>,
    registry: Arc<SessionRegistry>,
    _folder: Folder,
}

impl Bench {
    async fn start() -> Bench {
        Bench::with_limits(ListenerLimits::default()).await
    }

    async fn with_limits(limits: ListenerLimits) -> Bench {
        ok(Bench::attempt(0, limits).await, "démarrage du serveur")
    }

    async fn attempt(port: u16, limits: ListenerLimits) -> Result<Bench, NorthError> {
        let folder = Folder::new();
        let path = folder.0.join("hote_ed25519");
        let key = ed25519_key();
        let pem = ok(
            key.to_openssh(LineEnding::LF),
            "clé d'hôte au format OpenSSH",
        );
        ok(
            std::fs::write(&path, pem.as_bytes()),
            "écriture de la clé d'hôte",
        );
        let mut config = ConfigSsh::new_value(
            ([127, 0, 0, 1], port).into(),
            vec![HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path,
            }],
        );
        config.algorithms = ok(
            SshAlgorithms::by_default().restrict(
                None,
                None,
                Some(&["ssh-ed25519".to_owned()]),
                None,
            ),
            "restriction des algorithmes",
        );
        let auth = Arc::new(AuthTest::new());
        let processing = Arc::new(TestProcessing::default());
        let registry = Arc::new(SessionRegistry::new(&limits));
        let server = start_ssh_server(
            &config,
            auth.clone(),
            Subsystem::Netconf(processing.clone()),
            registry.clone(),
            &limits,
        )
        .await?;
        let port = server.local_address().port();
        Ok(Bench {
            server,
            port,
            auth,
            processing,
            registry,
            _folder: folder,
        })
    }

    fn password(&self) -> String {
        self.auth.password.clone()
    }

    async fn stop(self) {
        let _ = tokio::time::timeout(Duration::from_secs(10), self.server.stop()).await;
    }

    /// Session du client NETCONF de `nos-testkit` (utilisateur `alice`).
    async fn client(&self, versions: Vec<VersionClient>) -> SessionNetconf {
        ok(
            ClientNetconf::connect(ConnectionParameters {
                host: "127.0.0.1".to_owned(),
                port: self.port,
                user: "alice".to_owned(),
                secret: Secret::Password(self.password()),
                host_key: HostKeyPolicy::AcceptEverything,
                timeout: Duration::from_secs(10),
                versions,
            })
            .await,
            "connexion du client de nos-testkit",
        )
    }

    async fn ssh(&self, name: &str) -> Result<client::Handle<Handle>, String> {
        open_ssh(
            self.port,
            name,
            &Identifier::Password(self.password()),
            None,
        )
        .await
    }

    /// Session brute après le `hello` (celui du client est envoyé avec `capabilities`).
    async fn dialog(&self, name: &str, capabilities: &[&str]) -> Dialog {
        Dialog::establish(self, name, capabilities).await
    }
}

// ---------------------------------------------------------------------------------------
// Client SSH brut
// ---------------------------------------------------------------------------------------

struct Handle;

impl client::Handler for Handle {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Clone)]
enum Identifier {
    Password(String),
    Key(Arc<PrivateKey>),
}

/// Connexion SSH authentifiée ; `Err` si la connexion ou l'authentification échoue.
async fn open_ssh(
    port: u16,
    name: &str,
    identifier: &Identifier,
    preferred: Option<Preferred>,
) -> Result<client::Handle<Handle>, String> {
    let config = Arc::new(client::Config {
        preferred: preferred.unwrap_or_default(),
        ..Default::default()
    });
    let connection = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(config, ("127.0.0.1", port), Handle),
    )
    .await
    .map_err(|_| "délai de connexion".to_owned())?;
    let mut handle = connection.map_err(|e| format!("connexion : {e}"))?;
    let outcome = match identifier {
        Identifier::Password(password) => {
            tokio::time::timeout(
                Duration::from_secs(15),
                handle.authenticate_password(name, password.clone()),
            )
            .await
        }
        Identifier::Key(key) => {
            tokio::time::timeout(
                Duration::from_secs(15),
                handle.authenticate_publickey(name, PrivateKeyWithHashAlg::new(key.clone(), None)),
            )
            .await
        }
    };
    match outcome {
        Err(_) => Err("délai d'authentification".to_owned()),
        Ok(Err(e)) => Err(format!("authentification : {e}")),
        Ok(Ok(r)) if r.success() => Ok(handle),
        Ok(Ok(_)) => Err("authentification refusée".to_owned()),
    }
}

/// Un canal SSH et tout ce qui y est reçu.
struct Raw {
    _handle: client::Handle<Handle>,
    channel: Channel<client::Msg>,
    /// Octets pas encore consommés par le décodeur de trames.
    buffer: Vec<u8>,
    /// Tous les octets reçus depuis l'ouverture.
    everything: Vec<u8>,
    end: bool,
    success: bool,
    failure: bool,
}

impl Raw {
    fn around(handle: client::Handle<Handle>, channel: Channel<client::Msg>) -> Raw {
        Raw {
            _handle: handle,
            channel,
            buffer: Vec::new(),
            everything: Vec::new(),
            end: false,
            success: false,
            failure: false,
        }
    }

    /// Ouvre un canal et demande le sous-système `netconf`.
    async fn sub_system_netconf(handle: client::Handle<Handle>) -> Result<Raw, String> {
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| format!("ouverture du canal : {e}"))?;
        channel
            .request_subsystem(true, "netconf")
            .await
            .map_err(|e| format!("sous-système : {e}"))?;
        Ok(Raw::around(handle, channel))
    }

    /// Attend un message du canal (au plus `timeout`) ; `false` après un délai sans rien.
    async fn pump(&mut self, timeout: Duration) -> bool {
        match tokio::time::timeout(timeout, self.channel.wait()).await {
            Err(_) => false,
            Ok(None) => {
                self.end = true;
                true
            }
            Ok(Some(message)) => {
                match message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        self.buffer.extend_from_slice(&data);
                        self.everything.extend_from_slice(&data);
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => self.end = true,
                    ChannelMsg::Success => self.success = true,
                    ChannelMsg::Failure => self.failure = true,
                    _ => {}
                }
                true
            }
        }
    }

    async fn send(&self, bytes: &[u8]) -> bool {
        self.channel.data(bytes).await.is_ok()
    }

    /// Prochain message complet (au plus `timeout`).
    async fn read_frame(&mut self, framing: Framing, timeout: Duration) -> Option<Vec<u8>> {
        let limit = Instant::now() + timeout;
        loop {
            if let Some(m) = extract_frame(&mut self.buffer, framing) {
                return Some(m);
            }
            if self.end {
                return None;
            }
            let remains = limit.saturating_duration_since(Instant::now());
            if remains.is_zero() {
                return None;
            }
            self.pump(remains).await;
        }
    }

    /// Attend la fin du canal (fermeture ou fin de flux) ; vrai si elle arrive avant `timeout`.
    async fn wait_end(&mut self, timeout: Duration) -> bool {
        let limit = Instant::now() + timeout;
        while !self.end {
            let remains = limit.saturating_duration_since(Instant::now());
            if remains.is_zero() {
                return false;
            }
            self.pump(remains).await;
        }
        true
    }

    /// Lit tout ce qui arrive jusqu'à 1,5 s de silence ou la fin du canal ; vrai si le canal est fini.
    async fn observer(&mut self) -> bool {
        while !self.end {
            if !self.pump(Duration::from_millis(1500)).await {
                break;
            }
        }
        self.end
    }

    /// Octets reçus depuis la position `brand` de `everything`, en texte.
    fn since(&self, brand: usize) -> String {
        text(&self.everything[brand.min(self.everything.len())..])
    }
}

/// Session NETCONF brute : sous-système ouvert, `hello` échangés, version retenue.
struct Dialog {
    raw: Raw,
    framing: Framing,
    id: u32,
    hello_server: String,
}

impl Dialog {
    /// Ouvre la session et envoie le `hello` du client avec `capabilities`.
    async fn establish(bench: &Bench, name: &str, capabilities: &[&str]) -> Dialog {
        let mut raw = Dialog::without_client_hello(bench, name).await;
        let hello = some(
            raw.read_frame(Framing::End, Duration::from_secs(10)).await,
            "hello du serveur",
        );
        let hello_server = text(&hello);
        let id = some(session_id_of_hello(&hello_server), "session-id du serveur");
        let server_11 = capabilities_of_hello(&hello_server)
            .iter()
            .any(|c| c == BASE11);
        let client_11 = capabilities.contains(&BASE11);
        raw.send(&apply_frame(
            Framing::End,
            hello_client(capabilities, None).as_bytes(),
        ))
        .await;
        Dialog {
            raw,
            framing: if server_11 && client_11 {
                Framing::Chunks
            } else {
                Framing::End
            },
            id,
            hello_server,
        }
    }

    /// Session ouverte jusqu'au sous-système, sans lire ni envoyer de `hello`.
    async fn without_client_hello(bench: &Bench, name: &str) -> Raw {
        let handle = ok(bench.ssh(name).await, "connexion SSH");
        ok(
            Raw::sub_system_netconf(handle).await,
            "sous-système netconf",
        )
    }

    async fn send_message(&self, message: &[u8]) {
        self.raw.send(&apply_frame(self.framing, message)).await;
    }

    /// Réponse suivante (5 s au plus).
    async fn read_response(&mut self) -> Option<String> {
        self.raw
            .read_frame(self.framing, Duration::from_secs(5))
            .await
            .map(|m| text(&m))
    }

    /// Envoie `<rpc>` et lit sa réponse.
    async fn rpc(&mut self, id: &str, body: &str) -> String {
        self.send_message(rpc(id, body).as_bytes()).await;
        some(self.read_response().await, "réponse à la rpc")
    }

    /// Envoie des octets déjà cadrés ou volontairement faux, puis observe.
    async fn send_raw_and_observe(&mut self, bytes: &[u8]) -> (bool, String) {
        let brand = self.raw.everything.len();
        self.raw.send(bytes).await;
        let end = self.raw.observer().await;
        (end, self.raw.since(brand))
    }

    /// Ferme le canal proprement côté client.
    async fn close(self) {
        let _ = self.raw.channel.eof().await;
        let _ = self.raw.channel.close().await;
    }
}

const ALL_ITEMS: &[&str] = &[BASE10, BASE11];
const ONLY_10: &[&str] = &[BASE10];

// ---------------------------------------------------------------------------------------
// SSH (RFC 6242 §3, §6 ; RFC 6241 §2)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-3-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_default_port_830() {
    assert_eq!(PORT_NETCONF, 830);
    // Le port 830 est privilégié : sans droit d'écoute, on retombe sur un port libre (le serveur
    // fonctionne de la même façon).
    let bench = match Bench::attempt(PORT_NETCONF, ListenerLimits::default()).await {
        Ok(bench) => bench,
        Err(_) => Bench::with_limits(ListenerLimits::default()).await,
    };
    assert_eq!(bench.server.local_address().port(), bench.port);
    let session = bench
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert!(session.id_session() > 0);
    drop(session);
    bench.stop().await;
}

// exigence: RFC6241-2.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_sub_system_netconf_opens_session() {
    let bench = Bench::start().await;
    let mut session = bench
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert!(session.id_session() > 0);
    let response = ok(session.rpc("<get/>").await, "rpc sur la session");
    assert!(response.ok);
    assert_eq!(bench.registry.count(), 1);
    let end = ok(session.close_session().await, "close-session");
    assert!(end.ok);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_shell_exec_and_sub_system_unknown_rejected() {
    let bench = Bench::start().await;
    for request in ["shell", "exec", "sftp"] {
        let handle = ok(bench.ssh("alice").await, "connexion SSH");
        let channel = ok(handle.channel_open_session().await, "ouverture du canal");
        match request {
            "shell" => ok(channel.request_shell(true).await, "demande shell"),
            "exec" => ok(channel.exec(true, "show version").await, "demande exec"),
            _ => ok(channel.request_subsystem(true, "sftp").await, "demande sftp"),
        }
        let mut raw = Raw::around(handle, channel);
        raw.wait_end(Duration::from_secs(8)).await;
        assert!(!raw.success, "{request} ne doit pas être accepté");
        assert!(
            raw.failure || raw.end,
            "{request} doit être refusé ou le canal fermé"
        );
        let received = text(&raw.everything);
        assert!(!received.contains("<hello"), "{request} : aucun hello NETCONF");
        assert!(!received.contains("session-id"), "{request} : aucune session");
    }
    assert_eq!(bench.processing.rpc_count(), 0);
    // Témoin : le sous-système netconf, lui, s'ouvre.
    let d = bench.dialog("alice", ALL_ITEMS).await;
    assert!(d.id > 0);
    bench.stop().await;
}

// exigence: RFC6242-6-MUST-2, RFC6241-2.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_bad_password() {
    let bench = Bench::start().await;
    let bogus = Identifier::Password(random("faux-"));
    let outcome = open_ssh(bench.port, "alice", &bogus, None).await;
    assert!(
        outcome.is_err(),
        "un mauvais mot de passe doit être refusé"
    );
    // Une connexion non authentifiée n'obtient aucune donnée NETCONF.
    let config = Arc::new(client::Config::default());
    let connection = client::connect(config, ("127.0.0.1", bench.port), Handle).await;
    let mut handle = ok(connection, "connexion TCP/SSH sans authentification");
    let attempt = handle
        .authenticate_password("alice", random("faux-"))
        .await;
    assert!(attempt.map(|r| !r.success()).unwrap_or(true));
    if let Ok(channel) = handle.channel_open_session().await {
        let _ = channel.request_subsystem(true, "netconf").await;
        let mut raw = Raw::around(handle, channel);
        raw.observer().await;
        assert!(
            raw.everything.is_empty(),
            "aucune donnée avant l'authentification"
        );
    }
    assert_eq!(bench.processing.rpc_count(), 0);
    assert_eq!(bench.registry.count(), 0);
    assert!(bench.auth.calls().iter().all(|a| a.listener == Listener::Netconf));
    // Témoin : le bon mot de passe passe.
    let d = bench.dialog("alice", ALL_ITEMS).await;
    assert!(d.id > 0);
    bench.stop().await;
}

// exigence: RFC6241-2.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_public_key_known_and_unknown() {
    let bench = Bench::start().await;
    let known_entry = Arc::new(ed25519_key());
    let unknown_entry = Arc::new(ed25519_key());
    bench.auth.authorize_key(&known_entry);
    let denial = open_ssh(bench.port, "alice", &Identifier::Key(unknown_entry), None).await;
    assert!(denial.is_err(), "une clé inconnue doit être refusée");
    let handle = ok(
        open_ssh(bench.port, "alice", &Identifier::Key(known_entry), None).await,
        "clé connue",
    );
    let mut raw = ok(Raw::sub_system_netconf(handle).await, "sous-système");
    let hello = some(
        raw.read_frame(Framing::End, Duration::from_secs(10)).await,
        "hello",
    );
    assert!(session_id_of_hello(&text(&hello)).is_some());
    let calls = bench.auth.calls();
    assert!(
        calls
            .iter()
            .any(|a| a.method == Method::PublicKey && a.listener == Listener::Netconf)
    );
    bench.stop().await;
}

// exigence: RFC6242-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_name_not_representable_in_xml() {
    let bench = Bench::start().await;
    // Témoin : un nom ordinaire obtient son hello.
    let d = bench.dialog("alice", ALL_ITEMS).await;
    assert!(d.id > 0);
    // Un octet de contrôle (0x01) et `<` ne sont pas représentables en XML (l'UTF-8 invalide ne
    // peut pas être envoyé par `russh`, dont les noms sont des `String`).
    for name in ["ali\u{1}ce", "ali<ce", "\u{1}", "<"] {
        let mut hello_received = false;
        if let Ok(handle) = bench.ssh(name).await
            && let Ok(mut raw) = Raw::sub_system_netconf(handle).await
        {
            hello_received = raw
                .read_frame(Framing::End, Duration::from_secs(3))
                .await
                .is_some();
            let end = raw.wait_end(Duration::from_secs(5)).await;
            assert!(end, "la session de {name:?} doit être coupée");
        }
        assert!(!hello_received, "aucun hello pour le nom {name:?}");
    }
    assert!(wait(|| bench.registry.count() <= 1).await);
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;
}

// exigence: RFC6241-2.2-MUST-3, RFC6241-2.2-MUST-4, RFC6241-2.2-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_identity_stable_during_session() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    for (i, body) in ["<get/>", "<get-config/>", "<get/>"]
        .into_iter()
        .enumerate()
    {
        let response = d.rpc(&format!("{}", i + 1), body).await;
        assert!(response.contains("<ok/>"));
    }
    let received_list = bench.processing.received_list();
    assert_eq!(received_list.len(), 3);
    for r in &received_list {
        assert_eq!(r.info.id, d.id, "même session pour chaque rpc");
        assert_eq!(r.info.identity.name, "alice");
        assert_eq!(r.info.identity.address, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(r.info.identity.method, Method::Password);
        assert_eq!(r.info.identity.listener, Listener::Netconf);
        assert_eq!(r.info.identity.session, Some(d.id));
    }
    // Ce que l'authentificateur a vu est ce que le serveur utilise.
    let calls = bench.auth.calls();
    let call = some(
        calls.iter().find(|a| a.name == "alice"),
        "appel d'authentification",
    );
    assert_eq!(call.address, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(call.listener, Listener::Netconf);
    // Le registre garde la même identité et compte les `rpc`.
    let sessions = bench.registry.list_entries();
    let info = some(
        sessions.iter().find(|s| s.id == d.id),
        "session du registre",
    );
    assert_eq!(info.identity.name, "alice");
    assert_eq!(info.rpc_received, 3);
    // Une autre session reçoit une autre identité et un autre numéro.
    let mut other = bench.dialog("bob", ALL_ITEMS).await;
    assert_ne!(other.id, d.id);
    let _ = other.rpc("1", "<get/>").await;
    let last = some(bench.processing.received_list().pop(), "dernière rpc");
    assert_eq!(last.info.identity.name, "bob");
    assert_eq!(last.info.id, other.id);
    bench.stop().await;
}

// exigence: RFC6241-2.2-MUST-1, BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_algorithms_weak_rejected() {
    let bench = Bench::start().await;
    let exchange_weak = Preferred {
        kex: Cow::Owned(vec![
            kex::DH_G1_SHA1,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]),
        ..Preferred::default()
    };
    // `3des-cbc` n'est pas compilé dans `russh` ici (fonction `des` absente) : on propose deux
    // chiffrements hors de la liste du contrat (CBC, CTR) à la place.
    let cbc_encryption = Preferred {
        cipher: Cow::Owned(vec![cipher::AES_128_CBC]),
        ..Preferred::default()
    };
    let ctr_encryption = Preferred {
        cipher: Cow::Owned(vec![cipher::AES_256_CTR]),
        ..Preferred::default()
    };
    let password = Identifier::Password(bench.password());
    for (name, prefs) in [
        ("diffie-hellman-group1-sha1", exchange_weak),
        ("aes128-cbc", cbc_encryption),
        ("aes256-ctr", ctr_encryption),
    ] {
        let outcome = open_ssh(bench.port, "alice", &password, Some(prefs)).await;
        assert!(outcome.is_err(), "{name} doit être refusé");
    }
    assert!(
        bench.auth.calls().is_empty(),
        "la négociation refusée ne va pas jusqu'à l'authentification"
    );
    // Témoin : les algorithmes par défaut passent.
    assert!(open_ssh(bench.port, "alice", &password, None).await.is_ok());
    bench.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_algorithms_authorized_accepted() {
    let bench = Bench::start().await;
    let password = Identifier::Password(bench.password());
    for echange in [kex::CURVE25519, kex::ECDH_SHA2_NISTP256] {
        let prefs = Preferred {
            kex: Cow::Owned(vec![echange, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT]),
            ..Preferred::default()
        };
        let outcome = open_ssh(bench.port, "alice", &password, Some(prefs)).await;
        assert!(
            outcome.is_ok(),
            "échange de clés {echange:?} : {:?}",
            outcome.err()
        );
    }
    for digit in [
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
    ] {
        let prefs = Preferred {
            cipher: Cow::Owned(vec![digit]),
            ..Preferred::default()
        };
        let outcome = open_ssh(bench.port, "alice", &password, Some(prefs)).await;
        assert!(
            outcome.is_ok(),
            "chiffrement {digit:?} : {:?}",
            outcome.err()
        );
    }
    bench.stop().await;
}

// exigence: RFC6241-1.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_ten_concurrent_sessions() {
    let bench = Bench::start().await;
    let mut sessions = Vec::new();
    for _ in 0..10 {
        sessions.push(
            bench.client(vec![VersionClient::V1_0, VersionClient::V1_1])
                .await,
        );
    }
    let mut ids: Vec<u32> = sessions.iter().map(SessionNetconf::id_session).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 10, "dix session-id distincts");
    assert!(ids.iter().all(|i| *i > 0));
    assert_eq!(bench.registry.count(), 10);
    for session in &mut sessions {
        let response = ok(session.rpc("<get/>").await, "rpc");
        assert!(response.ok);
    }
    drop(sessions);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6241-2.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_abrupt_cut_releases_resources() {
    let bench = Bench::start().await;
    let mut a = bench.dialog("alice", ALL_ITEMS).await;
    let response = a.rpc("1", "<lock><target><running/></target></lock>").await;
    assert!(response.contains("<ok/>"));
    let id_a = a.id;
    let mut b = bench
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    let denial = ok(b.lock(Datastore::Running).await, "lock de B");
    assert!(!denial.ok, "le verrou de A est tenu");
    // Coupure brutale : plus de close-session, la connexion est abandonnée.
    drop(a);
    let mut obtained = false;
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end && !obtained {
        obtained = ok(b.lock(Datastore::Running).await, "lock de B").ok;
        if !obtained {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(obtained, "le verrou doit être libéré à la coupure");
    assert!(bench.processing.closed_ones().contains(&id_a));
    assert!(wait(|| bench.registry.count() == 1).await);
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Échange hello (RFC 6241 §8.1, RFC 6242 §3.1, §4.1)
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-10
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_server_immediate() {
    let bench = Bench::start().await;
    // Le client n'envoie rien : le serveur envoie quand même son hello.
    let mut raw = Dialog::without_client_hello(&bench, "alice").await;
    let hello = some(
        raw.read_frame(Framing::End, Duration::from_secs(5)).await,
        "hello du serveur sans attendre le client",
    );
    assert!(text(&hello).contains("<hello"));
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-2, RFC6241-8.1-MUST-6, NSO-NB-NCCAPA-09
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_server_content() {
    let bench = Bench::start().await;
    let d = bench.dialog("alice", ALL_ITEMS).await;
    let hello = &d.hello_server;
    assert!(hello.contains(NS), "espace de noms de base");
    let capabilities = capabilities_of_hello(hello);
    assert!(capabilities.iter().any(|c| c == BASE11), "base:1.1 annoncé");
    assert!(capabilities.iter().any(|c| c == BASE10), "base:1.0 annoncé");
    assert_eq!(count_items(hello.as_bytes(), b"<session-id>"), 1);
    let id = some(session_id_of_hello(hello), "session-id entier");
    assert!(id > 0);
    assert_eq!(id, d.id);
    // Les capacités du contrat (WP402) y sont toutes.
    for expected_value in normalize(capabilities_announced("x")) {
        assert!(
            normalize(capabilities.clone()).contains(&expected_value),
            "capacité manquante : {expected_value}"
        );
    }
    bench.stop().await;
}

/// Remplace le `content-id` de la YANG library par `*` (il dépend de l'état du serveur).
fn normalize(capabilities: Vec<String>) -> Vec<String> {
    capabilities
        .into_iter()
        .map(|c| match c.find("content-id=") {
            Some(p) => format!("{}*", &c[..p + "content-id=".len()]),
            None => c,
        })
        .collect()
}

// exigence: RFC6241-8-MUST-2, RFC6241-3.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_capabilities_in_uri_complete() {
    let bench = Bench::start().await;
    let d = bench.dialog("alice", ALL_ITEMS).await;
    let capabilities = capabilities_of_hello(&d.hello_server);
    assert!(!capabilities.is_empty());
    for c in &capabilities {
        assert!(
            c.starts_with("urn:ietf:params:"),
            "capacité qui n'est pas une URI complète : {c}"
        );
        assert!(!c.starts_with(':'), "forme courte interdite : {c}");
    }
    assert!(
        capabilities
            .iter()
            .any(|c| c == "urn:ietf:params:netconf:capability:candidate:1.0")
    );
    bench.stop().await;
}

// exigence: RFC6242-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_tracked_brand_1_0() {
    let bench = Bench::start().await;
    let mut raw = Dialog::without_client_hello(&bench, "alice").await;
    let limit = Instant::now() + Duration::from_secs(10);
    while find(&raw.everything, END_10).is_none() && Instant::now() < limit && !raw.end {
        raw.pump(Duration::from_secs(1)).await;
    }
    // Rien d'autre ne suit tant que le client se tait.
    raw.observer().await;
    let received = raw.everything.clone();
    assert_eq!(count_items(&received, END_10), 1, "une seule marque de fin");
    assert!(received.ends_with(END_10), "le hello finit par ]]>]]>");
    assert!(!received.starts_with(b"\n#"), "le hello n'est pas en morceaux");
    let prior = text(&received[..received.len() - END_10.len()]);
    assert!(prior.trim_end().ends_with("</hello>"));
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_client_with_session_id_terminated() {
    let bench = Bench::start().await;
    let mut raw = Dialog::without_client_hello(&bench, "alice").await;
    let _ = raw.read_frame(Framing::End, Duration::from_secs(10)).await;
    let bogus = hello_client(ALL_ITEMS, Some(5));
    raw.send(&apply_frame(Framing::End, bogus.as_bytes())).await;
    raw.send(&apply_frame(Framing::End, rpc("1", "<get/>").as_bytes()))
        .await;
    assert!(
        raw.wait_end(Duration::from_secs(8)).await,
        "la session doit se terminer"
    );
    assert!(!text(&raw.everything).contains("<ok/>"));
    assert_eq!(bench.processing.rpc_count(), 0);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_without_common_version_terminated() {
    let bench = Bench::start().await;
    let case: [&[&str]; 3] = [
        &["urn:ietf:params:netconf:base:2.0"],
        &["urn:ietf:params:netconf:capability:candidate:1.0"],
        &[],
    ];
    for capabilities in case {
        let mut raw = Dialog::without_client_hello(&bench, "alice").await;
        let _ = raw.read_frame(Framing::End, Duration::from_secs(10)).await;
        raw.send(&apply_frame(
            Framing::End,
            hello_client(capabilities, None).as_bytes(),
        ))
        .await;
        raw.send(&apply_frame(Framing::End, rpc("1", "<get/>").as_bytes()))
            .await;
        assert!(
            raw.wait_end(Duration::from_secs(8)).await,
            "session non terminée pour {capabilities:?}"
        );
        assert!(!text(&raw.everything).contains("<ok/>"));
    }
    assert_eq!(bench.processing.rpc_count(), 0);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_highest_version() {
    let bench = Bench::start().await;
    // 1.0 et 1.1 : trames en morceaux.
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    assert_eq!(d.framing, Framing::Chunks);
    let brand = d.raw.everything.len();
    let response = d.rpc("1", "<get/>").await;
    assert!(response.contains("<ok/>"));
    let raw = d.raw.everything[brand..].to_vec();
    assert!(
        raw.starts_with(b"\n#"),
        "réponse en morceaux : {}",
        text(&raw)
    );
    assert!(raw.ends_with(b"\n##\n"));
    assert_eq!(count_items(&raw, END_10), 0);
    // 1.0 seul : fin de message.
    let mut d = bench.dialog("alice", ONLY_10).await;
    assert_eq!(d.framing, Framing::End);
    let brand = d.raw.everything.len();
    let response = d.rpc("1", "<get/>").await;
    assert!(response.contains("<ok/>"));
    let raw = d.raw.everything[brand..].to_vec();
    assert!(raw.ends_with(END_10));
    assert!(!raw.starts_with(b"\n#"));
    // Le client de nos-testkit voit la même chose.
    let s11 = bench
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert_eq!(s11.version_base(), VersionClient::V1_1);
    let s10 = bench.client(vec![VersionClient::V1_0]).await;
    assert_eq!(s10.version_base(), VersionClient::V1_0);
    bench.stop().await;
}

// exigence: RFC6241-8-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_unknown_capability_ignored() {
    let bench = Bench::start().await;
    let capabilities = [
        BASE10,
        BASE11,
        "urn:example:capacite-inconnue:9.9",
        "urn:example:autre?x=1&y=2",
        "n'importe-quoi",
    ];
    let mut d = bench.dialog("alice", &capabilities).await;
    assert_eq!(d.framing, Framing::Chunks);
    let response = d.rpc("1", "<get/>").await;
    assert!(response.contains("<ok/>"));
    assert_eq!(bench.processing.rpc_count(), 1);
    bench.stop().await;
}

// exigence: RFC6241-8.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rpc_before_hello_terminated() {
    let bench = Bench::start().await;
    let mut raw = Dialog::without_client_hello(&bench, "alice").await;
    let _ = raw.read_frame(Framing::End, Duration::from_secs(10)).await;
    let brand = raw.everything.len();
    raw.send(&apply_frame(Framing::End, rpc("1", "<get/>").as_bytes()))
        .await;
    raw.observer().await;
    assert!(
        !raw.since(brand).contains("<ok/>"),
        "une rpc avant le hello ne doit pas être traitée"
    );
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;
}

// exigence: RFC6241-1.3-MUST-1, NSO-NB-NCCAPA-01, NSO-NB-NCCAPA-02, NSO-NB-NCCAPA-03, NSO-NB-NCCAPA-05
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_announced_capabilities_contract_list() {
    let bench = Bench::start().await;
    let d11 = bench.dialog("alice", ALL_ITEMS).await;
    let d10 = bench.dialog("bob", ONLY_10).await;
    let received_items = capabilities_of_hello(&d11.hello_server);
    // Exactement la liste du contrat, dans son ordre (le content-id est libre).
    assert_eq!(
        normalize(received_items.clone()),
        normalize(capabilities_announced("x"))
    );
    let yang_library: Vec<&String> = received_items
        .iter()
        .filter(|c| c.contains("yang-library"))
        .collect();
    assert_eq!(yang_library.len(), 1);
    let id_content = some(yang_library[0].split("content-id=").nth(1), "content-id");
    assert!(!id_content.is_empty());
    // Mêmes capacités quel que soit le client (1.0 ou 1.1).
    assert_eq!(
        normalize(capabilities_of_hello(&d10.hello_server)),
        normalize(received_items.clone())
    );
    let a = |end: &str| {
        received_items
            .iter()
            .any(|c| c == &format!("urn:ietf:params:netconf:{end}"))
    };
    assert!(a("capability:writable-running:1.0"));
    assert!(a("capability:candidate:1.0"));
    assert!(a("capability:confirmed-commit:1.1"));
    assert!(a("capability:rollback-on-error:1.0"));
    assert!(a("capability:validate:1.0"));
    assert!(a("capability:validate:1.1"));
    assert!(a("capability:xpath:1.0"));
    assert!(
        received_items
            .iter()
            .any(|c| c.contains("capability:with-defaults:1.0"))
    );
    assert!(received_items.iter().any(|c| c.contains("ietf-netconf-monitoring")));
    for interdite in [":startup", ":url", ":notification", ":interleave"] {
        assert!(
            !received_items.iter().any(|c| c.contains(interdite)),
            "{interdite} ne doit pas être annoncé"
        );
    }
    // `:confirmed-commit` suppose `:candidate`.
    if received_items.iter().any(|c| c.contains("confirmed-commit")) {
        assert!(received_items.iter().any(|c| c.contains("capability:candidate")));
    }
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Trames (RFC 6242 §4.2, §4.3)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_mode_1_0_end_message() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ONLY_10).await;
    for id in ["1", "2"] {
        let brand = d.raw.everything.len();
        let response = d.rpc(id, "<get/>").await;
        assert!(response.contains("<ok/>"));
        let raw = d.raw.everything[brand..].to_vec();
        assert!(raw.ends_with(END_10), "chaque réponse finit par ]]>]]>");
        assert_eq!(count_items(&raw, END_10), 1, "ni oubliée ni en double");
    }
    let prior = d.raw.everything.len();
    d.raw.observer().await;
    assert_eq!(d.raw.everything.len(), prior, "rien après la dernière marque");
    bench.stop().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_mode_1_1_chunks_reconstituted() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    assert_eq!(d.framing, Framing::Chunks);
    let message = rpc("7", "<get-config><source><running/></source></get-config>");
    let bytes = message.as_bytes();
    let (a, remains) = bytes.split_at(10);
    let (b, c) = remains.split_at(25);
    let mut frame = Vec::new();
    for chunk in [a, b, c] {
        frame.extend_from_slice(format!("\n#{}\n", chunk.len()).as_bytes());
        frame.extend_from_slice(chunk);
    }
    frame.extend_from_slice(b"\n##\n");
    // En plusieurs écritures, coupées au milieu d'un en-tête de morceau.
    let outage = frame.len() / 2;
    d.raw.send(&frame[..3]).await;
    d.raw.send(&frame[3..outage]).await;
    d.raw.send(&frame[outage..]).await;
    let response = some(d.read_response().await, "réponse");
    assert!(response.contains("message-id=\"7\""));
    assert!(response.contains("<ok/>"));
    let received_list = bench.processing.received_list();
    assert_eq!(received_list.len(), 1);
    assert_eq!(
        received_list[0].bytes, bytes,
        "message reconstitué à l'octet près"
    );
    bench.stop().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_chunk_invalid_closes_channel() {
    let bench = Bench::start().await;
    let case: [(&str, &[u8]); 7] = [
        ("taille 0", b"\n#0\n"),
        ("taille commençant par 0", b"\n#05\nabcde\n##\n"),
        ("taille > 4294967295", b"\n#4294967296\n"),
        ("en-tête sans retour final", b"\n#12x"),
        ("taille vide", b"\n#\n"),
        ("taille négative", b"\n#-5\n"),
        ("pas d'en-tête de morceau", b"<rpc/>"),
    ];
    for (name, bytes) in case {
        let mut d = bench.dialog("alice", ALL_ITEMS).await;
        assert_eq!(d.framing, Framing::Chunks);
        d.raw.send(bytes).await;
        assert!(
            d.raw.wait_end(Duration::from_secs(8)).await,
            "{name} : le canal doit se fermer"
        );
        assert!(!text(&d.raw.everything).contains("<ok/>"), "{name}");
    }
    assert_eq!(bench.processing.rpc_count(), 0);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_size_announced_without_bytes() {
    // (a) Le client coupe après un début de morceau.
    let bench = Bench::start().await;
    for announcement in ["1000", "4294967295"] {
        let d = bench.dialog("alice", ALL_ITEMS).await;
        let id = d.id;
        d.raw
            .send(format!("\n#{announcement}\n<rpc xmlns=\"{NS}\"").as_bytes())
            .await;
        d.close().await;
        assert!(
            wait(|| bench.processing.closed_ones().contains(&id)).await,
            "ressources de la session libérées (taille annoncée {announcement})"
        );
    }
    assert!(wait(|| bench.registry.count() == 0).await);
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;

    // (b) Le client se tait, connexion ouverte : le délai d'inactivité libère la session.
    let limits = ListenerLimits {
        inactivity_netconf: Some(Duration::from_secs(1)),
        ..ListenerLimits::default()
    };
    let bench = Bench::with_limits(limits).await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    let id = d.id;
    d.raw.send(b"\n#1000\n<rpc").await;
    assert!(
        d.raw.wait_end(Duration::from_secs(10)).await,
        "pas de blocage infini sur une trame incomplète"
    );
    assert!(wait(|| bench.processing.closed_ones().contains(&id)).await);
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_message_too_big_bound() {
    const LIMIT: usize = 4096;
    let limits = ListenerLimits {
        message_max_size: LIMIT,
        ..ListenerLimits::default()
    };
    let bench = Bench::with_limits(limits).await;
    let block = vec![b'a'; 5000];
    for case in [
        "un gros morceau",
        "beaucoup de morceaux",
        "taille maximale annoncée",
        "mode 1.0",
    ] {
        let capabilities = if case == "mode 1.0" {
            ONLY_10
        } else {
            ALL_ITEMS
        };
        let mut d = bench.dialog("alice", capabilities).await;
        let brand = d.raw.everything.len();
        match case {
            "un gros morceau" => {
                d.raw.send(b"\n#100000\n").await;
                for _ in 0..20 {
                    if !d.raw.send(&block).await {
                        break;
                    }
                }
            }
            "beaucoup de morceaux" => {
                for _ in 0..20 {
                    let mut chunk = b"\n#512\n".to_vec();
                    chunk.extend_from_slice(&block[..512]);
                    if !d.raw.send(&chunk).await {
                        break;
                    }
                }
            }
            "taille maximale annoncée" => {
                d.raw.send(b"\n#4294967295\n").await;
                d.raw.send(&block).await;
                d.raw.send(&block).await;
            }
            _ => {
                for _ in 0..5 {
                    if !d.raw.send(&block).await {
                        break;
                    }
                }
            }
        }
        assert!(
            d.raw.wait_end(Duration::from_secs(10)).await,
            "{case} : la session doit se fermer"
        );
        let received = d.raw.since(brand);
        assert!(!received.contains("<ok/>"), "{case}");
        if received.contains("rpc-error") {
            assert!(received.contains("too-big"), "{case} : {received}");
        }
    }
    assert!(
        bench.processing
            .received_list()
            .iter()
            .all(|r| r.bytes.len() <= LIMIT)
    );
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_marked_1_0_in_text_1_1() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    assert_eq!(d.framing, Framing::Chunks);
    // `]]>]]>` est permis dans une valeur d'attribut et dans un commentaire XML.
    let message = format!(
        "<rpc xmlns=\"{NS}\" message-id=\"5\" note=\"a]]>]]>b\"><get/><!-- ]]>]]> --></rpc>"
    );
    d.send_message(message.as_bytes()).await;
    let response = some(d.read_response().await, "réponse");
    assert!(response.contains("<ok/>"), "{response}");
    assert!(response.contains("note=\"a]]>]]>b\""));
    let received_list = bench.processing.received_list();
    assert_eq!(received_list.len(), 1);
    assert_eq!(received_list[0].bytes, message.as_bytes());
    // La session continue normalement.
    assert!(d.rpc("6", "<get/>").await.contains("<ok/>"));
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Messages (RFC 6241 §3, §4)
// ---------------------------------------------------------------------------------------

/// Envoie `bytes` (cadrés par le test) sur une session neuve et vérifie que rien n'est traité :
/// ni `<ok/>`, ni appel du `RpcProcessing`. Rend (canal fermé, texte reçu).
async fn message_denial(bench: &Bench, capabilities: &[&str], message: &[u8]) -> (bool, String) {
    let prior = bench.processing.rpc_count();
    let mut d = bench.dialog("alice", capabilities).await;
    let frame = apply_frame(d.framing, message);
    let (end, received) = d.send_raw_and_observe(&frame).await;
    assert!(!received.contains("<ok/>"), "message traité : {received}");
    assert_eq!(bench.processing.rpc_count(), prior, "TraitementRpc appelé");
    (end, received)
}

// exigence: RFC6241-3-MUST-1, RFC6241-3-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xml_malformed_message() {
    let bench = Bench::start().await;
    let case = [
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get></rpc>"),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\""),
        "ceci n'est pas du XML".to_owned(),
        "<".to_owned(),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get/></rpc><rpc/>"),
    ];
    for message in &case {
        let (end, received) = message_denial(&bench, ALL_ITEMS, message.as_bytes()).await;
        // Soit un rpc-error `malformed-message`, soit la fermeture de la session.
        assert!(
            end || received.contains("malformed-message"),
            "ni fermeture ni malformed-message pour {message:?} : {received}"
        );
        if received.contains("rpc-error") {
            assert!(received.contains("malformed-message"), "{received}");
        }
    }
    bench.stop().await;
}

// exigence: RFC6241-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_utf8_message() {
    let bench = Bench::start().await;
    let mut case: Vec<Vec<u8>> = Vec::new();
    let mut false_text = format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get/>").into_bytes();
    false_text.extend_from_slice(&[0xff, 0xfe]);
    false_text.extend_from_slice(b"</rpc>");
    case.push(false_text);
    let mut attribute_false = format!("<rpc xmlns=\"{NS}\" message-id=\"").into_bytes();
    attribute_false.extend_from_slice(&[0xc3, 0x28]);
    attribute_false.extend_from_slice(b"\"><get/></rpc>");
    case.push(attribute_false);
    for message in &case {
        let (end, received) = message_denial(&bench, ALL_ITEMS, message).await;
        assert!(
            end || received.contains("malformed-message"),
            "UTF-8 invalide accepté : {received}"
        );
    }
    bench.stop().await;
}

// exigence: RFC6241-3.2-MUST-1, BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctype_refused_message() {
    let bench = Bench::start().await;
    let laughs: String = (1..=9)
        .map(|n| {
            let previous = format!("&lol{};", n - 1).repeat(10);
            format!("<!ENTITY lol{n} \"{previous}\">")
        })
        .collect();
    let case = [
        format!(
            "<?xml version=\"1.0\"?><!DOCTYPE rpc [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><rpc xmlns=\"{NS}\" message-id=\"1\"><get>&xxe;</get></rpc>"
        ),
        format!(
            "<?xml version=\"1.0\"?><!DOCTYPE rpc [<!ENTITY lol0 \"ha\">{laughs}]><rpc xmlns=\"{NS}\" message-id=\"1\"><get>&lol9;</get></rpc>"
        ),
        format!("<!DOCTYPE rpc><rpc xmlns=\"{NS}\" message-id=\"1\"><get/></rpc>"),
    ];
    for message in &case {
        let start = Instant::now();
        let (_fin, received) = message_denial(&bench, ALL_ITEMS, message.as_bytes()).await;
        assert!(!received.contains("root:"), "fichier lu : {received}");
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "entités développées ?"
        );
    }
    // Le même refus pour un `hello` de client : la session ne s'ouvre pas.
    let mut raw = Dialog::without_client_hello(&bench, "alice").await;
    let _ = raw.read_frame(Framing::End, Duration::from_secs(10)).await;
    let hello = format!(
        "<!DOCTYPE hello [<!ENTITY a \"b\">]><hello xmlns=\"{NS}\"><capabilities><capability>{BASE10}</capability></capabilities></hello>"
    );
    raw.send(&apply_frame(Framing::End, hello.as_bytes())).await;
    raw.send(&apply_frame(Framing::End, rpc("1", "<get/>").as_bytes()))
        .await;
    raw.observer().await;
    assert!(!text(&raw.everything).contains("<ok/>"));
    assert_eq!(bench.processing.rpc_count(), 0);
    bench.stop().await;
}

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_rpc_attributes_rendered() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    let message = format!(
        "<rpc xmlns=\"{NS}\" xmlns:ex=\"urn:example:ex\" ex:trace=\"42\" message-id=\"9\"><get/></rpc>"
    );
    d.send_message(message.as_bytes()).await;
    let response = some(d.read_response().await, "réponse");
    let tag = &response[..end_of_tag(&response)];
    assert!(tag.starts_with("<rpc-reply"), "{response}");
    assert!(tag.contains("message-id=\"9\""), "{tag}");
    assert!(tag.contains("ex:trace=\"42\""), "{tag}");
    assert!(tag.contains("xmlns:ex=\"urn:example:ex\""), "{tag}");
    // Le traitement a reçu la `rpc` avec tous ses attributs.
    let received_list = bench.processing.received_list();
    assert_eq!(received_list.len(), 1);
    assert!(text(&received_list[0].bytes).contains("ex:trace=\"42\""));
    bench.stop().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_without_message_id() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    let message = format!("<rpc xmlns=\"{NS}\"><get/></rpc>");
    d.send_message(message.as_bytes()).await;
    let response = some(d.read_response().await, "réponse");
    assert!(!response.contains("<ok/>"), "{response}");
    assert!(
        response.contains("<rpc-error>") || response.contains("<rpc-error "),
        "{response}"
    );
    assert!(response.contains("missing-attribute"), "{response}");
    assert!(response.contains("bad-attribute"), "{response}");
    assert!(response.contains("message-id"), "{response}");
    bench.stop().await;
}

// exigence: RFC6241-4.5-MUST-1, RFC6241-4.5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_rpc_messages_in_order() {
    let bench = Bench::start().await;
    let mut d = bench.dialog("alice", ALL_ITEMS).await;
    // Trois rpc d'un seul coup ; la première est lente (300 ms) : elle ne doit pas être doublée.
    let mut batch = Vec::new();
    batch.extend(apply_frame(d.framing, rpc("30", "<slow/>").as_bytes()));
    batch.extend(apply_frame(d.framing, rpc("20", "<get/>").as_bytes()));
    batch.extend(apply_frame(d.framing, rpc("10", "<get/>").as_bytes()));
    d.raw.send(&batch).await;
    for expected in ["30", "20", "10"] {
        let response = some(d.read_response().await, "réponse");
        assert!(
            response.contains(&format!("message-id=\"{expected}\"")),
            "attendu {expected}, reçu {response}"
        );
    }
    assert_eq!(
        bench.processing.events(),
        [
            "debut 30", "fin 30", "debut 20", "fin 20", "debut 10", "fin 10"
        ]
    );
    bench.stop().await;
}

// exigence: RFC6241-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_root_message() {
    let bench = Bench::start().await;
    let message = format!("<foo xmlns=\"{NS}\" message-id=\"1\"><get/></foo>");
    let (end, received) = message_denial(&bench, ALL_ITEMS, message.as_bytes()).await;
    // `unknown-element` si une réponse est possible, sinon fermeture.
    assert!(end || received.contains("unknown-element"), "{received}");
    bench.stop().await;
}

// exigence: RFC6241-A-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_client_message_base_1_0() {
    let bench = Bench::start().await;
    let message = format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get></rpc>");
    let (_fin, received) = message_denial(&bench, ONLY_10, message.as_bytes()).await;
    assert!(
        !received.contains("malformed-message"),
        "malformed-message est nouveau en base:1.1 : {received}"
    );
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Fermeture (RFC 6242 §5)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-5-MUST-1, RFC6242-5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_session_ok_then_silent() {
    let bench = Bench::start().await;
    for capabilities in [ONLY_10, ALL_ITEMS] {
        let prior = bench.processing.rpc_count();
        let mut d = bench.dialog("alice", capabilities).await;
        let id = d.id;
        // close-session suivi d'une autre rpc dans la même écriture.
        let mut batch = apply_frame(d.framing, rpc("1", "<close-session/>").as_bytes());
        batch.extend(apply_frame(d.framing, rpc("2", "<get/>").as_bytes()));
        d.raw.send(&batch).await;
        let response = some(d.read_response().await, "réponse à close-session");
        assert!(response.contains("<ok/>"));
        assert!(response.contains("message-id=\"1\""));
        assert!(
            d.raw.wait_end(Duration::from_secs(8)).await,
            "le canal doit se fermer après close-session"
        );
        assert!(
            extract_frame(&mut d.raw.buffer, d.framing).is_none(),
            "aucune autre réponse"
        );
        assert_eq!(
            bench.processing.rpc_count(),
            prior + 1,
            "rien n'est traité après close-session"
        );
        assert!(wait(|| bench.processing.closed_ones().contains(&id)).await);
    }
    assert!(wait(|| bench.registry.count() == 0).await);
    bench.stop().await;
}

// exigence: RFC6241-2.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inactivity_closes_cleanly() {
    let limits = ListenerLimits {
        inactivity_netconf: Some(Duration::from_secs(1)),
        ..ListenerLimits::default()
    };
    let bench = Bench::with_limits(limits).await;
    let mut a = bench.dialog("alice", ALL_ITEMS).await;
    let id_a = a.id;
    let response = a.rpc("1", "<lock><target><running/></target></lock>").await;
    assert!(response.contains("<ok/>"));
    // Silence : le serveur ferme la session.
    assert!(
        a.raw.wait_end(Duration::from_secs(15)).await,
        "la session inactive doit être fermée"
    );
    assert!(wait(|| bench.processing.closed_ones().contains(&id_a)).await);
    assert!(wait(|| bench.registry.count() == 0).await);
    // Le verrou de la session fermée est libéré.
    let mut b = bench.dialog("bob", ALL_ITEMS).await;
    assert!(
        b.rpc("1", "<lock><target><running/></target></lock>")
            .await
            .contains("<ok/>")
    );
    bench.stop().await;
}

// ---------------------------------------------------------------------------------------
// Fonctions pures du contrat : hello, version, lecteur de trames
// ---------------------------------------------------------------------------------------

fn caps(list: &[&str]) -> Vec<String> {
    list.iter().map(|c| (*c).to_owned()).collect()
}

// exigence: RFC6241-8.1-MUST-6, RFC6241-8-MUST-2
#[test]
fn hello_server_built_with_session_id_and_uri() {
    let capabilities = caps(&[
        BASE10,
        BASE11,
        "urn:ietf:params:netconf:capability:candidate:1.0",
    ]);
    let xml = build_server_hello(&capabilities, 7);
    assert!(xml.contains("<session-id>7</session-id>"));
    assert!(xml.contains(NS));
    assert_eq!(capabilities_of_hello(&xml), capabilities);
    // Un `hello` de serveur (avec session-id) est refusé quand il vient d'un client.
    assert!(parse_hello(xml.as_bytes()).is_err());
}

// exigence: RFC6241-8.1-MUST-8, RFC6241-8.1-MUST-3, RFC6241-8-MUST-1
#[test]
fn parse_hello_accepted_and_refused() {
    let good = hello_client(&[BASE10, BASE11, "urn:example:inconnue"], None);
    let h = ok(parse_hello(good.as_bytes()), "hello valide");
    assert!(h.announcement(BASE10) && h.announcement(BASE11));
    assert!(h.announcement("urn:example:inconnue"));
    assert_eq!(h.id_session, None);
    // session-id : refusé en `malformed-message`.
    let denial = parse_hello(hello_client(&[BASE10], Some(3)).as_bytes());
    assert!(matches!(
        denial,
        Err(NorthError::Protocol {
            label: ErrorLabel::MalformedMessage,
            ..
        })
    ));
    // Aucune version de base, XML mal formé, racine autre que hello, DOCTYPE : refusés.
    for bad in [
        hello_client(&["urn:ietf:params:netconf:base:2.0"], None),
        hello_client(&[], None),
        "<hello><capabilities>".to_owned(),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"/>"),
        format!(
            "<!DOCTYPE hello [<!ENTITY a \"b\">]><hello xmlns=\"{NS}\"><capabilities><capability>{BASE10}</capability></capabilities></hello>"
        ),
        String::new(),
    ] {
        assert!(
            parse_hello(bad.as_bytes()).is_err(),
            "accepté à tort : {bad}"
        );
    }
    assert!(parse_hello(&[0xff, 0xfe, b'<']).is_err());
}

// exigence: RFC6241-8.1-MUST-5
#[test]
fn negotiated_version_by_both_sides() {
    let server = caps(&[BASE10, BASE11]);
    let client = |c: &[&str]| Hello {
        capabilities: caps(c),
        id_session: None,
    };
    assert_eq!(
        negotiated_version(&client(&[BASE10, BASE11]), &server),
        VersionBase::V1_1
    );
    assert_eq!(
        negotiated_version(&client(&[BASE10]), &server),
        VersionBase::V1_0
    );
    assert_eq!(
        negotiated_version(&client(&[BASE11]), &server),
        VersionBase::V1_1
    );
    // Le serveur n'annonce que 1.0 : jamais 1.1.
    assert_eq!(
        negotiated_version(&client(&[BASE10, BASE11]), &caps(&[BASE10])),
        VersionBase::V1_0
    );
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn reader_1_0_split_into_arbitrary_packets() {
    let flow = b"<a/>]]>]]><b>]]&gt;</b>]]>]]>";
    let mut reader = FrameReader::new(VersionBase::V1_0, 1024);
    let mut messages = Vec::new();
    for byte in flow {
        messages.extend(ok(reader.feed(&[*byte]), "octet par octet"));
    }
    assert_eq!(messages, vec![b"<a/>".to_vec(), b"<b>]]&gt;</b>".to_vec()]);
    let mut in_block = FrameReader::new(VersionBase::V1_0, 1024);
    assert_eq!(ok(in_block.feed(flow), "en bloc"), messages);
}

// exigence: BRIEF-TEST-1
#[test]
fn reader_1_1_split_into_arbitrary_packets() {
    let flow = b"\n#3\n<a/\n#1\n>\n##\n\n#4\n<b/>\n##\n";
    let mut reader = FrameReader::new(VersionBase::V1_1, 1024);
    let mut messages = Vec::new();
    for byte in flow {
        messages.extend(ok(reader.feed(&[*byte]), "octet par octet"));
    }
    assert_eq!(messages, vec![b"<a/>".to_vec(), b"<b/>".to_vec()]);
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn reader_1_1_invalid_size_refused() {
    for flow in [
        &b"\n#0\n"[..],
        b"\n#05\nabcde\n##\n",
        b"\n#4294967296\n",
        b"\n#12x",
        b"\n#\n",
        b"\n#-5\n",
        b"abc",
    ] {
        let mut reader = FrameReader::new(VersionBase::V1_1, 1 << 20);
        let outcome = reader.feed(flow);
        assert!(
            matches!(
                outcome,
                Err(NorthError::Protocol {
                    label: ErrorLabel::MalformedMessage,
                    ..
                })
            ),
            "{:?} : {outcome:?}",
            text(flow)
        );
    }
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn reader_exact_size_at_limit() {
    // 1.0 : 100 octets passent, 101 sont refusés (`too-big`).
    let mut message = vec![b'a'; 100];
    let mut reader = FrameReader::new(VersionBase::V1_0, 100);
    message.extend_from_slice(END_10);
    assert_eq!(ok(reader.feed(&message), "100 octets").len(), 1);
    let mut too_much = vec![b'a'; 101];
    too_much.extend_from_slice(END_10);
    let mut reader = FrameReader::new(VersionBase::V1_0, 100);
    assert!(matches!(
        reader.feed(&too_much),
        Err(NorthError::Protocol {
            label: ErrorLabel::TooBig,
            ..
        })
    ));
    // 1.1 : la limite porte sur la somme des morceaux.
    let two_chunks = |a: usize, b: usize| {
        let mut flow = format!("\n#{a}\n").into_bytes();
        flow.extend(vec![b'x'; a]);
        flow.extend(format!("\n#{b}\n").into_bytes());
        flow.extend(vec![b'y'; b]);
        flow.extend_from_slice(b"\n##\n");
        flow
    };
    let mut reader = FrameReader::new(VersionBase::V1_1, 100);
    let messages = ok(reader.feed(&two_chunks(60, 40)), "60 + 40");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].len(), 100);
    let mut reader = FrameReader::new(VersionBase::V1_1, 100);
    assert!(matches!(
        reader.feed(&two_chunks(60, 41)),
        Err(NorthError::Protocol {
            label: ErrorLabel::TooBig,
            ..
        })
    ));
    // Une taille annoncée au-delà de la limite est refusée sans attendre les octets.
    let mut reader = FrameReader::new(VersionBase::V1_1, 100);
    assert!(matches!(
        reader.feed(b"\n#4294967295\nabc"),
        Err(NorthError::Protocol {
            label: ErrorLabel::TooBig,
            ..
        })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn reader_1_1_marks_1_0_is_text() {
    let message = b"<a>]]>]]></a>";
    let mut reader = FrameReader::new(VersionBase::V1_1, 1024);
    let flow = write_frame(VersionBase::V1_1, message);
    assert_eq!(
        ok(reader.feed(&flow), "trame"),
        vec![message.to_vec()]
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn reader_change_version_preserves_bytes() {
    let mut reader = FrameReader::new(VersionBase::V1_0, 1024);
    // Le hello et le début de la première requête en 1.1 arrivent dans le même paquet.
    let firsts = ok(
        reader.feed(b"<hello/>]]>]]>\n#4\n<a/>"),
        "hello et début de rpc",
    );
    assert_eq!(firsts, vec![b"<hello/>".to_vec()]);
    reader.change_version(VersionBase::V1_1);
    let sequence = ok(reader.feed(b"\n##\n"), "fin de la rpc");
    assert_eq!(sequence, vec![b"<a/>".to_vec()]);
}

// ---------------------------------------------------------------------------------------
// Robustesse (fuzzing ciblé)
// ---------------------------------------------------------------------------------------

/// Morceaux de flux qui ressemblent à des trames, mêlés d'octets quelconques.
fn flow_of_frames() -> impl Strategy<Value = Vec<u8>> {
    let token = prop_oneof![
        Just(b"\n#".to_vec()),
        Just(b"\n##\n".to_vec()),
        Just(b"]]>]]>".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"<a/>".to_vec()),
        "[0-9]{1,6}".prop_map(String::into_bytes),
        prop::collection::vec(any::<u8>(), 0..24),
    ];
    prop::collection::vec(token, 0..24).prop_map(|tokens| tokens.concat())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-7
    #[test]
    fn trames_octets_aleatoires_sans_panique(
        flow in prop_oneof![flow_of_frames(), prop::collection::vec(any::<u8>(), 0..400)],
        outages in prop::collection::vec(any::<usize>(), 0..8),
        en_1_1 in any::<bool>(),
        limit in 1usize..300,
    ) {
        let version = if en_1_1 { VersionBase::V1_1 } else { VersionBase::V1_0 };
        let mut reader = FrameReader::new(version, limit);
        let mut points: Vec<usize> = outages.iter().map(|c| c % (flow.len() + 1)).collect();
        points.push(flow.len());
        points.sort_unstable();
        points.dedup();
        let mut start = 0;
        'flow: for p in points {
            if p < start {
                continue;
            }
            match reader.feed(&flow[start..p]) {
                Ok(messages) => {
                    for m in messages {
                        prop_assert!(m.len() <= limit, "message de {} octets pour une limite de {}", m.len(), limit);
                    }
                }
                // Erreur typée : le lecteur est inutilisable, la session se ferme.
                Err(error) => {
                    let est_protocole = matches!(error, NorthError::Protocol { .. } | NorthError::Limit { .. });
                    prop_assert!(est_protocole, "erreur inattendue : {:?}", error);
                    break 'flow;
                }
            }
            start = p;
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn hello_aleatoires_sans_panique(
        capabilities in prop::collection::vec("[a-zA-Z0-9:._?=&,/ -]{0,40}", 0..6),
        id_session in prop::option::of(any::<u32>()),
        avec_10 in any::<bool>(),
        avec_11 in any::<bool>(),
        raw in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut list: Vec<&str> = capabilities.iter().map(String::as_str).collect();
        if avec_10 {
            list.push(BASE10);
        }
        if avec_11 {
            list.push(BASE11);
        }
        let xml = hello_client(&list, id_session);
        let server = caps(&[BASE10, BASE11]);
        match parse_hello(xml.as_bytes()) {
            Ok(h) => {
                prop_assert!(id_session.is_none(), "hello avec session-id accepté");
                prop_assert!(avec_10 || avec_11, "aucune version de base commune");
                let version = negotiated_version(&h, &server);
                prop_assert_eq!(version == VersionBase::V1_1, avec_11);
            }
            Err(error) => {
                let est_protocole = matches!(error, NorthError::Protocol { .. });
                prop_assert!(est_protocole, "erreur inattendue : {:?}", error);
            }
        }
        // Octets quelconques : une erreur typée ou un `hello`, jamais de panique.
        let _ = parse_hello(&raw);
    }
}
