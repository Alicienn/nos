//! Tests d'acceptation (WP426T) des étapes de `nos-scenario` pour les portes d'entrée :
//! `restconf`, `jsonrpc`, `cli_ssh` et `parallel`, plus `--verify` et les secrets.
//!
//! Les faux serveurs sont écrits ici (oracle indépendant, aucun crate produit) :
//! - un serveur HTTPS (écouteur TCP, TLS `rustls` avec un certificat `rcgen` signé par une
//!   autorité de test, réponses HTTP/1.1 fixes, compteur de requêtes simultanées) ;
//! - un faux serveur JSON-RPC (cookie `sessionid`, erreurs à `type`) bâti sur le précédent ;
//! - un serveur SSH `russh` qui répond comme une CLI (invite, `configure`, écho des lignes).
//!
//! Certificats, clés et mots de passe sont tirés au hasard à chaque test. Le moteur est
//! appelé par `Scenario::parse` puis `Scenario::execute` ; les variables passent par
//! `OptionsExecution.environment`.
//!
//! **Interprétations** (le contrat ne les fixe pas, voir le rapport) : un échec d'attente
//! peut être rendu soit par un rapport (`StepStatus::Unsuccessful`), soit par
//! `ScenarioError::Execution` : les tests acceptent les deux (`failure_of`). Les empreintes
//! (certificat et clé d'hôte) sont `SHA256:` suivi du SHA-256 en base64 sans remplissage.
//! Les répétitions d'une étape `parallel` se suivent ; les branches d'une répétition
//! partent ensemble.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    ScenarioError, OptionsExecution, Problem, ScenarioReport, Scenario, StepStatus,
};
use proptest::prelude::*;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, Session, run_stream,
};
use russh::{Channel, ChannelId, Pty};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Nom de la variable qui porte le mot de passe (nom reconnu comme secret par le moteur).
const VAR_PASSWD: &str = "NOS_MOT_DE_PASSE";

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn some<T>(option: Option<T>, context: &str) -> T {
    option.unwrap_or_else(|| panic!("{context} : valeur absente"))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Attend qu'une condition devienne vraie (au plus 8 s).
async fn wait_until(context: &str, condition: impl Fn() -> bool) {
    let limit = Instant::now() + Duration::from_secs(8);
    while !condition() {
        assert!(
            Instant::now() < limit,
            "condition jamais atteinte : {context}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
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

/// Dossier temporaire supprimé à la fin du test.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Temp {
        let path = std::env::temp_dir().join(random("portes-"));
        ok(
            std::fs::create_dir_all(&path),
            "création du dossier temporaire",
        );
        Temp(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, content: &str) {
        ok(
            std::fs::write(self.0.join(name), content),
            "écriture d'un fichier de test",
        );
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("scenario_portes")
}

/// Base64 standard (RFC 4648), avec ou sans remplissage.
fn b64(bytes: &[u8], filling: bool) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for block in bytes.chunks(3) {
        let a = u32::from(block[0]);
        let b = u32::from(block.get(1).copied().unwrap_or(0));
        let c = u32::from(block.get(2).copied().unwrap_or(0));
        let n = (a << 16) | (b << 8) | c;
        let indices = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        let useful = block.len() + 1;
        for (i, index_value) in indices.iter().enumerate() {
            if i < useful {
                output.push(char::from(TABLE[*index_value as usize]));
            } else if filling {
                output.push('=');
            }
        }
    }
    output
}

fn fingerprint_bytes(bytes: &[u8]) -> String {
    let condense = Sha256::digest(bytes);
    format!("SHA256:{}", b64(condense.as_slice(), false))
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        b64(format!("{user}:{password}").as_bytes(), true)
    )
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut output = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            output.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(output).ok()
}

fn parameters_of(request: &str) -> Vec<(String, String)> {
    request
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (
                percent_decode(n).unwrap_or_default(),
                percent_decode(v).unwrap_or_default(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------------------
// Exécution d'un scénario et lecture du résultat
// ---------------------------------------------------------------------------------------

type Outcome = Result<ScenarioReport, ScenarioError>;

fn options(captures: &Path, password: &str) -> OptionsExecution {
    OptionsExecution {
        folder_captures: captures.to_path_buf(),
        environment: BTreeMap::from([(VAR_PASSWD.to_string(), password.to_string())]),
        folder_binaries: None,
    }
}

async fn play(text: &str, folder: &Path, captures: &Path, password: &str) -> Outcome {
    let scenario = ok(
        Scenario::parse(text, folder),
        "analyse du scénario de test",
    );
    scenario.execute(&options(captures, password)).await
}

/// Premier échec d'un résultat : (nom de l'étape si connu, texte). `None` : tout a réussi.
fn failure_of(outcome: &Outcome) -> Option<(Option<String>, String)> {
    match outcome {
        Ok(report) => report.steps.iter().find_map(|e| match &e.status {
            StepStatus::Unsuccessful(m) => Some((Some(e.name.clone()), m.clone())),
            _ => None,
        }),
        Err(ScenarioError::Execution { step, reason }) => {
            Some((Some(step.clone()), reason.clone()))
        }
        Err(other) => Some((None, other.to_string())),
    }
}

fn require_success(outcome: &Outcome, context: &str) {
    if let Some((step, text)) = failure_of(outcome) {
        panic!("{context} : échec inattendu à l'étape {step:?} : {text}");
    }
}

/// Exige un échec à l'étape `step` ; rend le texte du message.
fn require_failure(outcome: &Outcome, step: &str, context: &str) -> String {
    match failure_of(outcome) {
        None => panic!("{context} : l'étape « {step} » aurait dû échouer"),
        Some((name, text)) => {
            assert_eq!(
                name.as_deref(),
                Some(step),
                "{context} : l'échec doit nommer l'étape « {step} » ({text})"
            );
            text
        }
    }
}

/// Tout ce que le résultat peut montrer : rapport YAML, `Debug`, messages d'erreur.
fn all_text(outcome: &Outcome) -> String {
    match outcome {
        Ok(report) => format!("{}\n{report:?}", report.to_yaml()),
        Err(error) => format!("{error}\n{error:?}"),
    }
}

fn duration_of(outcome: &Outcome, step: &str) -> u64 {
    let report = ok(outcome.as_ref(), "rapport attendu");
    some(
        report.steps.iter().find(|e| e.name == step),
        "étape absente du rapport",
    )
    .duration_ms
}

fn without_secret(text: &str, secrets: &[&str], context: &str) {
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "{context} : le secret « {secret} » est visible dans : {text}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Texte des scénarios
// ---------------------------------------------------------------------------------------

fn http_yaml_target(port: u16, auth: &str) -> String {
    format!(
        "cibles:\n  nos:\n    type: http\n    hote: 127.0.0.1\n    port: {port}\n    user: admin\n    mot_de_passe: \"${{{VAR_PASSWD}}}\"\n    {auth}\n"
    )
}

fn ssh_yaml_target(port: u16, fingerprint: &str) -> String {
    format!(
        "cibles:\n  cli:\n    type: ssh\n    hote: 127.0.0.1\n    port: {port}\n    user: admin\n    mot_de_passe: \"${{{VAR_PASSWD}}}\"\n    fingerprint: \"{fingerprint}\"\n"
    )
}

fn scenario_text(targets: &str, steps: &str) -> String {
    format!(
        "version: 1\nname: portes\ndescription: scénario de test des portes\nexigences: [BRIEF-TEST-4]\n{targets}steps:\n{steps}"
    )
}

/// Une étape `restconf` sur la cible `nos`. `expected` vide : pas d'attendu.
fn step_rc(name: &str, action: &str, expected: &str, extra: &str) -> String {
    let mut text = format!("  - name: {name}\n    target: nos\n    restconf: {action}\n");
    if !expected.is_empty() {
        text.push_str(&format!("    expected: {expected}\n"));
    }
    text.push_str(extra);
    text
}

fn get(path: &str) -> String {
    format!("{{\"methode\": \"GET\", \"path\": \"{path}\"}}")
}

/// Une étape `jsonrpc` sur la cible `nos`.
fn step_rpc(
    name: &str,
    session: &str,
    method: &str,
    parameters: &str,
    expected: &str,
    extra: &str,
) -> String {
    let mut text = format!(
        "  - name: {name}\n    target: nos\n    session: {session}\n    jsonrpc: {{\"methode\": \"{method}\", \"parametres\": {parameters}}}\n"
    );
    if !expected.is_empty() {
        text.push_str(&format!("    expected: {expected}\n"));
    }
    text.push_str(extra);
    text
}

fn login_params() -> String {
    format!("{{\"user\": \"admin\", \"passwd\": \"${{{VAR_PASSWD}}}\"}}")
}

/// Une étape `cli_ssh` sur la cible `cli`.
fn step_cli(name: &str, session: &str, action: &str, expected: &str, extra: &str) -> String {
    let mut text =
        format!("  - name: {name}\n    target: cli\n    session: {session}\n    cli_ssh: {action}\n");
    if !expected.is_empty() {
        text.push_str(&format!("    expected: {expected}\n"));
    }
    text.push_str(extra);
    text
}

/// Problèmes d'un texte de scénario : structurels (`parse`) puis sémantiques (`verify`).
fn text_problems(text: &str, folder: &Path) -> Vec<Problem> {
    match Scenario::parse(text, folder) {
        Ok(scenario) => scenario.verify(),
        Err(ScenarioError::Invalid { problems, .. }) => problems,
        Err(other) => panic!("erreur inattendue (ni valide ni invalide) : {other}"),
    }
}

fn cite(problems: &[Problem], fragment: &str) -> bool {
    let fragment = fragment.to_lowercase();
    problems
        .iter()
        .any(|p| p.message.to_lowercase().contains(&fragment))
}

// ---------------------------------------------------------------------------------------
// Faux serveur HTTPS
// ---------------------------------------------------------------------------------------

/// Requête reçue par un faux serveur HTTP.
#[derive(Clone, Debug)]
struct Req {
    method: String,
    target: String,
    in_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn in_header(&self, name: &str) -> Option<String> {
        self.in_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    fn request(&self) -> &str {
        self.target.split_once('?').map_or("", |(_, q)| q)
    }

    fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// Réponse d'un faux serveur HTTP.
struct Rep {
    status: u16,
    in_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Rep {
    fn empty(status: u16) -> Rep {
        Rep {
            status,
            in_headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn raw(status: u16, content_type: &str, body: &str) -> Rep {
        Rep {
            status,
            in_headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: body.as_bytes().to_vec(),
        }
    }

    fn json(status: u16, value: &serde_json::Value) -> Rep {
        Rep::raw(status, "application/yang-data+json", &value.to_string())
    }

    fn with(mut self, name: &str, value: &str) -> Rep {
        self.in_headers.push((name.to_string(), value.to_string()));
        self
    }
}

type Manager = Arc<dyn Fn(&Req) -> Rep + Send + Sync>;

/// Réglages d'un faux serveur HTTPS.
#[derive(Clone, Copy)]
struct Settings {
    /// Attente avant de répondre.
    waiting: Duration,
    /// Ne jamais répondre (la connexion reste ouverte).
    silent: bool,
}

impl Settings {
    const NORMAL: Settings = Settings {
        waiting: Duration::ZERO,
        silent: false,
    };
}

struct HttpsState {
    settings: Settings,
    manager: Manager,
    log: Mutex<Vec<Req>>,
    in_progress: AtomicUsize,
    max_concurrent: AtomicUsize,
    terminated_items: AtomicUsize,
}

struct FakeHttps {
    port: u16,
    state: Arc<HttpsState>,
    task: JoinHandle<()>,
}

impl Drop for FakeHttps {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeHttps {
    fn log(&self) -> Vec<Req> {
        lock(&self.state.log).clone()
    }

    fn max_concurrent(&self) -> usize {
        self.state.max_concurrent.load(Ordering::SeqCst)
    }

    fn terminated_items(&self) -> usize {
        self.state.terminated_items.load(Ordering::SeqCst)
    }

    /// Nombre de requêtes reçues pour ce chemin.
    fn count(&self, path: &str) -> usize {
        self.log()
            .iter()
            .filter(|r| r.path() == path)
            .count()
    }
}

/// Autorité de test et certificat de serveur pour `127.0.0.1`, tirés au hasard.
struct Pki {
    ca_pem: String,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

impl Pki {
    fn new_value() -> Pki {
        let ca_key = ok(KeyPair::generate(), "clé de l'autorité");
        let mut ca_params = ok(
            CertificateParams::new(Vec::<String>::new()),
            "paramètres de l'autorité",
        );
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, random("autorite-de-test-"));
        let ca = ok(ca_params.self_signed(&ca_key), "certificat de l'autorité");
        let emitter = Issuer::from_params(&ca_params, &ca_key);
        let key = ok(KeyPair::generate(), "clé du serveur");
        let mut params = ok(
            CertificateParams::new(vec!["127.0.0.1".to_string()]),
            "paramètres du serveur",
        );
        params
            .distinguished_name
            .push(DnType::CommonName, random("serveur-de-test-"));
        let cert = ok(params.signed_by(&key, &emitter), "certificat du serveur");
        Pki {
            ca_pem: ca.pem(),
            cert: cert.der().clone(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }

    fn fingerprint(&self) -> String {
        fingerprint_bytes(self.cert.as_ref())
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|f| f == needle)
}

/// Décode un corps `chunked` complet ; `None` s'il manque des octets.
fn decoder_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut position = 0;
    loop {
        let end = find(raw.get(position..)?, b"\r\n")? + position;
        let line = std::str::from_utf8(&raw[position..end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        position = end + 2;
        if size == 0 {
            return Some(output);
        }
        if raw.len() < position + size + 2 {
            return None;
        }
        output.extend_from_slice(&raw[position..position + size]);
        position += size + 2;
    }
}

async fn read_request<S: AsyncRead + Unpin>(flow: &mut S) -> Option<Req> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut block = [0u8; 4096];
    let headers_end = loop {
        if let Some(p) = find(&buffer, b"\r\n\r\n") {
            break p;
        }
        let n = flow.read(&mut block).await.ok()?;
        if n == 0 || buffer.len() > (1 << 20) {
            return None;
        }
        buffer.extend_from_slice(&block[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..headers_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut words = lines.next()?.split(' ');
    let method = words.next()?.to_string();
    let target = words.next()?.to_string();
    let in_headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut body = buffer[headers_end + 4..].to_vec();
    let value = |name: &str| {
        in_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_ascii_lowercase())
    };
    if value("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        loop {
            if let Some(decode) = decoder_chunked(&body) {
                body = decode;
                break;
            }
            let n = flow.read(&mut block).await.ok()?;
            if n == 0 {
                return None;
            }
            body.extend_from_slice(&block[..n]);
        }
    } else {
        let length: usize = value("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while body.len() < length {
            let n = flow.read(&mut block).await.ok()?;
            if n == 0 {
                return None;
            }
            body.extend_from_slice(&block[..n]);
        }
        body.truncate(length);
    }
    Some(Req {
        method,
        target,
        in_headers,
        body,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        418 => "I'm a teapot",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

async fn write_response<S: AsyncWrite + Unpin>(flow: &mut S, response: &Rep) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, reason(response.status));
    for (name, value) in &response.in_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));
    let _ = flow.write_all(head.as_bytes()).await;
    let _ = flow.write_all(&response.body).await;
    let _ = flow.flush().await;
}

async fn serve_https(flow: TcpStream, acceptance: TlsAcceptor, state: Arc<HttpsState>) {
    let Ok(mut tls) = acceptance.accept(flow).await else {
        return;
    };
    let Some(request) = read_request(&mut tls).await else {
        return;
    };
    lock(&state.log).push(request.clone());
    let n = state.in_progress.fetch_add(1, Ordering::SeqCst) + 1;
    state.max_concurrent.fetch_max(n, Ordering::SeqCst);
    if state.settings.silent {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(state.settings.waiting).await;
    let response = (state.manager)(&request);
    state.in_progress.fetch_sub(1, Ordering::SeqCst);
    state.terminated_items.fetch_add(1, Ordering::SeqCst);
    write_response(&mut tls, &response).await;
    let _ = tls.shutdown().await;
}

async fn start_https(pki: &Pki, settings: Settings, manager: Manager) -> FakeHttps {
    let listener = ok(TcpListener::bind(("127.0.0.1", 0)).await, "écouteur HTTPS");
    let port = ok(listener.local_addr(), "adresse de l'écouteur").port();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ok(
        ok(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions(),
            "versions TLS",
        )
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert.clone()], pki.key.clone_key()),
        "configuration TLS du faux serveur",
    );
    let acceptance = TlsAcceptor::from(Arc::new(config));
    let state = Arc::new(HttpsState {
        settings,
        manager,
        log: Mutex::new(Vec::new()),
        in_progress: AtomicUsize::new(0),
        max_concurrent: AtomicUsize::new(0),
        terminated_items: AtomicUsize::new(0),
    });
    let task_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((flow, _)) = listener.accept().await {
            connections.spawn(serve_https(
                flow,
                acceptance.clone(),
                Arc::clone(&task_state),
            ));
        }
    });
    FakeHttps { port, state, task }
}

/// Un faux serveur HTTPS, son autorité, un mot de passe aléatoire et un dossier de travail.
struct Bench {
    tmp: Temp,
    pki: Pki,
    password: String,
    server: FakeHttps,
    captures: PathBuf,
}

impl Bench {
    /// `build` reçoit le mot de passe. Avec `basic`, toute requête sans l'en-tête
    /// `Authorization: Basic` attendu reçoit `401` avant d'atteindre le gestionnaire.
    async fn new(
        settings: Settings,
        basic_requires: bool,
        build: impl FnOnce(&str) -> Manager,
    ) -> Bench {
        let password = random("mdp-");
        let internal = build(&password);
        let expected = basic("admin", &password);
        let manager: Manager = Arc::new(move |request: &Req| {
            if basic_requires && request.in_header("authorization").as_deref() != Some(expected.as_str())
            {
                return Rep::empty(401);
            }
            internal(request)
        });
        let pki = Pki::new_value();
        let server = start_https(&pki, settings, manager).await;
        let tmp = Temp::new();
        tmp.write("ca.pem", &pki.ca_pem);
        let captures = tmp.path().join("captures");
        Bench {
            tmp,
            pki,
            password,
            server,
            captures,
        }
    }

    fn text(&self, auth: &str, steps: &str) -> String {
        scenario_text(&http_yaml_target(self.server.port, auth), steps)
    }

    async fn play_with(&self, auth: &str, steps: &str) -> Outcome {
        play(
            &self.text(auth, steps),
            self.tmp.path(),
            &self.captures,
            &self.password,
        )
        .await
    }

    /// Joue les étapes avec l'autorité de test comme racine de confiance.
    async fn play(&self, steps: &str) -> Outcome {
        self.play_with("authority: ca.pem", steps).await
    }
}

// ---------------------------------------------------------------------------------------
// Faux serveur JSON-RPC (cookie de session, erreurs à type)
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum DefaultValue {
    NoneValue,
    FakeId,
    WithoutVersion,
    FalseVersion,
}

struct RpcState {
    password: String,
    /// Attributs ajoutés au cookie (`; Secure; HttpOnly`, ou rien).
    attributes: String,
    default_value: DefaultValue,
    counter: AtomicUsize,
    sessions: Mutex<Vec<String>>,
}

fn session_id_of(request: &Req) -> Option<String> {
    request
        .in_header("cookie")?
        .split(';')
        .filter_map(|c| c.trim().strip_prefix("sessionid="))
        .map(str::to_string)
        .next()
}

fn rpc_error(error_type: &str) -> (serde_json::Value, Option<String>) {
    (
        serde_json::json!({"error": {"code": -32000, "type": error_type, "message": "erreur de test"}}),
        None,
    )
}

fn manager_jsonrpc(state: Arc<RpcState>) -> Manager {
    Arc::new(move |request: &Req| {
        let Some(body) = request.json() else {
            return Rep::empty(400);
        };
        let method = body["method"].as_str().unwrap_or("").to_string();
        let params = body["params"].clone();
        let (part, cookie) = if method == "login" {
            if params["user"] == "admin" && params["passwd"] == state.password.as_str() {
                let n = state.counter.fetch_add(1, Ordering::SeqCst) + 1;
                let sid = format!("sid-{n}");
                lock(&state.sessions).push(sid.clone());
                (
                    serde_json::json!({"result": {"ok": true, "extra": {"n": 1}}}),
                    Some(format!("sessionid={sid}; Path=/{}", state.attributes)),
                )
            } else {
                rpc_error("auth.failed")
            }
        } else {
            match session_id_of(request).filter(|s| lock(&state.sessions).contains(s)) {
                None => rpc_error("session.invalid_sessionid"),
                Some(sid) => match method.as_str() {
                    "new_trans" => (serde_json::json!({"result": {"th": "t-42"}}), None),
                    "commit" | "get" | "get_system_setting" | "validate_commit" => (
                        serde_json::json!({"result": {"cookie": sid, "th_recu": params["th"]}}),
                        None,
                    ),
                    _ => rpc_error("rpc.method.not_found"),
                },
            }
        };
        let mut object_value = serde_json::Map::new();
        match state.default_value {
            DefaultValue::WithoutVersion => {}
            DefaultValue::FalseVersion => {
                object_value.insert("jsonrpc".to_string(), "1.0".into());
            }
            _ => {
                object_value.insert("jsonrpc".to_string(), "2.0".into());
            }
        }
        let id = if state.default_value == DefaultValue::FakeId {
            serde_json::json!(body["id"].as_i64().unwrap_or(0) + 1000)
        } else {
            body["id"].clone()
        };
        object_value.insert("id".to_string(), id);
        if let serde_json::Value::Object(fields) = part {
            object_value.extend(fields);
        }
        let response = Rep::raw(
            200,
            "application/json",
            &serde_json::Value::Object(object_value).to_string(),
        );
        match cookie {
            Some(value) => response.with("Set-Cookie", &value),
            None => response,
        }
    })
}

async fn bench_jsonrpc(attributes: &str, default_value: DefaultValue) -> Bench {
    let attributes = attributes.to_string();
    Bench::new(Settings::NORMAL, false, move |password| {
        manager_jsonrpc(Arc::new(RpcState {
            password: password.to_string(),
            attributes,
            default_value,
            counter: AtomicUsize::new(0),
            sessions: Mutex::new(Vec::new()),
        }))
    })
    .await
}

// ---------------------------------------------------------------------------------------
// Faux serveur SSH qui répond comme une CLI
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CliSettings {
    /// Invites et sortie avec des séquences d'échappement ANSI.
    colored: bool,
    /// Défaut de la CLI : renvoie en écho le mot de passe saisi.
    echo_password: bool,
}

struct CliState {
    password: String,
    settings: CliSettings,
    /// Lignes reçues, toutes sessions confondues, dans l'ordre.
    lines: Mutex<Vec<String>>,
    /// Mots de passe présentés à l'authentification SSH.
    received_passwords: Mutex<Vec<String>>,
    connections: AtomicUsize,
    closed_ones: AtomicUsize,
    pty: AtomicBool,
    shell: AtomicBool,
    exec: AtomicBool,
}

struct FakeCli {
    port: u16,
    fingerprint: String,
    state: Arc<CliState>,
    task: JoinHandle<()>,
}

impl Drop for FakeCli {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeCli {
    fn lines(&self) -> Vec<String> {
        lock(&self.state.lines).clone()
    }

    fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    fn closed_ones(&self) -> usize {
        self.state.closed_ones.load(Ordering::SeqCst)
    }
}

/// Clé privée Ed25519 tirée au hasard (générée par `rcgen`).
fn ed25519_key() -> PrivateKey {
    let pair = ok(
        KeyPair::generate_for(&rcgen::PKCS_ED25519),
        "clé d'hôte de test",
    );
    ok(
        russh::keys::decode_secret_key(&pair.serialize_pem(), None),
        "décodage de la clé d'hôte",
    )
}

fn fingerprint_key(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModeCli {
    Normal,
    Config,
}

struct CliManager {
    state: Arc<CliState>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    buffer: Vec<u8>,
    last_report: bool,
    mode: ModeCli,
    wait_password: bool,
}

impl CliManager {
    fn prompt(&self) -> String {
        match (self.mode, self.state.settings.colored) {
            (ModeCli::Normal, false) => "nos#".to_string(),
            (ModeCli::Config, false) => "nos(config)#".to_string(),
            (ModeCli::Normal, true) => "\u{1b}[32mnos\u{1b}[0m#".to_string(),
            (ModeCli::Config, true) => "nos\u{1b}[1m(config)\u{1b}[0m#".to_string(),
        }
    }

    /// Réagit à une ligne ; `None` : ne rien répondre (CLI qui se bloque).
    fn process(&mut self, line: &str) -> Option<String> {
        lock(&self.state.lines).push(line.to_string());
        if self.wait_password {
            self.wait_password = false;
            let mut output = String::new();
            if self.state.settings.echo_password {
                output.push_str(&format!("{line}\r\n"));
            }
            output.push_str(if line == self.state.password {
                "Privileged mode\r\n"
            } else {
                "Bad password\r\n"
            });
            output.push_str(&self.prompt());
            return Some(output);
        }
        let mut output = format!("{line}\r\n");
        match line {
            "configure" => {
                self.mode = ModeCli::Config;
                output.push_str("Entering configuration mode terminal\r\n");
            }
            "commit" if self.mode == ModeCli::Config => output.push_str("Commit complete.\r\n"),
            "exit" | "end" => self.mode = ModeCli::Normal,
            "enable" => {
                self.wait_password = true;
                output.push_str("Password: ");
                return Some(output);
            }
            "bloque" => return None,
            "show version" if self.state.settings.colored => {
                output
                    .push_str("\u{1b}]0;titre\u{7}\u{1b}[1;32mversion\u{1b}[0m 1.2.3\u{1b}[K\r\n");
            }
            "show version" => output.push_str("version 1.2.3\r\n"),
            l if l.starts_with("ex ") && self.mode == ModeCli::Config => {}
            _ => output.push_str("Unknown command\r\n"),
        }
        output.push_str(&self.prompt());
        Some(output)
    }
}

impl Drop for CliManager {
    fn drop(&mut self) {
        self.state.closed_ones.fetch_add(1, Ordering::SeqCst);
    }
}

impl Handler for CliManager {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        lock(&self.state.received_passwords).push(password.to_string());
        Ok(if user == "admin" && password == self.state.password {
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _terminal: &str,
        _columns: u32,
        _lines: u32,
        _width: u32,
        _height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.pty.store(true, Ordering::SeqCst);
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.shell.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        let welcome = format!("Bienvenue sur la CLI de test\r\n{}", self.prompt());
        session.data(channel, welcome.into_bytes())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.exec.store(true, Ordering::SeqCst);
        session.channel_failure(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for &byte in data {
            if byte == b'\r' || byte == b'\n' {
                if byte == b'\n' && self.last_report {
                    self.last_report = false;
                    continue;
                }
                self.last_report = byte == b'\r';
                let line = String::from_utf8_lossy(&self.buffer).into_owned();
                self.buffer.clear();
                if let Some(output) = self.process(&line) {
                    session.data(channel, output.into_bytes())?;
                }
            } else {
                self.last_report = false;
                self.buffer.push(byte);
            }
        }
        Ok(())
    }
}

async fn start_cli(password: &str, settings: CliSettings) -> FakeCli {
    let key = ed25519_key();
    let fingerprint = fingerprint_key(&key);
    let listener = ok(TcpListener::bind(("127.0.0.1", 0)).await, "écouteur SSH");
    let port = ok(listener.local_addr(), "adresse de l'écouteur").port();
    let state = Arc::new(CliState {
        password: password.to_string(),
        settings,
        lines: Mutex::new(Vec::new()),
        received_passwords: Mutex::new(Vec::new()),
        connections: AtomicUsize::new(0),
        closed_ones: AtomicUsize::new(0),
        pty: AtomicBool::new(false),
        shell: AtomicBool::new(false),
        exec: AtomicBool::new(false),
    });
    let config = Arc::new(ConfigSsh {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: None,
        ..ConfigSsh::default()
    });
    let task_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((flow, _)) = listener.accept().await {
            task_state.connections.fetch_add(1, Ordering::SeqCst);
            let manager = CliManager {
                state: Arc::clone(&task_state),
                channels: HashMap::new(),
                buffer: Vec::new(),
                last_report: false,
                mode: ModeCli::Normal,
                wait_password: false,
            };
            let config = Arc::clone(&config);
            connections.spawn(async move {
                if let Ok(session) = run_stream(config, flow, manager).await {
                    let _ = session.await;
                }
            });
        }
    });
    FakeCli {
        port,
        fingerprint,
        state,
        task,
    }
}

struct SshBench {
    tmp: Temp,
    password: String,
    server: FakeCli,
    captures: PathBuf,
}

impl SshBench {
    async fn new(settings: CliSettings) -> SshBench {
        let password = random("mdp-");
        let server = start_cli(&password, settings).await;
        let tmp = Temp::new();
        let captures = tmp.path().join("captures");
        SshBench {
            tmp,
            password,
            server,
            captures,
        }
    }

    async fn normal() -> SshBench {
        SshBench::new(CliSettings {
            colored: false,
            echo_password: false,
        })
        .await
    }

    async fn play_with(&self, fingerprint: &str, steps: &str) -> Outcome {
        let text = scenario_text(&ssh_yaml_target(self.server.port, fingerprint), steps);
        play(&text, self.tmp.path(), &self.captures, &self.password).await
    }

    async fn play(&self, steps: &str) -> Outcome {
        let fingerprint = self.server.fingerprint.clone();
        self.play_with(&fingerprint, steps).await
    }
}

// ---------------------------------------------------------------------------------------
// Étape `restconf`
// ---------------------------------------------------------------------------------------

const TOP_JSON: &str = r#"{"ex:top": {"name": "R1", "value": 7}}"#;

fn json_of(text: &str) -> serde_json::Value {
    ok(serde_json::from_str(text), "JSON de test")
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_get_status_and_body() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|r: &Req| match (r.method.as_str(), r.path()) {
                ("GET", "/restconf/data/ex:top") => Rep::json(200, &json_of(TOP_JSON)),
                _ => Rep::json(
                    404,
                    &serde_json::json!({"ietf-restconf:errors": {"error": []}}),
                ),
            })
        })
        .await;
        bench.tmp.write("reference.json", TOP_JSON);
        bench.tmp
            .write("autre.json", r#"{"ex:top": {"name": "R2"}}"#);

        // statut 200 et corps égal au fichier de référence : réussi, avec l'en-tête Basic envoyé
        let ok_ = bench
            .play(&step_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                r#"{"status": 200, "corps_json_egal": "reference.json"}"#,
                "",
            ))
            .await;
        require_success(&ok_, "GET conforme");
        let log = bench.server.log();
        assert_eq!(log.len(), 1, "une seule requête attendue");
        assert_eq!(log[0].method, "GET");
        assert_eq!(log[0].path(), "/restconf/data/ex:top");
        assert_eq!(
            log[0].in_header("authorization"),
            Some(basic("admin", &bench.password)),
            "l'en-tête Basic doit être envoyé"
        );

        // écart de statut : l'échec nomme l'étape, l'attendu (200) et l'obtenu (404)
        let status = bench
            .play(&step_rc(
                "lire_absent",
                &get("/restconf/data/ex:absent"),
                r#"{"status": 200}"#,
                "",
            ))
            .await;
        let text = require_failure(&status, "lire_absent", "écart de statut");
        assert!(
            text.contains("200") && text.contains("404"),
            "attendu et obtenu : {text}"
        );
        without_secret(
            &all_text(&status),
            &[
                &bench.password,
                &b64(format!("admin:{}", bench.password).as_bytes(), true),
                "Authorization",
            ],
            "échec de statut",
        );

        // écart de corps
        let body = bench
            .play(&step_rc(
                "lire_autre",
                &get("/restconf/data/ex:top"),
                r#"{"status": 200, "corps_json_egal": "autre.json"}"#,
                "",
            ))
            .await;
        require_failure(&body, "lire_autre", "écart de corps");
        without_secret(
            &all_text(&body),
            &[
                &bench.password,
                &b64(format!("admin:{}", bench.password).as_bytes(), true),
                "Authorization",
            ],
            "échec de corps",
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
// exigence: RFC8040-5.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_put_json_body_and_file() {
    bound(async {
        let expected = json_of(r#"{"ex:top": {"name": "R2"}}"#);
        let bench = Bench::new(Settings::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| {
                let good_type = r.in_header("content-type").as_deref() == Some("application/yang-data+json");
                let good_body = r.json().as_ref() == Some(&expected);
                if r.method == "PUT" && r.path() == "/restconf/data/ex:top" && good_type && good_body {
                    Rep::empty(204)
                } else {
                    Rep::empty(400)
                }
            })
        })
        .await;
        bench.tmp.write("corps.json", r#"{"ex:top": {"name": "R2"}}"#);
        let json_inline = r#"{"methode": "PUT", "path": "/restconf/data/ex:top", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"json": {"ex:top": {"name": "R2"}}}}"#;
        let file = r#"{"methode": "PUT", "path": "/restconf/data/ex:top", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"fichier": "corps.json"}}"#;
        let steps = format!(
            "{}{}",
            step_rc("ecrire_json", json_inline, r#"{"status": 204}"#, ""),
            step_rc("ecrire_fichier", file, r#"{"status": 204}"#, "")
        );
        let outcome = bench.play(&steps).await;
        require_success(&outcome, "PUT json puis fichier");
        let log = bench.server.log();
        assert_eq!(log.len(), 2, "deux PUT attendus");
        for request in &log {
            assert_eq!(
                request.in_header("content-type").as_deref(),
                Some("application/yang-data+json"),
                "le Content-Type donné est celui envoyé (RFC 8040 §5.2)"
            );
            assert_eq!(request.json(), Some(json_of(r#"{"ex:top": {"name": "R2"}}"#)));
        }
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_status_among() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|r: &Req| match r.path() {
                "/restconf/data/ex:conflit" => Rep::empty(409),
                "/restconf/data/ex:panne" => Rep::empty(500),
                _ => Rep::empty(204),
            })
        })
        .await;
        let put = |path: &str| format!("{{\"methode\": \"DELETE\", \"path\": \"{path}\"}}");
        let among = r#"{"statut_parmi": [204, 409]}"#;
        let conflict = bench
            .play(&step_rc(
                "delete",
                &put("/restconf/data/ex:conflit"),
                among,
                "",
            ))
            .await;
        require_success(&conflict, "409 fait partie de [204, 409]");
        let nominal = bench
            .play(&step_rc(
                "delete",
                &put("/restconf/data/ex:ok"),
                among,
                "",
            ))
            .await;
        require_success(&nominal, "204 fait partie de [204, 409]");
        let failure = bench
            .play(&step_rc(
                "delete",
                &put("/restconf/data/ex:panne"),
                among,
                "",
            ))
            .await;
        let text = require_failure(&failure, "delete", "500 hors de [204, 409]");
        assert!(
            text.contains("500"),
            "le statut obtenu doit figurer : {text}"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_expected_headers_body() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|r: &Req| match r.path() {
                "/restconf/data/ex:top" => Rep::json(
                    200,
                    &json_of(r#"{"ex:top": {"name": "R1", "value": 7, "autre": {"x": 1}}}"#),
                )
                .with("Location", "/restconf/data/ex:top"),
                "/restconf/data/ex:vide" => Rep::empty(204),
                "/restconf/data/ex:xml" => Rep::raw(
                    200,
                    "application/yang-data+xml",
                    r#"<top xmlns="urn:ex"><name>R1</name></top>"#,
                ),
                _ => Rep::empty(404),
            })
        })
        .await;
        bench.tmp.write(
            "attendu.xml",
            "<top xmlns=\"urn:ex\">\n  <name>R1</name>\n</top>\n",
        );
        bench.tmp.write(
            "faux.xml",
            "<top xmlns=\"urn:ex\">\n  <name>R2</name>\n</top>\n",
        );

        let top = get("/restconf/data/ex:top");
        let positives = [
            step_rc(
                "in_header",
                &top,
                r#"{"status": 200, "en_tetes_contiennent": {"location": "/restconf/data/ex:top"}}"#,
                "",
            ),
            step_rc(
                "sous_arbre",
                &top,
                r#"{"corps_json_contient": {"ex:top": {"name": "R1"}}}"#,
                "",
            ),
            step_rc(
                "vide",
                &get("/restconf/data/ex:vide"),
                r#"{"status": 204, "corps_vide": true}"#,
                "",
            ),
            step_rc(
                "xml",
                &get("/restconf/data/ex:xml"),
                r#"{"equal_xml": "attendu.xml"}"#,
                "",
            ),
        ]
        .concat();
        require_success(&bench.play(&positives).await, "attendus satisfaits");

        let xml = get("/restconf/data/ex:xml");
        let negatives = [
            (
                "en-tête de valeur différente",
                top.clone(),
                r#"{"en_tetes_contiennent": {"location": "/autre"}}"#,
            ),
            (
                "en-tête absent",
                top.clone(),
                r#"{"en_tetes_contiennent": {"x-absent": "1"}}"#,
            ),
            (
                "valeur du sous-arbre différente",
                top.clone(),
                r#"{"corps_json_contient": {"ex:top": {"name": "R9"}}}"#,
            ),
            (
                "clé absente de la réponse",
                top.clone(),
                r#"{"corps_json_contient": {"ex:top": {"absent": 1}}}"#,
            ),
            ("corps non vide", top.clone(), r#"{"corps_vide": true}"#),
            ("XML différent", xml, r#"{"equal_xml": "faux.xml"}"#),
        ];
        for (case, action, expected) in &negatives {
            let outcome = bench.play(&step_rc("verify", action, expected, "")).await;
            require_failure(&outcome, "verify", case);
        }
        assert!(failure_of(&bench.play(&positives).await).is_none());
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_encoded_parameters() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::json(200, &serde_json::json!({})))
        })
        .await;
        let value = "a&b=c%dé";
        let with_parameters = format!(
            r#"{{"methode": "GET", "path": "/restconf/data/ex:top", "parametres": {{"fields": "{value}", "depth": "1"}}}}"#
        );
        let already_encoded = get("/restconf/data/ex:top/liste=a%2Fb");
        let steps = [
            step_rc("avec_parametres", &with_parameters, r#"{"status": 200}"#, ""),
            step_rc("deja_encode", &already_encoded, r#"{"status": 200}"#, ""),
        ]
        .concat();
        require_success(&bench.play(&steps).await, "paramètres et chemin encodé");
        let log = bench.server.log();
        assert_eq!(log.len(), 2);

        let raw = log[0].request();
        assert!(raw.is_ascii(), "la requête doit être encodée en %xx : {raw}");
        assert_eq!(log[0].path(), "/restconf/data/ex:top");
        let mut parameters = parameters_of(raw);
        parameters.sort();
        assert_eq!(
            parameters,
            vec![
                ("depth".to_string(), "1".to_string()),
                ("fields".to_string(), value.to_string()),
            ],
            "valeurs décodées une seule fois ({raw})"
        );

        assert_eq!(
            log[1].path(),
            "/restconf/data/ex:top/liste=a%2Fb",
            "un chemin déjà encodé n'est pas encodé deux fois"
        );
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_tls_always_verified() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::empty(204))
        })
        .await;
        let steps = step_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"status": 204}"#,
            "",
        );

        // contrôle : l'autorité qui a signé le certificat est acceptée
        require_success(&bench.play(&steps).await, "autorité du certificat");

        // un certificat non signé par l'autorité donnée est refusé : erreur de connexion
        let other = Pki::new_value();
        bench.tmp.write("autre_ca.pem", &other.ca_pem);
        let prior = bench.server.log().len();
        let refused = bench.play_with("authority: autre_ca.pem", &steps).await;
        require_failure(&refused, "lire", "autorité différente");
        assert_eq!(
            bench.server.log().len(),
            prior,
            "aucune requête HTTP ne doit partir si la vérification TLS échoue"
        );

        // `verifier_tls: false` n'existe pas : refus par la vérification statique
        let without = bench.text("authority: ca.pem", &steps);
        assert!(
            text_problems(&without, bench.tmp.path()).is_empty(),
            "le scénario de référence doit être valide"
        );
        let with = bench.text("authority: ca.pem\n    verifier_tls: false", &steps);
        let problems = text_problems(&with, bench.tmp.path());
        assert!(
            cite(&problems, "verifier_tls"),
            "refus attendu : {problems:?}"
        );
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_certificate_fingerprint() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::empty(204))
        })
        .await;
        let steps = step_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"status": 204}"#,
            "",
        );
        let fingerprint = bench.pki.fingerprint();
        let auth = |e: &str| format!("fingerprint: \"{e}\"");

        require_success(
            &bench.play_with(&auth(&fingerprint), &steps).await,
            "empreinte exacte du certificat",
        );
        let other = Pki::new_value().fingerprint();
        for (case, spurious) in [
            ("empreinte d'un autre certificat", other),
            (
                "préfixe de la bonne empreinte",
                fingerprint[..fingerprint.len() - 8].to_string(),
            ),
            (
                "bonne empreinte suivie d'un caractère",
                format!("{fingerprint}A"),
            ),
        ] {
            let outcome = bench.play_with(&auth(&spurious), &steps).await;
            require_failure(&outcome, "lire", case);
        }
        assert!(failure_of(&bench.play_with(&auth(&fingerprint), &steps).await).is_none());
    })
    .await;
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_basic_without_secret_in_report() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::empty(204))
        })
        .await;
        let steps = step_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"status": 204}"#,
            "",
        );

        let outcome = bench.play(&steps).await;
        require_success(&outcome, "authentification Basic");
        assert_eq!(
            bench.server.log()[0].in_header("authorization"),
            Some(basic("admin", &bench.password))
        );
        let token = b64(format!("admin:{}", bench.password).as_bytes(), true);
        without_secret(
            &all_text(&outcome),
            &[&bench.password, &token],
            "rapport de réussite",
        );

        // mot de passe faux : 401 et aucun secret dans le message d'échec
        let bogus = random("faux-");
        let text = bench.text("authority: ca.pem", &steps);
        let scenario = ok(Scenario::parse(&text, bench.tmp.path()), "analyse");
        let denial = scenario.execute(&options(&bench.captures, &bogus)).await;
        let message = require_failure(&denial, "lire", "mot de passe faux");
        assert!(message.contains("401"), "statut obtenu : {message}");
        let token_false = b64(format!("admin:{bogus}").as_bytes(), true);
        without_secret(
            &all_text(&denial),
            &[&bogus, &token_false, &bench.password, "Basic "],
            "rapport d'échec",
        );

        // un mot de passe littéral est refusé par la vérification statique
        let literal = text.replace(
            &format!("\"${{{VAR_PASSWD}}}\""),
            "\"motdepasse-litteral-de-test\"",
        );
        assert_ne!(
            literal, text,
            "le remplacement doit viser le mot de passe"
        );
        let problems = text_problems(&literal, bench.tmp.path());
        assert!(
            cite(&problems, "mot_de_passe"),
            "refus attendu : {problems:?}"
        );
        assert!(
            text_problems(&text, bench.tmp.path()).is_empty(),
            "la version avec ${{VAR}} doit être valide"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_response_capture() {
    bound(async {
        let bench = Bench::new(Settings::NORMAL, true, |_| {
            Arc::new(|r: &Req| match (r.method.as_str(), r.path()) {
                ("GET", "/restconf/data/ex:top") => Rep::json(200, &json_of(TOP_JSON)),
                ("PUT", "/restconf/data/ex:copie") if r.json() == Some(json_of(TOP_JSON)) => Rep::empty(204),
                _ => Rep::empty(400),
            })
        })
        .await;
        let replay = r#"{"methode": "PUT", "path": "/restconf/data/ex:copie", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"fichier": "capture:http/reponse.json"}}"#;
        let steps = [
            step_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                r#"{"status": 200}"#,
                "    capturer_sous: http/reponse.json\n",
            ),
            step_rc("rejouer", replay, r#"{"status": 204}"#, ""),
        ]
        .concat();
        let outcome = bench.play(&steps).await;
        require_success(&outcome, "capture puis relecture");
        let capture = bench.captures.join("http").join("reponse.json");
        let content = ok(std::fs::read_to_string(&capture), "capture écrite dans le dossier de captures");
        assert_eq!(json_of(&content), json_of(TOP_JSON), "contenu de la capture");
        let replayed = bench.server.log();
        assert_eq!(replayed.len(), 2);
        assert_eq!(replayed[1].json(), Some(json_of(TOP_JSON)), "la capture est relue par l'étape suivante");
    })
    .await;
}

// exigence: BRIEF-PERF-3
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_max_duration_ms() {
    bound(async {
        let settings = Settings { waiting: Duration::from_millis(300), silent: false };
        let bench = Bench::new(settings, true, |_| Arc::new(|_: &Req| Rep::empty(200))).await;
        let step = |bound_ms: u64| {
            step_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                &format!("{{\"status\": 200, \"duree_max_ms\": {bound_ms}}}"),
                "",
            )
        };

        // borne trop courte : échec
        let too_short = bench.play(&step(50)).await;
        let text = require_failure(&too_short, "lire", "borne de 50 ms");
        assert!(text.contains("50"), "la borne doit figurer : {text}");

        // borne large : réussi, et la durée mesurée est dans le rapport
        let large = bench.play(&step(20_000)).await;
        require_success(&large, "borne de 20 s");
        let duration = duration_of(&large, "lire");
        assert!(
            (250..20_000).contains(&duration),
            "durée mesurée plausible (serveur lent de 300 ms) : {duration} ms"
        );
        let yaml = ok(large.as_ref(), "rapport").to_yaml();
        assert!(yaml.contains("duree_ms"), "durée écrite dans le rapport : {yaml}");

        // groupe parallele : la borne vaut pour le groupe entier
        let branch = format!(
            "        - {{\"target\": \"nos\", \"restconf\": {}, \"expected\": {{\"status\": 200}}}}\n",
            get("/restconf/data/ex:top")
        );
        let group = |bound_ms: u64| {
            format!(
                "  - name: groupe\n    parallele:\n      repetitions: 2\n      branches:\n{branch}{branch}    expected: {{\"duree_max_ms\": {bound_ms}}}\n"
            )
        };
        let short_group = bench.play(&group(100)).await;
        require_failure(&short_group, "groupe", "groupe de répétitions hors borne");
        let wide_group = bench.play(&group(60_000)).await;
        require_success(&wide_group, "groupe dans la borne");
        assert!(duration_of(&wide_group, "groupe") >= 250, "durée du groupe mesurée");
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_restconf_silent_server() {
    bound(async {
        let settings = Settings {
            waiting: Duration::ZERO,
            silent: true,
        };
        let bench = Bench::new(settings, true, |_| Arc::new(|_: &Req| Rep::empty(204))).await;
        let steps = step_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"status": 204}"#,
            "    timeout_s: 1\n",
        );
        let start = Instant::now();
        let outcome = bench.play(&steps).await;
        let elapsed = start.elapsed();
        require_failure(&outcome, "lire", "serveur muet");
        assert!(
            elapsed < Duration::from_secs(15),
            "aucun blocage : {elapsed:?}"
        );
        assert_eq!(
            bench.server.log().len(),
            1,
            "la requête est bien partie"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `jsonrpc`
// ---------------------------------------------------------------------------------------

// exigence: NSO-NB-JSONRPC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_session_cookie() {
    bound(async {
        let bench = bench_jsonrpc("", DefaultValue::NoneValue).await;
        let steps = [
            step_rpc(
                "connexion_a",
                "principale",
                "login",
                &login_params(),
                "",
                "",
            ),
            step_rpc("connexion_b", "autre", "login", &login_params(), "", ""),
            step_rpc(
                "appel_a",
                "principale",
                "get_system_setting",
                r#"{"operation": "version"}"#,
                r#"{"resultat_contient": {"cookie": "sid-1"}}"#,
                "",
            ),
            step_rpc(
                "appel_b",
                "autre",
                "get_system_setting",
                r#"{"operation": "version"}"#,
                r#"{"resultat_contient": {"cookie": "sid-2"}}"#,
                "",
            ),
        ]
        .concat();
        require_success(&bench.play(&steps).await, "deux sessions, deux cookies");
        let log = bench.server.log();
        assert_eq!(log.len(), 4);
        for request in &log {
            assert_eq!(request.method, "POST");
            assert!(
                request
                    .in_header("content-type")
                    .is_some_and(|t| t.starts_with("application/json")),
                "Content-Type JSON attendu : {:?}",
                request.in_header("content-type")
            );
            let body = some(request.json(), "corps JSON-RPC");
            assert_eq!(body["jsonrpc"], "2.0");
            assert!(
                body["id"].is_number() || body["id"].is_string(),
                "id présent : {body}"
            );
        }
        let cookies: Vec<Option<String>> = log.iter().map(session_id_of).collect();
        assert_eq!(
            cookies,
            vec![
                None,
                None,
                Some("sid-1".to_string()),
                Some("sid-2".to_string())
            ],
            "chaque session rejoue son propre cookie, jamais celui d'une autre"
        );
        assert_eq!(
            log[0].json().map(|j| j["method"].clone()),
            Some(serde_json::json!("login"))
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_error_type() {
    bound(async {
        let bench = bench_jsonrpc("", DefaultValue::NoneValue).await;
        let expected = r#"{"erreur_type": "session.invalid_sessionid"}"#;

        // sans connexion : l'erreur de session est celle qui est attendue
        let without_session = step_rpc("echec", "principale", "commit", r#"{"th": 1}"#, expected, "");
        require_success(&bench.play(&without_session).await, "erreur du type attendu");

        // avec connexion : la réponse porte un résultat, l'attente d'une erreur échoue
        let with_session = [
            step_rpc("connexion", "principale", "login", &login_params(), "", ""),
            step_rpc("echec", "principale", "get", r#"{"th": 1}"#, expected, ""),
        ]
        .concat();
        require_failure(
            &bench.play(&with_session).await,
            "echec",
            "résultat au lieu d'une erreur",
        );

        // une erreur d'un autre type n'est pas celle qui est attendue
        let other_type = [
            step_rpc("connexion", "principale", "login", &login_params(), "", ""),
            step_rpc("echec", "principale", "inconnue", "{}", expected, ""),
        ]
        .concat();
        let text = require_failure(
            &bench.play(&other_type).await,
            "echec",
            "erreur d'un autre type",
        );
        assert!(
            text.contains("rpc.method.not_found") || text.contains("session.invalid_sessionid"),
            "le message doit citer un type d'erreur : {text}"
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_result_and_cookie_set() {
    bound(async {
        let bench = bench_jsonrpc("", DefaultValue::NoneValue).await;
        let login = |expected: &str| {
            step_rpc(
                "connexion",
                "principale",
                "login",
                &login_params(),
                expected,
                "",
            )
        };

        require_success(
            &bench
                .play(&login(
                    r#"{"resultat_contient": {"extra": {"n": 1}}, "cookie_pose": true}"#,
                ))
                .await,
            "sous-arbre du résultat et cookie posé",
        );
        for (case, expected) in [
            (
                "valeur différente",
                r#"{"resultat_contient": {"ok": false}}"#,
            ),
            ("clé absente", r#"{"resultat_contient": {"inconnue": 1}}"#),
        ] {
            require_failure(&bench.play(&login(expected)).await, "connexion", case);
        }

        // un appel qui ne pose pas de cookie ne satisfait pas `cookie_set`
        let without_cookie = [
            step_rpc("connexion", "principale", "login", &login_params(), "", ""),
            step_rpc(
                "appel",
                "principale",
                "get",
                r#"{"th": 1}"#,
                r#"{"cookie_pose": true}"#,
                "",
            ),
        ]
        .concat();
        require_failure(
            &bench.play(&without_cookie).await,
            "appel",
            "aucun Set-Cookie dans la réponse",
        );
        let failure = failure_of(&bench.play(&without_cookie).await);
        assert_eq!(failure.and_then(|(name, _)| name).as_deref(), Some("appel"));
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_retain_variable() {
    bound(async {
        let bench = bench_jsonrpc("", DefaultValue::NoneValue).await;
        let connection = step_rpc("connexion", "principale", "login", &login_params(), "", "");
        let keep = |selector: &str| {
            step_rpc(
                "garder",
                "principale",
                "new_trans",
                r#"{"db": "running"}"#,
                "",
                &format!("    retenir: {{\"TH\": \"{selector}\"}}\n"),
            )
        };
        let using = step_rpc(
            "utiliser",
            "principale",
            "commit",
            r#"{"th": "${TH}"}"#,
            r#"{"resultat_contient": {"th_recu": "t-42"}}"#,
            "",
        );

        let good = [connection.clone(), keep("resultat.th"), using.clone()].concat();
        require_success(&bench.play(&good).await, "variable retenue puis utilisée");
        let latest = some(bench.server.log().last().cloned(), "dernière requête");
        assert_eq!(
            some(latest.json(), "corps")["params"]["th"],
            "t-42",
            "${{TH}} est remplacée par la valeur retenue"
        );

        let absent = [connection, keep("resultat.inexistant"), using].concat();
        let text = require_failure(
            &bench.play(&absent).await,
            "garder",
            "sélecteur absent de la réponse",
        );
        assert!(
            text.contains("inexistant") || text.contains("TH"),
            "l'échec doit nommer le sélecteur ou la variable : {text}"
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_id_or_version_false() {
    bound(async {
        let steps = step_rpc("connexion", "principale", "login", &login_params(), "", "");
        let bench = bench_jsonrpc("", DefaultValue::NoneValue).await;
        require_success(&bench.play(&steps).await, "réponse conforme");
        for (case, default_value) in [
            ("id différent de celui de la requête", DefaultValue::FakeId),
            ("champ jsonrpc absent", DefaultValue::WithoutVersion),
            ("jsonrpc différent de 2.0", DefaultValue::FalseVersion),
        ] {
            let bench = bench_jsonrpc("", default_value).await;
            require_failure(&bench.play(&steps).await, "connexion", case);
        }
        let bench = bench_jsonrpc("", DefaultValue::FakeId).await;
        assert!(failure_of(&bench.play(&steps).await).is_some());
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_jsonrpc_cookie_secured() {
    bound(async {
        let steps = step_rpc(
            "connexion",
            "principale",
            "login",
            &login_params(),
            r#"{"cookie_pose": true, "cookie_securise": true}"#,
            "",
        );
        let secured = bench_jsonrpc("; Secure; HttpOnly", DefaultValue::NoneValue).await;
        require_success(&secured.play(&steps).await, "cookie Secure et HttpOnly");

        let bare = bench_jsonrpc("", DefaultValue::NoneValue).await;
        let text = require_failure(
            &bare.play(&steps).await,
            "connexion",
            "cookie sans Secure ni HttpOnly",
        );
        let low = text.to_lowercase();
        assert!(
            low.contains("secure") || low.contains("httponly"),
            "le message doit dire ce qui manque au cookie : {text}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `cli_ssh`
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_lines_and_prompt() {
    bound(async {
        let bench = SshBench::normal().await;
        let action = r#"{"lignes": ["configure", "ex top name R2", "commit"], "timeout_s": 3}"#;
        let expected = |contains: &str, prompt: &str| {
            format!("{{\"sortie_contient\": {contains}, \"invite_finale\": \"{prompt}\"}}")
        };

        let good = step_cli(
            "configurer",
            "principale",
            action,
            &expected(
                r#"["Entering configuration mode", "Commit complete"]"#,
                "(config)#",
            ),
            "",
        );
        require_success(&bench.play(&good).await, "lignes, sortie et invite");
        assert_eq!(
            bench.server.lines(),
            vec!["configure", "ex top name R2", "commit"]
        );
        assert!(
            bench.server.state.pty.load(Ordering::SeqCst),
            "pty-req attendu"
        );
        assert!(
            bench.server.state.shell.load(Ordering::SeqCst),
            "shell attendu"
        );
        assert!(
            !bench.server.state.exec.load(Ordering::SeqCst),
            "jamais de commande exec"
        );

        for (case, contains, prompt) in [
            (
                "sortie dans le mauvais ordre",
                r#"["Commit complete", "Entering configuration mode"]"#,
                "(config)#",
            ),
            (
                "texte absent de la sortie",
                r#"["introuvable"]"#,
                "(config)#",
            ),
            ("autre invite finale", r#"["Commit complete"]"#, "(oper)#"),
        ] {
            let step = step_cli(
                "configurer",
                "principale",
                action,
                &expected(contains, prompt),
                "",
            );
            require_failure(&bench.play(&step).await, "configurer", case);
        }
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_ansi_sequences_removed() {
    bound(async {
        let bench = SshBench::new(CliSettings {
            colored: true,
            echo_password: false,
        })
        .await;
        let step = step_cli(
            "afficher",
            "principale",
            r#"{"lignes": ["configure", "show version"], "timeout_s": 3}"#,
            r#"{"sortie_contient": ["version 1.2.3"], "invite_finale": "(config)#"}"#,
            "",
        );
        require_success(
            &bench.play(&step).await,
            "séquences ANSI (couleurs, titre, effacement) retirées avant comparaison",
        );
        assert!(failure_of(&bench.play(&step).await).is_none());
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_prompt_not_received() {
    bound(async {
        let bench = SshBench::normal().await;
        let step = step_cli(
            "bloquer",
            "principale",
            r#"{"lignes": ["bloque"], "timeout_s": 2}"#,
            r#"{"invite_finale": "(config)#"}"#,
            "",
        );
        let start = Instant::now();
        let outcome = bench.play(&step).await;
        let elapsed = start.elapsed();
        require_failure(&outcome, "bloquer", "invite jamais reçue");
        assert!(
            elapsed < Duration::from_secs(20),
            "échec après delai_s, sans blocage : {elapsed:?}"
        );
        wait_until("session SSH fermée après l'échec", || {
            bench.server.closed_ones() >= bench.server.connections() && bench.server.connections() >= 1
        })
        .await;
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_host_key_fingerprint() {
    bound(async {
        let bench = SshBench::normal().await;
        let step = step_cli(
            "afficher",
            "principale",
            r#"{"lignes": ["show version"], "timeout_s": 3}"#,
            r#"{"sortie_contient": ["version 1.2.3"]}"#,
            "",
        );
        require_success(
            &bench.play(&step).await,
            "empreinte exacte de la clé d'hôte",
        );
        let correct = bench.server.fingerprint.clone();
        assert!(
            correct.starts_with("SHA256:"),
            "format de l'empreinte : {correct}"
        );
        lock(&bench.server.state.received_passwords).clear();

        let other = fingerprint_key(&ed25519_key());
        for (case, spurious) in [
            ("clé d'hôte différente", other),
            (
                "préfixe de la bonne empreinte",
                correct[..correct.len() - 8].to_string(),
            ),
            ("bonne empreinte suivie d'un caractère", format!("{correct}A")),
        ] {
            let outcome = bench.play_with(&spurious, &step).await;
            require_failure(&outcome, "afficher", case);
            assert!(
                lock(&bench.server.state.received_passwords).is_empty(),
                "{case} : le mot de passe ne doit jamais être envoyé à un hôte non vérifié"
            );
        }
    })
    .await;
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_password_never_written() {
    bound(async {
        // une CLI défectueuse renvoie en écho le mot de passe saisi : le moteur le masque
        let bench = SshBench::new(CliSettings {
            colored: false,
            echo_password: true,
        })
        .await;
        let lines =
            format!(r#"{{"lignes": ["enable", "${{{VAR_PASSWD}}}", "show version"], "timeout_s": 3}}"#);
        let step = step_cli(
            "privilege",
            "principale",
            &lines,
            r#"{"sortie_contient": ["Privileged mode"]}"#,
            "    capturer_sous: cli/sortie.txt\n",
        );
        let outcome = bench.play(&step).await;
        require_success(&outcome, "mot de passe demandé par la CLI");
        assert_eq!(
            bench.server.lines(),
            vec![
                "enable".to_string(),
                bench.password.clone(),
                "show version".to_string()
            ],
            "la CLI reçoit le vrai mot de passe"
        );
        assert_eq!(
            *lock(&bench.server.state.received_passwords),
            vec![bench.password.clone()],
            "l'authentification SSH utilise le mot de passe de la cible"
        );
        without_secret(&all_text(&outcome), &[&bench.password], "rapport");
        let capture = ok(
            std::fs::read_to_string(bench.captures.join("cli").join("sortie.txt")),
            "sortie capturée",
        );
        assert!(
            capture.contains("Privileged mode"),
            "la sortie est capturée : {capture}"
        );
        without_secret(&capture, &[&bench.password], "sortie capturée");

        // un échec ne montre pas non plus le mot de passe
        let failure = step_cli(
            "privilege",
            "principale",
            &lines,
            r#"{"sortie_contient": ["texte-introuvable"]}"#,
            "",
        );
        let denial = bench.play(&failure).await;
        require_failure(&denial, "privilege", "texte absent de la sortie");
        without_secret(&all_text(&denial), &[&bench.password], "message d'échec");
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_cli_ssh_session_kept_between_steps() {
    bound(async {
        let bench = SshBench::normal().await;
        let configure = step_cli(
            "configurer",
            "principale",
            r#"{"lignes": ["configure"], "timeout_s": 3}"#,
            "",
            "",
        );
        let validate = step_cli(
            "valider",
            "principale",
            r#"{"lignes": ["ex top name R2", "commit"], "timeout_s": 3}"#,
            r#"{"sortie_contient": ["Commit complete"], "invite_finale": "(config)#"}"#,
            "",
        );

        // deux étapes, une session : le mode `configure` survit entre les deux
        require_success(
            &bench
                .play(&[configure.clone(), validate.clone()].concat())
                .await,
            "session gardée",
        );
        assert_eq!(
            bench.server.connections(),
            1,
            "une seule connexion SSH pour la session principale"
        );
        wait_until("session fermée à la fin du scénario", || {
            bench.server.closed_ones() == 1
        })
        .await;

        // échec de la première étape : la session est fermée quand même
        let failure = step_cli(
            "configurer",
            "principale",
            r#"{"lignes": ["configure"], "timeout_s": 3}"#,
            r#"{"sortie_contient": ["texte-introuvable"]}"#,
            "",
        );
        let outcome = bench.play(&[failure, validate.clone()].concat()).await;
        require_failure(&outcome, "configurer", "échec en cours de scénario");
        wait_until("session fermée malgré l'échec", || {
            bench.server.connections() == 2 && bench.server.closed_ones() == 2
        })
        .await;

        // deux sessions nommées : deux connexions, chacune garde son état
        let has_side = step_cli(
            "a_cote",
            "autre",
            r#"{"lignes": ["show version"], "timeout_s": 3}"#,
            "",
            "",
        );
        require_success(
            &bench.play(&[configure, has_side, validate].concat()).await,
            "session principale gardée pendant l'étape d'une autre session",
        );
        wait_until("deux nouvelles connexions, toutes fermées", || {
            bench.server.connections() == 4 && bench.server.closed_ones() == 4
        })
        .await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `parallel`
// ---------------------------------------------------------------------------------------

/// Une branche de l'étape `parallel` sur la cible `nos`.
fn branch(action: &str, expected: &str) -> String {
    format!("        - {{\"target\": \"nos\", \"restconf\": {action}, \"expected\": {expected}}}\n")
}

fn parallel(repetitions: u32, branches: &[String], extra: &str) -> String {
    format!(
        "  - name: concurrence\n    parallele:\n      repetitions: {repetitions}\n      branches:\n{}{extra}",
        branches.concat()
    )
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_step_concurrent_branches() {
    bound(async {
        let settings = Settings {
            waiting: Duration::from_millis(100),
            silent: false,
        };
        let bench = Bench::new(settings, true, |_| Arc::new(|_: &Req| Rep::empty(200))).await;
        let steps = parallel(
            20,
            &[
                branch(&get("/restconf/data/ex:a"), r#"{"status": 200}"#),
                branch(&get("/restconf/data/ex:b"), r#"{"status": 200}"#),
            ],
            "",
        );
        let outcome = bench.play(&steps).await;
        require_success(&outcome, "deux branches, vingt répétitions");
        assert!(
            bench.server.max_concurrent() >= 2,
            "les branches doivent s'exécuter en même temps (maximum observé : {})",
            bench.server.max_concurrent()
        );
        assert_eq!(
            bench.server.count("/restconf/data/ex:a"),
            20,
            "une requête par répétition (branche a)"
        );
        assert_eq!(
            bench.server.count("/restconf/data/ex:b"),
            20,
            "une requête par répétition (branche b)"
        );
        assert_eq!(
            bench.server.terminated_items(),
            40,
            "l'étape finit quand toutes les branches ont fini"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_step_expected_by_branch() {
    bound(async {
        let counter = Arc::new(AtomicUsize::new(0));
        let target_server = Arc::clone(&counter);
        let bench = Bench::new(Settings::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| match r.path() {
                "/restconf/data/ex:a" => {
                    if target_server
                        .fetch_add(1, Ordering::SeqCst)
                        .is_multiple_of(2)
                    {
                        Rep::empty(204)
                    } else {
                        Rep::empty(409)
                    }
                }
                _ => Rep::empty(200),
            })
        })
        .await;
        let steps = parallel(
            6,
            &[
                branch(
                    r#"{"methode": "DELETE", "path": "/restconf/data/ex:a"}"#,
                    r#"{"statut_parmi": [204, 409]}"#,
                ),
                branch(&get("/restconf/data/ex:b"), r#"{"status": 200}"#),
            ],
            "",
        );
        require_success(
            &bench.play(&steps).await,
            "chaque branche a son propre attendu",
        );
        assert_eq!(
            counter.load(Ordering::SeqCst),
            6,
            "six requêtes pour la branche a"
        );
        assert_eq!(
            bench.server.count("/restconf/data/ex:b"),
            6,
            "six requêtes pour la branche b"
        );
    })
    .await;
}

/// Un chiffre de `candidates` figure-t-il juste après un mot qui contient `word` ?
fn digit_after(text: &str, word: &str, candidates: &[char]) -> bool {
    let low = text.to_lowercase();
    low.match_indices(word).any(|(start, found)| {
        low[start + found.len()..]
            .chars()
            .take(8)
            .any(|c| candidates.contains(&c))
    })
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_step_failure_named_branch() {
    bound(async {
        let counter = Arc::new(AtomicUsize::new(0));
        let target_server = Arc::clone(&counter);
        let bench = Bench::new(Settings::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| {
                // la branche 4 (chemin ex:d) échoue à sa 7e répétition
                if r.path() == "/restconf/data/ex:d"
                    && target_server.fetch_add(1, Ordering::SeqCst) + 1 == 7
                {
                    Rep::empty(500)
                } else {
                    Rep::empty(200)
                }
            })
        })
        .await;
        let ok200 = r#"{"status": 200}"#;
        let steps = parallel(
            8,
            &[
                branch(&get("/restconf/data/ex:a"), ok200),
                branch(&get("/restconf/data/ex:b"), ok200),
                branch(&get("/restconf/data/ex:c"), ok200),
                branch(&get("/restconf/data/ex:d"), ok200),
            ],
            "",
        );
        let outcome = bench.play(&steps).await;
        let text = require_failure(&outcome, "concurrence", "une branche hors de son attendu");
        let low = text.to_lowercase();
        assert!(
            low.contains("branche"),
            "le message doit nommer la branche : {text}"
        );
        assert!(
            digit_after(&text, "branche", &['4', '3']),
            "numéro de la branche fautive (4e, ou 3 si l'on compte depuis 0) : {text}"
        );
        assert!(
            low.contains("etition"),
            "le message doit nommer la répétition : {text}"
        );
        assert!(
            digit_after(&text, "etition", &['7', '6']),
            "numéro de la répétition fautive (7e, ou 6 si l'on compte depuis 0) : {text}"
        );
        assert!(
            text.contains("200") && text.contains("500"),
            "attendu et obtenu : {text}"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-7
#[test]
fn parallel_step_limits_refused_by_verify() {
    let folder = fixtures();
    let do_load = |sub: &str, file: &str| -> Vec<Problem> {
        let path = folder.join(sub).join(file);
        match Scenario::do_load(&path) {
            Ok(scenario) => scenario.verify(),
            Err(ScenarioError::Invalid { problems, .. }) => problems,
            Err(other) => panic!("{file} : erreur inattendue : {other}"),
        }
    };
    let limits = do_load("valides", "parallele_limites.yaml");
    assert!(
        limits.is_empty(),
        "1 000 répétitions et 16 branches sont permis : {:?}",
        limits
            .iter()
            .map(|p| p.message.clone())
            .collect::<Vec<_>>()
    );

    let too_much = do_load("invalides", "parallele_trop_de_repetitions.yaml");
    assert!(
        too_much.iter()
            .any(|p| p.step.as_deref() == Some("concurrence"))
            && cite(&too_much, "repetitions"),
        "1 001 répétitions : refus attendu avec l'étape et le champ : {too_much:?}"
    );
    let branches = do_load("invalides", "parallele_trop_de_branches.yaml");
    assert!(
        branches
            .iter()
            .any(|p| p.step.as_deref() == Some("concurrence"))
            && cite(&branches, "branches"),
        "17 branches : refus attendu avec l'étape et le champ : {branches:?}"
    );

    // le binaire refuse aussi, avec le code 2
    let output = ok(
        Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
            .arg("--verify")
            .arg(
                folder
                    .join("invalides")
                    .join("parallele_trop_de_repetitions.yaml"),
            )
            .output(),
        "lancement de nos-scenario",
    );
    assert_eq!(output.status.code(), Some(2), "--verify : code 2 attendu");
}

// ---------------------------------------------------------------------------------------
// `--verify`
// ---------------------------------------------------------------------------------------

/// Lance `nos-scenario --verify <path>` ; rend le code et les sorties.
fn verify_binary(path: &Path) -> (i32, String) {
    let output = ok(
        Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
            .arg("--verify")
            .arg(path)
            .output(),
        "lancement de nos-scenario",
    );
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (some(output.status.code(), "code de sortie"), text)
}

fn problems_file(sub: &str, file: &str) -> Vec<Problem> {
    match Scenario::do_load(&fixtures().join(sub).join(file)) {
        Ok(scenario) => scenario.verify(),
        Err(ScenarioError::Invalid { problems, .. }) => problems,
        Err(other) => panic!("{file} : erreur inattendue (YAML ou lecture) : {other}"),
    }
}

fn messages(problems: &[Problem]) -> Vec<String> {
    problems
        .iter()
        .map(|p| format!("{:?} : {}", p.step, p.message))
        .collect()
}

// exigence: BRIEF-TEST-4
#[test]
fn verify_valid_scenario_accepted() {
    let valid_items = fixtures().join("valides");
    for file in [
        "portes_valides.yaml",
        "portes_retenir_et_sessions.yaml",
        "parallele_limites.yaml",
    ] {
        let problems = problems_file("valides", file);
        assert!(
            problems.is_empty(),
            "{file} : problèmes inattendus {:?}",
            messages(&problems)
        );
        let (code, text) = verify_binary(&valid_items.join(file));
        assert_eq!(code, 0, "{file} : --verify doit répondre 0 : {text}");
    }
    let scenario = ok(
        Scenario::do_load(&valid_items.join("portes_valides.yaml")),
        "chargement",
    );
    assert_eq!(scenario.targets.len(), 2, "une cible http et une cible ssh");
    assert_eq!(scenario.steps.len(), 9, "les neuf étapes sont lues");
    let (code, text) = verify_binary(&valid_items);
    assert_eq!(code, 0, "dossier des scénarios valides : {text}");
}

/// (fichier, étape fautive si le défaut est dans une étape, fragments dont l'un doit figurer).
const INVALID_ONES: &[(&str, Option<&str>, &[&str])] = &[
    ("etape_type_inconnu.yaml", Some("appeler"), &["ftp"]),
    ("restconf_sans_methode.yaml", Some("lire"), &["methode"]),
    ("restconf_sans_chemin.yaml", Some("lire"), &["chemin"]),
    ("cli_ssh_sans_lignes.yaml", Some("configurer"), &["lignes"]),
    ("mot_de_passe_litteral_http.yaml", None, &["mot_de_passe"]),
    ("mot_de_passe_litteral_ssh.yaml", None, &["mot_de_passe"]),
    ("verifier_tls_false.yaml", None, &["verifier_tls"]),
    (
        "capture_avant_creation.yaml",
        Some("rejouer"),
        &["capture", "http/top.json"],
    ),
    ("retenir_utilisee_avant.yaml", Some("valider"), &["TH"]),
];

// exigence: BRIEF-SEC-5
#[test]
fn verify_invalid_scenarios_denied() {
    let invalid_items = fixtures().join("invalides");
    for (file, step, fragments) in INVALID_ONES {
        let problems = problems_file("invalides", file);
        assert!(!problems.is_empty(), "{file} : aucun problème signalé");
        let quote_one = |p: &Problem| {
            let low = p.message.to_lowercase();
            fragments.iter().any(|f| low.contains(&f.to_lowercase()))
        };
        let good = match step {
            Some(name) => problems
                .iter()
                .any(|p| p.step.as_deref() == Some(name) && quote_one(p)),
            None => problems.iter().any(quote_one),
        };
        assert!(
            good,
            "{file} : le problème doit viser {step:?} et citer l'un de {fragments:?} : {:?}",
            messages(&problems)
        );

        // le binaire refuse (code 2) et imprime une ligne qui cite le fichier et la faute
        let (code, text) = verify_binary(&invalid_items.join(file));
        assert_eq!(code, 2, "{file} : code 2 attendu : {text}");
        let marker = step.unwrap_or(fragments[0]).to_lowercase();
        assert!(
            text
                .lines()
                .any(|l| l.contains(file) && l.to_lowercase().contains(&marker)),
            "{file} : une ligne doit citer le fichier et « {marker} » : {text}"
        );
        without_secret(&text, &["motdepasse-litteral"], "sortie de --verify");
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn verify_step_denied_on_bad_target() {
    // le même scénario avec les étapes sur les bonnes cibles est valide
    assert!(problems_file("valides", "portes_valides.yaml").is_empty());
    let invalid_items = fixtures().join("invalides");
    for (file, step, target) in [
        ("restconf_sur_cible_ssh.yaml", "lire", "routeur_cli"),
        ("cli_ssh_sur_cible_http.yaml", "configurer", "nos"),
    ] {
        let problems = problems_file("invalides", file);
        assert!(
            problems
                .iter()
                .any(|p| p.step.as_deref() == Some(step) && cite(std::slice::from_ref(p), target)),
            "{file} : le problème doit viser l'étape « {step} » et citer la cible « {target} » : {:?}",
            messages(&problems)
        );
        let (code, text) = verify_binary(&invalid_items.join(file));
        assert_eq!(code, 2, "{file} : {text}");
        assert!(
            text
                .lines()
                .any(|l| l.contains(file) && l.contains(step)),
            "{file} : une ligne doit citer le fichier et l'étape : {text}"
        );
    }
}

// exigence: BRIEF-TRACE-1
#[test]
fn verify_requirements_denied_as_group() {
    // témoin : avec des identifiants précis, le même contenu est valide
    assert!(problems_file("valides", "portes_valides.yaml").is_empty());
    let invalid_items = fixtures().join("invalides");
    for (file, fragment) in [
        ("exigences_vide_portes.yaml", "exigences"),
        ("exigences_groupe_portes.yaml", "RFC8040"),
    ] {
        let problems = problems_file("invalides", file);
        assert!(
            cite(&problems, fragment) || cite(&problems, "exigences"),
            "{file} : refus attendu, avec le champ ou l'identifiant : {:?}",
            messages(&problems)
        );
        let (code, text) = verify_binary(&invalid_items.join(file));
        assert_eq!(code, 2, "{file} : {text}");
    }
}

// ---------------------------------------------------------------------------------------
// Secrets et solidité
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-5
#[test]
fn debug_targets_masked() {
    let reference = format!("\"${{{VAR_PASSWD}}}\"");
    let literal = random("mdp-litteral-");
    let text = |password: &str| {
        format!(
            "version: 1\nname: cibles\ndescription: d\nexigences: [BRIEF-SEC-5]\ncibles:\n  nos:\n    type: http\n    hote: 127.0.0.1\n    port: 8888\n    user: admin\n    mot_de_passe: {password}\n    fingerprint: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n  cli:\n    type: ssh\n    hote: 127.0.0.1\n    port: 2024\n    user: admin\n    mot_de_passe: {password}\n    fingerprint: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\nsteps:\n  - name: lire\n    target: nos\n    restconf: {{\"methode\": \"GET\", \"path\": \"/restconf/data/ex:top\"}}\n"
        )
    };
    let folder = Path::new(".");
    let with_reference = ok(
        Scenario::parse(&text(&reference), folder),
        "analyse (référence)",
    );
    let with_literal = ok(
        Scenario::parse(&text(&format!("\"{literal}\"")), folder),
        "analyse (littéral)",
    );

    for (case, scenario) in [("référence", &with_reference), ("littéral", &with_literal)] {
        for name in ["nos", "cli"] {
            let target = some(scenario.targets.get(name), "cible");
            let output = format!("{target:?}");
            assert!(
                output.contains("***"),
                "{case}/{name} : le mot de passe est remplacé par *** : {output}"
            );
            without_secret(
                &output,
                &[&literal, VAR_PASSWD],
                &format!("Debug de la cible {name} ({case})"),
            );
        }
        let everything = format!("{scenario:?}");
        without_secret(
            &everything,
            &[&literal, VAR_PASSWD],
            &format!("Debug du scénario ({case})"),
        );
    }

    // comparaison sans Debug : `assert!(a == b)`
    let still = ok(
        Scenario::parse(&text(&reference), folder),
        "analyse (référence, bis)",
    );
    assert!(
        with_reference.targets == still.targets,
        "deux lectures du même texte sont égales"
    );
    assert!(
        with_reference.targets != with_literal.targets,
        "un mot de passe différent donne une cible différente"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-7
    #[test]
    fn analyse_yaml_quelconque_sans_panique(
        raw in "[ -~\n]{0,400}",
        key in "[a-z_]{1,12}",
        value in "[ -~]{0,200}",
        method in prop::sample::select(vec!["GET", "PUT", "POST", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
        word in "[a-z][a-z0-9]{0,29}",
        repetitions in 1u32..=1000,
        length in 0usize..2000,
    ) {
        let typee = |r: &Result<Scenario, ScenarioError>| {
            matches!(r, Ok(_) | Err(ScenarioError::Yaml { .. }) | Err(ScenarioError::Invalid { .. }))
        };
        let folder = Path::new(".");

        // texte quelconque
        let outcome = Scenario::parse(&raw, folder);
        prop_assert!(typee(&outcome), "erreur non typée : {outcome:?}");

        // clés inconnues, types croisés, noms très longs
        let long = "a".repeat(length);
        let croise = format!(
            "version: 1\nname: z\ndescription: d\nexigences: [BRIEF-TEST-4]\ncibles:\n  nos: {{type: http, hote: 127.0.0.1, port: [1], user: admin, mot_de_passe: \"${{V}}\", fingerprint: 5}}\n  {long}: {{type: ssh, hote: {value:?}, port: \"x\"}}\nsteps:\n  - name: {long}b\n    target: nos\n    restconf: {{methode: [GET], path: {{a: 1}}, {key}: {value:?}}}\n    expected: {{status: \"x\", {key}: {value:?}}}\n  - name: c\n    target: nos\n    parallele: {{repetitions: -1, branches: {value:?}}}\n"
        );
        let outcome = Scenario::parse(&croise, folder);
        prop_assert!(typee(&outcome), "erreur non typée : {outcome:?}");

        // un scénario bien formé avec les nouveaux types d'étapes est accepté
        let valid = format!(
            "version: 1\nname: z\ndescription: d\nexigences: [BRIEF-TEST-4]\ncibles:\n  nos: {{type: http, hote: 127.0.0.1, port: 8888, user: admin, mot_de_passe: \"${{V}}\", fingerprint: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}\n  cli: {{type: ssh, hote: 127.0.0.1, port: 2024, user: admin, mot_de_passe: \"${{V}}\", fingerprint: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}\nsteps:\n  - name: a\n    target: nos\n    restconf: {{methode: {method}, path: /restconf/data/{word}}}\n    expected: {{statut_parmi: [200, 204]}}\n  - name: b\n    parallele: {{repetitions: {repetitions}, branches: [{{target: nos, restconf: {{methode: GET, path: /restconf/data/{word}}}}}]}}\n  - name: c\n    target: cli\n    cli_ssh: {{lignes: [{word}], timeout_s: 5}}\n"
        );
        let outcome = Scenario::parse(&valid, folder);
        prop_assert!(outcome.is_ok(), "scénario bien formé refusé : {outcome:?}");
    }
}
