//! Tests d'acceptation (WP223T) : extensions J2 du simulateur NETCONF (contrat WP203, § 8) :
//! `candidate` complet, commit confirmé 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`,
//! redémarrage et horloge manuelle.
//!
//! Le simulateur est un **oracle indépendant** : chaque test cite le MUST de RFC 6241 qu'il fixe.
//! Les sessions passent par la vraie session SSH du simulateur et le client de test (WP017,
//! `ClientNetconf`) ; les opérations que le client n'a pas en méthode (`commit` confirmé,
//! `cancel-commit`, `validate`) passent par `rpc`. Le temps est celui de l'horloge manuelle du
//! simulateur (`SimulatorHandle::advance`) : aucun test n'attend un délai réel de commit confirmé.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, OptionsEdition, ConnectionParameters, HostKeyPolicy, RpcResponse, Secret,
    SessionNetconf,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, SimulatorHandle, Simulator, VersionBase,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NodeXml, LightSchema, TagError};

const NS_IF: &str = "urn:nos:test:ifs";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";

const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "lists:\n  - path: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    keys: [name]\n";

/// Configuration `candidate` avec une entrée **sans clé** : invalide pour le schéma léger. Posée par
/// `copy-config` (qui ne contrôle pas les clés), pas par `edit-config` (qui les exige).
const INVALID_SOURCE: &str = "<config><interfaces xmlns=\"urn:nos:test:ifs\"><interface><mtu>9000</mtu></interface></interfaces></config>";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`, générée à l'exécution.
fn random(path_prefix: &str) -> String {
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

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn pairs(values: &[(&str, &str)]) -> Vec<(String, String)> {
    values
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// Interfaces (nom, mtu) d'un élément `<data>`, triées.
fn interfaces_of(data: &NodeXml) -> Vec<(String, String)> {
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

/// Interfaces (nom, mtu) d'une réponse à `get-config`.
fn interfaces(response: &RpcResponse) -> Vec<(String, String)> {
    match response.data.as_ref() {
        Some(data) => interfaces_of(data),
        None => panic!("la réponse n'a pas d'élément <data> : {}", response.raw),
    }
}

/// Contenu de `<config>` : l'interface `name` avec ce `mtu`.
fn interface_xml(name: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{name}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

/// `<commit><confirmed/>...</commit>`.
fn confirmed_commit(timeout: Option<u64>, persist: Option<&str>) -> String {
    let mut text = String::from("<commit><confirmed/>");
    if let Some(d) = timeout {
        text.push_str(&format!("<confirm-timeout>{d}</confirm-timeout>"));
    }
    if let Some(p) = persist {
        text.push_str(&format!("<persist>{p}</persist>"));
    }
    text.push_str("</commit>");
    text
}

fn commit_persist_id(token: &str) -> String {
    format!("<commit><persist-id>{token}</persist-id></commit>")
}

fn cancel_commit(token: Option<&str>) -> String {
    match token {
        Some(j) => format!("<cancel-commit><persist-id>{j}</persist-id></cancel-commit>"),
        None => "<cancel-commit/>".to_string(),
    }
}

const VALIDATE_CANDIDATE: &str = "<validate><source><candidate/></source></validate>";

/// Les `error-tag` d'une réponse, dans l'ordre.
fn tags(response: &RpcResponse) -> Vec<TagError> {
    response.errors.iter().map(|e| e.tag).collect()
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
    /// Simulateur « par défaut de J2 » (`new_j2`) à horloge manuelle.
    async fn j2() -> SimTest {
        SimTest::start(true, |c| c.manual_clock = true).await
    }

    /// Simulateur qui n'annonce que `:confirmed-commit:1.0` (repli de M4), à horloge manuelle.
    async fn fallback_1_0() -> SimTest {
        SimTest::start(true, |c| {
            c.manual_clock = true;
            *c = c.clone().with_confirmed_commit(ConfirmedCommitVersion::V1_0);
        })
        .await
    }

    /// Simulateur de J0/J1 (`new_value`), à horloge manuelle.
    async fn j0() -> SimTest {
        SimTest::start(false, |c| c.manual_clock = true).await
    }

    async fn start(j2: bool, setting: impl FnOnce(&mut ConfigSimulator)) -> SimTest {
        let user = random("u");
        let password = random("m");
        let authentication = Authentication::Password {
            user: user.clone(),
            password: password.clone(),
        };
        let mut config = if j2 {
            ConfigSimulator::new_j2("sim-00001", authentication)
        } else {
            ConfigSimulator::new_value("sim-00001", authentication)
        };
        config.schema = ok(LightSchema::from_yaml(SCHEMA), "schéma léger de test");
        config.config_initial = Some(Arc::new(ok(
            NodeXml::parse(CONFIG_E1),
            "configuration de test",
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

    async fn session(&self) -> SessionNetconf {
        let params = ConnectionParameters {
            host: "127.0.0.1".to_string(),
            port: self.sim.address().port(),
            user: self.user.clone(),
            secret: Secret::Password(self.password.clone()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        ok(
            bound(ClientNetconf::connect(params)).await,
            "connexion au simulateur",
        )
    }

    /// Interfaces de `running` vues directement dans le simulateur.
    fn running(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Running))
    }

    /// Interfaces de `candidate` vues directement dans le simulateur.
    fn candidate(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Candidate))
    }

    /// Attend (au plus 5 s) que `running` prenne la valeur attendue et rend ce qu'il contient alors.
    /// Sert aux effets qui suivent la fermeture d'une session côté simulateur.
    async fn running_after(&self, expected: &[(String, String)]) -> Vec<(String, String)> {
        let start = Instant::now();
        loop {
            let current = self.running();
            if current == expected || start.elapsed() > Duration::from_secs(5) {
                return current;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Attend (au plus 5 s) que le simulateur n'ait plus que `n` sessions ouvertes, puis laisse
    /// un court instant au simulateur pour finir de traiter ces fermetures.
    async fn wait_sessions(&self, n: usize) -> usize {
        let start = Instant::now();
        while self.sim.sessions_open() != n && start.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.sim.sessions_open()
    }

    async fn stop(self) {
        self.sim.stop().await;
    }
}

/// `edit-config` sur `candidate` : l'interface `e1` prend ce `mtu`.
async fn edit_candidate(session: &mut SessionNetconf, name: &str, mtu: u32) -> RpcResponse {
    ok(
        session
            .edit_config(
                Datastore::Candidate,
                &interface_xml(name, mtu),
                OptionsEdition::default(),
            )
            .await,
        "edit-config sur candidate",
    )
}

async fn rpc(session: &mut SessionNetconf, content: &str) -> RpcResponse {
    ok(session.rpc(content).await, content)
}

fn initial() -> Vec<(String, String)> {
    pairs(&[("e1", "1500")])
}

// ---------------------------------------------------------------------------------------
// candidate
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_announced() {
    let t = SimTest::j2().await;
    let s = t.session().await;
    let caps = s.capabilities_server().to_vec();
    for expected_value in [CAP_CANDIDATE, CAP_CONFIRMED_11, CAP_VALIDATE_11] {
        assert!(
            caps.iter().any(|c| c == expected_value),
            "capacité absente du <hello> : {expected_value} ; annoncées : {caps:?}"
        );
    }
    assert!(t.sim.capabilities().iter().any(|c| c == CAP_CONFIRMED_11));
    t.stop().await;
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_isolated() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let r = edit_candidate(&mut a, "e1", 1600).await;
    assert!(r.ok, "edit-config sur candidate : {}", r.raw);
    let running = ok(
        a.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&running), initial());
    let candidate = ok(
        a.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&candidate), pairs(&[("e1", "1600")]));
    assert_eq!(t.running(), initial());
    // Une édition de `candidate` ne lance aucun commit confirmé.
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_copy_candidate_in_running() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(edit_candidate(&mut a, "e2", 1400).await.ok);
    let r = ok(a.commit().await, "commit");
    assert!(r.ok, "commit : {}", r.raw);
    assert_eq!(t.running(), pairs(&[("e1", "1600"), ("e2", "1400")]));
    assert_eq!(t.running(), t.candidate());
    // Un commit simple ne laisse aucun commit confirmé en attente.
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_refused_if_lock_other_session() {
    // Verrou de `running` tenu par B.
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let lock = ok(b.lock(Datastore::Running).await, "lock running");
    assert!(lock.ok, "lock running par B : {}", lock.raw);
    let r = ok(a.commit().await, "commit de A");
    assert!(!r.ok, "le commit aurait dû être refusé : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::InUse]);
    assert_eq!(t.running(), initial());
    // Le commit confirmé est refusé de la même façon.
    let r = rpc(&mut a, &confirmed_commit(Some(60), None)).await;
    assert_eq!(tags(&r), vec![TagError::InUse]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // Verrou levé : le commit passe.
    assert!(ok(b.unlock(Datastore::Running).await, "unlock").ok);
    assert!(ok(a.commit().await, "commit après unlock").ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;

    // Verrou de `candidate` tenu par B (candidate non modifiée : le verrou est accordé).
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(ok(b.lock(Datastore::Candidate).await, "lock candidate").ok);
    let r = ok(a.commit().await, "commit de A");
    assert_eq!(tags(&r), vec![TagError::InUse]);
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_refuses_invalid_candidate_running_intact() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let copy = ok(
        a.copy_config(Datastore::Candidate, INVALID_SOURCE).await,
        "copy-config vers candidate",
    );
    assert!(copy.ok, "copy-config : {}", copy.raw);
    let r = ok(a.commit().await, "commit");
    assert!(!r.ok, "un commit de candidate invalide doit échouer");
    assert!(!r.errors.is_empty());
    assert_eq!(t.running(), initial());
    // Un commit confirmé échoue de la même façon et ne laisse rien en attente.
    let r = rpc(&mut a, &confirmed_commit(Some(60), None)).await;
    assert!(
        !r.ok,
        "un commit confirmé de candidate invalide doit échouer"
    );
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// commit confirmé 1.1
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_announced() {
    let t = SimTest::j2().await;
    let s = t.session().await;
    assert!(
        s.capabilities_server().iter().any(|c| c == CAP_CONFIRMED_11),
        "capacités annoncées : {:?}",
        s.capabilities_server()
    );
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_not_announced_refused() {
    // Comportement de J0/J1 conservé : `ConfigSimulator::new_value` n'annonce pas `confirmed-commit`.
    let t = SimTest::j0().await;
    let mut a = t.session().await;
    assert!(
        !a.capabilities_server()
            .iter()
            .any(|c| c.contains("confirmed-commit")),
        "capacités annoncées : {:?}",
        a.capabilities_server()
    );
    assert!(
        !a.capabilities_server().iter().any(|c| c == CAP_VALIDATE_11),
        "validate:1.1 ne doit pas être annoncée par `nouvelle`"
    );
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &confirmed_commit(Some(30), None)).await;
    assert!(!r.ok, "commit confirmé non annoncé accepté : {}", r.raw);
    assert!(!r.errors.is_empty());
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_expired_return() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &confirmed_commit(Some(2), None)).await;
    assert!(r.ok, "commit confirmé : {}", r.raw);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(t.sim.confirmation_pending().is_some());
    // Avant l'échéance : rien ne bouge.
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // Après l'échéance : retour à l'état d'avant le commit confirmé.
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // La session reste utilisable et voit l'état restauré.
    let view = ok(a.get_config(Datastore::Running, None).await, "get-config");
    assert_eq!(interfaces(&view), initial());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_default_timeout_600() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &confirmed_commit(None, None)).await;
    assert!(r.ok, "commit confirmé sans délai : {}", r.raw);
    // L'échéance est à 600 s sur l'horloge (manuelle, partie de zéro).
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.map(|c| c.deadline), Some(seconds(600)));
    t.sim.advance(seconds(599));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "retour trop tôt (599 s)"
    );
    t.sim.advance(seconds(2));
    assert_eq!(t.running(), initial(), "pas de retour à 601 s");
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_is_confirmed_by_simple_commit() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(30), None)).await.ok);
    assert!(t.sim.confirmation_pending().is_some());
    t.sim.advance(seconds(10));
    let r = ok(a.commit().await, "commit de confirmation");
    assert!(r.ok, "commit de confirmation : {}", r.raw);
    assert!(t.sim.confirmation_pending().is_none());
    // Au-delà de l'échéance initiale : le changement reste.
    t.sim.advance(seconds(1000));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_end_session_without_persist() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(600), None)).await.ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let r = ok(a.close_session().await, "close-session");
    assert!(r.ok, "close-session : {}", r.raw);
    // Retour immédiat (sans avancer l'horloge) : vu par une autre session.
    let expected = initial();
    assert_eq!(t.running_after(&expected).await, expected);
    let view = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&view), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-3, RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_persist_other_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &confirmed_commit(Some(600), Some("jeton")))
            .await
            .ok
    );
    let waiting = t.sim.confirmation_pending();
    assert_eq!(
        waiting.and_then(|c| c.persist),
        Some("jeton".to_string()),
        "le jeton persist doit être gardé"
    );
    let r = ok(a.close_session().await, "close-session");
    assert!(r.ok);
    assert_eq!(t.wait_sessions(1).await, 1);
    // Avec `persist`, la fin de session ne défait rien.
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let view = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&view), pairs(&[("e1", "1600")]));
    // Une autre session confirme avec le bon jeton.
    let r = rpc(&mut b, &commit_persist_id("jeton")).await;
    assert!(r.ok, "confirmation par persist-id : {}", r.raw);
    assert!(t.sim.confirmation_pending().is_none());
    t.sim.advance(seconds(1000));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_bad_token() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &confirmed_commit(Some(30), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.wait_sessions(1).await, 1);
    let r = rpc(&mut b, &commit_persist_id("faux")).await;
    assert!(!r.ok, "mauvais persist-id accepté : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::InvalidValue]);
    // La confirmation en attente reste, avec son jeton.
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.and_then(|c| c.persist), Some("jeton".to_string()));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // Un commit simple de B (sans persist-id) ne confirme pas non plus : le jeton manque.
    let r = ok(b.commit().await, "commit simple de B");
    assert!(!r.ok, "commit sans persist-id accepté : {}", r.raw);
    assert!(t.sim.confirmation_pending().is_some());
    // L'expiration ramène l'état d'avant.
    t.sim.advance(seconds(31));
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_without_persist_other_session_refused() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(30), None)).await.ok);
    let r = ok(b.commit().await, "commit de B");
    assert!(
        !r.ok,
        "confirmation par une autre session acceptée : {}",
        r.raw
    );
    assert_eq!(tags(&r), vec![TagError::OperationFailed]);
    // `running` reste provisoire et la confirmation reste en attente.
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.map(|c| c.persist), Some(None));
    // La session d'origine peut encore confirmer.
    assert!(ok(a.commit().await, "commit de A").ok);
    assert!(t.sim.confirmation_pending().is_none());
    t.sim.advance(seconds(100));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_extended_by_new_commit_confirmed() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    // Premier commit confirmé à t = 0 (échéance 10 s).
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(10), None)).await.ok);
    // À t = 5 s : nouveaux changements et nouveau commit confirmé (échéance 15 s).
    t.sim.advance(seconds(5));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(edit_candidate(&mut a, "e2", 1400).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(10), None)).await.ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600"), ("e2", "1400")]));
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.map(|c| c.deadline), Some(seconds(15)));
    // À t = 12 s : l'échéance du premier est passée, pas celle du second : le délai a bien repris.
    t.sim.advance(seconds(7));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600"), ("e2", "1400")]),
        "le délai n'a pas repris au nouveau commit confirmé"
    );
    // À t = 16 s : l'échéance est passée ; les changements des **deux** commits sont défaits.
    t.sim.advance(seconds(4));
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// cancel-commit
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_same_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(600), None)).await.ok);
    // Une autre session ne peut pas annuler sans `persist-id`.
    let r = rpc(&mut b, &cancel_commit(None)).await;
    assert!(
        !r.ok,
        "cancel-commit par une autre session accepté : {}",
        r.raw
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // La même session annule : retour immédiat.
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert!(r.ok, "cancel-commit : {}", r.raw);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_persist_id_other_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &confirmed_commit(Some(600), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.wait_sessions(1).await, 1);
    // Mauvais jeton : refusé, rien n'est défait.
    let r = rpc(&mut b, &cancel_commit(Some("faux"))).await;
    assert!(!r.ok, "mauvais persist-id accepté : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::InvalidValue]);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(t.sim.confirmation_pending().is_some());
    // Bon jeton : retour immédiat.
    let r = rpc(&mut b, &cancel_commit(Some("jeton"))).await;
    assert!(r.ok, "cancel-commit avec le bon jeton : {}", r.raw);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_without_pending_commit() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert!(
        !r.ok,
        "cancel-commit sans commit en attente accepté : {}",
        r.raw
    );
    assert_eq!(tags(&r), vec![TagError::InvalidValue]);
    let r = rpc(&mut a, &cancel_commit(Some("jeton"))).await;
    assert!(!r.ok);
    assert_eq!(t.running(), initial());
    // Le simulateur n'a pas paniqué : la session répond encore.
    let view = ok(a.get_config(Datastore::Running, None).await, "get-config");
    assert_eq!(interfaces(&view), initial());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// kill-session et redémarrage
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-7.9-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_session_restores() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(600), None)).await.ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let r = ok(b.kill_session(a.id_session()).await, "kill-session");
    assert!(r.ok, "kill-session : {}", r.raw);
    let expected = initial();
    assert_eq!(t.running_after(&expected).await, expected);
    let view = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&view), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirmed_restart_restores() {
    for persist in [None, Some("jeton")] {
        let t = SimTest::j2().await;
        let mut a = t.session().await;
        // A tient un verrou de `running`, puis lance un commit confirmé.
        assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
        assert!(ok(a.lock(Datastore::Running).await, "lock running").ok);
        assert!(rpc(&mut a, &confirmed_commit(Some(600), persist)).await.ok);
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        t.sim.restart_server();
        // `running` restauré ; `candidate` rendue égale à `running` ; commit en attente oublié.
        assert_eq!(t.running(), initial(), "persist = {persist:?}");
        assert_eq!(t.candidate(), initial(), "persist = {persist:?}");
        assert!(t.sim.confirmation_pending().is_none());
        // Les sessions ouvertes sont fermées.
        assert_eq!(t.wait_sessions(0).await, 0);
        // Le verrou de A est oublié : une nouvelle session obtient celui de `running`.
        let mut c = t.session().await;
        let r = ok(
            c.lock(Datastore::Running).await,
            "lock running après redémarrage",
        );
        assert!(r.ok, "verrou non oublié : {}", r.raw);
        // Plus de retour automatique à attendre.
        t.sim.advance(seconds(1000));
        assert_eq!(t.running(), initial());
        t.stop().await;
    }
}

// ---------------------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------------------

// RPC <validate> (RFC 6241 section 8.6) : aucun MUST extrait, test du comportement du simulateur.
// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_announcement_and_ok() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(
        a.capabilities_server().iter().any(|c| c == CAP_VALIDATE_11),
        "capacités annoncées : {:?}",
        a.capabilities_server()
    );
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, VALIDATE_CANDIDATE).await;
    assert!(r.ok, "validate d'une candidate valide : {}", r.raw);
    assert!(r.raw.contains("<ok"), "<ok/> attendu : {}", r.raw);
    // `validate` ne modifie rien.
    assert_eq!(t.running(), initial());
    assert_eq!(t.candidate(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// RPC <validate> (RFC 6241 section 8.6) : aucun MUST extrait, test du comportement du simulateur.
// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_candidate_invalid() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(
        ok(
            a.copy_config(Datastore::Candidate, INVALID_SOURCE).await,
            "copy-config"
        )
        .ok
    );
    let prior = t.sim.config(Datastore::Candidate);
    // Sur une candidate valide, le même `validate` réussit (la différence vient bien de la clé manquante).
    let mut b = t.session().await;
    assert!(ok(b.discard_changes().await, "discard-changes").ok);
    assert!(rpc(&mut b, VALIDATE_CANDIDATE).await.ok);
    assert!(
        ok(
            a.copy_config(Datastore::Candidate, INVALID_SOURCE).await,
            "copy-config"
        )
        .ok
    );
    let r = rpc(&mut a, VALIDATE_CANDIDATE).await;
    assert!(
        !r.ok,
        "validate d'une candidate invalide accepté : {}",
        r.raw
    );
    assert!(!r.errors.is_empty());
    // Ni `running` ni `candidate` ne changent.
    assert_eq!(t.running(), initial());
    assert_eq!(t.sim.config(Datastore::Candidate), prior);
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// Non-régression de J0
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_regression_simple_commit_j0() {
    for j2 in [false, true] {
        let t = SimTest::start(j2, |_| {}).await;
        let mut a = t.session().await;
        // `commit` simple : `running` = `candidate`.
        assert!(edit_candidate(&mut a, "e3", 1300).await.ok);
        assert_eq!(t.running(), initial(), "j2 = {j2}");
        let r = ok(a.commit().await, "commit");
        assert!(r.ok, "j2 = {j2} : {}", r.raw);
        assert_eq!(t.running(), pairs(&[("e1", "1500"), ("e3", "1300")]));
        assert_eq!(t.running(), t.candidate());
        assert!(t.sim.confirmation_pending().is_none(), "j2 = {j2}");
        // `discard-changes` : `candidate` revient à `running`.
        assert!(edit_candidate(&mut a, "e4", 1200).await.ok);
        assert_ne!(t.candidate(), t.running());
        let r = ok(a.discard_changes().await, "discard-changes");
        assert!(r.ok, "j2 = {j2} : {}", r.raw);
        assert_eq!(t.candidate(), t.running());
        assert_eq!(t.running(), pairs(&[("e1", "1500"), ("e3", "1300")]));
        // `lock` de `candidate` modifiée toujours refusé (RFC6241-7.5-MUST-4).
        assert!(edit_candidate(&mut a, "e5", 1100).await.ok);
        let mut b = t.session().await;
        let r = ok(b.lock(Datastore::Candidate).await, "lock candidate");
        assert!(!r.ok, "lock d'une candidate modifiée accordé (j2 = {j2})");
        t.stop().await;
    }
}

// ---------------------------------------------------------------------------------------
// Repli confirmed-commit:1.0 (contrat WP203 § 8 : `with_confirmed_commit(V1_0)`)
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_1_0_announced() {
    let t = SimTest::fallback_1_0().await;
    let s = t.session().await;
    let caps = s.capabilities_server().to_vec();
    assert!(
        caps.iter().any(|c| c == CAP_CONFIRMED_10),
        "confirmed-commit:1.0 absente : {caps:?}"
    );
    assert!(
        !caps.iter().any(|c| c == CAP_CONFIRMED_11),
        "confirmed-commit:1.1 ne doit pas être annoncée : {caps:?}"
    );
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_1_0_confirmation_same_session() {
    let t = SimTest::fallback_1_0().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &confirmed_commit(Some(30), None)).await;
    assert!(r.ok, "commit confirmé 1.0 : {}", r.raw);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(t.sim.confirmation_pending().is_some());
    // Une autre session ne peut pas confirmer.
    let r = ok(b.commit().await, "commit de B");
    assert!(
        !r.ok,
        "confirmation par une autre session acceptée : {}",
        r.raw
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // La même session confirme.
    let r = ok(a.commit().await, "commit de A");
    assert!(r.ok, "confirmation : {}", r.raw);
    assert!(t.sim.confirmation_pending().is_none());
    t.sim.advance(seconds(1000));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_1_0_refuses_persist_persist_id_cancel_commit() {
    let t = SimTest::fallback_1_0().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    // `<persist>` refusé : rien n'est appliqué.
    let r = rpc(&mut a, &confirmed_commit(Some(30), Some("jeton"))).await;
    assert!(!r.ok, "persist accepté en 1.0 : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::OperationNotSupported]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // Un commit confirmé sans `persist` passe.
    assert!(rpc(&mut a, &confirmed_commit(Some(30), None)).await.ok);
    // `<persist-id>` et `<cancel-commit>` refusés ; l'attente reste.
    let r = rpc(&mut a, &commit_persist_id("jeton")).await;
    assert_eq!(tags(&r), vec![TagError::OperationNotSupported]);
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert_eq!(tags(&r), vec![TagError::OperationNotSupported]);
    let r = rpc(&mut a, &cancel_commit(Some("jeton"))).await;
    assert_eq!(tags(&r), vec![TagError::OperationNotSupported]);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(t.sim.confirmation_pending().is_some());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_1_0_return_at_deadline() {
    let t = SimTest::fallback_1_0().await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(2), None)).await.ok);
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // Délai par défaut de 600 s aussi en 1.0.
    assert!(edit_candidate(&mut a, "e1", 1700).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(None, None)).await.ok);
    t.sim.advance(seconds(599));
    assert_eq!(t.running(), pairs(&[("e1", "1700")]));
    t.sim.advance(seconds(2));
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_1_0_session_end_immediate_return() {
    let t = SimTest::fallback_1_0().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(600), None)).await.ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(ok(a.close_session().await, "close-session").ok);
    let expected = initial();
    assert_eq!(t.running_after(&expected).await, expected);
    let view = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&view), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// Prolongation d'un commit confirmé (RFC 6241 §8.4.1 : nouveau `<commit><confirmed/>` pendant
// l'attente ; avec `persist`, `<persist-id>` ancien et éventuellement `<persist>` nouveau)
// ---------------------------------------------------------------------------------------

/// `<commit><confirmed/><confirm-timeout>..</confirm-timeout>[<persist>new</persist>]<persist-id>old</persist-id></commit>`.
fn commit_extended(timeout: u64, persist_id: Option<&str>, new: Option<&str>) -> String {
    let mut text = format!("<commit><confirmed/><confirm-timeout>{timeout}</confirm-timeout>");
    if let Some(n) = new {
        text.push_str(&format!("<persist>{n}</persist>"));
    }
    if let Some(p) = persist_id {
        text.push_str(&format!("<persist-id>{p}</persist-id>"));
    }
    text.push_str("</commit>");
    text
}

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_same_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(10), None)).await.ok);
    t.sim.advance(seconds(5));
    // Une autre session ne peut pas prolonger une attente sans `persist`.
    let r = rpc(&mut b, &commit_extended(10, None, None)).await;
    assert!(
        !r.ok,
        "prolongation par une autre session acceptée : {}",
        r.raw
    );
    assert_eq!(
        t.sim.confirmation_pending().map(|c| c.deadline),
        Some(seconds(10))
    );
    // La même session prolonge à t = 5 s : nouvelle échéance 15 s, l'attente reste.
    let r = rpc(&mut a, &commit_extended(10, None, None)).await;
    assert!(r.ok, "prolongation : {}", r.raw);
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.as_ref().map(|c| c.deadline), Some(seconds(15)));
    assert_eq!(waiting.map(|c| c.persist), Some(None));
    // Passé l'ancienne échéance (t = 12 s) : pas de retour.
    t.sim.advance(seconds(7));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "retour à l'ancienne échéance malgré la prolongation"
    );
    assert!(t.sim.confirmation_pending().is_some());
    // Après la nouvelle (t = 16 s) : retour à l'état d'avant.
    t.sim.advance(seconds(4));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_with_persist_id_and_new_token() {
    for confirm in [true, false] {
        let t = SimTest::j2().await;
        let mut a = t.session().await;
        let mut b = t.session().await;
        assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
        assert!(
            rpc(&mut a, &confirmed_commit(Some(10), Some("ancien")))
                .await
                .ok
        );
        assert!(ok(a.close_session().await, "close-session").ok);
        assert_eq!(t.wait_sessions(1).await, 1);
        // Une autre session prolonge : `persist-id` ancien, `persist` nouveau, délai de 20 s.
        t.sim.advance(seconds(5));
        let r = rpc(
            &mut b,
            &commit_extended(20, Some("ancien"), Some("nouveau")),
        )
        .await;
        assert!(r.ok, "prolongation : {}", r.raw);
        let waiting = t.sim.confirmation_pending();
        assert_eq!(
            waiting.as_ref().and_then(|c| c.persist.clone()),
            Some("nouveau".to_string())
        );
        assert_eq!(waiting.map(|c| c.deadline), Some(seconds(25)));
        // L'ancien jeton ne sert plus (ni pour confirmer, ni pour annuler) ; l'attente reste.
        let r = rpc(&mut b, &commit_persist_id("ancien")).await;
        assert_eq!(tags(&r), vec![TagError::InvalidValue]);
        let r = rpc(&mut b, &cancel_commit(Some("ancien"))).await;
        assert_eq!(tags(&r), vec![TagError::InvalidValue]);
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        // Passé l'ancienne échéance (t = 15 s) : pas de retour.
        t.sim.advance(seconds(10));
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        // Seul le nouveau jeton confirme ou annule.
        if confirm {
            let r = rpc(&mut b, &commit_persist_id("nouveau")).await;
            assert!(r.ok, "confirmation avec le nouveau jeton : {}", r.raw);
            assert!(t.sim.confirmation_pending().is_none());
            t.sim.advance(seconds(1000));
            assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        } else {
            let r = rpc(&mut b, &cancel_commit(Some("nouveau"))).await;
            assert!(r.ok, "annulation avec le nouveau jeton : {}", r.raw);
            assert_eq!(t.running(), initial());
            assert!(t.sim.confirmation_pending().is_none());
        }
        t.stop().await;
    }
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_unknown_token_refused() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &confirmed_commit(Some(30), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.wait_sessions(1).await, 1);
    let prior = t.sim.confirmation_pending();
    let r = rpc(&mut b, &commit_extended(100, Some("faux"), Some("autre"))).await;
    assert!(
        !r.ok,
        "prolongation avec un jeton inconnu acceptée : {}",
        r.raw
    );
    assert_eq!(tags(&r), vec![TagError::InvalidValue]);
    // L'attente est inchangée : même jeton, même échéance.
    assert_eq!(t.sim.confirmation_pending(), prior);
    assert_eq!(
        prior.as_ref().map(|c| (c.persist.clone(), c.deadline)),
        Some((Some("jeton".to_string()), seconds(30)))
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // Pas prolongée : retour à l'échéance d'origine.
    t.sim.advance(seconds(31));
    assert_eq!(t.running(), initial());
    t.stop().await;
}
