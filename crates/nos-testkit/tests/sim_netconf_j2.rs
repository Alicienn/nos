//! Acceptance tests (WP223T): J2 extensions of the NETCONF simulator (WP203 contract, § 8):
//! complete `candidate`, confirmed commit 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`,
//! restart and manual clock.
//!
//! The simulator is an **independent oracle**: each test cites the MUST of RFC 6241 that it fixes.
//! Sessions go through the simulator's real SSH session and the test client (WP017,
//! `ClientNetconf`); the operations that the client does not have as a method (`commit` confirmed,
//! `cancel-commit`, `validate`) go through `rpc`. Time is that of the simulator's manual clock
//! (`SimulatorHandle::advance`): no test waits for a real confirmed-commit delay.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, ConnectionParameters, HostKeyPolicy, OptionsEdition, RpcResponse, Secret,
    SessionNetconf,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ConfirmedCommitVersion, Simulator, SimulatorHandle,
    VersionBase,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml, TagError};

const NS_IF: &str = "urn:nos:test:ifs";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";

const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "lists:\n  - path: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    keys: [name]\n";

/// Configuration `candidate` with an entry **without key**: invalid for the light schema. Set by
/// `copy-config` (which does not check keys), not by `edit-config` (which requires them).
const INVALID_SOURCE: &str = "<config><interfaces xmlns=\"urn:nos:test:ifs\"><interface><mtu>9000</mtu></interface></interfaces></config>";

// ---------------------------------------------------------------------------------------
// General helpers (without unwrap or expect; no hidden assertion)
// ---------------------------------------------------------------------------------------

/// Unwraps a `Result`, citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Bounds the duration of a test: a blockage becomes a failure.
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Random (hexadecimal) string preceded by `path_prefix`, generated at run time.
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

/// Interfaces (name, mtu) of a `<data>` element, sorted.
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

/// Interfaces (name, mtu) of a response to `get-config`.
fn interfaces(response: &RpcResponse) -> Vec<(String, String)> {
    match response.data.as_ref() {
        Some(data) => interfaces_of(data),
        None => panic!("la réponse n'a pas d'élément <data> : {}", response.raw),
    }
}

/// Content of `<config>`: the interface `name` with this `mtu`.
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

/// The `error-tag` of a response, in order.
fn tags(response: &RpcResponse) -> Vec<TagError> {
    response.errors.iter().map(|e| e.tag).collect()
}

// ---------------------------------------------------------------------------------------
// SimTest: a simulator with random identifiers
// ---------------------------------------------------------------------------------------

struct SimTest {
    sim: SimulatorHandle,
    user: String,
    password: String,
}

impl SimTest {
    /// "Default J2" simulator (`new_j2`) with manual clock.
    async fn j2() -> SimTest {
        SimTest::start(true, |c| c.manual_clock = true).await
    }

    /// Simulator that announces only `:confirmed-commit:1.0` (M4 fallback), with manual clock.
    async fn fallback_1_0() -> SimTest {
        SimTest::start(true, |c| {
            c.manual_clock = true;
            *c = c
                .clone()
                .with_confirmed_commit(ConfirmedCommitVersion::V1_0);
        })
        .await
    }

    /// J0/J1 simulator (`new_value`), with manual clock.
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
        let sim = ok(Simulator::start(config).await, "démarrage du simulateur");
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

    /// Interfaces of `running` seen directly in the simulator.
    fn running(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Running))
    }

    /// Interfaces of `candidate` seen directly in the simulator.
    fn candidate(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Candidate))
    }

    /// Waits (at most 5 s) for `running` to take the expected value and returns what it then contains.
    /// Used for effects that follow the closing of a session on the simulator side.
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

    /// Waits (at most 5 s) for the simulator to have only `n` open sessions, then leaves
    /// a short moment for the simulator to finish processing these closings.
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

/// `edit-config` on `candidate`: the interface `e1` takes this `mtu`.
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
    // An edit of `candidate` starts no confirmed commit.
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
    // A simple commit leaves no confirmed commit pending.
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_refused_if_lock_other_session() {
    // Lock of `running` held by B.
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
    // The confirmed commit is refused in the same way.
    let r = rpc(&mut a, &confirmed_commit(Some(60), None)).await;
    assert_eq!(tags(&r), vec![TagError::InUse]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // Lock released: the commit passes.
    assert!(ok(b.unlock(Datastore::Running).await, "unlock").ok);
    assert!(ok(a.commit().await, "commit après unlock").ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;

    // Lock of `candidate` held by B (candidate not modified: the lock is granted).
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
    // A confirmed commit fails in the same way and leaves nothing pending.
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
// confirmed commit 1.1
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_announced() {
    let t = SimTest::j2().await;
    let s = t.session().await;
    assert!(
        s.capabilities_server()
            .iter()
            .any(|c| c == CAP_CONFIRMED_11),
        "capacités annoncées : {:?}",
        s.capabilities_server()
    );
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_not_announced_refused() {
    // J0/J1 behavior kept: `ConfigSimulator::new_value` does not announce `confirmed-commit`.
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
    // Before the deadline: nothing moves.
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // After the deadline: return to the state from before the confirmed commit.
    t.sim.advance(Duration::from_millis(1500));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // The session remains usable and sees the restored state.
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
    // The deadline is 600 s on the clock (manual, starting from zero).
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
    // Beyond the initial deadline: the change remains.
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
    // Immediate return (without advancing the clock): seen by another session.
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
    // With `persist`, ending the session undoes nothing.
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let view = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&view), pairs(&[("e1", "1600")]));
    // Another session confirms with the right token.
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
    // The pending confirmation remains, with its token.
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.and_then(|c| c.persist), Some("jeton".to_string()));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // A simple commit by B (without persist-id) does not confirm either: the token is missing.
    let r = ok(b.commit().await, "commit simple de B");
    assert!(!r.ok, "commit sans persist-id accepté : {}", r.raw);
    assert!(t.sim.confirmation_pending().is_some());
    // Expiry brings back the earlier state.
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
    // `running` remains provisional and the confirmation remains pending.
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.map(|c| c.persist), Some(None));
    // The original session can still confirm.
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
    // First confirmed commit at t = 0 (deadline 10 s).
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(10), None)).await.ok);
    // At t = 5 s: new changes and new confirmed commit (deadline 15 s).
    t.sim.advance(seconds(5));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(edit_candidate(&mut a, "e2", 1400).await.ok);
    assert!(rpc(&mut a, &confirmed_commit(Some(10), None)).await.ok);
    assert_eq!(t.running(), pairs(&[("e1", "1600"), ("e2", "1400")]));
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.map(|c| c.deadline), Some(seconds(15)));
    // At t = 12 s: the deadline of the first has passed, not that of the second: the delay has indeed restarted.
    t.sim.advance(seconds(7));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600"), ("e2", "1400")]),
        "le délai n'a pas repris au nouveau commit confirmé"
    );
    // At t = 16 s: the deadline has passed; the changes of **both** commits are undone.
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
    // Another session cannot cancel without `persist-id`.
    let r = rpc(&mut b, &cancel_commit(None)).await;
    assert!(
        !r.ok,
        "cancel-commit par une autre session accepté : {}",
        r.raw
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // The same session cancels: immediate return.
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
    // Wrong token: refused, nothing is undone.
    let r = rpc(&mut b, &cancel_commit(Some("faux"))).await;
    assert!(!r.ok, "mauvais persist-id accepté : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::InvalidValue]);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert!(t.sim.confirmation_pending().is_some());
    // Right token: immediate return.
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
    // The simulator did not panic: the session still responds.
    let view = ok(a.get_config(Datastore::Running, None).await, "get-config");
    assert_eq!(interfaces(&view), initial());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// kill-session and restart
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
        // A holds a lock on `running`, then starts a confirmed commit.
        assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
        assert!(ok(a.lock(Datastore::Running).await, "lock running").ok);
        assert!(rpc(&mut a, &confirmed_commit(Some(600), persist)).await.ok);
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        t.sim.restart_server();
        // `running` restored; `candidate` returned equal to `running`; pending commit forgotten.
        assert_eq!(t.running(), initial(), "persist = {persist:?}");
        assert_eq!(t.candidate(), initial(), "persist = {persist:?}");
        assert!(t.sim.confirmation_pending().is_none());
        // Open sessions are closed.
        assert_eq!(t.wait_sessions(0).await, 0);
        // A's lock is forgotten: a new session obtains the one of `running`.
        let mut c = t.session().await;
        let r = ok(
            c.lock(Datastore::Running).await,
            "lock running après redémarrage",
        );
        assert!(r.ok, "verrou non oublié : {}", r.raw);
        // No automatic rollback to wait for.
        t.sim.advance(seconds(1000));
        assert_eq!(t.running(), initial());
        t.stop().await;
    }
}

// ---------------------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------------------

// RPC <validate> (RFC 6241 section 8.6): no MUST extracted, test of the simulator's behavior.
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
    // `validate` changes nothing.
    assert_eq!(t.running(), initial());
    assert_eq!(t.candidate(), pairs(&[("e1", "1600")]));
    t.stop().await;
}

// RPC <validate> (RFC 6241 section 8.6): no MUST extracted, test of the simulator's behavior.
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
    // On a valid candidate, the same `validate` succeeds (the difference does come from the missing key).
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
    // Neither `running` nor `candidate` changes.
    assert_eq!(t.running(), initial());
    assert_eq!(t.sim.config(Datastore::Candidate), prior);
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// J0 non-regression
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
        // `discard-changes`: `candidate` returns to `running`.
        assert!(edit_candidate(&mut a, "e4", 1200).await.ok);
        assert_ne!(t.candidate(), t.running());
        let r = ok(a.discard_changes().await, "discard-changes");
        assert!(r.ok, "j2 = {j2} : {}", r.raw);
        assert_eq!(t.candidate(), t.running());
        assert_eq!(t.running(), pairs(&[("e1", "1500"), ("e3", "1300")]));
        // `lock` of `candidate` modified still always refused (RFC6241-7.5-MUST-4).
        assert!(edit_candidate(&mut a, "e5", 1100).await.ok);
        let mut b = t.session().await;
        let r = ok(b.lock(Datastore::Candidate).await, "lock candidate");
        assert!(!r.ok, "lock d'une candidate modifiée accordé (j2 = {j2})");
        t.stop().await;
    }
}

// ---------------------------------------------------------------------------------------
// Confirmed-commit:1.0 fallback (WP203 contract § 8: `with_confirmed_commit(V1_0)`)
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
    // Another session cannot confirm.
    let r = ok(b.commit().await, "commit de B");
    assert!(
        !r.ok,
        "confirmation par une autre session acceptée : {}",
        r.raw
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // The same session confirms.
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
    // `<persist>` refused: nothing is applied.
    let r = rpc(&mut a, &confirmed_commit(Some(30), Some("jeton"))).await;
    assert!(!r.ok, "persist accepté en 1.0 : {}", r.raw);
    assert_eq!(tags(&r), vec![TagError::OperationNotSupported]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    // A confirmed commit without `persist` passes.
    assert!(rpc(&mut a, &confirmed_commit(Some(30), None)).await.ok);
    // `<persist-id>` and `<cancel-commit>` refused; the wait remains.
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
    // Default delay of 600 s also in 1.0.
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
// Extension of a confirmed commit (RFC 6241 §8.4.1: new `<commit><confirmed/>` during
// the wait; with `persist`, `<persist-id>` old and possibly `<persist>` new)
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
    // Another session cannot extend a wait without `persist`.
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
    // The same session extends at t = 5 s: new deadline 15 s, the wait remains.
    let r = rpc(&mut a, &commit_extended(10, None, None)).await;
    assert!(r.ok, "prolongation : {}", r.raw);
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.as_ref().map(|c| c.deadline), Some(seconds(15)));
    assert_eq!(waiting.map(|c| c.persist), Some(None));
    // Past the old deadline (t = 12 s): no rollback.
    t.sim.advance(seconds(7));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "retour à l'ancienne échéance malgré la prolongation"
    );
    assert!(t.sim.confirmation_pending().is_some());
    // After the new one (t = 16 s): return to the state from before.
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
        // Another session extends: `persist-id` old, `persist` new, delay of 20 s.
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
        // The old token no longer works (neither to confirm nor to cancel); the wait remains.
        let r = rpc(&mut b, &commit_persist_id("ancien")).await;
        assert_eq!(tags(&r), vec![TagError::InvalidValue]);
        let r = rpc(&mut b, &cancel_commit(Some("ancien"))).await;
        assert_eq!(tags(&r), vec![TagError::InvalidValue]);
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        // Past the old deadline (t = 15 s): no rollback.
        t.sim.advance(seconds(10));
        assert_eq!(t.running(), pairs(&[("e1", "1600")]));
        // Only the new token confirms or cancels.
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
    // The wait is unchanged: same token, same deadline.
    assert_eq!(t.sim.confirmation_pending(), prior);
    assert_eq!(
        prior.as_ref().map(|c| (c.persist.clone(), c.deadline)),
        Some((Some("jeton".to_string()), seconds(30)))
    );
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    // Not extended: return at the original deadline.
    t.sim.advance(seconds(31));
    assert_eq!(t.running(), initial());
    t.stop().await;
}
