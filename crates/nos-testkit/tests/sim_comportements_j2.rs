//! Tests d'acceptation (WP223T) : pannes à une étape précise d'une opération (`Trigger::Step`),
//! horloge manuelle, lecture YAML des réglages J2 (contrat WP203, § 8).
//!
//! Les sessions passent par la vraie session SSH du simulateur et le client de test (WP017).
//! Le temps des commits confirmés est celui de l'horloge manuelle (`SimulatorHandle::advance`).

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, ClientError, OptionsEdition, ConnectionParameters, HostKeyPolicy, RpcResponse,
    Secret, SessionNetconf,
};
use nos_testkit::sim_behaviors::{
    Behaviors, Trigger, Effect, BehaviorsError, OperationStep, FailuresState, Failure,
    QuirksJ2, Repetition,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, SimulatorHandle, Simulator, VersionBase,
};
use nos_testkit::sim_store::{Datastore, NodeXml, LightSchema, TagError};

const NS_IF: &str = "urn:nos:test:ifs";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";
const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "lists:\n  - path: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    keys: [name]\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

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

fn initial() -> Vec<(String, String)> {
    pairs(&[("e1", "1500")])
}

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

fn interfaces(response: &RpcResponse) -> Vec<(String, String)> {
    match response.data.as_ref() {
        Some(data) => interfaces_of(data),
        None => panic!("la réponse n'a pas d'élément <data> : {}", response.raw),
    }
}

fn interface_xml(name: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{name}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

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

fn failure(trigger: Trigger, effect: Effect, repetition: Repetition) -> Failure {
    Failure {
        trigger,
        effect,
        repetition,
    }
}

fn step(operation: &str, step: OperationStep) -> Trigger {
    Trigger::Step {
        operation: operation.to_string(),
        step,
    }
}

fn with_failures(outages: Vec<Failure>) -> Behaviors {
    Behaviors {
        outages,
        ..Behaviors::default()
    }
}

// ---------------------------------------------------------------------------------------
// SimTest
// ---------------------------------------------------------------------------------------

struct SimTest {
    sim: SimulatorHandle,
    user: String,
    password: String,
}

impl SimTest {
    /// Simulateur « par défaut de J2 », horloge manuelle, avec ces comportements.
    async fn j2(behaviors: Behaviors) -> SimTest {
        SimTest::start(|c| {
            c.manual_clock = true;
            c.behaviors = behaviors;
        })
        .await
    }

    async fn start(setting: impl FnOnce(&mut ConfigSimulator)) -> SimTest {
        let user = random("u");
        let password = random("m");
        let mut config = ConfigSimulator::new_j2(
            "sim-00001",
            Authentication::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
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

    /// Session dont chaque échange a ce délai maximal.
    async fn session_timeout(&self, timeout: Duration) -> SessionNetconf {
        let params = ConnectionParameters {
            host: "127.0.0.1".to_string(),
            port: self.sim.address().port(),
            user: self.user.clone(),
            secret: Secret::Password(self.password.clone()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout,
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        ok(
            bound(ClientNetconf::connect(params)).await,
            "connexion au simulateur",
        )
    }

    /// Session à délai court (2 s) : une panne `Silent` se voit vite.
    async fn session(&self) -> SessionNetconf {
        self.session_timeout(seconds(2)).await
    }

    fn running(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Running))
    }

    fn candidate(&self) -> Vec<(String, String)> {
        interfaces_of(&self.sim.config(Datastore::Candidate))
    }

    async fn running_after(&self, expected: &[(String, String)]) -> Vec<(String, String)> {
        let start = Instant::now();
        loop {
            let current = self.running();
            if current == expected || start.elapsed() > seconds(5) {
                return current;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_sessions(&self, n: usize) -> usize {
        let start = Instant::now();
        while self.sim.sessions_open() != n && start.elapsed() < seconds(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.sim.sessions_open()
    }

    async fn stop(self) {
        self.sim.stop().await;
    }
}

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

fn is_timeout<T>(outcome: &Result<T, ClientError>) -> bool {
    matches!(outcome, Err(ClientError::Timeout { .. }))
}

fn is_outage<T>(outcome: &Result<T, ClientError>) -> bool {
    matches!(outcome, Err(e) if !matches!(e, ClientError::Timeout { .. }))
}

// ---------------------------------------------------------------------------------------
// Pannes à une étape (simulateur)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_received_silent() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::Received),
        Effect::Silent,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(is_timeout(&r), "aucune réponse attendue, obtenu {r:?}");
    // `Received` : rien n'est appliqué.
    assert_eq!(t.running(), initial());
    // La session est restée ouverte.
    assert_eq!(t.sim.sessions_open(), 1);
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_applied_outage() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(is_outage(&r), "connexion coupée attendue, obtenu {r:?}");
    // `Applied` : `running` est modifié, la réponse n'est jamais arrivée.
    assert_eq!(
        t.running_after(&pairs(&[("e1", "1600")])).await,
        pairs(&[("e1", "1600")])
    );
    assert_eq!(t.wait_sessions(0).await, 0);
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_before_response() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::BeforeResponse),
        Effect::Silent,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(is_timeout(&r), "aucune réponse attendue, obtenu {r:?}");
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    assert_eq!(
        t.sim.sessions_open(),
        1,
        "la connexion doit rester ouverte"
    );
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_once_then_normal() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(
        is_outage(&r),
        "le premier commit doit subir la panne : {r:?}"
    );
    assert_eq!(
        t.running_after(&pairs(&[("e1", "1600")])).await,
        pairs(&[("e1", "1600")])
    );
    // Autre session : le commit suivant est normal.
    let mut b = t.session().await;
    assert!(edit_candidate(&mut b, "e1", 1700).await.ok);
    let r = ok(b.commit().await, "second commit");
    assert!(r.ok, "le second commit doit être normal : {}", r.raw);
    assert_eq!(t.running(), pairs(&[("e1", "1700")]));
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_always() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::BeforeResponse),
        Effect::Silent,
        Repetition::Always,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(is_timeout(&a.commit().await));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    let mut b = t.session().await;
    assert!(edit_candidate(&mut b, "e1", 1700).await.ok);
    let r = b.commit().await;
    assert!(
        is_timeout(&r),
        "le second commit doit aussi subir la panne : {r:?}"
    );
    assert_eq!(t.running(), pairs(&[("e1", "1700")]));
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_on_edit_config() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("edit-config", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    let r = a
        .edit_config(
            Datastore::Candidate,
            &interface_xml("e1", 1600),
            OptionsEdition::default(),
        )
        .await;
    assert!(is_outage(&r), "connexion coupée attendue, obtenu {r:?}");
    let mut b = t.session().await;
    let view = ok(
        b.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&view), pairs(&[("e1", "1600")]));
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_step_with_timeout() {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::BeforeResponse),
        Effect::Timeout(Duration::from_millis(300)),
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session_timeout(seconds(10)).await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let start = Instant::now();
    let expected = pairs(&[("e1", "1600")]);
    let (response, modified_a) = tokio::join!(
        async {
            let r = a.commit().await;
            (r, start.elapsed())
        },
        async {
            loop {
                if t.running() == expected {
                    return Some(start.elapsed());
                }
                if start.elapsed() > seconds(5) {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    );
    let (response, recue_a) = response;
    let response = ok(response, "commit");
    assert!(response.ok, "commit : {}", response.raw);
    assert!(
        recue_a >= Duration::from_millis(300),
        "réponse reçue après {recue_a:?}, au moins 300 ms attendues"
    );
    let modified_a = modified_a.unwrap_or(Duration::MAX);
    assert!(
        modified_a < recue_a,
        "`running` doit être modifié avant la réponse ({modified_a:?} contre {recue_a:?})"
    );
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// YAML
// ---------------------------------------------------------------------------------------

const YAML_STEP: &str = "pannes:\n  - declencheur: {etape: {operation: commit, etape: applique}}\n    effet: couper_connexion\n    repetition: une_fois\n";

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_yaml_step() {
    let expected = with_failures(vec![failure(
        step("commit", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Once,
    )]);
    // `from_yaml` (J1) accepte le déclencheur `step` à partir de WP223.
    let lu = ok(Behaviors::from_yaml(YAML_STEP), "depuis_yaml");
    assert_eq!(lu, expected);
    // `from_yaml_j2` rend le même comportement et des particularités J2 neutres.
    let (lu_j2, quirks) = ok(Behaviors::from_yaml_j2(YAML_STEP), "depuis_yaml_j2");
    assert_eq!(lu_j2, expected);
    assert_eq!(quirks, QuirksJ2::default());
    // Même effet que le réglage Rust : `running` modifié, connexion coupée.
    let t = SimTest::j2(lu).await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(is_outage(&r), "connexion coupée attendue, obtenu {r:?}");
    assert_eq!(
        t.running_after(&pairs(&[("e1", "1600")])).await,
        pairs(&[("e1", "1600")])
    );
    t.stop().await;
}

// exigence: BRIEF-BANC-2
#[test]
fn failure_yaml_step_invalid() {
    let middle = "pannes:\n  - declencheur: {etape: {operation: commit, etape: milieu}}\n    effet: muet\n    repetition: une_fois\n";
    let empty = "pannes:\n  - declencheur: {etape: {operation: \"\", etape: recu}}\n    effet: muet\n    repetition: une_fois\n";
    for (text, fragment) in [(middle, "etape"), (empty, "operation")] {
        for outcome in [
            Behaviors::from_yaml(text),
            Behaviors::from_yaml_j2(text).map(|(c, _)| c),
        ] {
            match outcome {
                Err(BehaviorsError::DataValue { field, .. }) => assert!(
                    field.contains(fragment),
                    "le champ « {field} » devrait nommer « {fragment} » ({text:?})"
                ),
                other => panic!("Valeur attendue pour {text:?}, obtenu {other:?}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Coupure de session pendant un commit confirmé
// ---------------------------------------------------------------------------------------

/// Commit confirmé (avec ou sans `persist`) dont la connexion est coupée juste après son application.
async fn commit_confirmed_cut(persist: Option<&str>) -> SimTest {
    let t = SimTest::j2(with_failures(vec![failure(
        step("commit", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.rpc(&confirmed_commit(Some(60), persist)).await;
    assert!(is_outage(&r), "connexion coupée attendue, obtenu {r:?}");
    t
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_session_cut_commit_confirmed_with_persist() {
    // Confirmé par une autre session avec le bon jeton : le changement reste.
    let t = commit_confirmed_cut(Some("jeton")).await;
    assert_eq!(t.wait_sessions(0).await, 0);
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "persist : pas de retour à la coupure"
    );
    let waiting = t.sim.confirmation_pending();
    assert_eq!(waiting.and_then(|c| c.persist), Some("jeton".to_string()));
    let mut b = t.session().await;
    let r = ok(
        b.rpc("<commit><persist-id>jeton</persist-id></commit>")
            .await,
        "confirmation",
    );
    assert!(r.ok, "confirmation par persist-id : {}", r.raw);
    t.sim.advance(seconds(1000));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;

    // Non confirmé : retour à l'expiration seulement.
    let t = commit_confirmed_cut(Some("jeton")).await;
    assert_eq!(t.wait_sessions(0).await, 0);
    t.sim.advance(seconds(59));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.sim.advance(seconds(2));
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_session_cut_commit_confirmed_without_persist() {
    let t = commit_confirmed_cut(None).await;
    // Fin de session : retour à l'état d'avant, sans avancer l'horloge.
    let expected = initial();
    assert_eq!(t.running_after(&expected).await, expected);
    assert!(t.sim.confirmation_pending().is_none());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// Horloge manuelle
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_clock_advance() {
    let t = SimTest::j2(Behaviors::default()).await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(
        a.rpc(&confirmed_commit(Some(1), None)).await,
        "commit confirmé",
    );
    assert!(r.ok);
    // Le temps réel ne fait rien avancer.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "l'horloge manuelle ne doit pas suivre le temps réel"
    );
    assert!(t.sim.confirmation_pending().is_some());
    // `advance` fait bouger le minuteur, vite.
    let start = Instant::now();
    t.sim.advance(Duration::from_millis(900));
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.sim.advance(Duration::from_millis(200));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_pending().is_none());
    assert!(start.elapsed() < seconds(1), "avancer doit être immédiat");
    // Sans commit en attente, `advance` ne change rien.
    t.sim.advance(seconds(10_000));
    assert_eq!(t.running(), initial());
    assert_eq!(t.candidate(), initial());
    t.stop().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quirk_ignore_timer() {
    let t = SimTest::start(|c| {
        c.manual_clock = true;
        c.ignore_timer = true;
    })
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        ok(
            a.rpc(&confirmed_commit(Some(2), None)).await,
            "commit confirmé"
        )
        .ok
    );
    t.sim.advance(seconds(1000));
    assert_eq!(
        t.running(),
        pairs(&[("e1", "1600")]),
        "le minuteur ne doit jamais revenir"
    );
    assert!(t.sim.confirmation_pending().is_some());
    t.stop().await;

    // Même réglage par les particularités YAML.
    let (c, p) = ok(
        Behaviors::from_yaml_j2("quirks:\n  ignorer_minuteur: true\n"),
        "depuis_yaml_j2",
    );
    assert_eq!(c, Behaviors::default());
    assert_eq!(p.ignore_timer, Some(true));
    let mut config = ConfigSimulator::new_j2(
        "sim-x",
        Authentication::Password {
            user: "u".into(),
            password: "m".into(),
        },
    );
    assert!(!config.ignore_timer);
    p.apply(&mut config);
    assert!(config.ignore_timer);
    assert!(
        config.with_confirmed_commit && config.with_validate,
        "les `None` ne changent rien"
    );
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quirk_confirmed_commit_disabled() {
    let text = "quirks:\n  avec_confirmed_commit: false\n  avec_validate: false\n";
    let (behaviors, quirks) =
        ok(Behaviors::from_yaml_j2(text), "depuis_yaml_j2");
    assert_eq!(
        quirks,
        QuirksJ2 {
            with_confirmed_commit: Some(false),
            with_validate: Some(false),
            ignore_timer: None,
        }
    );
    // `from_yaml` de J1 refuse toujours les clés J2.
    assert!(Behaviors::from_yaml(text).is_err());

    let t = SimTest::start(|c| {
        c.manual_clock = true;
        c.behaviors = behaviors;
        quirks.apply(c);
    })
    .await;
    let mut a = t.session().await;
    for cap in [CAP_CONFIRMED_11, CAP_VALIDATE_11] {
        assert!(
            !a.capabilities_server().iter().any(|c| c == cap),
            "capacité annoncée malgré la particularité : {cap}"
        );
    }
    let r = ok(
        a.rpc("<validate><source><candidate/></source></validate>")
            .await,
        "validate",
    );
    assert!(
        !r.ok,
        "validate accepté malgré la particularité : {}",
        r.raw
    );
    assert_eq!(
        r.errors.iter().map(|e| e.tag).collect::<Vec<_>>(),
        vec![TagError::OperationNotSupported]
    );
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(
        a.rpc(&confirmed_commit(Some(30), None)).await,
        "commit confirmé",
    );
    assert!(!r.ok, "commit confirmé accepté malgré la particularité");
    assert_eq!(t.running(), initial());
    t.stop().await;
}

// ---------------------------------------------------------------------------------------
// EtatPannes::sur_etape (unitaire)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[test]
fn on_step_distinguishes_operation_and_step() {
    let mut e = FailuresState::new(&[failure(
        step("commit", OperationStep::Applied),
        Effect::CutConnection,
        Repetition::Always,
    )]);
    assert_eq!(e.on_step("commit", OperationStep::Received), None);
    assert_eq!(e.on_step("commit", OperationStep::BeforeResponse), None);
    assert_eq!(e.on_step("edit-config", OperationStep::Applied), None);
    assert_eq!(
        e.on_step("commit", OperationStep::Applied),
        Some(Effect::CutConnection)
    );
    // `Always` : se répète.
    assert_eq!(
        e.on_step("commit", OperationStep::Applied),
        Some(Effect::CutConnection)
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn on_step_once_exhausted() {
    let mut e = FailuresState::new(&[failure(
        step("commit", OperationStep::Received),
        Effect::Silent,
        Repetition::Once,
    )]);
    assert_eq!(
        e.on_step("commit", OperationStep::Received),
        Some(Effect::Silent)
    );
    assert_eq!(e.on_step("commit", OperationStep::Received), None);
}

// exigence: BRIEF-TEST-6
#[test]
fn on_step_does_not_count_messages() {
    let mut e = FailuresState::new(&[
        failure(
            Trigger::AfterMessages(1),
            Effect::Silent,
            Repetition::Once,
        ),
        failure(
            step("commit", OperationStep::Received),
            Effect::CutConnection,
            Repetition::Always,
        ),
    ]);
    // `on_step` ne déclenche que les pannes `Step`, et ne fait pas avancer le compteur.
    assert_eq!(
        e.on_step("commit", OperationStep::Received),
        Some(Effect::CutConnection)
    );
    assert_eq!(e.on_step("autre", OperationStep::Received), None);
    // `on_message` ne déclenche jamais une panne `Step` : le premier message est normal,
    // le deuxième (`prior >= 1`) déclenche `AfterMessages(1)`.
    assert_eq!(e.on_message("commit"), None);
    assert_eq!(e.on_message("commit"), Some(Effect::Silent));
    assert_eq!(e.on_message("commit"), None);
}

// exigence: BRIEF-TEST-6
#[test]
fn on_step_ignores_other_triggers() {
    let mut e = FailuresState::new(&[
        failure(Trigger::Always, Effect::Silent, Repetition::Always),
        failure(
            Trigger::Operation("commit".into()),
            Effect::CutConnection,
            Repetition::Always,
        ),
        failure(
            Trigger::AfterMessages(0),
            Effect::Silent,
            Repetition::Always,
        ),
    ]);
    assert_eq!(e.on_step("commit", OperationStep::Applied), None);
    assert_eq!(e.on_step("commit", OperationStep::Received), None);
}

// ---------------------------------------------------------------------------------------
// Non-régression des déclencheurs de J0
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_regression_triggers_j0() {
    // `Operation` : une erreur injectée sur `commit`, `running` inchangé, puis normal.
    // Un déclencheur `Operation` ne se déclenche jamais à une étape (`on_step`).
    let mut state = FailuresState::new(&[failure(
        Trigger::Operation("commit".into()),
        Effect::Silent,
        Repetition::Always,
    )]);
    assert_eq!(state.on_step("commit", OperationStep::Received), None);
    assert_eq!(state.on_message("commit"), Some(Effect::Silent));
    let t = SimTest::j2(with_failures(vec![failure(
        Trigger::Operation("commit".into()),
        Effect::RpcError {
            tag: TagError::OperationFailed,
            message: "échec simulé".into(),
        },
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(a.commit().await, "premier commit");
    assert!(!r.ok);
    assert_eq!(
        r.errors.iter().map(|e| e.tag).collect::<Vec<_>>(),
        vec![TagError::OperationFailed]
    );
    assert_eq!(t.running(), initial());
    let r = ok(a.commit().await, "second commit");
    assert!(r.ok, "second commit : {}", r.raw);
    assert_eq!(t.running(), pairs(&[("e1", "1600")]));
    t.stop().await;

    // `AfterMessages(2)` : le troisième RPC reste sans réponse.
    let t = SimTest::j2(with_failures(vec![failure(
        Trigger::AfterMessages(2),
        Effect::Silent,
        Repetition::Once,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(edit_candidate(&mut a, "e1", 1600).await.ok);
    assert!(ok(a.get_config(Datastore::Running, None).await, "get-config").ok);
    let r = a.get_config(Datastore::Running, None).await;
    assert!(is_timeout(&r), "le troisième RPC devait rester muet : {r:?}");
    t.stop().await;

    // `AfterConnections(1)` + `RefuseConnection` : la deuxième connexion est refusée.
    let t = SimTest::j2(with_failures(vec![failure(
        Trigger::AfterConnections(1),
        Effect::RefuseConnection,
        Repetition::Once,
    )]))
    .await;
    let _a = t.session().await;
    let params = ConnectionParameters {
        host: "127.0.0.1".to_string(),
        port: t.sim.address().port(),
        user: t.user.clone(),
        secret: Secret::Password(t.password.clone()),
        host_key: HostKeyPolicy::AcceptEverything,
        timeout: seconds(3),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    };
    let denied = bound(ClientNetconf::connect(params)).await;
    assert!(
        denied.is_err(),
        "la deuxième connexion devait être refusée"
    );
    t.stop().await;
}
