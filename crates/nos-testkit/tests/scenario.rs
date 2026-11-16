//! Tests d'acceptation (WP017T) du moteur de scénarios (`scenario`) et du binaire
//! `nos-scenario`.
//!
//! Les scénarios exécutés ici utilisent des cibles `type: simulator` (lancées par le moteur,
//! dans ce processus) ou des simulateurs lancés par le test ; jamais le banc Containerlab.
//! Aucune cible `behaviors` ni action `compare` n'est exécutée. Les variables passent par
//! `OptionsExecution.environment`, jamais par l'environnement du processus de test.
//!
//! Consigne du contrat (§13) : tant que les WP de code ne sont pas livrés, le `Debug` de
//! `Scenario` et de `Target` panique. Aucun de ces types n'est formaté hors du test
//! `debug_target_masked` ; les champs sont comparés un par un.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    Action, Expected, RequestedCapture, Target, NetconfTarget, ScenarioError, OptionsExecution,
    Problem, ScenarioReport, StepResult, Scenario, SourceXml, StepStatus, ValueOrReference,
    exit_code,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, SimulatorHandle, Direction, Simulator, log_from_yaml,
};
use nos_testkit::sim_store::{Datastore, NodeXml, OperationDefault, ErrorOption};

/// Les tests qui ouvrent des sockets prennent le verrou en lecture ; `released_resources`
/// le prend en écriture pour être seul à ouvrir des sockets dans le processus.
static LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

const HEADER: &str = "version: 1\ndescription: scénario de test\nexigences: [BRIEF-TEST-4]\n";
const TARGET_SIM: &str = "cibles:\n  sim:\n    type: simulateur\n    config_initiale: config_initiale.xml\n    schema: schema.yaml\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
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
    tokio::time::timeout(Duration::from_secs(90), future)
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

fn port_closed() -> u16 {
    let listen = ok(
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        "réservation d'un port",
    );
    ok(listen.local_addr(), "adresse locale").port()
}

/// Dossier temporaire supprimé à la fin du test.
struct Temp(PathBuf);

impl Temp {
    fn new(path_prefix: &str) -> Temp {
        let path = std::env::temp_dir().join(random(path_prefix));
        ok(
            std::fs::create_dir_all(&path),
            "création du dossier temporaire",
        );
        Temp(path)
    }

    fn path(&self) -> &Path {
        &self.0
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
        .join("scenario")
}

fn folder_binaries() -> PathBuf {
    some(
        Path::new(env!("CARGO_BIN_EXE_nos-sim"))
            .parent()
            .map(Path::to_path_buf),
        "dossier des binaires du workspace",
    )
}

fn options(captures: &Path, env: &[(&str, &str)]) -> OptionsExecution {
    OptionsExecution {
        folder_captures: captures.to_path_buf(),
        environment: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<String, String>>(),
        folder_binaries: Some(folder_binaries()),
    }
}

fn messages(problems: &[Problem]) -> Vec<String> {
    problems.iter().map(|p| p.message.clone()).collect()
}

/// Scénario YAML : en-tête commun, nom, variables, cibles et étapes.
fn yaml(name: &str, supplement: &str, targets: &str, steps: &str) -> String {
    format!("{HEADER}name: {name}\n{supplement}{targets}steps:\n{steps}")
}

/// Analyse un texte de scénario avec les fichiers de `fixtures/scenario/files`.
fn parse_files(text: &str) -> Scenario {
    ok(
        Scenario::parse(text, &fixtures().join("fichiers")),
        "analyse du scénario de test",
    )
}

/// Exécute un scénario déjà analysé, sans prendre le verrou.
async fn execute(
    scenario: &Scenario,
    env: &[(&str, &str)],
    captures: &Path,
) -> Result<ScenarioReport, ScenarioError> {
    bound(scenario.execute(&options(captures, env))).await
}

/// Analyse, contrôle statiquement (aucun problème attendu) puis exécute un scénario de test.
async fn play(
    text: &str,
    env: &[(&str, &str)],
    captures: &Path,
) -> Result<ScenarioReport, ScenarioError> {
    let scenario = parse_files(text);
    let problems = scenario.verify();
    assert!(
        problems.is_empty(),
        "verify() sur un scénario de test valide : {:?}",
        messages(&problems)
    );
    let _read = LOCK.read().await;
    execute(&scenario, env, captures).await
}

fn statuses(report: &ScenarioReport) -> Vec<StepStatus> {
    report.steps.iter().map(|e| e.status.clone()).collect()
}

fn step_names(report: &ScenarioReport) -> Vec<String> {
    report.steps.iter().map(|e| e.name.clone()).collect()
}

fn is_failed(status: &StepStatus) -> bool {
    matches!(status, StepStatus::Unsuccessful(_))
}

/// Un simulateur lancé par le test, avec des identifiants aléatoires.
async fn start_sim() -> (SimulatorHandle, String, String) {
    let user = random("u");
    let password = random("m");
    let config = ConfigSimulator::new_value(
        "externe",
        Authentication::Password {
            user: user.clone(),
            password: password.clone(),
        },
    );
    let sim = ok(
        Simulator::start(config).await,
        "démarrage du simulateur",
    );
    (sim, user, password)
}

async fn wait_sessions_closed(sim: &SimulatorHandle) {
    let start = Instant::now();
    while sim.sessions_open() != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{} session(s) encore ouverte(s) après l'exécution",
            sim.sessions_open()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn read_file(path: &Path) -> String {
    ok(
        std::fs::read_to_string(path),
        "lecture d'un fichier de test",
    )
}

// ---------------------------------------------------------------------------------------
// Lecture et contrôles statiques
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[test]
fn load_valid() {
    let scenario = ok(
        Scenario::do_load(&fixtures().join("valides").join("simple.yaml")),
        "chargement de valides/simple.yaml",
    );
    assert_eq!(scenario.version, 1);
    assert_eq!(scenario.name, "lecture_simple");
    assert_eq!(
        scenario.description,
        "Écrit puis relit une interface sur un simulateur interne"
    );
    assert_eq!(
        scenario.requirements,
        vec!["BRIEF-TEST-4", "RFC6241-8.1-MUST-5"]
    );
    assert!(!scenario.bench);
    assert_eq!(scenario.variables.len(), 1);
    assert_eq!(
        scenario.variables.get("INTERFACE").map(String::as_str),
        Some("e1")
    );
    assert!(scenario.folder.ends_with("valides"));

    assert_eq!(scenario.targets.len(), 1);
    match scenario.targets.get("sim") {
        Some(Target::Simulator(c)) => {
            assert_eq!(c.capabilities, vec!["urn:exemple:capacite"]);
            assert_eq!(c.config_initial, None);
            assert_eq!(c.schema, None);
            assert_eq!(c.behaviors, None);
        }
        _ => panic!("la cible « sim » doit être un simulateur"),
    }

    let names: Vec<&str> = scenario.steps.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["ouvrir", "modifier", "lire", "fermer"]);
    for step in &scenario.steps {
        assert_eq!(step.target.as_deref(), Some("sim"));
        assert_eq!(step.session, "principale", "session par défaut");
        assert_eq!(step.capture_sub, None);
        assert_eq!(step.timeout_s, None);
    }

    let open = &scenario.steps[0];
    assert!(matches!(open.action, Action::Connect));
    assert_eq!(
        open.expected,
        Some(Expected {
            capabilities_contain: vec![
                "urn:ietf:params:netconf:base:1.1".to_string(),
                "urn:exemple:capacite".to_string(),
            ],
            ..Expected::default()
        })
    );

    let modify = &scenario.steps[1];
    match &modify.action {
        Action::EditConfig {
            target,
            config: SourceXml::Xml(xml),
            default_operation,
            option_error,
        } => {
            assert_eq!(*target, Datastore::Running);
            assert!(
                xml.starts_with("<interfaces xmlns=\"urn:nos:test:ifs\">"),
                "{xml}"
            );
            assert!(xml.contains("<mtu>1500</mtu>"));
            assert_eq!(*default_operation, OperationDefault::Replace);
            assert_eq!(*option_error, ErrorOption::ContinueOnError);
        }
        _ => panic!("edit-config attendu pour l'étape « modifier »"),
    }
    assert_eq!(
        modify.expected,
        Some(Expected {
            ok: true,
            ..Expected::default()
        })
    );

    let read = &scenario.steps[2];
    match &read.action {
        Action::GetConfig { source, filter } => {
            assert_eq!(*source, Datastore::Running);
            assert_eq!(
                *filter,
                Some(SourceXml::Xml(
                    "<interfaces xmlns=\"urn:nos:test:ifs\"/>".to_string()
                ))
            );
        }
        _ => panic!("get-config attendu pour l'étape « lire »"),
    }
    assert_eq!(
        read.expected,
        Some(Expected {
            contains_xml: Some(SourceXml::Xml(
                "<interfaces xmlns=\"urn:nos:test:ifs\"><interface><name>e1</name></interface></interfaces>"
                    .to_string()
            )),
            ..Expected::default()
        })
    );

    let close = &scenario.steps[3];
    assert!(matches!(close.action, Action::CloseSession));
    assert_eq!(close.expected, None);
}

// exigence: BRIEF-TEST-4
#[test]
fn load_valid_files() {
    let scenario = ok(
        Scenario::do_load(&fixtures().join("valides").join("avec_fichiers.yaml")),
        "chargement de valides/avec_fichiers.yaml",
    );
    assert_eq!(scenario.name, "avec_fichiers");
    assert!(!scenario.bench, "banc vaut false par défaut");
    assert!(scenario.variables.is_empty(), "variables vide par défaut");
    assert_eq!(scenario.targets.len(), 2);
    match scenario.targets.get("sim") {
        Some(Target::Simulator(c)) => {
            assert_eq!(
                c.config_initial.as_deref(),
                Some("../fichiers/config_initiale.xml")
            );
            assert_eq!(c.schema.as_deref(), Some("../fichiers/schema.yaml"));
            assert!(c.capabilities.is_empty());
            assert_eq!(c.behaviors, None);
        }
        _ => panic!("la cible « sim » doit être un simulateur"),
    }
    match scenario.targets.get("copie") {
        Some(Target::Simulator(c)) => assert_eq!(c.config_initial, None),
        _ => panic!("la cible « copie » doit être un simulateur"),
    }
    let step = |name: &str| {
        some(
            scenario.steps.iter().find(|e| e.name == name),
            &format!("étape {name}"),
        )
    };
    assert!(matches!(
        &step("lire_rpc").action,
        Action::Rpc { content: SourceXml::File(f) } if f == "../fichiers/rpc_get_config.xml"
    ));
    assert!(matches!(
        &step("lire_filtre").action,
        Action::GetConfig { source: Datastore::Running, filter: Some(SourceXml::File(f)) }
            if f == "../fichiers/filtre_interfaces.xml"
    ));
    match &step("capture_config").action {
        Action::Capture { content, to } => {
            assert_eq!(to, "avant/config/sim.xml");
            assert_eq!(
                *content,
                RequestedCapture::Config {
                    datastore: Datastore::Running,
                    filter: None
                }
            );
        }
        _ => panic!("capturer attendu pour l'étape « capturer_config »"),
    }
    match &step("reprendre").action {
        Action::EditConfig {
            target,
            config,
            default_operation,
            option_error,
        } => {
            assert_eq!(*target, Datastore::Running);
            assert_eq!(
                *config,
                SourceXml::File("capture:avant/config/sim.xml".to_string())
            );
            assert_eq!(*default_operation, OperationDefault::Merge, "défaut : merge");
            assert_eq!(
                *option_error,
                ErrorOption::StopOnError,
                "défaut : stop-on-error"
            );
        }
        _ => panic!("edit-config attendu pour l'étape « reprendre »"),
    }
    assert_eq!(
        step("comparer_copie").expected,
        Some(Expected {
            contains_xml: Some(SourceXml::File(
                "../fichiers/filtre_interfaces.xml".to_string()
            )),
            ..Expected::default()
        })
    );
}

// exigence: BRIEF-TEST-4
#[test]
fn verify_valid_without_environment() {
    let scenario = ok(
        Scenario::do_load(&fixtures().join("valides").join("variable_env.yaml")),
        "chargement de valides/variable_env.yaml",
    );
    // les références restent des références : rien n'est résolu à la lecture
    match scenario.targets.get("nso") {
        Some(Target::Netconf(c)) => {
            assert_eq!(c.host, "127.0.0.1");
            assert_eq!(
                c.port,
                ValueOrReference::Reference("${NOS_X_PORT}".to_string())
            );
            assert_eq!(c.user, "${NOS_X_UTILISATEUR}");
            assert_eq!(c.password, "${NOS_X}");
            assert_eq!(c.fingerprint, None);
            assert_eq!(
                c.timeout_s,
                Some(ValueOrReference::Reference("${NOS_X_DELAI}".to_string()))
            );
        }
        _ => panic!("la cible « nso » doit être un équipement NETCONF"),
    }
    match scenario.targets.get("autre") {
        Some(Target::Netconf(c)) => {
            assert_eq!(c.port, ValueOrReference::DataValue(2022));
            assert_eq!(c.timeout_s, Some(ValueOrReference::DataValue(30)));
            assert_eq!(
                c.fingerprint.as_deref(),
                Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            );
        }
        _ => panic!("la cible « autre » doit être un équipement NETCONF"),
    }
    let wait = some(
        scenario.steps.iter().find(|e| e.name == "patienter"),
        "étape patienter",
    );
    assert!(matches!(
        &wait.action,
        Action::Wait { seconds: ValueOrReference::Reference(r) } if r == "${NOS_X_SECONDES}"
    ));
    // le contrôle statique ne lit pas l'environnement : aucune variable NOS_X* n'est définie
    let problems = scenario.verify();
    assert!(
        problems.is_empty(),
        "problèmes inattendus : {:?}",
        messages(&problems)
    );
}

fn problems_of(file: &str) -> Vec<Problem> {
    let scenario = ok(
        Scenario::do_load(&fixtures().join("invalides").join(file)),
        "chargement structurel d'un fichier invalide sémantiquement",
    );
    scenario.verify()
}

fn has_step(problems: &[Problem], step: &str) -> bool {
    problems.iter().any(|p| p.step.as_deref() == Some(step))
}

fn cite(problems: &[Problem], fragment: &str) -> bool {
    problems.iter().any(|p| p.message.contains(fragment))
}

// exigence: BRIEF-TEST-4
#[test]
fn verify_invalid() {
    // noms d'étapes en double
    let p = problems_of("etapes_doublees.yaml");
    assert!(!p.is_empty(), "noms d'étapes en double non signalés");
    assert!(
        has_step(&p, "lire"),
        "le problème doit nommer l'étape « lire » : {:?}",
        messages(&p)
    );

    // cible inconnue
    let p = problems_of("cible_inconnue.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("ouvrir"));

    // capture utilisée avant d'être créée
    let p = problems_of("capture_avant_creation.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("rejouer"));

    // fichier egal_xml absent
    let p = problems_of("egal_xml_absent.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("verifier_contenu"));
    assert!(
        cite(&p, "equal_xml") || cite(&p, "attendu_inexistant.xml"),
        "le message doit nommer le champ ou le fichier : {:?}",
        messages(&p)
    );

    // identifiant d'exigence mal formé
    let p = problems_of("exigence_mal_formee.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(
        cite(&p, "BRIEF-TEST-x") || cite(&p, "exigences"),
        "le message doit nommer l'identifiant ou le champ : {:?}",
        messages(&p)
    );

    // mot de passe littéral
    let p = problems_of("mot_de_passe_litteral.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(
        cite(&p, "mot_de_passe") || cite(&p, "equipement"),
        "le message doit nommer le champ ou la cible : {:?}",
        messages(&p)
    );

    // programme qui n'est pas un binaire nos-*
    let p = problems_of("programme_ls.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("lister"));
}

fn structural_problem(file: &str) -> Vec<Problem> {
    let path = fixtures().join("invalides").join(file);
    match Scenario::do_load(&path).err() {
        Some(ScenarioError::Invalid {
            path: fautif,
            problems,
        }) => {
            assert_eq!(
                fautif,
                Some(path),
                "Invalide doit porter le chemin du fichier"
            );
            problems
        }
        _ => panic!("{file} : ErreurScenario::Invalide attendue"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn parse_invalid() {
    let p = structural_problem("exigences_vide.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(cite(&p, "exigences"), "{:?}", messages(&p));

    let p = structural_problem("deux_actions.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("double"));

    let p = structural_problem("aucune_action.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("vide"));

    let p = structural_problem("action_inconnue.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].step.as_deref(), Some("inconnue"));

    let p = structural_problem("version_2.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(cite(&p, "version"), "{:?}", messages(&p));

    // à partir d'un texte (sans fichier), le chemin est absent
    let text = read_file(&fixtures().join("invalides").join("version_2.yaml"));
    match Scenario::parse(&text, Path::new(".")).err() {
        Some(ScenarioError::Invalid { path, problems }) => {
            assert_eq!(path, None);
            assert_eq!(problems.len(), 1);
        }
        _ => panic!("ErreurScenario::Invalide attendue"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn yaml_unreadable_and_absent_file() {
    match Scenario::parse("name: [a\n", Path::new(".")).err() {
        Some(ScenarioError::Yaml { path, message }) => {
            assert_eq!(path, None);
            assert!(!message.is_empty());
        }
        _ => panic!("ErreurScenario::Yaml attendue pour un texte YAML illisible"),
    }

    let unreadable = fixtures().join("dossier_ordre").join("sous").join("c.yaml");
    match Scenario::do_load(&unreadable).err() {
        Some(ScenarioError::Yaml { path, .. }) => assert_eq!(path, Some(unreadable)),
        _ => panic!("ErreurScenario::Yaml attendue pour un fichier YAML illisible"),
    }

    let absent = fixtures().join("valides").join("n_existe_pas.yaml");
    match Scenario::do_load(&absent).err() {
        Some(ScenarioError::Read { path, .. }) => assert_eq!(path, absent),
        _ => panic!("ErreurScenario::Lecture attendue pour un fichier absent"),
    }
}

// exigence: BRIEF-SEC-5
#[test]
fn debug_target_masked() {
    let target = Target::Netconf(NetconfTarget {
        host: "127.0.0.1".to_string(),
        port: ValueOrReference::DataValue(830),
        user: "admin".to_string(),
        password: "${NOS_REFERENCE_SECRETE}".to_string(),
        fingerprint: None,
        timeout_s: None,
    });
    let text = format!("{target:?}");
    assert!(
        !text.contains("NOS_REFERENCE_SECRETE"),
        "le mot de passe apparaît dans Debug : {text}"
    );
    assert!(text.contains("***"));
}

// ---------------------------------------------------------------------------------------
// Exécution
// ---------------------------------------------------------------------------------------

const STEPS_SUCCEEDED: &str = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: lire
    target: sim
    get-config:
      source: running
      filtre: filtre_interfaces.xml
    expected:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces>'
  - name: modifier
    target: sim
    edit-config:
      target: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu></interface></interfaces>'
    expected:
      ok: true
  - name: relire
    target: sim
    get-config:
      source: running
    expected:
      egal_xml: attendu_e1_mtu_9000.xml
  - name: patienter
    wait:
      secondes: 0
  - name: fermer
    target: sim
    close-session: {}
"#;

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_succeeded() {
    let tmp = Temp::new("reussi");
    let text = yaml("execute_succeeded", "", TARGET_SIM, STEPS_SUCCEEDED);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert_eq!(report.name, "execute_succeeded");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    assert_eq!(
        step_names(&report),
        vec![
            "ouvrir",
            "lire",
            "modifier",
            "relire",
            "patienter",
            "fermer"
        ]
    );
    assert_eq!(statuses(&report), vec![StepStatus::Successful; 6]);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn referenced_files() {
    let tmp = Temp::new("fichiers");
    let scenario = ok(
        Scenario::do_load(&fixtures().join("valides").join("avec_fichiers.yaml")),
        "chargement de valides/avec_fichiers.yaml",
    );
    let problems = scenario.verify();
    assert!(problems.is_empty(), "{:?}", messages(&problems));
    let _read = LOCK.read().await;
    let report = ok(execute(&scenario, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    assert_eq!(report.steps.len(), 7);
    assert!(
        tmp.path()
            .join("avant")
            .join("config")
            .join("sim.xml")
            .is_file()
    );
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_failure_then_not_executed() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: lire
    target: sim
    get-config:
      source: running
    expected:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"/>'
  - name: verifier_mtu
    target: sim
    get-config:
      source: running
    expected:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>'
  - name: modifier
    target: sim
    edit-config:
      target: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu></interface></interfaces>'
  - name: fermer
    target: sim
    close-session: {}
"#;
    let tmp = Temp::new("echec");
    let text = yaml("executer_echec", "", TARGET_SIM, steps);
    let report = ok(
        play(&text, &[], tmp.path()).await,
        "une attente fausse n'est pas une erreur",
    );
    assert!(!report.succeeded);
    let states = statuses(&report);
    assert_eq!(states.len(), 5);
    assert_eq!(states[0], StepStatus::Successful);
    assert_eq!(states[1], StepStatus::Successful);
    match &states[2] {
        StepStatus::Unsuccessful(reason) => {
            assert!(
                reason.contains("equal_xml") || reason.contains("<mtu>1</mtu>"),
                "la raison doit citer l'attente : {reason}"
            );
        }
        other => panic!("l'étape 3 doit échouer, obtenu {other:?}"),
    }
    assert_eq!(states[3], StepStatus::NotExecuted);
    assert_eq!(states[4], StepStatus::NotExecuted);
    assert_eq!(report.steps[2].name, "verifier_mtu");
}

fn step_locks(session_2: &str, datastore: &str, expected: &str) -> String {
    let model = r#"  - name: ouvrir_1
    target: sim
    connecter: {}
  - name: ouvrir_2
    target: sim
    session: s2
    connecter: {}
  - name: verrou_1
    target: sim
    lock:
      datastore: running
    expected:
      ok: true
  - name: verrou_2
    target: sim
    session: @SESSION@
    lock:
      datastore: @DATASTORE@
    expected:
@ATTENDU@"#;
    model
        .replace("@SESSION@", session_2)
        .replace("@DATASTORE@", datastore)
        .replace("@ATTENDU@", expected)
}

const ERROR_LOCK_DENIED: &str =
    "      erreur:\n        type: protocol\n        tag: lock-denied\n";

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_error() {
    let tmp = Temp::new("erreur");

    // le second lock est refusé : l'erreur attendue est observée
    let text = yaml(
        "expected_error",
        "",
        TARGET_SIM,
        &step_locks("s2", "running", ERROR_LOCK_DENIED),
    );
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    assert_eq!(statuses(&report), vec![StepStatus::Successful; 4]);

    // un autre tag que celui renvoyé : échec
    let text = yaml(
        "attendu_autre_tag",
        "",
        TARGET_SIM,
        &step_locks(
            "s2",
            "running",
            "      erreur:\n        type: protocol\n        tag: in-use\n",
        ),
    );
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[3].status),
        "{:?}",
        statuses(&report)
    );

    // ok: true alors que le serveur répond par une erreur : échec
    let text = yaml(
        "attendu_ok_mais_erreur",
        "",
        TARGET_SIM,
        &step_locks("s2", "running", "      ok: true\n"),
    );
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[3].status),
        "{:?}",
        statuses(&report)
    );

    // erreur attendue alors que l'opération réussit : échec
    let text = yaml(
        "attendu_erreur_absente",
        "",
        TARGET_SIM,
        &step_locks("s2", "candidate", ERROR_LOCK_DENIED),
    );
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[3].status),
        "{:?}",
        statuses(&report)
    );
}

fn scenario_capabilities(capabilities_target: &str, expected_values: &str) -> String {
    let targets =
        format!("cibles:\n  sim:\n    type: simulateur\n    capacites: [{capabilities_target}]\n");
    let steps = format!(
        "  - name: ouvrir\n    target: sim\n    connecter: {{}}\n    expected:\n      capacites_contiennent: [{expected_values}]\n"
    );
    yaml("expected_capabilities", "", &targets, &steps)
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_capabilities() {
    let tmp = Temp::new("capacites");

    let present_entries = scenario_capabilities(
        "",
        "\"urn:ietf:params:netconf:base:1.1\", \"urn:ietf:params:netconf:capability:candidate:1.0\"",
    );
    let report = ok(play(&present_entries, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));

    let newly_added = scenario_capabilities("\"urn:exemple:ajoutee\"", "\"urn:exemple:ajoutee\"");
    let report = ok(play(&newly_added, &[], tmp.path()).await, "exécution");
    assert!(
        report.succeeded,
        "les capacités de la cible doivent être annoncées : {:?}",
        statuses(&report)
    );

    let absent = scenario_capabilities(
        "",
        "\"urn:ietf:params:netconf:base:1.1\", \"urn:exemple:absente\"",
    );
    let report = ok(play(&absent, &[], tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    match &report.steps[0].status {
        StepStatus::Unsuccessful(reason) => {
            assert!(
                reason.contains("urn:exemple:absente"),
                "la raison doit citer la capacité : {reason}"
            );
        }
        other => panic!("l'étape doit échouer, obtenu {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_config() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: capturer_sim1
    target: sim
    capturer:
      config:
        datastore: running
      to: nous/config/sim1.xml
"#;
    let tmp = Temp::new("capture-config");
    let text = yaml("capture_config", "", TARGET_SIM, steps);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    let written = tmp.path().join("nous").join("config").join("sim1.xml");
    assert!(written.is_file(), "capture absente : {}", written.display());
    let capture = ok(NodeXml::parse(&read_file(&written)), "XML capturé");
    let initial = ok(
        NodeXml::parse(&read_file(
            &fixtures().join("fichiers").join("config_initiale.xml"),
        )),
        "configuration initiale",
    );
    assert_eq!(capture.name, "data");
    assert_eq!(capture, initial);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_response_selector() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: ecrire_note
    target: sim
    edit-config:
      target: running
      config: '<note xmlns="urn:nos:test:note">&lt;a xmlns=&quot;urn:nos:test:cap&quot;&gt;&lt;b&gt;1&lt;/b&gt;&lt;/a&gt;</note>'
    expected:
      ok: true
  - name: lire
    target: sim
    rpc:
      xml: '<get-config><source><running/></source></get-config>'
    expected:
      ok: true
  - name: capturer_note
    capturer:
      reponse:
        etape: lire
        selecteur: /data/note
        texte_xml: true
      to: nous/reponse/note.xml
"#;
    let tmp = Temp::new("capture-reponse");
    let text = yaml("capturer_reponse", "", TARGET_SIM, steps);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    let written = tmp.path().join("nous").join("reponse").join("note.xml");
    let content = read_file(&written);
    assert!(
        !content.contains("&lt;"),
        "le XML doit être désérialisé : {content}"
    );
    let lu = ok(NodeXml::parse(&content), "XML capturé");
    let expected = ok(
        NodeXml::parse(r#"<a xmlns="urn:nos:test:cap"><b>1</b></a>"#),
        "XML attendu",
    );
    assert_eq!(lu, expected);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_log() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: lire
    target: sim
    get-config:
      source: running
  - name: capturer_echanges
    target: sim
    capturer:
      journal: {}
      to: nous/echanges/sim1.yaml
"#;
    let tmp = Temp::new("capture-journal");
    let text = yaml("capture_log", "", TARGET_SIM, steps);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    let written = tmp.path().join("nous").join("echanges").join("sim1.yaml");
    let log = ok(
        log_from_yaml(&read_file(&written)),
        "journal capturé",
    );
    assert!(!log.is_empty());

    // vue équipement : Recu = reçu par l'équipement (les requêtes), Envoye = envoyé par lui
    let root = |xml: &str| ok(NodeXml::parse(xml), "message du journal").name;
    let received_list: Vec<String> = log
        .iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| root(&m.xml))
        .collect();
    let sent_all: Vec<String> = log
        .iter()
        .filter(|m| m.direction == Direction::Sent)
        .map(|m| root(&m.xml))
        .collect();
    assert!(
        received_list.iter().any(|r| r == "rpc"),
        "aucune requête reçue : {received_list:?}"
    );
    assert!(
        sent_all.iter().any(|r| r == "rpc-reply"),
        "aucune réponse envoyée : {sent_all:?}"
    );
    assert!(
        received_list.iter().all(|r| r == "rpc" || r == "hello"),
        "sens inversé : l'équipement ne reçoit que des requêtes et le <hello> du client : {received_list:?}"
    );
    assert!(
        sent_all.iter().all(|r| r == "rpc-reply" || r == "hello"),
        "sens inversé : l'équipement n'envoie que des réponses et son <hello> : {sent_all:?}"
    );
    let request = some(
        log
            .iter()
            .position(|m| m.direction == Direction::Received && m.xml.contains("get-config")),
        "get-config reçu",
    );
    let response = some(
        log
            .iter()
            .position(|m| m.direction == Direction::Sent && m.xml.contains("rpc-reply")),
        "rpc-reply envoyé",
    );
    assert!(request < response, "la requête précède sa réponse");
    for m in log
        .iter()
        .filter(|m| m.xml.contains("<hello") || m.xml.contains(":hello"))
    {
        let with_session = m.xml.contains("session-id");
        assert_eq!(
            with_session,
            m.direction == Direction::Sent,
            "seul le <hello> du serveur porte un <session-id> : {:?}",
            m.direction
        );
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_reused() {
    let targets = "cibles:\n  a:\n    type: simulateur\n    config_initiale: config_initiale.xml\n    schema: schema.yaml\n  b:\n    type: simulateur\n    schema: schema.yaml\n";
    let steps = r#"  - name: ouvrir_a
    target: a
    connecter: {}
  - name: ouvrir_b
    target: b
    connecter: {}
  - name: capturer_a
    target: a
    capturer:
      config:
        datastore: running
      to: a/config/s1.xml
  - name: reprendre
    target: b
    edit-config:
      target: running
      config: capture:a/config/s1.xml
    expected:
      ok: true
  - name: verifier_b
    target: b
    get-config:
      source: running
    expected:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces>'
"#;
    let tmp = Temp::new("capture-reutilisee");
    let text = yaml("capture_reused", "", targets, steps);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    assert_eq!(statuses(&report), vec![StepStatus::Successful; 5]);

    // une capture jamais écrite est signalée par le contrôle statique
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: reprendre
    target: sim
    edit-config:
      target: running
      config: capture:inexistant.xml
"#;
    let scenario = parse_files(&yaml("capture_inexistante", "", TARGET_SIM, steps));
    let problems = scenario.verify();
    assert!(
        has_step(&problems, "reprendre"),
        "le contrôle doit viser l'étape « reprendre » : {:?}",
        messages(&problems)
    );
}

// ---------------------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn variables() {
    let supplement = "variables:\n  INTERFACE: e1\n  DOUBLE: depuis_variables\n";
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: modifier
    target: sim
    edit-config:
      target: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>${INTERFACE}</name><mtu>${NOS_Y}</mtu><description>${DOUBLE}</description></interface></interfaces>'
    expected:
      ok: true
  - name: relire
    target: sim
    get-config:
      source: running
    expected:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu><description>depuis_variables</description></interface></interfaces>'
  - name: patienter
    wait:
      secondes: "${NOS_SECONDES}"
"#;
    let tmp = Temp::new("variables");
    let text = yaml("variables", supplement, TARGET_SIM, steps);
    let env = [
        ("NOS_Y", "9000"),
        ("DOUBLE", "depuis_environnement"),
        ("NOS_SECONDES", "0"),
    ];
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(
        report.succeeded,
        "`variables` du scénario l'emporte sur l'environnement : {:?}",
        statuses(&report)
    );
    assert_eq!(statuses(&report), vec![StepStatus::Successful; 4]);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_variable() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: modifier
    target: sim
    edit-config:
      target: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>${NOS_ABSENT}</mtu></interface></interfaces>'
"#;
    let tmp = Temp::new("variable-manquante");
    let text = yaml("missing_variable", "", TARGET_SIM, steps);
    let outcome = play(&text, &[("NOS_AUTRE", "1")], tmp.path()).await;
    assert_eq!(
        outcome.clone().err(),
        Some(ScenarioError::MissingVariable {
            name: "NOS_ABSENT".to_string()
        })
    );
    assert_eq!(exit_code(&[outcome]), 3);
}

fn scenario_netconf(name: &str, port: &str, fingerprint: &str, steps: &str) -> String {
    let targets = format!(
        "cibles:\n  equip:\n    type: netconf\n    hote: 127.0.0.1\n    port: {port}\n    user: \"${{NOS_TEST_UTILISATEUR}}\"\n    mot_de_passe: \"${{NOS_TEST_MOT_DE_PASSE}}\"\n{fingerprint}    timeout_s: 10\n"
    );
    yaml(name, "", &targets, steps)
}

const OPEN_EXPECTED_FAILURE: &str = r#"  - name: ouvrir
    target: equip
    connecter: {}
    expected:
      echec_connexion: true
"#;

const OPEN_SIMPLE: &str = r#"  - name: ouvrir
    target: equip
    connecter: {}
"#;

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reference_not_convertible() {
    let tmp = Temp::new("non-convertible");
    let text = scenario_netconf(
        "reference_not_convertible",
        "\"${NOS_TEST_PORT}\"",
        "",
        OPEN_SIMPLE,
    );
    let password = random("m");
    let env = [
        ("NOS_TEST_PORT", "abc"),
        ("NOS_TEST_UTILISATEUR", "admin"),
        ("NOS_TEST_MOT_DE_PASSE", password.as_str()),
    ];
    match play(&text, &env, tmp.path()).await.err() {
        Some(ScenarioError::Execution { step, reason }) => {
            assert_eq!(step, "ouvrir");
            assert!(
                reason.contains("abc"),
                "la valeur fautive doit être citée : {reason}"
            );
        }
        _ => panic!("ErreurScenario::Execution attendue pour un port « abc »"),
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_target() {
    let tmp = Temp::new("injoignable");
    let port = port_closed().to_string();
    let password = random("m");
    let env = [
        ("NOS_TEST_UTILISATEUR", "admin"),
        ("NOS_TEST_MOT_DE_PASSE", password.as_str()),
    ];
    let text = scenario_netconf("unreachable_target", &port, "", OPEN_SIMPLE);
    let outcome = play(&text, &env, tmp.path()).await;
    match outcome.clone().err() {
        Some(ScenarioError::Execution { step, .. }) => assert_eq!(step, "ouvrir"),
        _ => panic!("ErreurScenario::Execution attendue pour une cible injoignable"),
    }
    assert_eq!(exit_code(&[outcome]), 3);

    // la même panne, attendue : l'étape réussit
    let text = scenario_netconf("echec_connexion_attendu", &port, "", OPEN_EXPECTED_FAILURE);
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_netconf_target() {
    let _read = LOCK.read().await;
    let tmp = Temp::new("externe");
    let (sim, user, password) = start_sim().await;
    let port = sim.address().port().to_string();
    let fingerprint = sim.fingerprint_host_key();
    let correct = format!("    fingerprint: \"{fingerprint}\"\n");
    let spurious = format!("    fingerprint: \"SHA256:{}\"\n", "A".repeat(43));
    let wrong_password = random("faux");
    let env_good = [
        ("NOS_TEST_UTILISATEUR", user.as_str()),
        ("NOS_TEST_MOT_DE_PASSE", password.as_str()),
    ];
    let env_bad = [
        ("NOS_TEST_UTILISATEUR", user.as_str()),
        ("NOS_TEST_MOT_DE_PASSE", wrong_password.as_str()),
    ];
    let play_netconf = |name: &str, fingerprint: &str, steps: &str, env: &[(&str, &str)]| {
        let scenario = parse_files(&scenario_netconf(name, &port, fingerprint, steps));
        let problems = scenario.verify();
        assert!(problems.is_empty(), "{:?}", messages(&problems));
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let captures = tmp.path().to_path_buf();
        async move {
            let pairs: Vec<(&str, &str)> =
                env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            execute(&scenario, &pairs, &captures).await
        }
    };

    // connexion normale avec l'empreinte exacte
    let steps = r#"  - name: ouvrir
    target: equip
    connecter: {}
    expected:
      capacites_contiennent: ["urn:ietf:params:netconf:base:1.1"]
  - name: lire
    target: equip
    get-config:
      source: running
    expected:
      ok: true
  - name: fermer
    target: equip
    close-session: {}
"#;
    let report = ok(
        play_netconf("externe_normale", &correct, steps, &env_good).await,
        "exécution",
    );
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    wait_sessions_closed(&sim).await;

    // mauvaise empreinte, échec attendu
    let report = ok(
        play_netconf("externe_empreinte", &spurious, OPEN_EXPECTED_FAILURE, &env_good).await,
        "exécution",
    );
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));

    // mauvais mot de passe, échec attendu
    let report = ok(
        play_netconf(
            "externe_mot_de_passe",
            "",
            OPEN_EXPECTED_FAILURE,
            &env_bad,
        )
        .await,
        "exécution",
    );
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));

    // connexion réussie alors que l'échec était attendu : l'étape échoue, la session est fermée
    let report = ok(
        play_netconf(
            "externe_echec_inattendu",
            &correct,
            OPEN_EXPECTED_FAILURE,
            &env_good,
        )
        .await,
        "exécution",
    );
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[0].status),
        "{:?}",
        statuses(&report)
    );
    wait_sessions_closed(&sim).await;
    sim.stop().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn program() {
    let steps = r#"  - name: demarrer_sans_identifiants
    programme:
      name: nos-sim
      arguments: ["--ecoute", "127.0.0.1:0"]
    expected:
      code_sortie: 2
      sortie_contient: ["NOS_SIM_MOT_DE_PASSE"]
"#;
    let tmp = Temp::new("programme");
    // environnement minimal (contrat §15.3), indépendant de celui du processus de test
    let env = [("PATH", "/usr/bin:/bin"), ("HOME", "/tmp")];
    let text = yaml("programme", "", TARGET_SIM, steps);
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(
        report.succeeded,
        "nos-sim sans identifiants doit refuser de démarrer (code 2) : {:?}",
        statuses(&report)
    );

    // un code de sortie différent de celui observé fait échouer l'étape
    let bad_code = steps.replace("code_sortie: 2", "code_sortie: 0");
    let text = yaml("programme_mauvais_code", "", TARGET_SIM, &bad_code);
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[0].status),
        "{:?}",
        statuses(&report)
    );

    // un texte absent de la sortie fait échouer l'étape
    let bad_text = steps.replace("NOS_SIM_MOT_DE_PASSE", "texte-qui-ne-figure-nulle-part");
    let text = yaml("programme_mauvais_texte", "", TARGET_SIM, &bad_text);
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    assert!(
        is_failed(&report.steps[0].status),
        "{:?}",
        statuses(&report)
    );
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_complete() {
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: verrouiller
    target: sim
    lock:
      datastore: candidate
    expected:
      ok: true
  - name: copier
    target: sim
    copy-config:
      target: candidate
      source: '<running/>'
    expected:
      ok: true
  - name: modifier
    target: sim
    edit-config:
      target: candidate
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
    expected:
      ok: true
  - name: lire_candidate
    target: sim
    get-config:
      source: candidate
    expected:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
  - name: valider
    target: sim
    commit: {}
    expected:
      ok: true
  - name: lire_tout
    target: sim
    get: {}
    expected:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
  - name: modifier_encore
    target: sim
    edit-config:
      target: candidate
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e3</name><mtu>1</mtu></interface></interfaces>'
  - name: annuler
    target: sim
    discard-changes: {}
    expected:
      ok: true
  - name: deverrouiller
    target: sim
    unlock:
      datastore: candidate
    expected:
      ok: true
  - name: delete
    target: sim
    delete-config:
      datastore: candidate
    expected:
      ok: true
  - name: fermer
    target: sim
    close-session: {}
"#;
    let tmp = Temp::new("operations");
    let text = yaml("operations_complete", "", TARGET_SIM, steps);
    let report = ok(play(&text, &[], tmp.path()).await, "exécution");
    assert!(report.succeeded, "étapes : {:?}", statuses(&report));
    assert_eq!(statuses(&report), vec![StepStatus::Successful; 12]);
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_not_disclosed() {
    let secret = random("secret");
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: verifier_secret
    target: sim
    get-config:
      source: running
    expected:
      egal_xml: '<note xmlns="urn:nos:test:note">${NOS_TEST_MOT_DE_PASSE}</note>'
  - name: fermer
    target: sim
    close-session: {}
"#;
    let tmp = Temp::new("secret");
    let text = yaml("secret_not_disclosed", "", TARGET_SIM, steps);
    let env = [("NOS_TEST_MOT_DE_PASSE", secret.as_str())];
    let report = ok(play(&text, &env, tmp.path()).await, "exécution");
    assert!(!report.succeeded);
    match &report.steps[1].status {
        StepStatus::Unsuccessful(reason) => {
            assert!(
                !reason.contains(&secret),
                "la raison de l'échec divulgue le secret"
            );
        }
        other => panic!("l'étape doit échouer, obtenu {other:?}"),
    }
    assert_eq!(report.steps[2].status, StepStatus::NotExecuted);
    assert!(
        !report.to_yaml().contains(&secret),
        "le rapport divulgue le secret"
    );
}

// ---------------------------------------------------------------------------------------
// Ressources libérées
// ---------------------------------------------------------------------------------------

/// Inodes des sockets ouverts par ce processus.
fn process_sockets() -> BTreeSet<u64> {
    let mut inodes = BTreeSet::new();
    for entry in ok(
        std::fs::read_dir("/proc/self/fd"),
        "lecture de /proc/self/fd",
    ) {
        let Ok(entry) = entry else { continue };
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let text = target.to_string_lossy().into_owned();
        let number_value = text
            .strip_prefix("socket:[")
            .and_then(|remains| remains.strip_suffix(']'))
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(inode) = number_value {
            inodes.insert(inode);
        }
    }
    inodes
}

/// Ports TCP (IPv4) en écoute dont le socket appartient à ce processus.
fn listening_ports() -> BTreeSet<u16> {
    let inodes = process_sockets();
    let table = ok(
        std::fs::read_to_string("/proc/net/tcp"),
        "lecture de /proc/net/tcp",
    );
    let mut ports = BTreeSet::new();
    for line in table.lines().skip(1) {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 10 || columns[3] != "0A" {
            continue;
        }
        let Ok(inode) = columns[9].parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        if let Some((_, port)) = columns[1].split_once(':')
            && let Ok(port) = u16::from_str_radix(port, 16)
        {
            ports.insert(port);
        }
    }
    ports
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn released_resources() {
    let _exclusive = LOCK.write().await;
    let prior = listening_ports();
    let steps = r#"  - name: ouvrir
    target: sim
    connecter: {}
  - name: patienter
    wait:
      secondes: 1
  - name: verifier_echec
    target: sim
    get-config:
      source: running
    expected:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>'
  - name: fermer
    target: sim
    close-session: {}
"#;
    let tmp = Temp::new("liberees");
    let scenario = parse_files(&yaml("released_resources", "", TARGET_SIM, steps));
    let finished = Arc::new(AtomicBool::new(false));
    let (outcome, seen_items) = tokio::join!(
        async {
            let r = execute(&scenario, &[], tmp.path()).await;
            finished.store(true, Ordering::SeqCst);
            r
        },
        async {
            let mut seen_items: BTreeSet<u16> = BTreeSet::new();
            while !finished.load(Ordering::SeqCst) {
                seen_items.extend(listening_ports().difference(&prior).copied());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            seen_items
        }
    );
    let report = ok(outcome, "exécution");
    assert!(!report.succeeded);
    let states = statuses(&report);
    assert_eq!(states[0], StepStatus::Successful);
    assert_eq!(states[1], StepStatus::Successful);
    assert!(is_failed(&states[2]), "{states:?}");
    assert_eq!(states[3], StepStatus::NotExecuted);
    assert!(
        !seen_items.is_empty(),
        "aucun port d'écoute du simulateur interne n'a été observé pendant l'exécution"
    );
    for port in &seen_items {
        let start = Instant::now();
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", *port))
                .await
                .is_err()
            {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "le port {port} du simulateur est encore ouvert après l'exécution"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let start = Instant::now();
    while listening_ports() != prior {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "des ports d'écoute restent ouverts : {:?}",
            listening_ports()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Codes de sortie, dossiers, rapports
// ---------------------------------------------------------------------------------------

type Outcome = Result<ScenarioReport, ScenarioError>;

fn report_succeeded() -> Outcome {
    Ok(ScenarioReport {
        name: "r".to_string(),
        succeeded: true,
        steps: Vec::new(),
    })
}

fn report_failed() -> Outcome {
    Ok(ScenarioReport {
        name: "r".to_string(),
        succeeded: false,
        steps: Vec::new(),
    })
}

fn invalid_error() -> Outcome {
    Err(ScenarioError::Invalid {
        path: None,
        problems: Vec::new(),
    })
}

fn yaml_error() -> Outcome {
    Err(ScenarioError::Yaml {
        path: None,
        message: "x".to_string(),
    })
}

fn read_error() -> Outcome {
    Err(ScenarioError::Read {
        path: PathBuf::from("x"),
        reason: "x".to_string(),
    })
}

fn variable_error() -> Outcome {
    Err(ScenarioError::MissingVariable {
        name: "X".to_string(),
    })
}

fn execution_error() -> Outcome {
    Err(ScenarioError::Execution {
        step: "e".to_string(),
        reason: "x".to_string(),
    })
}

fn write_failure() -> Outcome {
    Err(ScenarioError::Write {
        path: PathBuf::from("x"),
        reason: "x".to_string(),
    })
}

// exigence: BRIEF-TEST-4
#[test]
fn exit_codes() {
    assert_eq!(exit_code(&[]), 0, "liste vide");
    assert_eq!(exit_code(&[report_succeeded()]), 0);
    assert_eq!(exit_code(&[report_failed()]), 1);
    assert_eq!(exit_code(&[invalid_error()]), 2);
    assert_eq!(exit_code(&[yaml_error()]), 2);
    assert_eq!(exit_code(&[read_error()]), 2);
    assert_eq!(exit_code(&[variable_error()]), 3);
    assert_eq!(exit_code(&[execution_error()]), 3);
    assert_eq!(exit_code(&[write_failure()]), 3);

    // le plus grand code l'emporte, quel que soit l'ordre
    assert_eq!(exit_code(&[report_succeeded(), report_failed()]), 1);
    assert_eq!(exit_code(&[report_failed(), report_succeeded()]), 1);
    assert_eq!(exit_code(&[report_failed(), invalid_error()]), 2);
    assert_eq!(exit_code(&[invalid_error(), report_failed()]), 2);
    assert_eq!(exit_code(&[invalid_error(), variable_error()]), 3);
    assert_eq!(exit_code(&[variable_error(), invalid_error()]), 3);
    assert_eq!(exit_code(&[execution_error(), report_failed()]), 3);
    assert_eq!(exit_code(&[report_failed(), write_failure()]), 3);
    assert_eq!(
        exit_code(&[
            report_succeeded(),
            report_failed(),
            yaml_error(),
            report_succeeded()
        ]),
        2
    );
    assert_eq!(
        exit_code(&[
            read_error(),
            report_succeeded(),
            execution_error(),
            report_failed()
        ]),
        3
    );
    assert_eq!(exit_code(&[report_succeeded(), report_succeeded()]), 0);
}

// exigence: BRIEF-TEST-4
#[test]
fn load_folder_order() {
    let folder = fixtures().join("dossier_ordre");
    let scenarios = ok(Scenario::load_folder(&folder), "chargement du dossier");
    // a.yaml avant b.yaml (ordre des fichiers, pas des noms de scénarios) ; le sous-dossier,
    // dont le fichier est illisible, et le fichier .txt sont ignorés
    let names: Vec<&str> = scenarios.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["zz_a", "aa_b"]);
    assert!(
        scenarios
            .iter()
            .all(|s| s.folder.ends_with("dossier_ordre"))
    );

    // un dossier inexistant est une erreur de lecture
    let absent = fixtures().join("n_existe_pas");
    match Scenario::load_folder(&absent).err() {
        Some(ScenarioError::Read { path, .. }) => assert_eq!(path, absent),
        _ => panic!("ErreurScenario::Lecture attendue pour un dossier absent"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn report_yaml() {
    let report = ScenarioReport {
        name: "rapport_demo".to_string(),
        succeeded: false,
        steps: vec![
            StepResult {
                name: "ouvrir".to_string(),
                status: StepStatus::Successful,
                duration_ms: 12,
            },
            StepResult {
                name: "lire".to_string(),
                status: StepStatus::Unsuccessful("attendu egal_xml non satisfait".to_string()),
                duration_ms: 7,
            },
            StepResult {
                name: "fermer".to_string(),
                status: StepStatus::NotExecuted,
                duration_ms: 0,
            },
        ],
    };
    let text = report.to_yaml();
    let value: yaml_serde::Value = ok(yaml_serde::from_str(&text), "YAML du rapport");
    assert_eq!(
        value.get("nom").and_then(|v| v.as_str()),
        Some("rapport_demo")
    );
    assert_eq!(value.get("reussi").and_then(|v| v.as_bool()), Some(false));
    let steps = some(
        value.get("etapes").and_then(|v| v.as_sequence()),
        "liste des étapes",
    );
    assert_eq!(steps.len(), 3);

    let field = |i: usize, key: &str| {
        steps[i]
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    assert_eq!(field(0, "nom").as_deref(), Some("ouvrir"));
    assert_eq!(field(0, "statut").as_deref(), Some("reussie"));
    assert_eq!(steps[0].get("duree_ms").and_then(|v| v.as_u64()), Some(12));
    assert!(steps[0].get("message").is_none());

    assert_eq!(field(1, "nom").as_deref(), Some("lire"));
    assert_eq!(field(1, "statut").as_deref(), Some("echouee"));
    assert_eq!(steps[1].get("duree_ms").and_then(|v| v.as_u64()), Some(7));
    assert_eq!(
        field(1, "message").as_deref(),
        Some("attendu egal_xml non satisfait")
    );

    assert_eq!(field(2, "nom").as_deref(), Some("fermer"));
    assert_eq!(field(2, "statut").as_deref(), Some("non_executee"));
    assert_eq!(steps[2].get("duree_ms").and_then(|v| v.as_u64()), Some(0));
    assert!(steps[2].get("message").is_none());
}

// ---------------------------------------------------------------------------------------
// Binaire nos-scenario
// ---------------------------------------------------------------------------------------

/// Lance une commande ; renvoie le code de sortie et les sorties standard et d'erreur.
fn launch(command: &mut Command) -> (i32, String) {
    let output = ok(command.output(), "lancement de nos-scenario");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (some(output.status.code(), "code de sortie"), text)
}

fn nos_scenario() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
}

// exigence: BRIEF-TEST-4
#[test]
fn binary_verify() {
    let valid_items = fixtures().join("valides");
    let (code, text) = launch(nos_scenario().arg("--verify").arg(&valid_items));
    assert_eq!(code, 0, "--verify valides/ : {text}");

    let invalid_items = fixtures().join("invalides");
    let (code, text) = launch(nos_scenario().arg("--verify").arg(&invalid_items));
    assert_eq!(code, 2, "--verify invalides/ : {text}");
    assert!(
        text.contains("action_inconnue.yaml"),
        "la sortie doit citer le chemin du fichier invalide : {text}"
    );

    let (code, text) = launch(
        nos_scenario()
            .arg("--verify")
            .arg(valid_items.join("simple.yaml")),
    );
    assert_eq!(code, 0, "{text}");

    let (code, text) = launch(
        nos_scenario()
            .arg("--verify")
            .arg(invalid_items.join("etapes_doublees.yaml")),
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("etapes_doublees.yaml"), "{text}");
    assert!(
        text
            .lines()
            .any(|l| l.contains("etapes_doublees.yaml") && l.contains("lire")),
        "une ligne doit citer le fichier et l'étape en double : {text}"
    );

    let (code, text) = launch(
        nos_scenario()
            .arg("--verify")
            .arg(invalid_items.join("mot_de_passe_litteral.yaml")),
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("mot_de_passe_litteral.yaml"), "{text}");
}

// exigence: BRIEF-TEST-4
#[test]
fn binary_execution() {
    let tmp = Temp::new("binaire");
    let report = tmp.path().join("r.yaml");
    let captures = tmp.path().join("captures");
    let (code, text) = launch(
        nos_scenario()
            .current_dir(tmp.path())
            .arg("--rapport")
            .arg(&report)
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("valides").join("simple.yaml")),
    );
    assert_eq!(code, 0, "{text}");
    assert!(
        text.lines().any(|l| l.trim() == "OK lecture_simple"),
        "ligne « OK lecture_simple » attendue : {text}"
    );
    assert!(report.is_file(), "rapport absent : {}", report.display());
    let content = read_file(&report);
    assert!(content.contains("lecture_simple"), "{content}");
    assert!(content.contains("succeeded: true"), "{content}");
    let _: yaml_serde::Value = ok(yaml_serde::from_str(&content), "YAML du rapport");

    let (code, text) = launch(
        nos_scenario()
            .current_dir(tmp.path())
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("valides").join("echec_attendu.yaml")),
    );
    assert_eq!(code, 1, "{text}");
    assert!(
        text
            .lines()
            .any(|l| l.trim_start().starts_with("ECHEC echec_attendu étape lire")),
        "ligne « ECHEC echec_attendu étape lire » attendue : {text}"
    );

    let (code, text) = launch(
        nos_scenario()
            .current_dir(tmp.path())
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("invalides").join("version_2.yaml")),
    );
    assert_eq!(code, 2, "{text}");
}
