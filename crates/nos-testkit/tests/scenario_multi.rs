//! Acceptance tests (WP521T) of the steps `gnmi` and `kit` of `nos-scenario`, and of the
//! syntax check (`--verify`) that knows them.
//!
//! These tests are RED as long as WP521 is not done: the J4 engine knows neither the
//! `gnmi` action, nor the `kit` action, nor the `simulator-gnmi` target.
//!
//! # Scenario format that WP521 must accept (fixed by these tests)
//!
//! The WP502 contract names the steps `gnmi` and `kit` without giving their YAML
//! syntax: it is fixed here, by the fixtures of `fixtures/scenario_multi/` and by the inline texts.
//!
//! - Target `type: simulator-gnmi`: a gNMI simulator of `sim_gnmi` launched in the process
//!   by the engine (TLS generated on the fly, loopback, random
//!   identifiers). Optional keys: `data_initial` (origin -> JSON tree RFC
//!   7951), `mode_datastore` (`standard`, `state-reflete`, `reading-sole`). No `connect` step is needed.
//! - Step `gnmi`: a single subcommand among
//!   - `get: {paths: [...], encoding: json_ietf|json|proto}` (`paths` non-empty);
//!   - `set: {delete: [path], replace: [{path, value}], refresh: [{path, value}]}`;
//!   - `capabilities: {}`. The paths are gNMI `[origin:]/a/b[k=v]` text; `Scenario::verify`
//!     parses them without network (malformed
//!     path: problem that names the step).
//! - Expected result of a `gnmi` step (in addition to `ok`): `values` (list of JSON
//!   values, one per requested path, in order), `code_grpc` (gRPC name: `NOT_FOUND`...), `grpc_contains_message`
//!   (list of texts), `version_gnmi`, `encodings_contain`. An unknown code name, or an expectation that makes
//!   no sense for the subcommand (`values` on a `set`), is refused by `Scenario::verify` (cautious
//!   choice: the syntax check must catch everything without network). Without `code_grpc`,
//!   a gRPC error makes the step fail; with `code_grpc`, a success makes the step fail. The
//!   failure message names the expected code and the obtained code.
//! - Step `kit`: `kit: {profile: <folder relative at scénario>, checks: [KIT-01, ...]}`, `target` mandatory. Partial audit (`OptionsAudit::checks`): a
//!   partial audit does not touch the registry. Expected: `verdicts_kit` (code
//!   -> `succeeded`|`echoue`|`non-applicable`) and `level_reached`. Without expectation, the step
//!   succeeds if no requested check fails; otherwise it fails and its
//!   message cites the code of the faulty check (`KIT-02`...). With `verdicts_kit`,
//!   each verdict must be equal; a drift names the check.
//!
//! Every target is an in-process simulator: everything happens in-process, on
//! loopback. The test profiles are invented (no brand, no vendor model).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    OptionsExecution, Problem, Scenario, ScenarioError, ScenarioReport, StepStatus,
};

// ---------------------------------------------------------------------------------------
// General helpers (no unwrap or expect)
// ---------------------------------------------------------------------------------------

/// Unwraps a `Result` while citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Unwraps a `Option` while citing the context.
fn some<T>(option: Option<T>, context: &str) -> T {
    option.unwrap_or_else(|| panic!("{context} : valeur absente"))
}

/// Bounds the duration of a test: a block becomes a failure (wide margin: loaded machine).
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Random name (hexadecimal) preceded by `path_prefix`.
fn random(path_prefix: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{path_prefix}{:016x}", h.finish())
}

/// Temporary folder deleted at the end of the test.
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
        .join("scenario_multi")
}

fn options(captures: &Path) -> OptionsExecution {
    OptionsExecution {
        folder_captures: captures.to_path_buf(),
        environment: BTreeMap::new(),
        folder_binaries: None,
    }
}

fn messages(problems: &[Problem]) -> Vec<String> {
    problems.iter().map(|p| p.message.clone()).collect()
}

fn statuses(report: &ScenarioReport) -> Vec<StepStatus> {
    report.steps.iter().map(|e| e.status.clone()).collect()
}

fn step_names(report: &ScenarioReport) -> Vec<&str> {
    report.steps.iter().map(|e| e.name.as_str()).collect()
}

/// Failure message of the step `name` (panics if it did not fail).
fn failure_of(report: &ScenarioReport, name: &str) -> String {
    let step = some(
        report.steps.iter().find(|e| e.name == name),
        &format!("étape {name} absente du rapport"),
    );
    match &step.status {
        StepStatus::Unsuccessful(message) => message.clone(),
        other => panic!("l'étape {name} devait échouer : {other:?}"),
    }
}

/// Loads a fixture scenario, checks that it has no problem, then plays it.
async fn play_fixture(relative: &str) -> ScenarioReport {
    let path = fixtures().join(relative);
    let scenario = ok(Scenario::do_load(&path), "chargement de la fixture");
    let problems = scenario.verify();
    assert!(
        problems.is_empty(),
        "verify() sur {relative} : {:?}",
        messages(&problems)
    );
    let tmp = Temp::new("multi_captures_");
    ok(
        bound(scenario.execute(&options(tmp.path()))).await,
        "exécution du scénario",
    )
}

/// Parses and plays a scenario text; `folder` is the base of the relative paths.
async fn play_text(text: &str, folder: &Path) -> ScenarioReport {
    let scenario = ok(Scenario::parse(text, folder), "analyse du texte");
    let problems = scenario.verify();
    assert!(
        problems.is_empty(),
        "verify() sur un texte de test : {:?}",
        messages(&problems)
    );
    let tmp = Temp::new("multi_captures_");
    ok(
        bound(scenario.execute(&options(tmp.path()))).await,
        "exécution du scénario",
    )
}

/// Problems of a file, whether they come from parsing or from `verify`.
fn file_problems(path: &Path) -> Vec<Problem> {
    match Scenario::do_load(path) {
        Err(ScenarioError::Invalid { problems, .. }) => problems,
        Err(other) => panic!("{} : erreur inattendue {other:?}", path.display()),
        Ok(scenario) => scenario.verify(),
    }
}

// ---------------------------------------------------------------------------------------
// Scenario texts
// ---------------------------------------------------------------------------------------

const HEADER: &str = "version: 1\ndescription: \"scénario de test\"\nexigences: [BRIEF-TEST-4]\n";

const TARGET_DEVICE: &str = "cibles:
  eq:
    type: simulateur-gnmi
    donnees_initiales:
      openconfig:
        interfaces:
          interface:
            - name: eth1
              config: {name: eth1, mtu: 1500, description: lien}
";

const MTU: &str = "openconfig:/interfaces/interface[name=eth1]/config/mtu";

fn scenario_text(name: &str, targets: &str, steps: &str) -> String {
    format!("{HEADER}name: {name}\n{targets}steps:\n{steps}")
}

/// Step `get` on the MTU with the expectation `expected` (already indented by 6 spaces).
fn get_mtu(name: &str, expected: &str) -> String {
    format!(
        "  - name: {name}\n    target: eq\n    gnmi:\n      get:\n        chemins: [\"{MTU}\"]\n    expected:\n{expected}"
    )
}

/// Step `set` that sets the MTU to `value`.
fn set_mtu(name: &str, value: u32, expected: &str) -> String {
    format!(
        "  - name: {name}\n    target: eq\n    gnmi:\n      set:\n        mettre_a_jour:\n          - {{path: \"{MTU}\", value: {value}}}\n    expected:\n{expected}"
    )
}

/// Nominal profile of the fixture, copied into `folder/profiles/<name>/`.
fn copy_nominal_profile(folder: &Path, name: &str) -> PathBuf {
    let source = fixtures()
        .join("valides")
        .join("profils")
        .join("nominal")
        .join("profil.yaml");
    let target = folder.join("profils").join(name);
    ok(
        std::fs::create_dir_all(&target),
        "création du dossier de profil",
    );
    // J5 contract (profil.rs, WP501): the folder of a profile carries
    // its `name`; the copy therefore renames the profile as its folder.
    let text = ok(
        std::fs::read_to_string(&source),
        "lecture du profil nominal",
    );
    assert_eq!(
        text.matches("\nname: nominal\n").count(),
        1,
        "nom du profil nominal"
    );
    ok(
        std::fs::write(
            target.join("profil.yaml"),
            text.replace("\nname: nominal\n", &format!("\nname: {name}\n")),
        ),
        "copie du profil nominal",
    );
    target
}

fn step_kit(name: &str, profile: &str, checks: &str, expected: &str) -> String {
    format!(
        "  - name: {name}\n    target: eq\n    kit:\n      profile: {profile}\n      controles: [{checks}]\n{expected}"
    )
}

// ---------------------------------------------------------------------------------------
// gNMI: Get, Set, expected error, Capabilities
// ---------------------------------------------------------------------------------------

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn g01_get_expected_value() {
    let report = play_fixture("valides/gnmi_get_valeur.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(
        step_names(&report),
        [
            "lire_mtu",
            "lire_deux_chemins_dans_l_ordre",
            "lire_conteneur"
        ]
    );
    assert!(
        statuses(&report)
            .iter()
            .all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );

    // A wrong expected value makes the faulty step fail; the following ones are not played.
    let steps = format!(
        "{}{}",
        get_mtu("mauvaise_valeur", "      valeurs: [1501]\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let report =
        play_text_without_verify(&scenario_text("valeur_fausse", TARGET_DEVICE, &steps)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));
    assert_eq!(report.steps[1].status, StepStatus::NotExecuted);

    // Two requested paths: the order of the expected values matters.
    let step = format!(
        "  - name: ordre_inverse\n    target: eq\n    gnmi:\n      get:\n        chemins:\n          - \"openconfig:/interfaces/interface[name=eth1]/config/description\"\n          - \"{MTU}\"\n    expected:\n      valeurs: [1500, \"lien\"]\n"
    );
    let report =
        play_text_without_verify(&scenario_text("ordre_inverse", TARGET_DEVICE, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));

    // A value of the wrong kind (text instead of a number) is not equal.
    let step = get_mtu("mauvais_genre", "      valeurs: [\"1500\"]\n");
    let report =
        play_text_without_verify(&scenario_text("mauvais_genre", TARGET_DEVICE, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));
}

/// Plays a text already checked elsewhere (the static check is run beforehand).
async fn play_text_without_verify(text: &str) -> ScenarioReport {
    play_text(text, &fixtures().join("valides")).await
}

// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn g02_set_then_get() {
    let report = play_fixture("valides/gnmi_set_puis_get.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(report.steps.len(), 9, "{:?}", step_names(&report));
    assert!(
        statuses(&report)
            .iter()
            .all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );
    // The delete, replace, update order: the update that follows the deletion of the same path
    // must survive (step relire_apres_ordre).
    assert_eq!(report.steps[5].name, "supprimer_puis_ecrire");
    assert_eq!(report.steps[6].name, "relire_apres_ordre");

    // The effect of the Set persists: the old value is no longer the one that is read.
    let steps = format!(
        "{}{}",
        set_mtu("ecrire", 9000, "      ok: true\n"),
        get_mtu("relire_ancienne", "      valeurs: [1500]\n"),
    );
    let report =
        play_text_without_verify(&scenario_text("effet_persistant", TARGET_DEVICE, &steps)).await;
    assert!(!report.succeeded);
    assert_eq!(report.steps[0].status, StepStatus::Successful);
    assert!(matches!(
        report.steps[1].status,
        StepStatus::Unsuccessful(_)
    ));

    // A Set that is accepted but whose expected outcome is an error code: the step fails (unexpected
    // success), the message names the expected code.
    let step = set_mtu(
        "succes_inattendu",
        9000,
        "      code_grpc: PERMISSION_DENIED\n",
    );
    let report =
        play_text_without_verify(&scenario_text("succes_inattendu", TARGET_DEVICE, &step)).await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "succes_inattendu").contains("PERMISSION_DENIED"),
        "{:?}",
        report.steps
    );
}

// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn g03_grpc_error_expected() {
    let report = play_fixture("valides/gnmi_erreur_grpc.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(
        step_names(&report),
        [
            "ecriture_refusee",
            "mtu_inchange",
            "chemin_absent",
            "encodage_absent"
        ]
    );
    assert!(
        statuses(&report)
            .iter()
            .all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );

    let read_only = "cibles:
  eq:
    type: simulateur-gnmi
    mode_datastore: lecture-seule
    donnees_initiales:
      openconfig:
        interfaces:
          interface:
            - name: eth1
              config: {name: eth1, mtu: 1500}
";

    // Wrong expected code: the step fails and its message names the expected code and the code
    // obtained.
    let steps = format!(
        "{}{}",
        set_mtu("mauvais_code", 9000, "      code_grpc: NOT_FOUND\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let report = play_text_without_verify(&scenario_text("mauvais_code", read_only, &steps)).await;
    assert!(!report.succeeded);
    let message = failure_of(&report, "mauvais_code");
    assert!(message.contains("NOT_FOUND"), "{message}");
    assert!(message.contains("PERMISSION_DENIED"), "{message}");
    assert_eq!(report.steps[1].status, StepStatus::NotExecuted);

    // Unexpected gRPC error: it is never ignored.
    let step = set_mtu("erreur_ignoree", 9000, "      ok: true\n");
    let report = play_text_without_verify(&scenario_text("erreur_ignoree", read_only, &step)).await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "erreur_ignoree").contains("PERMISSION_DENIED"),
        "{:?}",
        report.steps
    );

    // Without any expectation, a gRPC error also fails the step.
    let step = "  - name: sans_attendu\n    target: eq\n    gnmi:\n      get:\n        chemins: [\"openconfig:/interfaces/interface[name=eth9]/config/mtu\"]\n";
    let report =
        play_text_without_verify(&scenario_text("sans_attendu", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "sans_attendu").contains("NOT_FOUND"),
        "{:?}",
        report.steps
    );

    // The expected message text is searched for in the gRPC message.
    let step = set_mtu(
        "message_absent",
        9000,
        "      code_grpc: PERMISSION_DENIED\n      message_grpc_contient: [\"texte-qui-ne-peut-pas-etre-dans-le-message-9f3a\"]\n",
    );
    let report = play_text_without_verify(&scenario_text("message_absent", read_only, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));
}

// exigence: gNMI-spec-3.2-MUST-1
#[tokio::test]
async fn g04_expected_capabilities() {
    let report = play_fixture("valides/gnmi_capabilities.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(step_names(&report), ["capacites"]);
    assert_eq!(report.steps[0].status, StepStatus::Successful);

    // Version or encoding that do not match: the step fails.
    let step = "  - name: version_fausse\n    target: eq\n    gnmi:\n      capabilities: {}\n    expected:\n      version_gnmi: \"9.9.9\"\n";
    let report =
        play_text_without_verify(&scenario_text("version_fausse", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));

    let step = "  - name: encodage_absent\n    target: eq\n    gnmi:\n      capabilities: {}\n    expected:\n      encodages_contiennent: [PROTO]\n";
    let report =
        play_text_without_verify(&scenario_text("encodage_absent", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(matches!(
        report.steps[0].status,
        StepStatus::Unsuccessful(_)
    ));
}

// ---------------------------------------------------------------------------------------
// Conformance kit
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k01_kit_profile_valid() {
    let report = play_fixture("valides/kit_profil_nominal.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(
        step_names(&report),
        ["audit_sans_attendu", "audit_avec_verdicts"]
    );
    assert!(
        statuses(&report)
            .iter()
            .all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );

    // An expected verdict that is false on a healthy profile fails the step and names the check.
    let tmp = Temp::new("multi_kit_");
    copy_nominal_profile(tmp.path(), "sain");
    let step = step_kit(
        "verdict_faux",
        "profils/sain",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: succeeded, KIT-02: echoue}\n",
    );
    let report = play_text(
        &scenario_text("verdict_faux", TARGET_DEVICE, &step),
        tmp.path(),
    )
    .await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "verdict_faux").contains("KIT-02"),
        "{:?}",
        report.steps
    );
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k02_kit_profile_invalid() {
    let tmp = Temp::new("multi_kit_");

    // Profile where a file `.yang` is present: KIT-02 (cleanliness) fails. The file is invented and
    // tiny, it is only written in the temporary directory.
    let with_yang = copy_nominal_profile(tmp.path(), "avec_yang");
    ok(
        std::fs::write(with_yang.join("modele-demo.yang"), "module demo { }\n"),
        "écriture du fichier de test",
    );
    let steps = format!(
        "{}{}",
        step_kit("audit_fautif", "profils/avec_yang", "KIT-01, KIT-02", ""),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let report = play_text(
        &scenario_text("profil_yang", TARGET_DEVICE, &steps),
        tmp.path(),
    )
    .await;
    assert!(!report.succeeded, "{:?}", report.steps);
    let message = failure_of(&report, "audit_fautif");
    assert!(message.contains("KIT-02"), "{message}");
    assert_eq!(report.steps[1].status, StepStatus::NotExecuted);

    // Profile with a wrong structure (forbidden secret field): KIT-01 fails.
    let with_secret = copy_nominal_profile(tmp.path(), "avec_secret");
    let profile = ok(
        std::fs::read_to_string(with_secret.join("profil.yaml")),
        "lecture du profil copié",
    );
    ok(
        std::fs::write(
            with_secret.join("profil.yaml"),
            format!("{profile}mot_de_passe: valeur-de-test\n"),
        ),
        "écriture du profil modifié",
    );
    let step = step_kit(
        "audit_structure",
        "profils/avec_secret",
        "KIT-01, KIT-02",
        "",
    );
    let report = play_text(
        &scenario_text("profil_secret", TARGET_DEVICE, &step),
        tmp.path(),
    )
    .await;
    assert!(!report.succeeded, "{:?}", report.steps);
    let message = failure_of(&report, "audit_structure");
    assert!(message.contains("KIT-01"), "{message}");
    assert!(
        !message.contains("valeur-de-test"),
        "le message d'échec ne doit pas citer le secret : {message}"
    );

    // Expected failure: the expected verdict `echoue` for KIT-02 is satisfied, the step succeeds.
    let step = step_kit(
        "echec_attendu",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: succeeded, KIT-02: echoue}\n      niveau_atteint: communautaire\n",
    );
    let report = play_text(
        &scenario_text("echec_attendu", TARGET_DEVICE, &step),
        tmp.path(),
    )
    .await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(report.steps[0].status, StepStatus::Successful);

    // But an expected verdict `succeeded` for a check that fails makes the step fail.
    let step = step_kit(
        "attente_fausse",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: succeeded, KIT-02: succeeded}\n",
    );
    let report = play_text(
        &scenario_text("attente_fausse", TARGET_DEVICE, &step),
        tmp.path(),
    )
    .await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "attente_fausse").contains("KIT-02"),
        "{:?}",
        report.steps
    );
}

// ---------------------------------------------------------------------------------------
// Static syntax check (`nos-scenario --verify`)
// ---------------------------------------------------------------------------------------

/// Runs a command and returns the exit code and the text (standard output, then error).
fn launch(command: &mut Command) -> (i32, String) {
    let output = ok(command.output(), "lancement de nos-scenario");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (some(output.status.code(), "code de sortie"), text)
}

fn nos_scenario() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
}

/// Statically invalid files whose faulty step is named `etape_fautive`.
const INVALID_ONES_WITH_STEP: [&str; 12] = [
    "gnmi_deux_sous_commandes.yaml",
    "gnmi_sous_commande_inconnue.yaml",
    "gnmi_cible_netconf.yaml",
    "gnmi_sans_cible.yaml",
    "gnmi_code_inconnu.yaml",
    "gnmi_chemin_mal_forme.yaml",
    "gnmi_get_sans_chemin.yaml",
    "gnmi_attendu_incoherent.yaml",
    "kit_controle_inconnu.yaml",
    "kit_profil_absent.yaml",
    "kit_sans_profil.yaml",
    "kit_sans_cible.yaml",
];

// exigence: BRIEF-TEST-4
#[test]
fn v01_verification_syntax_scenario() {
    // Well-formed scenarios are accepted: code 0, one VALID line per scenario.
    let valid_items = fixtures().join("valides");
    let (code, text) = launch(nos_scenario().arg("--verify").arg(&valid_items));
    assert_eq!(code, 0, "--verify valides/ : {text}");
    for name in [
        "gnmi_get_valeur",
        "gnmi_set_puis_get",
        "gnmi_erreur_grpc",
        "gnmi_capabilities",
        "kit_profil_nominal",
    ] {
        assert!(
            text.contains(&format!("VALIDE {name}")),
            "{name} doit être déclaré VALIDE : {text}"
        );
    }

    // Each badly written file is refused (code 2), the output cites the file and the faulty step,
    // never the healthy step.
    let invalid_items = fixtures().join("invalides");
    for file in INVALID_ONES_WITH_STEP {
        let (code, text) = launch(nos_scenario().arg("--verify").arg(invalid_items.join(file)));
        assert_eq!(code, 2, "{file} doit être refusé : {text}");
        assert!(
            text.lines()
                .any(|l| l.contains(file) && l.contains("étape etape_fautive")),
            "{file} : une ligne doit citer le fichier et l'étape fautive : {text}"
        );
        assert!(
            !text.contains("étape etape_saine"),
            "{file} : l'étape saine ne doit pas être accusée : {text}"
        );
        assert!(!text.contains("VALIDE"), "{file} : {text}");
    }

    // Unreadable YAML: refused, file cited.
    let (code, text) = launch(
        nos_scenario()
            .arg("--verify")
            .arg(invalid_items.join("syntaxe_yaml.yaml")),
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("syntaxe_yaml.yaml"), "{text}");

    // On the whole directory, a bad file does not hide another one: all of them are cited.
    let (code, text) = launch(nos_scenario().arg("--verify").arg(&invalid_items));
    assert_eq!(code, 2, "--verify invalides/ : {text}");
    for file in INVALID_ONES_WITH_STEP {
        assert!(text.contains(file), "{file} absent de la sortie : {text}");
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn v02_invalid_names_faulty_step() {
    for file in INVALID_ONES_WITH_STEP {
        let path = fixtures().join("invalides").join(file);
        let problems = file_problems(&path);
        assert!(!problems.is_empty(), "{file} : aucun problème signalé");
        assert!(
            problems
                .iter()
                .any(|p| p.step.as_deref() == Some("etape_fautive")),
            "{file} : un problème doit nommer etape_fautive : {:?}",
            messages(&problems)
        );
        assert!(
            problems
                .iter()
                .all(|p| p.step.as_deref() != Some("etape_saine")),
            "{file} : l'étape saine est accusée à tort : {:?}",
            messages(&problems)
        );
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn v03_valid_without_problem_and_without_network() {
    // `verify` is static: the valid fixtures have no problem, without any execution (no simulator is
    // started here: the test is not asynchronous).
    for file in [
        "gnmi_get_valeur.yaml",
        "gnmi_set_puis_get.yaml",
        "gnmi_erreur_grpc.yaml",
        "gnmi_capabilities.yaml",
        "kit_profil_nominal.yaml",
    ] {
        let path = fixtures().join("valides").join(file);
        let scenario = ok(Scenario::do_load(&path), "chargement de la fixture");
        let problems = scenario.verify();
        assert!(problems.is_empty(), "{file} : {:?}", messages(&problems));
        assert!(!scenario.steps.is_empty(), "{file} : aucune étape lue");
    }
}
