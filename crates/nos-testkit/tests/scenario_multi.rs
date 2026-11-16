//! Tests d'acceptation (WP521T) des étapes `gnmi` et `kit` de `nos-scenario`, et de la
//! vérification de syntaxe (`--verify`) qui les connaît.
//!
//! Ces tests sont ROUGES tant que WP521 n'est pas réalisé : le moteur de J4 ne connaît ni
//! l'action `gnmi`, ni l'action `kit`, ni la cible `simulator-gnmi`.
//!
//! # Format de scénario que WP521 doit accepter (fixé par ces tests)
//!
//! Le contrat WP502 nomme les étapes `gnmi` et `kit` sans donner leur syntaxe YAML : elle est
//! fixée ici, par les fixtures de `fixtures/scenario_multi/` et par les textes inline.
//!
//! - Cible `type: simulator-gnmi` : un simulateur gNMI de `sim_gnmi` lancé dans le processus
//!   par le moteur (TLS généré à la volée, loopback, identifiants aléatoires). Clés facultatives :
//!   `data_initial` (origine -> arbre JSON RFC 7951), `mode_datastore` (`standard`,
//!   `state-reflete`, `reading-sole`). Aucune étape `connect` n'est nécessaire.
//! - Étape `gnmi` : une seule sous-commande parmi
//!   - `get: {paths: [...], encoding: json_ietf|json|proto}` (`paths` non vide) ;
//!   - `set: {delete: [path], replace: [{path, value}], refresh: [{path, value}]}` ;
//!   - `capabilities: {}`.
//!     Les chemins sont du texte gNMI `[origin:]/a/b[k=v]` ; `Scenario::verify` les analyse
//!     sans réseau (chemin mal formé : problème qui nomme l'étape).
//! - Attendu d'une étape `gnmi` (en plus de `ok`) : `values` (liste de valeurs JSON, une par
//!   chemin demandé, dans l'ordre), `code_grpc` (nom gRPC : `NOT_FOUND`...), `grpc_contains_message`
//!   (liste de textes), `version_gnmi`, `encodings_contain`. Un nom de code inconnu, ou un
//!   attendu qui n'a pas de sens pour la sous-commande (`values` sur un `set`), est refusé par
//!   `Scenario::verify` (choix prudent : la vérification de syntaxe doit tout attraper sans
//!   réseau). Sans `code_grpc`, une erreur gRPC fait échouer l'étape ; avec `code_grpc`, une
//!   réussite fait échouer l'étape. Le message d'échec nomme le code attendu et le code obtenu.
//! - Étape `kit` : `kit: {profile: <folder relative at scénario>, checks: [KIT-01, ...]}`,
//!   `target` obligatoire. Audit partiel (`OptionsAudit::checks`) : un audit partiel ne
//!   touche pas au registre. Attendu : `verdicts_kit` (code -> `succeeded`|`echoue`|`non-applicable`)
//!   et `level_reached`. Sans attendu, l'étape réussit si aucun contrôle demandé n'échoue ;
//!   sinon elle échoue et son message cite le code du contrôle fautif (`KIT-02`...). Avec
//!   `verdicts_kit`, chaque verdict doit être égal ; un écart nomme le contrôle.
//!
//! Aucune cible n'est un cible externe : tout se passe en processus, sur loopback. Les profils
//! de test sont inventés (aucune marque, aucun modèle constructeur).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    ScenarioError, OptionsExecution, Problem, ScenarioReport, Scenario, StepStatus,
};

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

/// Borne la durée d'un test : un blocage devient un échec (marge large : machine chargée).
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Nom aléatoire (hexadécimal) précédé de `path_prefix`.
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

/// Message d'échec de l'étape `name` (panique si elle n'a pas échoué).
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

/// Charge un scénario de fixture, contrôle qu'il est sans problème, puis le joue.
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

/// Analyse et joue un texte de scénario ; `folder` est la base des chemins relatifs.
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

/// Problèmes d'un fichier, qu'ils viennent de l'analyse ou de `verify`.
fn file_problems(path: &Path) -> Vec<Problem> {
    match Scenario::do_load(path) {
        Err(ScenarioError::Invalid { problems, .. }) => problems,
        Err(other) => panic!("{} : erreur inattendue {other:?}", path.display()),
        Ok(scenario) => scenario.verify(),
    }
}

// ---------------------------------------------------------------------------------------
// Textes de scénario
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

/// Étape `get` sur la MTU avec l'attendu `expected` (déjà indenté de 6 espaces).
fn get_mtu(name: &str, expected: &str) -> String {
    format!(
        "  - name: {name}\n    target: eq\n    gnmi:\n      get:\n        chemins: [\"{MTU}\"]\n    expected:\n{expected}"
    )
}

/// Étape `set` qui met la MTU à `value`.
fn set_mtu(name: &str, value: u32, expected: &str) -> String {
    format!(
        "  - name: {name}\n    target: eq\n    gnmi:\n      set:\n        mettre_a_jour:\n          - {{path: \"{MTU}\", value: {value}}}\n    expected:\n{expected}"
    )
}

/// Profil nominal de la fixture, recopié dans `folder/profiles/<name>/`.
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
    // Contrat J5 (profil.rs, WP501) : le dossier d'un profil porte son `name` ; la copie
    // renomme donc le profil comme son dossier.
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
// gNMI : Get, Set, erreur attendue, Capabilities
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
        statuses(&report).iter().all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );

    // Une valeur attendue fausse fait échouer l'étape fautive ; les suivantes ne sont pas jouées.
    let steps = format!(
        "{}{}",
        get_mtu("mauvaise_valeur", "      valeurs: [1501]\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let report =
        play_text_without_verify(&scenario_text("valeur_fausse", TARGET_DEVICE, &steps)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));
    assert_eq!(report.steps[1].status, StepStatus::NotExecuted);

    // Deux chemins demandés : l'ordre des valeurs attendues compte.
    let step = format!(
        "  - name: ordre_inverse\n    target: eq\n    gnmi:\n      get:\n        chemins:\n          - \"openconfig:/interfaces/interface[name=eth1]/config/description\"\n          - \"{MTU}\"\n    expected:\n      valeurs: [1500, \"lien\"]\n"
    );
    let report =
        play_text_without_verify(&scenario_text("ordre_inverse", TARGET_DEVICE, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));

    // Une valeur de mauvais genre (texte au lieu d'un nombre) n'est pas égale.
    let step = get_mtu("mauvais_genre", "      valeurs: [\"1500\"]\n");
    let report =
        play_text_without_verify(&scenario_text("mauvais_genre", TARGET_DEVICE, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));
}

/// Joue un texte déjà contrôlé par ailleurs (le contrôle statique est vérifié avant).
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
        statuses(&report).iter().all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );
    // L'ordre delete, replace, update : la mise à jour qui suit la suppression du même chemin
    // doit survivre (étape relire_apres_ordre).
    assert_eq!(report.steps[5].name, "supprimer_puis_ecrire");
    assert_eq!(report.steps[6].name, "relire_apres_ordre");

    // L'effet du Set persiste : l'ancienne valeur n'est plus celle qu'on lit.
    let steps = format!(
        "{}{}",
        set_mtu("ecrire", 9000, "      ok: true\n"),
        get_mtu("relire_ancienne", "      valeurs: [1500]\n"),
    );
    let report =
        play_text_without_verify(&scenario_text("effet_persistant", TARGET_DEVICE, &steps)).await;
    assert!(!report.succeeded);
    assert_eq!(report.steps[0].status, StepStatus::Successful);
    assert!(matches!(report.steps[1].status, StepStatus::Unsuccessful(_)));

    // Un Set accepté mais dont l'attendu est un code d'erreur : l'étape échoue (réussite
    // inattendue), le message nomme le code attendu.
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
        statuses(&report).iter().all(|s| *s == StepStatus::Successful),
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

    // Mauvais code attendu : l'étape échoue et son message nomme le code attendu et le code
    // obtenu.
    let steps = format!(
        "{}{}",
        set_mtu("mauvais_code", 9000, "      code_grpc: NOT_FOUND\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let report =
        play_text_without_verify(&scenario_text("mauvais_code", read_only, &steps)).await;
    assert!(!report.succeeded);
    let message = failure_of(&report, "mauvais_code");
    assert!(message.contains("NOT_FOUND"), "{message}");
    assert!(message.contains("PERMISSION_DENIED"), "{message}");
    assert_eq!(report.steps[1].status, StepStatus::NotExecuted);

    // Erreur gRPC non attendue : elle n'est jamais ignorée.
    let step = set_mtu("erreur_ignoree", 9000, "      ok: true\n");
    let report =
        play_text_without_verify(&scenario_text("erreur_ignoree", read_only, &step)).await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "erreur_ignoree").contains("PERMISSION_DENIED"),
        "{:?}",
        report.steps
    );

    // Sans aucun attendu, une erreur gRPC fait aussi échouer l'étape.
    let step = "  - name: sans_attendu\n    target: eq\n    gnmi:\n      get:\n        chemins: [\"openconfig:/interfaces/interface[name=eth9]/config/mtu\"]\n";
    let report = play_text_without_verify(&scenario_text("sans_attendu", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(
        failure_of(&report, "sans_attendu").contains("NOT_FOUND"),
        "{:?}",
        report.steps
    );

    // Le texte du message attendu est cherché dans le message gRPC.
    let step = set_mtu(
        "message_absent",
        9000,
        "      code_grpc: PERMISSION_DENIED\n      message_grpc_contient: [\"texte-qui-ne-peut-pas-etre-dans-le-message-9f3a\"]\n",
    );
    let report =
        play_text_without_verify(&scenario_text("message_absent", read_only, &step)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));
}

// exigence: gNMI-spec-3.2-MUST-1
#[tokio::test]
async fn g04_expected_capabilities() {
    let report = play_fixture("valides/gnmi_capabilities.yaml").await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(step_names(&report), ["capacites"]);
    assert_eq!(report.steps[0].status, StepStatus::Successful);

    // Version ou encodage qui ne correspondent pas : l'étape échoue.
    let step = "  - name: version_fausse\n    target: eq\n    gnmi:\n      capabilities: {}\n    expected:\n      version_gnmi: \"9.9.9\"\n";
    let report =
        play_text_without_verify(&scenario_text("version_fausse", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));

    let step = "  - name: encodage_absent\n    target: eq\n    gnmi:\n      capabilities: {}\n    expected:\n      encodages_contiennent: [PROTO]\n";
    let report =
        play_text_without_verify(&scenario_text("encodage_absent", TARGET_DEVICE, step)).await;
    assert!(!report.succeeded);
    assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));
}

// ---------------------------------------------------------------------------------------
// Kit de conformité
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
        statuses(&report).iter().all(|s| *s == StepStatus::Successful),
        "{:?}",
        report.steps
    );

    // Un verdict attendu faux sur un profil sain fait échouer l'étape et nomme le contrôle.
    let tmp = Temp::new("multi_kit_");
    copy_nominal_profile(tmp.path(), "sain");
    let step = step_kit(
        "verdict_faux",
        "profils/sain",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: reussi, KIT-02: echoue}\n",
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

    // Profil dont un fichier `.yang` est présent : KIT-02 (propreté) échoue. Le fichier est
    // inventé et minuscule, il n'est écrit que dans le dossier temporaire.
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

    // Profil à la structure fausse (champ secret interdit) : KIT-01 échoue.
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

    // Échec attendu : le verdict `echoue` attendu pour KIT-02 est satisfait, l'étape réussit.
    let step = step_kit(
        "echec_attendu",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: reussi, KIT-02: echoue}\n      niveau_atteint: communautaire\n",
    );
    let report = play_text(
        &scenario_text("echec_attendu", TARGET_DEVICE, &step),
        tmp.path(),
    )
    .await;
    assert!(report.succeeded, "{:?}", report.steps);
    assert_eq!(report.steps[0].status, StepStatus::Successful);

    // Mais un verdict attendu `succeeded` pour un contrôle en échec fait échouer l'étape.
    let step = step_kit(
        "attente_fausse",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    expected:\n      verdicts_kit: {KIT-01: reussi, KIT-02: reussi}\n",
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
// Vérification de syntaxe (`nos-scenario --verify`)
// ---------------------------------------------------------------------------------------

/// Lance une commande et rend le code de sortie et le texte (sortie standard puis erreur).
fn launch(command: &mut Command) -> (i32, String) {
    let output = ok(command.output(), "lancement de nos-scenario");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (some(output.status.code(), "code de sortie"), text)
}

fn nos_scenario() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
}

/// Fichiers invalides statiquement dont l'étape fautive s'appelle `etape_fautive`.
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
    // Les scénarios bien formés sont acceptés : code 0, une ligne VALIDE par scénario.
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

    // Chaque fichier mal écrit est refusé (code 2), la sortie cite le fichier et l'étape
    // fautive, jamais l'étape saine.
    let invalid_items = fixtures().join("invalides");
    for file in INVALID_ONES_WITH_STEP {
        let (code, text) = launch(
            nos_scenario()
                .arg("--verify")
                .arg(invalid_items.join(file)),
        );
        assert_eq!(code, 2, "{file} doit être refusé : {text}");
        assert!(
            text
                .lines()
                .any(|l| l.contains(file) && l.contains("étape etape_fautive")),
            "{file} : une ligne doit citer le fichier et l'étape fautive : {text}"
        );
        assert!(
            !text.contains("étape etape_saine"),
            "{file} : l'étape saine ne doit pas être accusée : {text}"
        );
        assert!(!text.contains("VALIDE"), "{file} : {text}");
    }

    // YAML illisible : refusé, fichier cité.
    let (code, text) = launch(
        nos_scenario()
            .arg("--verify")
            .arg(invalid_items.join("syntaxe_yaml.yaml")),
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("syntaxe_yaml.yaml"), "{text}");

    // Sur le dossier entier, un fichier mauvais n'en cache pas un autre : tous sont cités.
    let (code, text) = launch(nos_scenario().arg("--verify").arg(&invalid_items));
    assert_eq!(code, 2, "--verify invalides/ : {text}");
    for file in INVALID_ONES_WITH_STEP {
        assert!(
            text.contains(file),
            "{file} absent de la sortie : {text}"
        );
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
    // `verify` est statique : les fixtures valides n'ont aucun problème, sans aucune
    // exécution (aucun simulateur n'est lancé ici : le test n'est pas asynchrone).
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
        assert!(
            problems.is_empty(),
            "{file} : {:?}",
            messages(&problems)
        );
        assert!(!scenario.steps.is_empty(), "{file} : aucune étape lue");
    }
}
