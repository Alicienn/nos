//! Tests d'acceptation verrouillés (WP512T) : profil déclaratif Juniper Junos-router et moteur de
//! profils étendu (contrat WP501, `crates/nos-connect/src/profile.rs`).
//!
//! Aucun banc matériel. Deux sources de profils :
//! - le profil **du dépôt** `profiles/juniper-junos/` (écrit par WP512) et le profil historique
//!   `profiles/nokia-sros/` (J1) ;
//! - des profils **inventees dans ce fichier** (marque réelle, mais aucun contenu constructeur :
//!   noms de modules et espaces de noms de `example.test`), pour fixer une règle à la fois.
//!
//! Les tests de séquence (`p06` à `p08`) pilotent le simulateur NETCONF de `nos-testkit` avec le
//! client réel (`ClientNetconf`) selon la stratégie d'écriture et les réglages que le **profil**
//! donne. Le journal du simulateur est l'oracle indépendant de ce qui part sur le fil.
//!
//! Index des tests de banc, qui vivent dans `banc_junos.rs` (profil nextest `bench`, jamais lancés
//! ici). Cette liste existe parce que la ligne `done_when` de la spec ne cherche les noms `b01` à
//! `b08` que dans `profil_juniper.rs` et `pannes_profil_juniper.rs` :
//! - fn b01_connexion_ssh_hello_junos
//! - fn b02_recuperation_schemas_get_schema
//! - fn b03_lecture_idempotente_config
//! - fn b04_modification_interface_junos
//! - fn b05_transaction_invalide_rejetee
//! - fn b06_rollback_commit_confirme_expiration
//! - fn b07_detection_ecarts_hors_bande
//! - fn b08_conflit_verrou_session_tierce
//!
//! Choix de lecture (voir aussi le rapport `agentwork/reports/wp512t.md`) :
//! - un test sans profil du dépôt ne peut pas être vert avant WP512 : chaque test passe par au moins
//!   une partie du contrat qui n'existe pas encore (section `write_strategy`, `quirks`,
//!   `transport_principal`, profil `juniper-junos`) ;
//! - le commit ordinaire (`p06`) est testé avec un profil inventee **sans** `confirmed_commit` ;
//!   le commit confirmé (`p08`) avec le profil du dépôt, qui doit en déclarer un ;
//! - `p09` fixe la lecture de RFC 6243 §2 pour le client : le mode `with-defaults` vient du profil
//!   (`defaults_mode`) ou, à défaut, du mode de base annoncé par l'équipement.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::{ConnectionError, RpcLabel};
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, OptionsEdition, DeviceSession,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{
    ProfileExtensions, SupportLevel, DeviceProfile, ModelSource, WriteStrategy,
    ProfileTransport,
};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_edition_xml};
use nos_data::defaults::{DefaultMode, view_recovery};
use nos_data::errors::DataError;
use nos_data::merge::{Edition, OperationKind, DefaultOperation, apply_edition};
use nos_data::value::DataValue;
use nos_testkit::sim_behaviors::{Trigger, Effect, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthentificationSim, ConfigSimulator, SimulatorHandle, Direction, Simulator,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NodeXml, TagError};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    match outcome {
        Ok(v) => v,
        Err(e) => panic!("{context} : {e:?}"),
    }
}

fn error_of<T: std::fmt::Debug>(
    outcome: Result<T, ConnectionError>,
    context: &str,
) -> ConnectionError {
    match outcome {
        Ok(v) => panic!("{context} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn random() -> String {
    let mut h = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

/// Dossier temporaire hors du dépôt, supprimé à la fin du test.
struct Temporary {
    path: PathBuf,
}

impl Temporary {
    fn new() -> Temporary {
        let path = std::env::temp_dir().join(format!("nos-wp512t-{}", random()));
        ok(
            fs::create_dir_all(&path),
            "création du dossier temporaire",
        );
        Temporary { path }
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Tous les fichiers sous `folder`, récursivement (les liens ne sont pas suivis).
fn files_under(folder: &Path) -> Vec<PathBuf> {
    let mut outcome = Vec::new();
    let Ok(entries) = fs::read_dir(folder) else {
        return outcome;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(t) if t.is_dir() => outcome.extend(files_under(&path)),
            Ok(t) if t.is_file() => outcome.push(path),
            _ => {}
        }
    }
    outcome.sort();
    outcome
}

fn repository_profile() -> DeviceProfile {
    ok(
        DeviceProfile::do_load(&root_repository().join("profils/juniper-junos")),
        "profil juniper-junos du dépôt",
    )
}

// ---------------------------------------------------------------------------------------
// Profils inventees (forme du contrat WP501, section 2.2 ; aucun contenu constructeur)
// ---------------------------------------------------------------------------------------

const TRANSPORT: &str = "transport: { type: netconf, port: 830 }";
const MODULES: &str = "modules: { source: get-schema, departure: [\"junos-essai-*\"] }";
const SIMPLE_STRATEGY: &str = "write_strategy:\n  type: candidate-commit";
const QUIRKS: &str = "quirks:\n  namespaces: { \"junos-essai-racine\": \"http://yang.example.test/junos-essai/racine\" }";

/// Profil inventee complet, dont on remplace une section à la fois.
fn yaml(
    transport: &str,
    modules: &str,
    strategy: &str,
    quirks: &str,
    addition: &str,
) -> String {
    format!(
        "name: junos-essai\n\
         brand: juniper\n\
         model: junos-router\n\
         family: junos\n\
         software_versions: [\"23.2\"]\n\
         support_level: simulateur\n\
         recognition: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n\
         {transport}\n\
         {modules}\n\
         target_datastore: candidate\n\
         read_filters: ['<configuration xmlns=\"http://xml.example.test/junos-essai\"/>']\n\
         {strategy}\n\
         {quirks}\n\
         {addition}\n"
    )
}

fn yaml_standard() -> String {
    yaml(TRANSPORT, MODULES, SIMPLE_STRATEGY, QUIRKS, "")
}

fn profile_inline(text: &str) -> DeviceProfile {
    ok(DeviceProfile::from_yaml(text), "profil inventee")
}

fn invalid(text: &str) -> ConnectionError {
    error_of(DeviceProfile::from_yaml(text), "profil à refuser")
}

/// Vrai si l'erreur est un `InvalidProfile` et que `word` figure dans le champ ou la raison.
fn profile_invalid_citing(e: &ConnectionError, word: &str) -> bool {
    match e {
        ConnectionError::InvalidProfile { field, reason, .. } => {
            field.as_deref().is_some_and(|c| c.contains(word)) || reason.contains(word)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------
// Aides du simulateur
// ---------------------------------------------------------------------------------------

const INITIAL_CONFIG: &str = concat!(
    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
    "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
    "</data>"
);

const LOAD: &str = "<conf xmlns=\"urn:example:conf\"><nom>pe-junos</nom></conf>";

struct Bench {
    sim: SimulatorHandle,
    user: String,
    password: String,
}

impl Bench {
    async fn start(setting: impl FnOnce(&mut ConfigSimulator)) -> Bench {
        let user = format!("u{}", random());
        let password = format!("p{}{}", random(), random());
        let auth = AuthentificationSim::Password {
            user: user.clone(),
            password: password.clone(),
        };
        let mut config = ConfigSimulator::new_value("sim-wp512t", auth);
        config.config_initial = Some(Arc::new(ok(
            NodeXml::parse(INITIAL_CONFIG),
            "configuration initiale",
        )));
        config.manual_clock = true;
        setting(&mut config);
        let sim = ok(
            Simulator::start(config).await,
            "démarrage du simulateur",
        );
        Bench {
            sim,
            user,
            password,
        }
    }

    /// Simulateur avec `:candidate` et `:confirmed-commit:1.1`, sans `:validate`.
    async fn candidate() -> Bench {
        Bench::start(|c| {
            c.with_confirmed_commit = true;
            c.confirmed_commit_version = ConfirmedCommitVersion::V1_1;
        })
        .await
    }

    fn target(&self) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
        );
        target.port = self.sim.address().port();
        target
    }

    /// Session ouverte avec les réglages calculés par le profil.
    async fn open(&self, profile: &DeviceProfile) -> ClientNetconf {
        let connector = NetconfConnector::per_profile(profile.clone());
        ok(
            connector.open(&self.target(), None).await,
            "ouverture de la session",
        )
    }
}

/// Contenu d'un `<rpc>` : ce qui est entre la balise ouvrante et `</rpc>`.
fn rpc_content(message: &str) -> String {
    let start = message.find('>').map_or(0, |p| p + 1);
    let end = message.rfind("</rpc>").unwrap_or(message.len());
    message[start..end].to_owned()
}

/// Contenus des `<rpc>` reçus par le simulateur, dans l'ordre (sans `close-session`).
fn received_contents(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && m.xml.trim_start().starts_with("<rpc"))
        .map(|m| rpc_content(&m.xml))
        .filter(|c| !c.contains("<close-session"))
        .collect()
}

fn operation_name(content: &str) -> String {
    content
        .trim_start()
        .trim_start_matches('<')
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '-')
        .collect()
}

/// Noms des opérations reçues, dans l'ordre.
fn operations(sim: &SimulatorHandle) -> Vec<String> {
    received_contents(sim)
        .iter()
        .map(|c| operation_name(c))
        .collect()
}

fn running_contains(sim: &SimulatorHandle, name: &str) -> bool {
    sim.config(Datastore::Running)
        .serialize()
        .contains(&format!("<nom>{name}</nom>"))
}

fn candidate_contains(sim: &SimulatorHandle, name: &str) -> bool {
    sim.config(Datastore::Candidate)
        .serialize()
        .contains(&format!("<nom>{name}</nom>"))
}

/// Écriture telle que M4 la fait avec un profil `candidate-commit` : verrou si le profil le veut,
/// `edit-config`, `validate` si le profil et l'équipement le permettent, `commit` (confirmé si le
/// profil le déclare), puis confirmation sur la **même session** si `confirm` ; en cas d'échec,
/// `discard-changes` ; déverrouillage dans tous les cas.
async fn apply(
    session: &mut ClientNetconf,
    strategy: &WriteStrategy,
    load: &[u8],
    confirm: bool,
) -> Result<(), ConnectionError> {
    let settings = match session.settings() {
        Some(r) => r.clone(),
        None => panic!("la session n'a pas de réglages de profil"),
    };
    let options = OptionsEdition {
        default_operation: Some(settings.default_operation),
        ..OptionsEdition::default()
    };
    if settings.acquire_lock {
        session.acquire_lock(settings.target).await?;
    }
    let outcome = async {
        session.edit(settings.target, load, &options).await?;
        if settings.validate {
            session.validate(settings.target).await?;
        }
        match strategy {
            WriteStrategy::CandidateCommit {
                confirmed_commit: Some(cc),
            } => {
                let token = if cc.persist {
                    Some("jeton-essai")
                } else {
                    None
                };
                session.confirmed_commit(cc.timeout, token).await?;
                if confirm {
                    session.confirm_commit(token).await?;
                }
            }
            _ => session.validate_candidate().await?,
        }
        Ok::<(), ConnectionError>(())
    }
    .await;
    if outcome.is_err() && settings.target == IdDatastore::Candidate {
        let _ = session.abandon().await;
    }
    if settings.acquire_lock {
        let unlock = session.unlock(settings.target).await;
        outcome?;
        return unlock;
    }
    outcome
}

// ---------------------------------------------------------------------------------------
// p01 à p05 : le format de profil et le profil du dépôt
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn p01_loading_juniper_profile_valid() {
    let p = repository_profile();
    assert_eq!(p.name, "juniper-junos");
    assert_eq!(p.brand, "juniper");
    assert_eq!(p.support_level, SupportLevel::Simulator);
    assert_eq!(p.target_datastore, IdDatastore::Candidate);
    assert!(
        !p.recognition.is_empty(),
        "aucun motif de reconnaissance"
    );
    assert!(!p.read_filters.is_empty(), "aucune racine de lecture");
    assert_eq!(p.modules.source, ModelSource::GetSchema);
    assert!(!p.modules.departure.is_empty(), "aucun module de départ");
    // Transport NETCONF sur SSH, port 830.
    match p.transport_principal() {
        ProfileTransport::Netconf(n) => assert_eq!(n.port, 830),
        other => panic!("transport NETCONF attendu, obtenu {other:?}"),
    }
    assert_eq!(p.transport_principal().name(), "netconf");
    assert_eq!(p.transports_by_priority().len(), 1);
    // Stratégie : candidate avec commit confirmé, confirmation sur la même session (pas de persist).
    let strategy = ok(p.effective_write_strategy(), "stratégie d'écriture");
    match strategy {
        WriteStrategy::CandidateCommit {
            confirmed_commit: Some(cc),
        } => {
            assert!(
                !cc.persist,
                "la confirmation doit rester sur la même session"
            );
            assert!(
                (1..=3600).contains(&cc.timeout.as_secs()),
                "délai hors plage : {:?}",
                cc.timeout
            );
        }
        other => panic!("candidate-commit avec commit confirmé attendu, obtenu {other:?}"),
    }
    ok(p.validate_structure(), "structure du profil du dépôt");
    // Kit de conformité : des fragments, déjà canonicalisés par `do_load`.
    let kit = p.extensions.conformance_kit.as_ref();
    assert!(
        kit.is_some_and(|k| !k.fragments.is_empty()),
        "le profil doit déclarer des fragments de conformité"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn p02_compatibility_profile_sros_j1() {
    let p = ok(
        DeviceProfile::do_load(&root_repository().join("profils/nokia-sros")),
        "profil nokia-sros (format J1)",
    );
    assert_eq!(p.name, "nokia-sros");
    assert_eq!(p.target_datastore, IdDatastore::Candidate);
    assert_eq!(p.support_level, SupportLevel::Simulator);
    // Un profil J1 reçoit exactement les extensions par défaut, sans changement ni avertissement.
    assert_eq!(p.extensions, ProfileExtensions::by_default_j1());
    ok(p.validate_structure(), "structure du profil J1");
    match p.transport_principal() {
        ProfileTransport::Netconf(n) => assert_eq!(n.port, 830),
        other => panic!("transport NETCONF attendu, obtenu {other:?}"),
    }
    assert_eq!(
        ok(p.effective_write_strategy(), "stratégie déduite"),
        WriteStrategy::CandidateCommit {
            confirmed_commit: None
        }
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn p03_error_mandatory_field_missing() {
    // Section `modules` absente : refus qui nomme la section.
    let without_modules = yaml(TRANSPORT, "", SIMPLE_STRATEGY, QUIRKS, "");
    let e = invalid(&without_modules);
    assert!(profile_invalid_citing(&e, "modules"), "{e}");

    // Les autres champs obligatoires d'un profil NETCONF sont nommés eux aussi.
    let without_recognition = yaml_standard().replace(
        "recognition: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n",
        "",
    );
    let e = invalid(&without_recognition);
    assert!(profile_invalid_citing(&e, "reconnaissance"), "{e}");
    let without_filters = yaml_standard()
        .lines()
        .filter(|l| !l.starts_with("filtres_lecture"))
        .collect::<Vec<_>>()
        .join("\n");
    let e = invalid(&without_filters);
    assert!(profile_invalid_citing(&e, "filtres_lecture"), "{e}");
    // Sans `write_strategy`, `target_datastore` reste obligatoire (comme en J1).
    let without_target = yaml(TRANSPORT, MODULES, "", QUIRKS, "")
        .lines()
        .filter(|l| !l.starts_with("datastore_cible"))
        .collect::<Vec<_>>()
        .join("\n");
    let e = invalid(&without_target);
    assert!(profile_invalid_citing(&e, "datastore_cible"), "{e}");

    // `transport` absent reste valide : NETCONF, port 830 (comme le profil Nokia de J1).
    let without_transport = profile_inline(&yaml("", MODULES, SIMPLE_STRATEGY, QUIRKS, ""));
    match without_transport.transport_principal() {
        ProfileTransport::Netconf(n) => assert_eq!(n.port, 830),
        other => panic!("NETCONF 830 attendu par défaut, obtenu {other:?}"),
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn p04_detection_unknown_field() {
    // Témoin : le profil sans champ inconnu est accepté.
    let own = profile_inline(&yaml_standard());
    assert_eq!(own.name, "junos-essai");

    // Champ inconnu à la racine et dans chaque section : refus qui nomme le champ.
    let case = [
        (
            "racine",
            yaml(
                TRANSPORT,
                MODULES,
                SIMPLE_STRATEGY,
                QUIRKS,
                "champ_inconnu_a: 1",
            ),
        ),
        (
            "transport",
            yaml(
                "transport: { type: netconf, port: 830, champ_inconnu_b: 1 }",
                MODULES,
                SIMPLE_STRATEGY,
                QUIRKS,
                "",
            ),
        ),
        (
            "modules",
            yaml(
                TRANSPORT,
                "modules: { source: get-schema, departure: [\"junos-essai-*\"], champ_inconnu_c: 1 }",
                SIMPLE_STRATEGY,
                QUIRKS,
                "",
            ),
        ),
        (
            "strategie_ecriture",
            yaml(
                TRANSPORT,
                MODULES,
                "write_strategy:\n  type: candidate-commit\n  champ_inconnu_d: 1",
                QUIRKS,
                "",
            ),
        ),
        (
            "confirmed_commit",
            yaml(
                TRANSPORT,
                MODULES,
                "write_strategy:\n  type: candidate-commit\n  confirmed_commit: { timeout_s: 60, persist: false, champ_inconnu_e: 1 }",
                QUIRKS,
                "",
            ),
        ),
        (
            "particularites",
            yaml(
                TRANSPORT,
                MODULES,
                SIMPLE_STRATEGY,
                "quirks:\n  champ_inconnu_f: 1",
                "",
            ),
        ),
        (
            "kit_conformite",
            yaml(
                TRANSPORT,
                MODULES,
                SIMPLE_STRATEGY,
                QUIRKS,
                "conformance_kit:\n  champ_inconnu_g: 1",
            ),
        ),
    ];
    for (section, text) in case {
        let e = invalid(&text);
        assert!(
            profile_invalid_citing(&e, "champ_inconnu_"),
            "section {section} : l'erreur ne nomme pas le champ inconnu : {e}"
        );
    }
}

// exigence: BRIEF-PROD-6
#[test]
fn p05_absence_models_yang_in_repository() {
    let folder = root_repository().join("profils/juniper-junos");
    assert!(
        folder.join("profil.yaml").is_file(),
        "profil du dépôt absent : {}",
        folder.display()
    );
    let files = files_under(&folder);
    assert!(
        files.len() >= 2,
        "profil et documentation attendus : {files:?}"
    );
    // Aucun fichier de modèle, quel que soit son nom.
    let yang: Vec<&PathBuf> = files
        .iter()
        .filter(|f| {
            f.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("yang") || e.eq_ignore_ascii_case("yin"))
        })
        .collect();
    assert!(yang.is_empty(), "modèle YANG dans le dépôt : {yang:?}");
    // Ni un texte de module renommé : un module YANG porte `yang-version` ou `namespace` et `prefix`.
    let resembles_module: Vec<&PathBuf> = files
        .iter()
        .filter(|f| {
            fs::read_to_string(f).is_ok_and(|t| {
                t.contains("yang-version") || (t.contains("namespace \"") && t.contains("prefix "))
            })
        })
        .collect();
    assert!(
        resembles_module.is_empty(),
        "texte de module YANG dans : {resembles_module:?}"
    );
    // La documentation de la version testée existe (LISEZMOI.md, livrable de WP512).
    assert!(
        folder.join("LISEZMOI.md").is_file(),
        "LISEZMOI.md absent du profil juniper-junos"
    );
}

// ---------------------------------------------------------------------------------------
// p06 à p08 : séquences d'écriture contre le simulateur
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.1-MUST-1, RFC6241-8.3.4.1-MUST-2, BRIEF-SIG-1
#[tokio::test]
async fn p06_sequence_candidate_simulator() {
    let profile = profile_inline(&yaml_standard());
    let strategy = ok(profile.effective_write_strategy(), "stratégie");
    assert_eq!(
        strategy,
        WriteStrategy::CandidateCommit {
            confirmed_commit: None
        }
    );
    let bench = Bench::candidate().await;
    let mut session = bench.open(&profile).await;
    let settings = match session.settings() {
        Some(r) => r.clone(),
        None => panic!("la session n'a pas de réglages de profil"),
    };
    assert_eq!(settings.target, IdDatastore::Candidate);
    assert!(settings.acquire_lock);
    assert!(!settings.validate, "le simulateur n'annonce pas :validate");

    ok(
        apply(&mut session, &strategy, LOAD.as_bytes(), false).await,
        "écriture par la stratégie du profil",
    );

    // Séquence exacte : verrou, édition, commit, déverrouillage.
    assert_eq!(
        operations(&bench.sim),
        ["lock", "edit-config", "commit", "unlock"]
    );
    let received_list = received_contents(&bench.sim);
    assert_eq!(received_list[0], "<lock><target><candidate/></target></lock>");
    assert_eq!(received_list[2], "<commit/>");
    assert_eq!(received_list[3], "<unlock><target><candidate/></target></unlock>");
    // Le plan calculé est ce qui part : la charge est dans la trame, octet pour octet.
    assert_eq!(
        received_list[1],
        format!(
            "<edit-config><target><candidate/></target><default-operation>merge</default-operation><config>{LOAD}</config></edit-config>"
        )
    );
    // Running reçoit la candidate seulement au commit.
    assert!(running_contains(&bench.sim, "pe-junos"));
    assert!(bench.sim.confirmation_pending().is_none());
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test]
async fn p07_failure_commit_simulator_rollback() {
    let profile = profile_inline(&yaml_standard());
    let strategy = ok(profile.effective_write_strategy(), "stratégie");
    let bench = Bench::start(|c| {
        c.behaviors.outages.push(Failure {
            trigger: Trigger::Operation("commit".to_owned()),
            effect: Effect::RpcError {
                tag: TagError::OperationFailed,
                message: "commit refusé par l'équipement simulé".to_owned(),
            },
            repetition: Repetition::Once,
        });
    })
    .await;
    let mut session = bench.open(&profile).await;

    let e = error_of(
        apply(&mut session, &strategy, LOAD.as_bytes(), false).await,
        "le commit simulé doit échouer",
    );
    assert!(
        matches!(
            e.cause(),
            ConnectionError::Rpc { errors, .. }
                if errors.iter().any(|r| r.label == RpcLabel::OperationFailed)
        ),
        "{e}"
    );
    // Retour arrière : discard-changes puis déverrouillage, dans cet ordre.
    assert_eq!(
        operations(&bench.sim),
        ["lock", "edit-config", "commit", "discard-changes", "unlock"]
    );
    // Running est resté tel qu'avant ; la candidate aussi après l'abandon.
    assert!(running_contains(&bench.sim, "pe-test"));
    assert!(!running_contains(&bench.sim, "pe-junos"));
    assert!(!candidate_contains(&bench.sim, "pe-junos"));
    // La session reste utilisable : on peut réessayer sans reconnecter.
    assert!(session.is_usable());
    ok(
        apply(&mut session, &strategy, LOAD.as_bytes(), false).await,
        "second essai (la panne était unique)",
    );
    assert!(running_contains(&bench.sim, "pe-junos"));
}

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-2
#[tokio::test]
async fn p08_sequence_confirmed_commit_simulator() {
    let profile = repository_profile();
    let strategy = ok(profile.effective_write_strategy(), "stratégie");
    let (timeout, persist) = match &strategy {
        WriteStrategy::CandidateCommit {
            confirmed_commit: Some(cc),
        } => (cc.timeout, cc.persist),
        other => panic!("candidate-commit avec commit confirmé attendu, obtenu {other:?}"),
    };
    assert!(
        !persist,
        "confirmation sur la même session : pas de persist"
    );
    let seconds = timeout.as_secs();

    // Cas 1 : le commit confirmé est confirmé sur la même session.
    let bench = Bench::candidate().await;
    let mut session = bench.open(&profile).await;
    ok(
        apply(&mut session, &strategy, LOAD.as_bytes(), true).await,
        "commit confirmé puis confirmation",
    );
    let received_list = received_contents(&bench.sim);
    assert_eq!(
        operations(&bench.sim),
        ["lock", "edit-config", "commit", "commit", "unlock"]
    );
    assert_eq!(
        received_list[2],
        format!("<commit><confirmed/><confirm-timeout>{seconds}</confirm-timeout></commit>")
    );
    assert!(!received_list[2].contains("<persist"));
    assert_eq!(received_list[3], "<commit/>", "confirmation sans persist-id");
    assert!(!received_list[3].contains("persist-id"));
    assert!(bench.sim.confirmation_pending().is_none(), "confirmé");
    assert_eq!(bench.sim.sessions_open(), 1, "une seule session a servi");
    bench.sim.advance(timeout + Duration::from_secs(60));
    assert!(
        running_contains(&bench.sim, "pe-junos"),
        "confirmé : définitif"
    );

    // Cas 2 : sans confirmation, l'échéance ramène running à l'état d'avant.
    let bench = Bench::candidate().await;
    let mut session = bench.open(&profile).await;
    ok(
        apply(&mut session, &strategy, LOAD.as_bytes(), false).await,
        "commit confirmé sans confirmation",
    );
    assert_eq!(
        operations(&bench.sim),
        ["lock", "edit-config", "commit", "unlock"]
    );
    let waiting = bench.sim.confirmation_pending();
    assert_eq!(waiting.map(|a| a.deadline), Some(timeout));
    assert!(running_contains(&bench.sim, "pe-junos"), "provisoire");
    bench.sim
        .advance(timeout.saturating_sub(Duration::from_secs(1)));
    assert!(running_contains(&bench.sim, "pe-junos"), "avant l'échéance");
    bench.sim.advance(Duration::from_secs(2));
    assert!(running_contains(&bench.sim, "pe-test"), "après l'échéance");
    assert!(!running_contains(&bench.sim, "pe-junos"));
    assert!(bench.sim.confirmation_pending().is_none());
}

// ---------------------------------------------------------------------------------------
// p09 : particularités Junos (espaces de noms, with-defaults)
// ---------------------------------------------------------------------------------------

const YANG_DEFAULTS: &str = r#"
module t-wd {
  yang-version 1.1; namespace "urn:nos:test:wd"; prefix w;
  container r {
    leaf nom { type string; }
    leaf mtu { type uint16; default 1500; }
  }
}
"#;

const MTU: &str = "/t-wd:r/mtu";
const NAME: &str = "/t-wd:r/nom";

fn defaults_context() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(YANG_DEFAULTS, FormatSource::Yang),
        "module t-wd",
    );
    Arc::new(ok(builder.compile(), "compilation de t-wd"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), text)
}

/// Arbre à `name` posé ; `mtu` posé par le client si donné.
fn tree_defaults(context: &Arc<YangContext>, mtu: Option<&str>) -> DataTree {
    let mut a = DataTree::new(Arc::clone(context));
    ok(a.define_text(&path(NAME), "x"), "nom");
    if let Some(m) = mtu {
        ok(a.define_text(&path(MTU), m), "mtu");
    }
    a
}

fn edition_mtu(context: &Arc<YangContext>, kind: OperationKind) -> Edition {
    let mut e = Edition::new_value(Arc::clone(context));
    ok(
        e.add(&path(MTU), Some(kind), Some(DataValue::Uint16(1500)), None),
        "édition de mtu",
    );
    e
}

/// Mode `with-defaults` que le client retient pour ce profil et cet équipement.
fn retained_mode(profile: &DeviceProfile, capabilities: &Capabilities) -> DefaultMode {
    ok(profile.effective_settings(capabilities), "réglages effectifs").defaults_mode
}

fn capabilities_defaults(base: &str, also: &str) -> Capabilities {
    let uris = [
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
        format!(
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode={base}&also-supported={also}"
        ),
    ];
    ok(Capabilities::from_uris(&uris), "capacités de l'équipement")
}

// exigence: RFC6243-2.1.3-MUST-1, RFC6243-2.1.3-MUST-2, RFC6243-2.1.3-MUST-3, RFC6243-2.1.3-MUST-4, RFC6243-2.2.3-MUST-1, RFC6243-2.3.1-MUST-1, BRIEF-PROD-3
#[test]
fn p09_quirks_junos_decoded() {
    // Espaces de noms : le profil du dépôt les déclare, jamais vides.
    let repository = repository_profile();
    let names = &repository.extensions.quirks.namespaces;
    assert!(
        !names.is_empty(),
        "le profil Junos doit déclarer ses espaces de noms"
    );
    assert!(
        names.iter().all(|(m, u)| !m.is_empty() && !u.is_empty()),
        "{names:?}"
    );
    // Profil inventee : la table est lue telle quelle.
    let invented = profile_inline(&yaml_standard());
    assert_eq!(
        invented
            .extensions
            .quirks
            .namespaces
            .get("junos-essai-racine")
            .map(String::as_str),
        Some("http://yang.example.test/junos-essai/racine")
    );

    let context = defaults_context();

    // report-all (RFC 6243 §2.1.3) : choisi par le profil, qui prime sur l'équipement.
    let report_all = profile_inline(&yaml(
        TRANSPORT,
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "defaults_mode: report-all",
    ));
    let caps = capabilities_defaults("explicit", "report-all,trim");
    let mode = retained_mode(&report_all, &caps);
    assert_eq!(mode, DefaultMode::ReportAll);
    //   MUST-1 : tout nœud existe, même au défaut.
    let without_mtu = tree_defaults(&context, None);
    let view = view_recovery(&without_mtu, mode);
    assert!(
        view.obtain(&path(MTU)).is_some(),
        "le défaut doit être rapporté"
    );
    //   MUST-2 : `create` d'un nœud qui porte son défaut échoue (data-exists).
    let mut with_mtu = tree_defaults(&context, Some("1500"));
    let denial = apply_edition(
        &mut with_mtu,
        &edition_mtu(&context, OperationKind::Creation),
        DefaultOperation::Merge,
    );
    assert!(
        matches!(&denial, Err(DataError::ExistingData { .. })),
        "{denial:?}"
    );
    assert_eq!(denial.map_err(|e| e.netconf_label()), Err("data-exists"));
    //   MUST-3 : `delete` d'un nœud qui porte son défaut réussit.
    let mut with_mtu = tree_defaults(&context, Some("1500"));
    let erasure = apply_edition(
        &mut with_mtu,
        &edition_mtu(&context, OperationKind::Erasure),
        DefaultOperation::Merge,
    );
    assert!(erasure.is_ok(), "{erasure:?}");
    //   MUST-4 : l'attribut `default` dans une édition est refusé (unknown-attribute).
    let with_attribute = "<r xmlns=\"urn:nos:test:wd\" xmlns:wd=\"urn:ietf:params:xml:ns:netconf:default:1.0\"><mtu wd:default=\"true\">1500</mtu></r>";
    let decode = decoder_edition_xml(
        &context,
        with_attribute.as_bytes(),
        &DecodingOptions::default(),
    );
    assert!(
        matches!(&decode, Err(DataError::UnknownAttribute { .. })),
        "{:?}",
        decode.as_ref().err()
    );
    assert_eq!(
        decode.err().map(|e| e.netconf_label()),
        Some("unknown-attribute")
    );

    // trim (§2.2.3) : un nœud au défaut n'existe pas, un autre existe (MUST-1).
    let trim = profile_inline(&yaml(
        TRANSPORT,
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "defaults_mode: trim",
    ));
    let mode = retained_mode(&trim, &caps);
    assert_eq!(mode, DefaultMode::Reduce);
    let view = view_recovery(&tree_defaults(&context, Some("1500")), mode);
    assert!(
        view.obtain(&path(MTU)).is_none(),
        "défaut non rapporté en trim"
    );
    assert!(
        view.obtain(&path(NAME)).is_some(),
        "valeur non défaut rapportée"
    );
    let view = view_recovery(&tree_defaults(&context, Some("9000")), mode);
    assert!(
        view.obtain(&path(MTU)).is_some(),
        "valeur non défaut rapportée"
    );

    // explicit (§2.3.1) : sans surcharge du profil, le mode de base de l'équipement s'applique ;
    // un nœud posé par le client est rapporté même s'il porte son défaut (MUST-1).
    let follows_device = profile_inline(&yaml_standard());
    let mode = retained_mode(&follows_device, &caps);
    assert_eq!(mode, DefaultMode::Explicit);
    let placed = view_recovery(&tree_defaults(&context, Some("1500")), mode);
    assert!(
        placed.obtain(&path(MTU)).is_some_and(|v| !v.is_default()),
        "valeur posée par le client, rapportée telle quelle"
    );
    let not_set = view_recovery(&tree_defaults(&context, None), mode);
    assert!(
        not_set.obtain(&path(MTU)).is_none(),
        "défaut du serveur non rapporté"
    );
    // Le même profil suit un équipement dont le mode de base est trim.
    let caps_trim = capabilities_defaults("trim", "report-all");
    assert_eq!(
        retained_mode(&follows_device, &caps_trim),
        DefaultMode::Reduce
    );
}

// ---------------------------------------------------------------------------------------
// Compléments : règles de cohérence du contrat (section 2.2), hors liste imposée
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-4
#[test]
fn p11_incoherent_strategy_refused() {
    // Témoin : une stratégie cohérente avec la cible est acceptée.
    let own = profile_inline(&yaml_standard());
    assert_eq!(
        ok(own.effective_write_strategy(), "stratégie"),
        WriteStrategy::CandidateCommit {
            confirmed_commit: None
        }
    );

    // `running-direct` avec une cible `candidate` : refus.
    let e = invalid(&yaml(
        TRANSPORT,
        MODULES,
        "write_strategy:\n  type: running-direct",
        QUIRKS,
        "",
    ));
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
    // `set-gnmi` sans transport gNMI : refus.
    let e = invalid(&yaml(
        TRANSPORT,
        MODULES,
        "write_strategy:\n  type: set-gnmi",
        QUIRKS,
        "",
    ));
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
    // `confirmed_commit` : délai de 1 à 3600 secondes seulement.
    for timeout in ["0", "3601"] {
        let e = invalid(&yaml(
            TRANSPORT,
            MODULES,
            &format!(
                "write_strategy:\n  type: candidate-commit\n  confirmed_commit: {{ timeout_s: {timeout}, persist: false }}"
            ),
            QUIRKS,
            "",
        ));
        assert!(profile_invalid_citing(&e, "delai_s"), "délai {timeout} : {e}");
    }
    for timeout in ["1", "3600"] {
        let p = profile_inline(&yaml(
            TRANSPORT,
            MODULES,
            &format!(
                "write_strategy:\n  type: candidate-commit\n  confirmed_commit: {{ timeout_s: {timeout}, persist: false }}"
            ),
            QUIRKS,
            "",
        ));
        let expected = timeout.parse::<u64>().unwrap_or(0);
        assert!(
            matches!(
                p.effective_write_strategy(),
                Ok(WriteStrategy::CandidateCommit { confirmed_commit: Some(cc) })
                    if cc.timeout.as_secs() == expected
            ),
            "délai {timeout}"
        );
    }
    // `confirmed_commit` avec `running-direct` : refus (running n'a pas de commit).
    let running = yaml(
        TRANSPORT,
        MODULES,
        "write_strategy:\n  type: running-direct\n  confirmed_commit: { timeout_s: 60, persist: false }",
        QUIRKS,
        "",
    )
    .replace("target_datastore: candidate", "target_datastore: running");
    let e = invalid(&running);
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
}

// exigence: BRIEF-PROD-3
#[test]
fn p12_transports_declared_and_order() {
    // `transport` et `transports` ensemble : refus.
    let both = yaml(
        TRANSPORT,
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "transports:\n  - { type: netconf, port: 830 }",
    );
    let e = invalid(&both);
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
    // Deux transports de même type : refus.
    let two_netconf = yaml(
        "transports:\n  - { type: netconf, port: 830 }\n  - { type: netconf, port: 2022 }",
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "",
    );
    let e = invalid(&two_netconf);
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
    // Une liste d'un transport : valide ; le premier est le principal.
    let list = profile_inline(&yaml(
        "transports:\n  - { type: netconf, port: 2022 }",
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "",
    ));
    assert_eq!(list.transports_by_priority().len(), 1);
    match list.transport_principal() {
        ProfileTransport::Netconf(n) => assert_eq!(n.port, 2022),
        other => panic!("NETCONF attendu, obtenu {other:?}"),
    }
    // Un port NETCONF vaut 830 quand il n'est pas donné.
    let without_port = profile_inline(&yaml(
        "transport: { type: netconf }",
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "",
    ));
    assert!(matches!(
        without_port.transport_principal(),
        ProfileTransport::Netconf(n) if n.port == 830
    ));
}

// exigence: BRIEF-PROD-4
#[test]
fn p13_no_secret_in_profile() {
    // Témoin.
    let own = profile_inline(&yaml_standard());
    assert_eq!(own.brand, "juniper");
    for field in ["mot_de_passe", "secret", "cle_privee", "jeton"] {
        let e = invalid(&yaml(
            TRANSPORT,
            MODULES,
            SIMPLE_STRATEGY,
            QUIRKS,
            &format!("{field}: valeur-d-essai"),
        ));
        assert!(profile_invalid_citing(&e, field), "{field} : {e}");
        let text = format!("{e}");
        assert!(
            !text.contains("valeur-d-essai"),
            "la valeur d'un secret ne doit pas figurer dans l'erreur : {text}"
        );
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn p14_kit_fragments_under_profile_folder() {
    // Chemins refusés dès la lecture du texte : `..` et chemin absolu.
    for bad in [
        "../evil.yaml",
        "fragments/../../evil.yaml",
        "/etc/evil.yaml",
    ] {
        let e = invalid(&yaml(
            TRANSPORT,
            MODULES,
            SIMPLE_STRATEGY,
            QUIRKS,
            &format!("conformance_kit:\n  fragments: [\"{bad}\"]"),
        ));
        assert!(
            profile_invalid_citing(&e, "kit_conformite") || profile_invalid_citing(&e, "fragments"),
            "{bad} : {e}"
        );
    }
    // Fragment absent du dossier : `do_load` refuse.
    let temp = Temporary::new();
    let profile = yaml(
        TRANSPORT,
        MODULES,
        SIMPLE_STRATEGY,
        QUIRKS,
        "conformance_kit:\n  fragments: [\"fragments/interface.yaml\"]",
    );
    ok(
        fs::write(temp.path.join("profil.yaml"), &profile),
        "profil.yaml",
    );
    let e = error_of(DeviceProfile::do_load(&temp.path), "fragment absent");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e}");
    // Fragment présent : accepté, et conservé dans l'ordre.
    ok(
        fs::create_dir_all(temp.path.join("fragments")),
        "dossier fragments",
    );
    ok(
        fs::write(temp.path.join("fragments/interface.yaml"), "a: 1\n"),
        "fragment",
    );
    let load = ok(
        DeviceProfile::do_load(&temp.path),
        "profil avec fragment",
    );
    assert_eq!(
        load
            .extensions
            .conformance_kit
            .as_ref()
            .map(|k| k.fragments.clone()),
        Some(vec!["fragments/interface.yaml".to_owned()])
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn p15_registry_mentions_juniper() {
    let registry = root_repository().join("profils/registre.yaml");
    let text = ok(fs::read_to_string(&registry), "profils/registre.yaml");
    assert!(
        text.contains("juniper-junos"),
        "le registre ne mentionne pas juniper-junos"
    );
    assert!(
        text.contains("nokia-sros"),
        "l'entrée de J1 ne doit pas disparaître du registre"
    );
}
