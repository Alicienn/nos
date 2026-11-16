//! Tests d'acceptation verrouillés (WP120T) : moteur de profils déclaratifs de `nos-connect`.
//!
//! Aucun réseau. Les profils et les `<hello>` de test sont écrits à la main dans
//! `tests/fixtures/profile/` (marque fictive `exemple`, aucun modèle constructeur). Les tests
//! `profil_sros_du_depot_*` et `profile_no_secret` lisent le dossier `profiles/` du dépôt, écrit
//! par WP120.
//!
//! Là où la spec du paquet et le contrat `contrats/nos-connect/connect.md` divergent, ces tests
//! suivent le contrat (voir le rapport du paquet).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::Capabilities;
use nos_connect::profile::{
    SupportLevel, DeviceProfile, ProfileRegistry, ModelSource, matches_pattern,
};
use nos_data::tree::IdDatastore;
use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, Deletion};

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect : le lint du workspace vise aussi les fichiers de tests)
// ---------------------------------------------------------------------------------------

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/profil")
}

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn profile_of(name: &str) -> DeviceProfile {
    match DeviceProfile::do_load(&fixtures().join(name)) {
        Ok(p) => p,
        Err(e) => panic!("chargement de {name} : {e}"),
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

fn capabilities_of(name: &str) -> Capabilities {
    let bytes = match fs::read(fixtures().join(name)) {
        Ok(o) => o,
        Err(e) => panic!("fixture illisible {name} : {e}"),
    };
    match Capabilities::from_hello_xml(&bytes) {
        Ok(c) => c,
        Err(e) => panic!("hello {name} : {e}"),
    }
}

fn registry_of(names: &[&str]) -> ProfileRegistry {
    let mut registry = ProfileRegistry::new();
    for name in names {
        if let Err(e) = registry.add(profile_of(name)) {
            panic!("ajout de {name} au registre : {e}");
        }
    }
    registry
}

/// Tous les fichiers sous `root` (récursif, ordre stable). Un dossier absent donne une liste vide.
fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut outcome = Vec::new();
    let mut to_see = vec![root.to_path_buf()];
    while let Some(folder) = to_see.pop() {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                to_see.push(path);
            } else {
                outcome.push(path);
            }
        }
    }
    outcome.sort();
    outcome
}

/// Lignes `clusteré: value` d'un texte YAML dont le nom de clé évoque un secret et dont la valeur est
/// littérale (ni vide, ni `~`, ni `null`).
fn secrets_literals(text: &str) -> Vec<String> {
    let mut found_all = Vec::new();
    for line in text.lines() {
        let without_comment = line.split(" #").next().unwrap_or("");
        let line_bare = without_comment.trim().trim_start_matches("- ");
        let Some((key, value)) = line_bare.split_once(':') else {
            continue;
        };
        let key = key
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_lowercase();
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
        let mentions_secret = ["password", "mot_de_passe", "secret", "cle"]
            .iter()
            .any(|word| key.contains(word));
        let literal_value = !value.is_empty() && value != "~" && value != "null";
        if mentions_secret && literal_value {
            found_all.push(line.trim().to_owned());
        }
    }
    found_all
}

// ---------------------------------------------------------------------------------------
// Chargement et validation du format
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profile_valid_load() {
    let p = profile_of("valide.yaml");
    assert_eq!(p.name, "exemple");
    assert_eq!(p.brand, "exemple");
    assert_eq!(p.model, "routeur-x1000");
    assert_eq!(p.family, "routeur-x");
    assert_eq!(
        p.software_versions,
        vec!["1.2".to_owned(), "1.3".to_owned()]
    );
    assert_eq!(p.support_level, SupportLevel::Community);
    assert_eq!(
        p.recognition,
        vec![
            "urn:example:conf*".to_owned(),
            "urn:ietf:params:netconf:capability:candidate:1.0".to_owned()
        ]
    );
    assert_eq!(p.modules.source, ModelSource::GetSchema);
    assert_eq!(p.modules.departure, vec!["example-conf".to_owned()]);
    assert_eq!(p.modules.include, vec!["example-*".to_owned()]);
    assert_eq!(p.modules.exclude, vec!["example-debug".to_owned()]);
    assert_eq!(
        p.features.get("example-conf"),
        Some(&vec!["ipv6".to_owned(), "vlan".to_owned()])
    );
    assert_eq!(p.target_datastore, IdDatastore::Candidate);
    assert!(p.acquire_lock);
    assert!(p.validate_before_commit);
    assert_eq!(p.deletion, Deletion::Delete);
    assert_eq!(p.default_operation, DefaultOperation::Replacement);
    assert_eq!(p.defaults_mode, None);
    assert_eq!(
        p.read_filters,
        vec![r#"<conf xmlns="urn:example:conf"/>"#.to_owned()]
    );
    assert_eq!(p.timeouts.connection, Duration::from_secs(7));
    assert_eq!(p.timeouts.response, Duration::from_secs(42));
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_omitted_values_take_contract_default() {
    let p = profile_of("minimal.yaml");
    assert_eq!(p.software_versions, Vec::<String>::new());
    assert_eq!(p.modules.source, ModelSource::GetSchema);
    assert!(p.modules.include.is_empty());
    assert!(p.modules.exclude.is_empty());
    assert!(p.features.is_empty());
    assert!(p.acquire_lock);
    assert!(p.validate_before_commit);
    assert_eq!(p.deletion, Deletion::Delete);
    assert_eq!(p.default_operation, DefaultOperation::Merge);
    assert_eq!(p.defaults_mode, None);
    assert_eq!(p.timeouts.connection, Duration::from_secs(10));
    assert_eq!(p.timeouts.response, Duration::from_secs(60));
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_missing_mandatory_field() {
    let path = fixtures().join("manque_cible.yaml");
    let e = error_of(DeviceProfile::do_load(&path), "profil sans cible");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    let text = e.to_string();
    assert!(
        text.contains("datastore_cible"),
        "champ non nommé : {text}"
    );
    assert!(
        text.contains("manque_cible.yaml"),
        "fichier non nommé : {text}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_mandatory_model() {
    let without_model = "name: x\nbrand: exemple\nfamily: f\nsupport_level: simulateur\n\
        recognition: [\"urn:x*\"]\nmodules:\n  departure: [\"x-conf\"]\n\
        target_datastore: running\nread_filters:\n  - '<x xmlns=\"urn:x\"/>'\n";
    let e = error_of(
        DeviceProfile::from_yaml(without_model),
        "profil sans modele",
    );
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    assert!(e.to_string().contains("modele"), "champ non nommé : {e}");
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_unknown_field_rejected() {
    let path = fixtures().join("champ_inconnu.yaml");
    let e = error_of(DeviceProfile::do_load(&path), "profil à champ inconnu");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    assert!(
        e.to_string().contains("couleur_preferee"),
        "champ non nommé : {e}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_invalid_value() {
    let path = fixtures().join("valeur_invalide.yaml");
    let e = error_of(DeviceProfile::do_load(&path), "cible bureau");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    let text = e.to_string();
    assert!(text.contains("bureau"), "valeur reçue absente : {text}");
    assert!(
        text.contains("running"),
        "valeurs permises absentes : {text}"
    );
    assert!(
        text.contains("candidate"),
        "valeurs permises absentes : {text}"
    );
}

// exigence: BRIEF-PROD-5
#[test]
fn profile_unknown_support_level() {
    let path = fixtures().join("niveau_inconnu.yaml");
    let e = error_of(DeviceProfile::do_load(&path), "niveau inconnu");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    let text = e.to_string();
    assert!(
        text.contains("or-massif"),
        "valeur reçue absente : {text}"
    );
    for permitted in ["certifie", "simulateur", "communautaire"] {
        assert!(
            text.contains(permitted),
            "niveau permis {permitted} absent : {text}"
        );
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_patterns_with_star() {
    assert!(matches_pattern(
        "urn:ex:conf*",
        "urn:ex:conf?module=ex&revision=2024-01-10"
    ));
    assert!(matches_pattern("*", ""));
    assert!(matches_pattern("ex-*", "ex-"));
    assert!(!matches_pattern("ex-*", "autre-ex"));
    assert!(!matches_pattern("ex-conf", "ex-conf-plus"));
}

// ---------------------------------------------------------------------------------------
// Reconnaissance par le <hello>
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profile_recognition_by_hello() {
    let registry = registry_of(&["valide.yaml"]);
    let capabilities = capabilities_of("hello_exemple.xml");
    let chosen = match registry.recognize(&capabilities) {
        Ok(p) => p,
        Err(e) => panic!("reconnaissance : {e}"),
    };
    assert_eq!(chosen.name, "exemple");
    assert!(chosen.recognizes(&capabilities));
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_recognition_requires_all_patterns() {
    let p = profile_of("valide.yaml");
    let without_candidate = capabilities_of("hello_sans_candidate.xml");
    assert!(!p.recognizes(&without_candidate));
    assert!(p.recognizes(&capabilities_of("hello_exemple.xml")));
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_no_profile_recognized() {
    let registry = registry_of(&["valide.yaml", "valide_bis.yaml"]);
    let capabilities = capabilities_of("hello_inconnu.xml");
    let e = error_of(
        registry.recognize(&capabilities).map(|p| p.name.clone()),
        "hello inconnu",
    );
    match e {
        ConnectionError::NoProfileRecognized { tried } => {
            assert_eq!(
                tried,
                vec!["exemple".to_owned(), "exemple-bis".to_owned()]
            );
        }
        other => panic!("variante inattendue : {other:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_two_profiles_recognized() {
    let registry = registry_of(&["valide_bis.yaml", "valide.yaml"]);
    let capabilities = capabilities_of("hello_exemple.xml");
    let e = error_of(
        registry.recognize(&capabilities).map(|p| p.name.clone()),
        "deux profils",
    );
    match e {
        ConnectionError::AmbiguousProfiles { candidates } => {
            assert_eq!(
                candidates,
                vec!["exemple".to_owned(), "exemple-bis".to_owned()]
            );
        }
        other => panic!("variante inattendue : {other:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_registry_rejects_same_name_twice() {
    let mut registry = registry_of(&["valide.yaml"]);
    let e = error_of(registry.add(profile_of("valide.yaml")), "doublon");
    assert!(matches!(e, ConnectionError::InvalidProfile { .. }), "{e:?}");
    assert_eq!(registry.names(), vec!["exemple"]);
}

// ---------------------------------------------------------------------------------------
// Réglages effectifs
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profile_write_settings() {
    let p = profile_of("valide.yaml");
    let capabilities = capabilities_of("hello_exemple.xml");
    let r = match p.effective_settings(&capabilities) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.target, IdDatastore::Candidate);
    assert!(r.acquire_lock);
    assert!(r.validate);
    assert_eq!(r.deletion, Deletion::Delete);
    assert_eq!(r.default_operation, DefaultOperation::Replacement);
    assert_eq!(r.read_filters, p.read_filters);
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_validate_absent_from_hello() {
    let p = profile_of("valide.yaml");
    let capabilities = capabilities_of("hello_sans_validate.xml");
    let r = match p.effective_settings(&capabilities) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert!(!r.validate);
    assert_eq!(r.target, IdDatastore::Candidate);
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_target_absent_from_hello() {
    let p = profile_of("valide.yaml");
    let capabilities = capabilities_of("hello_sans_candidate.xml");
    let e = error_of(p.effective_settings(&capabilities), "candidate absente");
    match e {
        ConnectionError::IncompatibleProfile { profile, reason } => {
            assert_eq!(profile, "exemple");
            assert!(!reason.is_empty());
        }
        other => panic!("variante inattendue : {other:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_target_running_without_writable_running() {
    let p = profile_of("cible_running.yaml");
    let capabilities = capabilities_of("hello_exemple.xml");
    let e = error_of(p.effective_settings(&capabilities), "running non inscriptible");
    assert!(
        matches!(e, ConnectionError::IncompatibleProfile { .. }),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Valeurs par défaut (RFC 6243)
// ---------------------------------------------------------------------------------------

// exigence: RFC6243-2-MUST-1, RFC6243-4.3-MUST-1, NSO-DEVICE-DEFAUTS-06
#[test]
fn profile_hello_default_values() {
    let p = profile_of("valide.yaml");
    assert_eq!(p.defaults_mode, None);
    let r = match p.effective_settings(&capabilities_of("hello_exemple.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.defaults_mode, DefaultMode::Reduce);
    let r2 = match p.effective_settings(&capabilities_of("hello_defauts_explicite.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r2.defaults_mode, DefaultMode::Explicit);
}

// exigence: RFC6243-2-MUST-1
#[test]
fn profile_default_values_without_declaration() {
    let p = profile_of("valide.yaml");
    let r = match p.effective_settings(&capabilities_of("hello_sans_defauts.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.defaults_mode, DefaultMode::Explicit);
}

// exigence: RFC6243-2-MUST-1, NSO-DEVICE-DEFAUTS-01
#[test]
fn profile_forced_default_values() {
    let p = profile_of("defauts_forces.yaml");
    assert_eq!(p.defaults_mode, Some(DefaultMode::ReportAll));
    let r = match p.effective_settings(&capabilities_of("hello_defauts_explicite.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.defaults_mode, DefaultMode::ReportAll);
}

// exigence: RFC6243-4.3-MUST-1
#[test]
fn profile_malformed_capacity_defaults_rejected() {
    let bytes = match fs::read(fixtures().join("hello_defauts_mal_forme.xml")) {
        Ok(o) => o,
        Err(e) => panic!("fixture illisible : {e}"),
    };
    let outcome = Capabilities::from_hello_xml(&bytes);
    assert!(
        outcome.is_err(),
        "capacité with-defaults mal formée acceptée : {outcome:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Profil Nokia SR OS du dépôt (écrit par WP120)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3, BRIEF-PROD-5
#[test]
fn profile_sros_repository_valid() {
    let folder = root_repository().join("profils/nokia-sros");
    let p = match DeviceProfile::do_load(&folder) {
        Ok(p) => p,
        Err(e) => panic!("profil du dépôt : {e}"),
    };
    let capabilities = capabilities_of("hello_sros_reduit.xml");
    assert!(p.recognizes(&capabilities));
    assert_eq!(p.name, "nokia-sros");
    assert_eq!(p.brand, "nokia");
    assert_eq!(p.model, "sr-os");
    assert!(
        p.software_versions.iter().any(|v| v == "25.10.R2"),
        "{:?}",
        p.software_versions
    );
    assert_eq!(p.target_datastore, IdDatastore::Candidate);
    assert_eq!(p.support_level, SupportLevel::Simulator);
    assert_eq!(p.support_level.label(), "testé sur simulateur");
    let registry = match ProfileRegistry::from_directory(&root_repository().join("profils")) {
        Ok(r) => r,
        Err(e) => panic!("registre du dépôt : {e}"),
    };
    let recognized = match registry.recognize(&capabilities) {
        Ok(p) => p.name.clone(),
        Err(e) => panic!("reconnaissance du SR OS : {e}"),
    };
    assert_eq!(recognized, "nokia-sros");
}

// exigence: BRIEF-JUR-5
#[test]
fn profile_sros_repository_without_vendor_model() {
    let profiles = root_repository().join("profils");
    assert!(
        profiles.join("nokia-sros/profil.yaml").is_file(),
        "profil du dépôt absent"
    );
    let files: Vec<PathBuf> = files_under(&profiles)
        .into_iter()
        .chain(files_under(&fixtures()))
        .collect();
    let yang: Vec<&PathBuf> = files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "yang" || e == "yin"))
        .collect();
    assert!(yang.is_empty(), "modèle YANG dans le dépôt : {yang:?}");
    let with_module: Vec<&PathBuf> = files
        .iter()
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains("module nokia-")))
        .collect();
    assert!(
        with_module.is_empty(),
        "texte de module Nokia dans : {with_module:?}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profile_no_secret() {
    // Le détecteur reconnaît bien ce qu'il doit refuser.
    assert!(!secrets_literals("mot_de_passe: abc").is_empty());
    assert!(!secrets_literals("  cle_privee: \"x\"").is_empty());
    assert!(secrets_literals("mot_de_passe: ~\nname: ok").is_empty());

    let profiles = root_repository().join("profils");
    assert!(
        profiles.join("nokia-sros/profil.yaml").is_file(),
        "profil du dépôt absent"
    );
    let mut faulty = Vec::new();
    for file in files_under(&profiles)
        .into_iter()
        .chain(files_under(&fixtures()))
    {
        if file
            .extension()
            .is_some_and(|e| e == "yaml" || e == "yml")
        {
            let text = fs::read_to_string(&file).unwrap_or_default();
            for line in secrets_literals(&text) {
                faulty.push(format!("{} : {line}", file.display()));
            }
        }
    }
    assert!(
        faulty.is_empty(),
        "secret littéral dans un profil : {faulty:?}"
    );
}
