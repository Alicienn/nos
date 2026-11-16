//! Tests d'acceptation (WP121T) de l'inventaire d'un équipement : déclarer, relire, retirer, et ne
//! jamais stocker ni afficher un mot de passe.
//!
//! Écrits contre les signatures et la documentation du contrat `contrats/nos-devices/` (WP105),
//! sans lire `src/` au-delà des signatures publiques. Là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir `agentwork/reports/wp121t.md`).
//!
//! Secrets : l'édition 2024 interdit `set_var` sans `unsafe` (`unsafe_code = "forbid"`). Les
//! tests qui ont besoin de variables d'environnement relancent donc le binaire de test sur un seul
//! test (`--exact`) avec des variables posées par `Command::env` ; les valeurs sont tirées au
//! hasard par le processus parent, jamais écrites en dur. Le processus parent vérifie que
//! l'enfant a réussi ; l'enfant porte les vraies assertions.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{
    Device, Inventory, DEFAULT_PORT, CredentialsSource, device_name,
};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const PROFILE: &str = "profil-wp121t";
const FINGERPRINT: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const VAR_USER: &str = "NOS_WP121T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP121T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP121T_ENFANT";

const MODULE_YANG: &str = r#"module nos-wp121t {
  yang-version 1.1;
  namespace "urn:nos:wp121t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`, tirée à l'exécution.
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Dossier temporaire supprimé à la fin du test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-wp121t-inv-"));
        ok(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Valeurs d'identifiants posées par le processus parent dans l'environnement de l'enfant.
struct Credentials {
    user: String,
    password: String,
}

/// Dans l'enfant : rend les identifiants posés par le parent. Dans le parent : relance le binaire
/// de test sur `test` seul, avec deux variables aléatoires, et rend la sortie de l'enfant.
fn in_child(test: &str) -> Result<Credentials, Output> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Ok(Credentials {
            user: ok(std::env::var(VAR_USER), "variable utilisateur"),
            password: ok(std::env::var(VAR_PASSWORD), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let output = Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_CHILD, test)
        .env(VAR_USER, random("u"))
        .env(VAR_PASSWORD, random("mdp"))
        .output();
    Err(ok(output, "lancement du test enfant"))
}

/// L'enfant a réussi et a bien exécuté exactement un test (un filtre qui ne trouve rien échoue).
fn succeeded(output: &Output) -> bool {
    output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed")
}

/// Texte de diagnostic d'un enfant.
fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

fn source() -> CredentialsSource {
    CredentialsSource::Environment {
        user: VAR_USER.to_owned(),
        password: VAR_PASSWORD.to_owned(),
    }
}

fn device(name: &str) -> Device {
    ok(
        Device::new(name, "192.0.2.10", PROFILE, source(), FINGERPRINT),
        "construction de l'équipement",
    )
}

fn profiles() -> Vec<String> {
    vec![PROFILE.to_owned()]
}

fn id(name: &str) -> DeviceId {
    ok(device_name(name), "nom d'équipement")
}

fn timestamp(n: u64) -> Timestamp {
    Timestamp(1_700_000_000_000 + n)
}

/// Écrit une config d'un nœud pour `r1` directement dans le magasin (par le journal).
fn write_config(store: &Store, schema: &Arc<YangContext>, eq: &DeviceId) {
    let empty = DataTree::new(Arc::clone(schema));
    let mut full = DataTree::new(Arc::clone(schema));
    let path = ok(DataPath::parse("/nos-wp121t:conf/nom"), "chemin");
    ok(full.define_text(&path, "a"), "définir le nom");
    let difference = ok(diff(&empty, &full), "différence");
    ok(
        store.validate_commit(NewCommit {
            author: "test".to_owned(),
            message: "config de test".to_owned(),
            timestamp: timestamp(50),
            changes: vec![DeviceChange::Config {
                device: eq.clone(),
                base: None,
                difference,
            }],
        }),
        "commit de config",
    );
}

// ---------------------------------------------------------------------------------------
// Inventaire
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventory_empty() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    assert!(ok(inventory.list_entries(), "lister").is_empty());
    assert!(ok(inventory.obtain(&id("r1")), "obtenir").is_none());
}

// exigence: NSO-DEVICE-ARBRE-01, NSO-DEVICE-ARBRE-03, NSO-DEVICE-ARBRE-04
#[tokio::test(flavor = "multi_thread")]
async fn inventory_add_reread() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let r1 = device("r1");
    assert_eq!(DEFAULT_PORT, 830);
    assert_eq!(r1.port, 830, "port omis : 830 par défaut");

    let number_value = ok(
        inventory.add(r1.clone(), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    // un ajout est un commit du journal
    assert_eq!(ok(store.last_commit(), "dernier"), Some(number_value));
    assert_eq!(number_value, CommitNumber(1));

    let reread = present(ok(inventory.obtain(&id("r1")), "obtenir"), "r1");
    assert_eq!(reread, r1, "relu à l'identique");
    assert_eq!(reread.port, 830);
    assert_eq!(reread.host, "192.0.2.10");
    assert_eq!(reread.profile, PROFILE);
    assert_eq!(reread.fingerprint_host, FINGERPRINT);
    assert_eq!(reread.identifiers, source());
    assert_eq!(ok(inventory.list_entries(), "lister"), vec![r1]);
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test(flavor = "multi_thread")]
async fn inventory_invalid_name() {
    let long = "a".repeat(300);
    let too_long_by_one = "a".repeat(65);
    for name in ["", "a b", "a/b", long.as_str(), too_long_by_one.as_str()] {
        match device_name(name) {
            Err(DeviceError::InvalidName { name: refused, .. }) => {
                assert_eq!(refused, name, "l'erreur donne le nom refusé");
            }
            other => panic!("nom {name:?} : NomInvalide attendue, reçu {other:?}"),
        }
        match Device::new(name, "192.0.2.10", PROFILE, source(), FINGERPRINT) {
            Err(DeviceError::InvalidName { name: refused, .. }) => assert_eq!(refused, name),
            other => panic!("nom {name:?} : NomInvalide attendue, reçu {other:?}"),
        }
    }
    // 64 caractères : accepté (limite du contrat)
    let limit = "a".repeat(64);
    assert!(device_name(&limit).is_ok());
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test(flavor = "multi_thread")]
async fn inventory_duplicate_name() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let first = device("r1");
    ok(
        inventory.add(first.clone(), &profiles(), "alice", timestamp(1)),
        "premier ajout",
    );
    let last = ok(store.last_commit(), "dernier");

    let mut second = device("r1");
    second.host = "192.0.2.99".to_owned();
    match inventory.add(second, &profiles(), "alice", timestamp(2)) {
        Err(DeviceError::Duplicate { id: duplicate }) => assert_eq!(duplicate.as_str(), "r1"),
        other => panic!("Doublon attendue, reçu {other:?}"),
    }
    // le premier est inchangé et rien n'est écrit
    assert_eq!(
        present(ok(inventory.obtain(&id("r1")), "obtenir"), "r1"),
        first
    );
    assert_eq!(ok(store.last_commit(), "dernier"), last);
    // le nom est sensible à la casse
    assert!(
        inventory
            .add(device("R1"), &profiles(), "alice", timestamp(3))
            .is_ok()
    );
}

// exigence: NSO-DEVICE-ARBRE-03, NSO-DEVICE-ARBRE-04
#[tokio::test(flavor = "multi_thread")]
async fn inventory_invalid_fields() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let mut case: Vec<(&str, Device)> = Vec::new();
    let mut without_host = device("r1");
    without_host.host = String::new();
    case.push(("hôte vide", without_host));
    case.push(("port 0", device("r1").with_port(0)));
    for variable in ["", "1abc", "a-b", "a b"] {
        let mut e = device("r1");
        e.identifiers = CredentialsSource::Environment {
            user: variable.to_owned(),
            password: VAR_PASSWORD.to_owned(),
        };
        case.push(("variable d'utilisateur invalide", e));
        let mut e = device("r1");
        e.identifiers = CredentialsSource::Environment {
            user: VAR_USER.to_owned(),
            password: variable.to_owned(),
        };
        case.push(("variable de mot de passe invalide", e));
    }
    for (name, e) in case {
        match inventory.add(e.clone(), &profiles(), "alice", timestamp(1)) {
            Err(DeviceError::InventoryInvalid { reason }) => {
                assert!(
                    reason.contains("r1"),
                    "{name} : la raison nomme l'équipement : {reason}"
                );
            }
            other => panic!("{name} ({e:?}) : InventaireInvalide attendue, reçu {other:?}"),
        }
        assert!(e.validate().is_err(), "{name}");
    }
    assert!(ok(inventory.list_entries(), "lister").is_empty());
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        None,
        "rien n'est écrit"
    );
    // les noms de variables valides (lettre ou `_`, puis lettres, chiffres, `_`) sont acceptés
    let mut valid = device("r2");
    valid.identifiers = CredentialsSource::Environment {
        user: "_u1".to_owned(),
        password: "MDP_2".to_owned(),
    };
    assert!(valid.validate().is_ok());
}

// exigence: NSO-DEVICE-ARBRE-05
#[tokio::test(flavor = "multi_thread")]
async fn inventory_unknown_profile() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let mut r1 = device("r1");
    r1.profile = "inexistant".to_owned();
    let known_items = vec!["profil-a".to_owned(), "profil-b".to_owned()];
    match inventory.add(r1, &known_items, "alice", timestamp(1)) {
        Err(DeviceError::UnknownProfile {
            profile,
            known_items: lists,
        }) => {
            assert_eq!(profile, "inexistant");
            assert_eq!(lists, known_items, "l'erreur liste les profils connus");
        }
        other => panic!("ProfilInconnu attendue, reçu {other:?}"),
    }
    assert!(ok(inventory.list_entries(), "lister").is_empty());
    assert_eq!(ok(store.last_commit(), "dernier"), None);
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventory_remove() {
    let store = ok(Store::in_memory(), "magasin");
    let schema = schema();
    let inventory = Inventory::on(&store);
    let r1 = id("r1");
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    write_config(&store, &schema, &r1);
    assert!(
        ok(store.read_config(&r1, &schema), "lire la config").is_some(),
        "la copie est lisible avant le retrait"
    );

    let prior = ok(store.last_commit(), "dernier");
    let number_value = ok(inventory.remove(&r1, "alice", timestamp(2)), "retirer");
    assert_eq!(Some(number_value), ok(store.last_commit(), "dernier"));
    assert!(Some(number_value) > prior, "le retrait est un commit");
    assert!(ok(inventory.list_entries(), "lister").is_empty());
    assert!(ok(inventory.obtain(&r1), "obtenir").is_none());
    assert!(
        ok(store.read_config(&r1, &schema), "lire la config").is_none(),
        "la copie de config n'est plus lisible"
    );
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventory_remove_absent() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    match inventory.remove(&id("r9"), "alice", timestamp(1)) {
        Err(DeviceError::UnknownDevice { id: unknown }) => {
            assert_eq!(unknown.as_str(), "r9");
        }
        other => panic!("EquipementInconnu attendue, reçu {other:?}"),
    }
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        None,
        "rien n'est écrit"
    );
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventory_persistence() {
    let folder = Folder::new();
    let file = folder.path().join("magasin.redb");
    let r1 = device("r1");
    {
        let store = ok(
            Store::open(&file, StoreOptions::default()),
            "ouvrir",
        );
        let inventory = Inventory::on(&store);
        ok(
            inventory.add(r1.clone(), &profiles(), "alice", timestamp(1)),
            "ajouter",
        );
    }
    let store = ok(
        Store::open(&file, StoreOptions::default()),
        "rouvrir",
    );
    let inventory = Inventory::on(&store);
    assert_eq!(ok(inventory.list_entries(), "lister"), vec![r1.clone()]);
    assert_eq!(
        present(ok(inventory.obtain(&id("r1")), "obtenir"), "r1"),
        r1
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventory_secret_never_stored() {
    let ids = match in_child("inventory_secret_never_stored") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let folder = Folder::new();
    let file = folder.path().join("magasin.redb");
    {
        let store = ok(
            Store::open(&file, StoreOptions::default()),
            "ouvrir",
        );
        let inventory = Inventory::on(&store);
        let r1 = device("r1");
        ok(
            inventory.add(r1.clone(), &profiles(), "alice", timestamp(1)),
            "ajouter",
        );
        // la lecture des identifiants et la mémorisation des capacités ne stockent rien de secret
        let target = ok(Inventory::ssh_target(&r1), "cible SSH");
        assert_eq!(target.user, ids.user);
        ok(
            inventory.memorize_capabilities(
                &id("r1"),
                &["urn:ietf:params:netconf:base:1.0".to_owned()],
                "alice",
                timestamp(2),
            ),
            "capacités",
        );
    }
    let bytes = ok(std::fs::read(&file), "lecture du fichier de base");
    assert!(!bytes.is_empty());
    let secret = ids.password.as_bytes();
    assert!(
        !bytes.windows(secret.len()).any(|f| f == secret),
        "le mot de passe apparaît dans le fichier de base"
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventory_variable_absent() {
    let ids = match in_child("inventory_variable_absent") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    // la variable du mot de passe n'est pas posée (nom aléatoire), celle de l'utilisateur l'est
    let absent = random("NOS_WP121T_ABSENTE_").to_uppercase();
    let r1 = ok(
        Device::new(
            "r1",
            "192.0.2.10",
            PROFILE,
            CredentialsSource::Environment {
                user: VAR_USER.to_owned(),
                password: absent.clone(),
            },
            FINGERPRINT,
        ),
        "équipement",
    );
    match Inventory::ssh_target(&r1) {
        Err(DeviceError::AbsentCredentials {
            device,
            variable,
        }) => {
            assert_eq!(device.as_str(), "r1");
            assert_eq!(variable, absent, "l'erreur nomme la variable");
        }
        other => panic!("IdentifiantsAbsents attendue, reçu {other:?}"),
    }
    // l'erreur n'affiche aucune valeur
    let message = match Inventory::ssh_target(&r1) {
        Err(e) => format!("{e} {e:?}"),
        Ok(_) => panic!("la variable est absente"),
    };
    assert!(!message.contains(&ids.user));

    // l'utilisateur est lu avant le mot de passe : sa variable absente est nommée en premier
    let without_user = random("NOS_WP121T_ABSENTE_").to_uppercase();
    let r2 = ok(
        Device::new(
            "r2",
            "192.0.2.11",
            PROFILE,
            CredentialsSource::Environment {
                user: without_user.clone(),
                password: absent,
            },
            FINGERPRINT,
        ),
        "équipement",
    );
    match Inventory::ssh_target(&r2) {
        Err(DeviceError::AbsentCredentials { variable, .. }) => {
            assert_eq!(variable, without_user);
        }
        other => panic!("IdentifiantsAbsents attendue, reçu {other:?}"),
    }
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventory_secret_never_displayed() {
    let ids = match in_child("inventory_secret_never_displayed") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let r1 = device("r1");
    let target = ok(Inventory::ssh_target(&r1), "cible SSH");
    // les identifiants sont bien résolus : l'utilisateur est celui de l'environnement
    assert_eq!(target.user, ids.user);
    assert_eq!(target.host, "192.0.2.10");
    assert_eq!(target.port, 830);

    let secret = ids.password.as_str();
    let outputs = [
        format!("{r1:?}"),
        format!("{r1:#?}"),
        format!("{r1}"),
        format!("{:?}", r1.identifiers),
        format!("{}", r1.identifiers),
        format!("{target:?}"),
        format!("{target:#?}"),
        target.address(),
    ];
    for output in &outputs {
        assert!(
            !output.contains(secret),
            "le mot de passe apparaît dans « {output} »"
        );
    }
}
