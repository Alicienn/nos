//! Tests d'acceptation (WP215T) de l'inventaire de plusieurs équipements : modification, historique,
//! volume, concurrence, format de la fiche (tags 1 et 2) et cible SSH à identifiants chiffrés.
//!
//! Écrits contre l'API publique du contrat WP203 (`Inventory::modify`, `DeviceModification`,
//! `CredentialsSource::Digits`, `ssh_target_with`). Les secrets et les clés sont tirés au hasard.
//! Les tests de J1 qui n'échoueraient pas avec les squelettes (ajout, doublon, profil inconnu,
//! retrait) font aussi intervenir un équipement à identifiants chiffrés, pour rester rouges tant que
//! WP215 n'est pas écrit.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::netconf_transport::{Authentication, HostVerification};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::{MasterKey, EncryptedCredentials, encrypt};
use nos_devices::inventory::{
    Device, Inventory, DeviceModification, CredentialsSource, decode_record,
    encode_record, device_name,
};
use nos_store::history_log::LogFilter;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const PROFILE: &str = "nokia-sros";
const OTHER_PROFILE: &str = "netopeer2";
const FINGERPRINT: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const MODULE_YANG: &str = r#"module nos-wp215t {
  yang-version 1.1;
  namespace "urn:nos:wp215t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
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

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`.
fn random(path_prefix: &str) -> String {
    let mut output = String::from(path_prefix);
    for o in random_bytes(16) {
        output.push_str(&format!("{o:02x}"));
    }
    output
}

fn random_bytes(n: usize) -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = Vec::with_capacity(n + 8);
    while output.len() < n {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.extend_from_slice(&h.finish().to_le_bytes());
    }
    output.truncate(n);
    output
}

fn key() -> MasterKey {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&random_bytes(32));
    MasterKey::from_bytes(bytes)
}

/// Dossier temporaire supprimé à la fin du test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-wp215t-inv-"));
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

fn profiles() -> Vec<String> {
    vec![PROFILE.to_owned(), OTHER_PROFILE.to_owned()]
}

fn id(name: &str) -> DeviceId {
    ok(device_name(name), "nom d'équipement")
}

fn timestamp(n: u64) -> Timestamp {
    Timestamp(1_700_000_000_000 + n)
}

/// Équipement à identifiants par variables d'environnement (format J1, tag 1).
fn device(name: &str) -> Device {
    ok(
        Device::new(
            name,
            "192.0.2.10",
            PROFILE,
            CredentialsSource::Environment {
                user: "NOS_WP215T_UTILISATEUR".to_owned(),
                password: "NOS_WP215T_MOT_DE_PASSE".to_owned(),
            },
            FINGERPRINT,
        ),
        "construction de l'équipement",
    )
}

/// Identifiants chiffrés pour `name` avec `key`.
fn digits(
    name: &str,
    key: &MasterKey,
    user: &str,
    password: &str,
) -> EncryptedCredentials {
    ok(
        encrypt(user, password, key, &id(name)),
        "chiffrer",
    )
}

/// Équipement à identifiants chiffrés (tag 2).
fn device_encrypted(name: &str, c: EncryptedCredentials) -> Device {
    let mut e = device(name);
    e.identifiers = CredentialsSource::Digits(c);
    e
}

fn read(inventory: &Inventory<'_>, name: &str) -> Device {
    present(ok(inventory.obtain(&id(name)), "obtenir"), name)
}

fn record(store: &Store, name: &str) -> Vec<u8> {
    present(ok(store.read_record(&id(name)), "lire la fiche"), name)
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

/// Écrit une config d'un nœud pour `eq` directement dans le magasin ; rend le numéro du commit.
fn write_config(store: &Store, schema: &Arc<YangContext>, eq: &DeviceId) -> CommitNumber {
    let empty = DataTree::new(Arc::clone(schema));
    let mut full = DataTree::new(Arc::clone(schema));
    let path = ok(DataPath::parse("/nos-wp215t:conf/nom"), "chemin");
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
    )
}

fn modify_host(host: &str) -> DeviceModification {
    DeviceModification {
        host: Some(host.to_owned()),
        ..DeviceModification::default()
    }
}

fn modify_port(port: u16) -> DeviceModification {
    DeviceModification {
        port: Some(port),
        ..DeviceModification::default()
    }
}

// ---------------------------------------------------------------------------------------
// Ajout, lecture (comportement de J1 conservé)
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_add_three_list_sorted_find() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let key = key();
    // dans le désordre ; le deuxième a des identifiants chiffrés
    ok(
        inventory.add(device("r3"), &profiles(), "alice", timestamp(1)),
        "r3",
    );
    ok(
        inventory.add(
            device_encrypted("r1", digits("r1", &key, "admin", "secret")),
            &profiles(),
            "alice",
            timestamp(2),
        ),
        "r1",
    );
    ok(
        inventory.add(device("r2"), &profiles(), "bob", timestamp(3)),
        "r2",
    );

    let names: Vec<String> = ok(inventory.list_entries(), "lister")
        .iter()
        .map(|e| e.id.as_str().to_owned())
        .collect();
    assert_eq!(names, ["r1", "r2", "r3"]);
    let r1 = read(&inventory, "r1");
    assert_eq!(r1.id, id("r1"));
    assert!(matches!(r1.identifiers, CredentialsSource::Digits(_)));
    assert!(ok(inventory.obtain(&id("r9")), "obtenir").is_none());
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        Some(CommitNumber(3))
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[test]
fn inv_duplicate_name() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let key = key();
    let first = device_encrypted("r1", digits("r1", &key, "admin", "secret"));
    ok(
        inventory.add(first.clone(), &profiles(), "alice", timestamp(1)),
        "premier",
    );
    let last = ok(store.last_commit(), "dernier");
    let mut second = device("r1");
    second.host = "192.0.2.99".to_owned();
    match inventory.add(second, &profiles(), "alice", timestamp(2)) {
        Err(DeviceError::Duplicate { id: duplicate }) => assert_eq!(duplicate.as_str(), "r1"),
        other => panic!("Doublon attendue, reçu {other:?}"),
    }
    assert_eq!(read(&inventory, "r1"), first, "le premier est inchangé");
    assert_eq!(ok(store.last_commit(), "dernier"), last);
}

// exigence: NSO-DEVICE-ARBRE-05
#[test]
fn inv_unknown_profile() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let mut r1 = device("r1");
    r1.profile = "inexistant".to_owned();
    match inventory.add(r1, &profiles(), "alice", timestamp(1)) {
        Err(DeviceError::UnknownProfile { profile, known_items }) => {
            assert_eq!(profile, "inexistant");
            assert_eq!(known_items, profiles(), "l'erreur liste les profils connus");
        }
        other => panic!("ProfilInconnu attendue, reçu {other:?}"),
    }
    assert!(ok(inventory.list_entries(), "lister").is_empty());
    assert_eq!(ok(store.last_commit(), "dernier"), None);
    // le même équipement avec un profil connu et des identifiants chiffrés est accepté
    let key = key();
    ok(
        inventory.add(
            device_encrypted("r1", digits("r1", &key, "admin", "secret")),
            &profiles(),
            "alice",
            timestamp(2),
        ),
        "ajout correct",
    );
    assert_eq!(ok(inventory.list_entries(), "lister").len(), 1);
}

// ---------------------------------------------------------------------------------------
// Modification
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn inv_modify_address_history() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    ok(
        inventory.add(device("r2"), &profiles(), "alice", timestamp(2)),
        "ajouter",
    );
    let prior = ok(store.last_commit(), "dernier");
    assert_eq!(prior, Some(CommitNumber(2)));

    let number_value = ok(
        inventory.modify(
            &id("r1"),
            modify_host("192.0.2.99"),
            &profiles(),
            "alice",
            timestamp(10),
        ),
        "modifier",
    );
    assert_eq!(number_value, Some(CommitNumber(3)), "un seul commit de plus");
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        Some(CommitNumber(3))
    );
    let reread = read(&inventory, "r1");
    assert_eq!(reread.host, "192.0.2.99");
    assert_eq!(reread.port, 830);
    assert_eq!(reread.profile, PROFILE);
    assert_eq!(reread.fingerprint_host, FINGERPRINT);
    assert_eq!(read(&inventory, "r2").host, "192.0.2.10", "r2 intact");

    let filter = LogFilter {
        device: Some(id("r1")),
        ..LogFilter::default()
    };
    let log = ok(store.log(&filter), "journal");
    assert_eq!(log.len(), 2, "ajout puis modification de r1");
    assert_eq!(log[0].number_value, CommitNumber(3), "le plus récent d'abord");
    assert_eq!(log[0].message, "inventaire : modification de r1");
    assert_eq!(log[0].author, "alice");
    assert_eq!(log[0].timestamp, timestamp(10));
    assert_eq!(log[0].devices, vec![id("r1")]);
    assert_eq!(log[1].message, "inventaire : ajout de r1");
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_modify_multiple_fields_single_commit() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let m = DeviceModification {
        host: Some("routeur.exemple.net".to_owned()),
        port: Some(2022),
        profile: Some(OTHER_PROFILE.to_owned()),
        fingerprint_host: Some("SHA256:autreempreinte".to_owned()),
        identifiers: None,
    };
    let number_value = ok(
        inventory.modify(&id("r1"), m, &profiles(), "bob", timestamp(2)),
        "modifier",
    );
    assert_eq!(number_value, Some(CommitNumber(2)));
    let reread = read(&inventory, "r1");
    assert_eq!(reread.host, "routeur.exemple.net");
    assert_eq!(reread.port, 2022);
    assert_eq!(reread.profile, OTHER_PROFILE);
    assert_eq!(reread.fingerprint_host, "SHA256:autreempreinte");
    assert_eq!(reread.identifiers, device("r1").identifiers);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_modify_unknown_device() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let prior = ok(store.last_commit(), "dernier");
    for m in [modify_host("192.0.2.99"), modify_port(0)] {
        match inventory.modify(&id("r9"), m, &profiles(), "alice", timestamp(2)) {
            Err(DeviceError::UnknownDevice { id: unknown }) => {
                assert_eq!(unknown.as_str(), "r9");
            }
            other => panic!("EquipementInconnu attendue, reçu {other:?}"),
        }
    }
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        prior,
        "rien d'écrit"
    );
    assert!(ok(inventory.obtain(&id("r9")), "obtenir").is_none());
}

// exigence: NSO-DEVICE-ARBRE-03
#[test]
fn inv_modify_invalid_field_writes_nothing() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let prior = ok(store.last_commit(), "dernier");
    let record_before = record(&store, "r1");

    let case: Vec<(&str, &str, DeviceModification)> = vec![
        ("port", "port 0", modify_port(0)),
        ("hote", "hôte vide", modify_host("")),
        ("hote", "hôte avec espace", modify_host("a b")),
        ("hote", "hôte avec /", modify_host("a/b")),
        ("hote", "hôte de 256 octets", modify_host(&"h".repeat(256))),
        (
            "empreinte_hote",
            "empreinte vide",
            DeviceModification {
                fingerprint_host: Some(String::new()),
                ..DeviceModification::default()
            },
        ),
        (
            "identifiants",
            "nom de variable vide",
            DeviceModification {
                identifiers: Some(CredentialsSource::Environment {
                    user: String::new(),
                    password: "NOS_WP215T_P".to_owned(),
                }),
                ..DeviceModification::default()
            },
        ),
        (
            "identifiants",
            "chiffré vide",
            DeviceModification {
                identifiers: Some(CredentialsSource::Digits(
                    EncryptedCredentials::from_bytes(Vec::new()),
                )),
                ..DeviceModification::default()
            },
        ),
    ];
    for (champ_attendu, name, m) in case {
        match inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(2)) {
            Err(DeviceError::InvalidModification {
                device, field, ..
            }) => {
                assert_eq!(device, id("r1"), "{name}");
                assert_eq!(field, champ_attendu, "{name}");
            }
            other => panic!("{name} : ModificationInvalide attendue, reçu {other:?}"),
        }
        assert_eq!(
            ok(store.last_commit(), "dernier"),
            prior,
            "{name} : rien d'écrit"
        );
        assert_eq!(record(&store, "r1"), record_before, "{name} : fiche intacte");
    }
    // un champ invalide l'emporte sur un profil inconnu (ordre des contrôles du contrat)
    let m = DeviceModification {
        port: Some(0),
        profile: Some("inexistant".to_owned()),
        ..DeviceModification::default()
    };
    assert!(matches!(
        inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(3)),
        Err(DeviceError::InvalidModification { .. })
    ));
    // les bornes valides passent : port 1, port 65535, hôte de 255 octets
    for m in [
        modify_port(1),
        modify_port(65535),
        modify_host(&"h".repeat(255)),
    ] {
        assert!(
            ok(
                inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(4)),
                "borne"
            )
            .is_some()
        );
    }
}

// exigence: NSO-DEVICE-CONNECT-08
#[test]
fn inv_modify_unknown_profile() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let prior = ok(store.last_commit(), "dernier");
    let record_before = record(&store, "r1");
    let m = DeviceModification {
        profile: Some("inexistant".to_owned()),
        ..DeviceModification::default()
    };
    match inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(2)) {
        Err(DeviceError::UnknownProfile { profile, known_items }) => {
            assert_eq!(profile, "inexistant");
            assert_eq!(known_items, profiles());
        }
        other => panic!("ProfilInconnu attendue, reçu {other:?}"),
    }
    assert_eq!(ok(store.last_commit(), "dernier"), prior);
    assert_eq!(record(&store, "r1"), record_before);
    // un profil connu est accepté
    let m = DeviceModification {
        profile: Some(OTHER_PROFILE.to_owned()),
        ..DeviceModification::default()
    };
    assert!(
        ok(
            inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(3)),
            "profil connu"
        )
        .is_some()
    );
    assert_eq!(read(&inventory, "r1").profile, OTHER_PROFILE);
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_modify_without_change_no_commit() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let r1 = device("r1");
    ok(
        inventory.add(r1.clone(), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let last = ok(store.last_commit(), "dernier");
    let record_before = record(&store, "r1");
    // la fiche écrite par J1 est au format de J1 : tag 1
    assert_eq!(record_before, encode_record(&r1));

    let identical_items = DeviceModification {
        host: Some(r1.host.clone()),
        port: Some(r1.port),
        profile: Some(r1.profile.clone()),
        fingerprint_host: Some(r1.fingerprint_host.clone()),
        identifiers: Some(r1.identifiers.clone()),
    };
    for m in [
        DeviceModification::default(),
        modify_host("192.0.2.10"),
        identical_items,
    ] {
        let outcome = ok(
            inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(2)),
            "modifier sans effet",
        );
        assert_eq!(outcome, None);
        assert_eq!(
            ok(store.last_commit(), "dernier"),
            last,
            "aucun commit"
        );
        assert_eq!(
            record(&store, "r1"),
            record_before,
            "fiche identique octet pour octet"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_modify_keeps_capabilities_and_credentials() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let key = key();
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let capabilities = vec![
        "urn:ietf:params:netconf:base:1.1".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
    ];
    ok(
        inventory.memorize_capabilities(&id("r1"), &capabilities, "alice", timestamp(2)),
        "capacités",
    );
    // identifiants chiffrés par une modification
    let c = digits("r1", &key, "admin", "secret");
    let m = DeviceModification {
        identifiers: Some(CredentialsSource::Digits(c.clone())),
        ..DeviceModification::default()
    };
    assert!(
        ok(
            inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(3)),
            "chiffrer"
        )
        .is_some()
    );
    let after_credentials = read(&inventory, "r1");
    assert_eq!(
        after_credentials.capabilities, capabilities,
        "capacités conservées"
    );
    assert_eq!(
        after_credentials.identifiers,
        CredentialsSource::Digits(c.clone())
    );

    // une modification du port ne touche ni aux capacités ni aux identifiants
    ok(
        inventory.modify(
            &id("r1"),
            modify_port(2022),
            &profiles(),
            "alice",
            timestamp(4),
        ),
        "port",
    );
    let reread = read(&inventory, "r1");
    assert_eq!(reread.port, 2022);
    assert_eq!(reread.capabilities, capabilities);
    match &reread.identifiers {
        CredentialsSource::Digits(reread_all) => {
            assert_eq!(
                reread_all.bytes(),
                c.bytes(),
                "chiffré identique (pas rechiffré)"
            );
        }
        other => panic!("identifiants chiffrés attendus, reçu {other}"),
    }
    // et réciproquement, remplacer les identifiants garde les capacités et le port
    let m = DeviceModification {
        identifiers: Some(CredentialsSource::Digits(digits(
            "r1",
            &key,
            "autre",
            "motdepasse2",
        ))),
        ..DeviceModification::default()
    };
    ok(
        inventory.modify(&id("r1"), m, &profiles(), "alice", timestamp(5)),
        "remplacer",
    );
    let relu2 = read(&inventory, "r1");
    assert_eq!(relu2.capabilities, capabilities);
    assert_eq!(relu2.port, 2022);
    assert_ne!(relu2.identifiers, reread.identifiers);
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_remove_readable_config_in_past_versions() {
    let store = ok(Store::in_memory(), "magasin");
    let schema = schema();
    let inventory = Inventory::on(&store);
    let key = key();
    let r1 = id("r1");
    ok(
        inventory.add(
            device_encrypted("r1", digits("r1", &key, "admin", "secret")),
            &profiles(),
            "alice",
            timestamp(1),
        ),
        "ajouter",
    );
    let version = write_config(&store, &schema, &r1);
    let prior = present(
        ok(store.read_config(&r1, &schema), "config"),
        "config avant",
    );
    assert_eq!(prior.version, version);

    let removal = ok(inventory.remove(&r1, "alice", timestamp(2)), "retirer");
    assert!(removal > version);
    assert!(ok(store.read_config(&r1, &schema), "config").is_none());
    assert!(ok(inventory.obtain(&r1), "obtenir").is_none());
    let past = present(
        ok(
            store.read_version(&r1, version, &schema),
            "version passée",
        ),
        "version d'avant le retrait",
    );
    assert_eq!(past.size(), prior.tree.size());
    assert!(past.size() > 0);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_identical_reopening() {
    let folder = Folder::new();
    let file = folder.path().join("magasin.redb");
    let key = key();
    let prior = {
        let store = ok(
            Store::open(&file, StoreOptions::default()),
            "ouvrir",
        );
        let inventory = Inventory::on(&store);
        ok(
            inventory.add(device("r2"), &profiles(), "alice", timestamp(1)),
            "r2",
        );
        ok(
            inventory.add(
                device_encrypted("r1", digits("r1", &key, "admin", "secret")),
                &profiles(),
                "alice",
                timestamp(2),
            ),
            "r1",
        );
        ok(
            inventory.modify(
                &id("r2"),
                modify_port(2022),
                &profiles(),
                "bob",
                timestamp(3),
            ),
            "modifier",
        );
        ok(
            inventory.memorize_capabilities(&id("r1"), &["urn:x".to_owned()], "bob", timestamp(4)),
            "capacités",
        );
        (
            ok(inventory.list_entries(), "lister"),
            record(&store, "r1"),
            ok(store.last_commit(), "dernier"),
        )
    };
    let store = ok(
        Store::open(&file, StoreOptions::default()),
        "rouvrir",
    );
    let inventory = Inventory::on(&store);
    let after = ok(inventory.list_entries(), "lister");
    assert_eq!(after, prior.0);
    assert_eq!(after.len(), 2);
    assert!(matches!(
        after[0].identifiers,
        CredentialsSource::Digits(_)
    ));
    assert_eq!(record(&store, "r1"), prior.1, "chiffré identique");
    assert_eq!(ok(store.last_commit(), "dernier"), prior.2);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_thousand_devices() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let key = key();
    // 1 000 noms, insérés dans un ordre mélangé (7919 est premier avec 1 000)
    for i in 0..1000u64 {
        let k = (i * 7919) % 1000;
        let name = format!("r{k:04}");
        let e = if k % 10 == 0 {
            device_encrypted(&name, digits(&name, &key, "admin", "secret"))
        } else {
            device(&name)
        };
        ok(
            inventory.add(e, &profiles(), "alice", timestamp(i)),
            "ajouter",
        );
    }
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        Some(CommitNumber(1000))
    );
    let list = ok(inventory.list_entries(), "lister");
    assert_eq!(list.len(), 1000);
    for (i, e) in list.iter().enumerate() {
        assert_eq!(e.id.as_str(), format!("r{i:04}"), "ordre trié");
    }
    let start = Instant::now();
    for i in 0..1000 {
        let name = format!("r{i:04}");
        assert!(ok(inventory.obtain(&id(&name)), "obtenir").is_some());
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "1 000 lectures en {:?}",
        start.elapsed()
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[test]
fn inv_concurrent_modifications_without_loss() {
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(device("r1"), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let turns = 20u16;
    for k in 0..turns {
        let barrier = Barrier::new(2);
        let host = format!("192.0.2.{}", 100 + k);
        let port = 2000 + k;
        let (a, b) = std::thread::scope(|s| {
            let ta = s.spawn(|| {
                barrier.wait();
                inventory
                    .modify(
                        &id("r1"),
                        modify_host(&host),
                        &profiles(),
                        "alice",
                        timestamp(10),
                    )
                    .map_err(Box::new)
            });
            let tb = s.spawn(|| {
                barrier.wait();
                inventory
                    .modify(
                        &id("r1"),
                        modify_port(port),
                        &profiles(),
                        "bob",
                        timestamp(11),
                    )
                    .map_err(Box::new)
            });
            (ta.join(), tb.join())
        });
        let a = ok(ok(a, "fil A"), "modification de l'hôte");
        let b = ok(ok(b, "fil B"), "modification du port");
        assert!(a.is_some() && b.is_some(), "tour {k} : deux commits");
        let reread = read(&inventory, "r1");
        assert_eq!(reread.host, host, "tour {k} : hôte perdu");
        assert_eq!(reread.port, port, "tour {k} : port perdu");
    }
    // 1 ajout + 2 modifications par tour
    assert_eq!(
        ok(store.last_commit(), "dernier"),
        Some(CommitNumber(1 + 2 * u64::from(turns)))
    );
}

// ---------------------------------------------------------------------------------------
// Format de la fiche
// ---------------------------------------------------------------------------------------

/// Texte au format de la fiche : longueur u32 LE puis octets.
fn text(output: &mut Vec<u8>, s: &str) {
    output.extend_from_slice(&(s.len() as u32).to_le_bytes());
    output.extend_from_slice(s.as_bytes());
}

/// Décalage de l'octet de tag de la source dans la fiche de `e` (après le profil).
fn tag_position(e: &Device) -> usize {
    5 + 1 + (4 + e.id.as_str().len()) + (4 + e.host.len()) + 2 + (4 + e.profile.len())
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_record_encrypted_round_trip() {
    let key = key();
    let user = random("utilisateur-");
    let password = random("motdepasse-");
    let c = digits("r1", &key, &user, &password);
    let e = device_encrypted("r1", c.clone()).with_capabilities(vec!["urn:a".to_owned()]);
    let bytes = encode_record(&e);
    assert_eq!(ok(decode_record(&e.id, &bytes), "décoder"), e);
    assert_eq!(encode_record(&e), bytes, "encodage déterministe");
    for secret in [&user, &password] {
        assert!(
            !bytes.windows(secret.len()).any(|f| f == secret.as_bytes()),
            "secret en clair dans la fiche"
        );
    }
    // format : magie, version 1, nom, hôte, port, profil, tag 2, longueur u32 LE, chiffré, empreinte,
    // capacités
    let mut expected = b"NOSEQ".to_vec();
    expected.push(1);
    text(&mut expected, "r1");
    text(&mut expected, &e.host);
    expected.extend_from_slice(&e.port.to_le_bytes());
    text(&mut expected, &e.profile);
    expected.push(2);
    expected.extend_from_slice(&(c.bytes().len() as u32).to_le_bytes());
    expected.extend_from_slice(c.bytes());
    text(&mut expected, &e.fingerprint_host);
    expected.extend_from_slice(&1u32.to_le_bytes());
    text(&mut expected, "urn:a");
    assert_eq!(bytes, expected);

    // une fiche sans identifiants chiffrés garde exactement le format de J1 (tag 1)
    let j1 = device("r1");
    let mut expected_j1 = b"NOSEQ".to_vec();
    expected_j1.push(1);
    text(&mut expected_j1, "r1");
    text(&mut expected_j1, &j1.host);
    expected_j1.extend_from_slice(&j1.port.to_le_bytes());
    text(&mut expected_j1, &j1.profile);
    expected_j1.push(1);
    text(&mut expected_j1, "NOS_WP215T_UTILISATEUR");
    text(&mut expected_j1, "NOS_WP215T_MOT_DE_PASSE");
    text(&mut expected_j1, &j1.fingerprint_host);
    expected_j1.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(encode_record(&j1), expected_j1);
    // et la fiche stockée par l'inventaire après un aller-retour est celle-là
    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    ok(
        inventory.add(e.clone(), &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    assert_eq!(record(&store, "r1"), bytes);
    assert_eq!(read(&inventory, "r1"), e);
}

// exigence: BRIEF-TEST-7
#[test]
fn inv_record_unknown_tag_refused() {
    let key = key();
    let e = device_encrypted("r1", digits("r1", &key, "admin", "secret"));
    let bytes = encode_record(&e);
    let r1 = id("r1");
    let refused = |record: &[u8]| {
        matches!(
            decode_record(&r1, record),
            Err(DeviceError::CorruptRecord { ref device, .. }) if *device == r1
        )
    };
    assert!(
        decode_record(&r1, &bytes).is_ok(),
        "la fiche de départ est valide"
    );

    let tag = tag_position(&e);
    assert_eq!(bytes[tag], 2, "tag des identifiants chiffrés");
    for other in [0u8, 3, 9, 255] {
        let mut m = bytes.clone();
        m[tag] = other;
        assert!(refused(&m), "tag {other}");
    }
    // tronquée à chaque longueur (au milieu du chiffré aussi)
    for cut in 0..bytes.len() {
        assert!(refused(&bytes[..cut]), "tronquée à {cut} octets");
    }
    // octets en trop
    let mut too_much = bytes.clone();
    too_much.push(0);
    assert!(refused(&too_much), "octet en trop");
    // longueur du chiffré annoncée démesurée
    let mut huge = bytes.clone();
    huge[tag + 1..tag + 5].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(refused(&huge), "longueur démesurée");
    // longueur annoncée plus petite que le chiffré : les octets restants ne forment plus une fiche
    let mut short_entry = bytes.clone();
    let is_true = u32::from_le_bytes([
        bytes[tag + 1],
        bytes[tag + 2],
        bytes[tag + 3],
        bytes[tag + 4],
    ]);
    short_entry[tag + 1..tag + 5].copy_from_slice(&(is_true - 1).to_le_bytes());
    assert!(refused(&short_entry), "longueur trop courte");
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_target_ssh_encrypted_without_key() {
    let key = key();
    let user = random("utilisateur-");
    let password = random("motdepasse-");
    let e =
        device_encrypted("r1", digits("r1", &key, &user, &password)).with_port(2022);

    match Inventory::ssh_target(&e) {
        Err(DeviceError::AbsentMasterKey { device, .. }) => {
            assert_eq!(device, Some(id("r1")), "nomme l'équipement");
        }
        other => panic!("CleMaitresseAbsente attendue, reçu {other:?}"),
    }
    let target = ok(Inventory::ssh_target_with(&e, &key), "cible avec la clé");
    assert_eq!(target.host, "192.0.2.10");
    assert_eq!(target.port, 2022);
    assert_eq!(target.user, user);
    match &target.authentication {
        Authentication::Password(secret) => assert_eq!(secret.expose(), password),
        other => panic!("mot de passe attendu, reçu {other:?}"),
    }
    match &target.verification {
        HostVerification::Fingerprint(f) => assert_eq!(f, FINGERPRINT),
        other => panic!("empreinte attendue, reçu {other:?}"),
    }
    let debug = format!("{target:?}");
    assert!(
        !debug.contains(&password),
        "Debug de la cible : {debug}"
    );
    // une autre clé ne déchiffre pas
    assert!(matches!(
        Inventory::ssh_target_with(&e, &self::key()),
        Err(DeviceError::DecryptionImpossible { .. })
    ));
}
