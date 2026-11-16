//! Tests d'acceptation (WP325T) : annexes du magasin (`nos-store`), des octets opaques rangés sous
//! une clé dans le **même** commit atomique que les configs (contrat WP302 §4.5 et §12 ; spec WP325T).
//!
//! Écarts de forme avec la spec de WP325T, tous dus à des fichiers de J1 qu'on ne peut pas casser
//! (`RecordedChange` est construit par des tests verrouillés et filtré par `match` exhaustif
//! dans `nos-north`) :
//!
//! - pas de variante `RecordedChange::Annex` ni de `device()` en `Option` : les annexes
//!   d'un commit sont une liste à part (`RecordedAnnex`, `Store::commit_annexes`,
//!   `encode_entry_with_annexes`, `AppliedState::apply_with_annexes`) ;
//! - la clé d'annexe n'est pas limitée à `[A-Za-z0-9._-]` : le contrat WP302 range le texte d'une
//!   `IdInstance` dans la clé ; règle fixée : 1 à 4096 octets UTF-8, sans caractère de contrôle.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::{
    RecordedAnnex, RecordedCommit, LogEntry, AppliedState, decode_entry,
    decode_entry_with_annexes, encode_entry, encode_entry_with_annexes, checksum_control,
};
use nos_store::history_log::LogFilter;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, ANNEX_KEY_MAX_LENGTH, Store,
    NewCommit, CommitNumber, StoreOptions, validate_annex_key,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const T_STORE: &str = r#"
module t-annexe {
  yang-version 1.1; namespace "urn:nos:test:annexe"; prefix ta;
  container systeme {
    leaf nom-hote { type string; }
    leaf actif { type boolean; }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn error<T: std::fmt::Debug, E>(r: Result<T, E>, what: &str) -> E {
    match r {
        Err(e) => e,
        Ok(v) => panic!("{what} : succès inattendu ({v:?})"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module de test",
        );
        Arc::new(succeeded(b.compile(), "compilation du module de test"))
    }))
}

fn id(text: &str) -> DeviceId {
    succeeded(DeviceId::new(text), "identifiant d'équipement")
}

fn tree(host: &str) -> DataTree {
    let mut a = DataTree::new(ctx());
    let c = succeeded(
        DataPath::parse("/t-annexe:systeme/nom-hote"),
        "chemin",
    );
    succeeded(a.define_text(&c, host), "feuille");
    a
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "alice".to_owned(),
        message: "test annexe".to_owned(),
        timestamp: Timestamp(1_000),
        changes,
    }
}

fn initial_values(device: &str, host: &str) -> Vec<DeviceChange> {
    let empty = DataTree::new(ctx());
    vec![
        DeviceChange::Record {
            device: id(device),
            record: Some(b"fiche".to_vec()),
        },
        DeviceChange::Config {
            device: id(device),
            base: None,
            difference: succeeded(diff(&empty, &tree(host)), "différence"),
        },
    ]
}

fn annex(key: &str, bytes: &[u8]) -> DeviceChange {
    DeviceChange::Annex {
        key: key.to_owned(),
        bytes: Some(bytes.to_vec()),
    }
}

fn removal(key: &str) -> DeviceChange {
    DeviceChange::Annex {
        key: key.to_owned(),
        bytes: None,
    }
}

fn stored(key: &str, bytes: Option<&[u8]>) -> RecordedAnnex {
    RecordedAnnex {
        key: key.to_owned(),
        bytes: bytes.map(<[u8]>::to_vec),
    }
}

fn write(m: &Store, changes: Vec<DeviceChange>) -> CommitNumber {
    succeeded(m.validate_commit(commit(changes)), "commit")
}

fn store() -> Store {
    succeeded(Store::in_memory(), "magasin en mémoire")
}

fn read(m: &Store, key: &str) -> Option<Vec<u8>> {
    succeeded(m.read_annex(key), "lecture de l'annexe")
}

fn is_key_invalid(e: &StorageError) -> bool {
    matches!(e, StorageError::InvalidIdentifier { .. })
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Dossier temporaire unique, supprimé à la destruction.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("nos-store-annexe-{}-{n}-{t}", std::process::id()));
        succeeded(std::fs::create_dir_all(&path), "dossier temporaire");
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Entrée de J1 : index 7, une fiche `r1` de deux octets (même entrée que `expected_record` de
/// `tests/format.rs`).
fn entry_j1() -> LogEntry {
    LogEntry {
        index: 7,
        term: 0,
        commit: RecordedCommit {
            author: "ann".to_owned(),
            message: "m".to_owned(),
            timestamp: Timestamp(1000),
            changes: vec![nos_store::format::RecordedChange::Record {
                device: id("r1"),
                record: Some(vec![9, 8]),
            }],
        },
    }
}

/// Octets de l'entrée de J1 ci-dessus, calculés **avec le code de J1 avant WP325T** : version `1`
/// (u16), longueur du corps (u32), corps, somme de contrôle CRC-32 (ajoutée par le test, la somme
/// étant vérifiée par `format_checksum_of_vectors`).
fn bytes_j1() -> Vec<u8> {
    let hex_body = "0700000000000000\
                     0000000000000000\
                     03000000616e6e\
                     010000006d\
                     e803000000000000\
                     01000000\
                     020000007231\
                     01000000\
                     02\
                     020000007231\
                     01\
                     02000000\
                     0908";
    let body: Vec<u8> = (0..hex_body.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_body[i..i + 2], 16).unwrap_or(0))
        .collect();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&body);
    let crc = checksum_control(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes
}

// ---------------------------------------------------------------------------------------
// Écriture et lecture
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-FASTMAP-02
#[test]
fn annex_same_commit_as_config() {
    let m = store();
    let mut changes = initial_values("pe1", "pe1");
    changes.push(annex("services.memoire", b"memoire"));
    let n = write(&m, changes);
    assert_eq!(succeeded(m.last_commit(), "dernier"), Some(n));
    let config = succeeded(m.read_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n));
    assert_eq!(
        succeeded(m.commit_number_annex("services.memoire"), "numéro"),
        Some(n)
    );
    assert_eq!(read(&m, "services.memoire"), Some(b"memoire".to_vec()));
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_commit_only() {
    let m = store();
    let n1 = write(&m, initial_values("pe1", "pe1"));
    let n2 = write(&m, vec![annex("k", b"v")]);
    assert_eq!(n2, n1.next());
    assert_eq!(succeeded(m.devices(), "équipements"), vec![id("pe1")]);
    let config = succeeded(m.read_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n1));
    assert_eq!(read(&m, "k"), Some(b"v".to_vec()));
}

// exigence: BRIEF-TECH-8
#[test]
fn annex_replaced_by_more_recent_value() {
    let m = store();
    let n1 = write(&m, vec![annex("k", b"un")]);
    let n2 = write(&m, vec![annex("k", b"deux")]);
    assert_eq!(read(&m, "k"), Some(b"deux".to_vec()));
    let schemas = ctx();
    assert_eq!(
        succeeded(m.commit_annexes(n1, &schemas), "journal 1"),
        Some(vec![stored("k", Some(b"un"))])
    );
    assert_eq!(
        succeeded(m.commit_annexes(n2, &schemas), "journal 2"),
        Some(vec![stored("k", Some(b"deux"))])
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_removed() {
    let m = store();
    write(&m, vec![annex("k", b"v"), annex("autre", b"w")]);
    write(&m, vec![removal("k")]);
    assert_eq!(read(&m, "k"), None);
    assert_eq!(succeeded(m.annex_keys(""), "clés"), vec!["autre".to_owned()]);
}

// exigence: BRIEF-TECH-8
#[test]
fn annex_removal_of_absent_annex_accepted() {
    let m = store();
    let n1 = write(&m, initial_values("pe1", "pe1"));
    let n2 = write(&m, vec![removal("jamais-ecrite")]);
    assert_eq!(n2, n1.next());
    assert_eq!(read(&m, "jamais-ecrite"), None);
    assert!(succeeded(m.annex_keys(""), "clés").is_empty());
    assert_eq!(
        succeeded(m.commit_annexes(n2, &ctx()), "journal"),
        Some(vec![stored("jamais-ecrite", None)])
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_never_written_returns_none() {
    let m = store();
    assert_eq!(succeeded(m.read_annex("k"), "lecture"), None);
    assert!(succeeded(m.annex_keys(""), "clés").is_empty());
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_bytes_empty_distinct_from_absent() {
    let m = store();
    write(&m, vec![annex("vide", b"")]);
    assert_eq!(read(&m, "vide"), Some(Vec::new()));
    assert_eq!(read(&m, "absente"), None);
    assert_eq!(succeeded(m.annex_keys(""), "clés"), vec!["vide".to_owned()]);
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_one_mebibyte_round_trip() {
    let m = store();
    let bulk: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    write(&m, vec![annex("gros", &bulk)]);
    assert_eq!(read(&m, "gros"), Some(bulk));
}

// exigence: NSO-TXN-ATOMIQUE-09
#[test]
fn annex_atomic_if_next_change_fails() {
    let m = store();
    let n1 = write(&m, initial_values("pe1", "pe1"));
    let empty = DataTree::new(ctx());
    let e = error(
        m.validate_commit(commit(vec![
            annex("k", b"v"),
            DeviceChange::Config {
                device: id("pe1"),
                base: Some(CommitNumber(99)),
                difference: succeeded(diff(&empty, &tree("x")), "différence"),
            },
        ])),
        "commit refusé",
    );
    assert!(matches!(e, StorageError::BaseObsolete { .. }), "{e:?}");
    assert_eq!(read(&m, "k"), None);
    assert_eq!(succeeded(m.last_commit(), "dernier"), Some(n1));
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_snapshot_does_not_see_later_commit() {
    let m = store();
    write(&m, vec![annex("k", b"avant")]);
    let view = succeeded(m.reading(), "instantané");
    write(&m, vec![annex("k", b"apres")]);
    assert_eq!(succeeded(view.read_annex("k"), "vue"), Some(b"avant".to_vec()));
    assert_eq!(read(&m, "k"), Some(b"apres".to_vec()));
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_multiple_in_commit_order_preserved() {
    let m = store();
    let n = write(
        &m,
        vec![annex("k1", b"v1"), annex("k2", b"v2"), removal("k1")],
    );
    assert_eq!(read(&m, "k1"), None);
    assert_eq!(read(&m, "k2"), Some(b"v2".to_vec()));
    assert_eq!(
        succeeded(m.commit_annexes(n, &ctx()), "journal"),
        Some(vec![
            stored("k1", Some(b"v1")),
            stored("k2", Some(b"v2")),
            stored("k1", None),
        ])
    );
}

// exigence: NSO-TXN-ATOMIQUE-09
#[test]
fn annex_write_transaction_abandoned_writes_nothing() {
    let m = store();
    let mut tx = succeeded(m.writing(), "transaction d'écriture");
    succeeded(tx.add(annex("k", b"v")), "ajout");
    let e = error(tx.add(annex("", b"v")), "clé vide");
    assert!(is_key_invalid(&e), "{e:?}");
    tx.abandon();
    assert_eq!(read(&m, "k"), None);
    assert_eq!(succeeded(m.last_commit(), "dernier"), None);
}

// ---------------------------------------------------------------------------------------
// Clés
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-7
#[test]
fn annex_key_invalid_refused() {
    let m = store();
    for key in ["", "a\0b", "a\nb", "a\tb", "a\u{7f}b", "\r"] {
        let e = error(validate_annex_key(key), "clé invalide");
        assert!(is_key_invalid(&e), "{key:?} : {e:?}");
        let e = error(m.validate_commit(commit(vec![annex(key, b"v")])), "commit");
        assert!(is_key_invalid(&e), "{key:?} : {e:?}");
    }
    assert_eq!(succeeded(m.last_commit(), "dernier"), None);
    assert!(succeeded(m.annex_keys(""), "clés").is_empty());
}

// exigence: BRIEF-TEST-7
#[test]
fn annex_key_free_text_accepted() {
    let m = store();
    for key in [
        "a b",
        "é",
        "a/b",
        "service_memoire//l3vpn:vpn[name='v1']",
        "service_donnees//l3vpn:vpn[name='clé avec espace']",
    ] {
        succeeded(validate_annex_key(key), key);
        write(&m, vec![annex(key, key.as_bytes())]);
        assert_eq!(read(&m, key), Some(key.as_bytes().to_vec()), "{key}");
    }
    assert_eq!(succeeded(m.annex_keys(""), "clés").len(), 5);
}

// exigence: BRIEF-TEST-7
#[test]
fn annex_key_length_limits() {
    assert_eq!(ANNEX_KEY_MAX_LENGTH, 4096);
    let m = store();
    let limit = "a".repeat(4096);
    succeeded(validate_annex_key(&limit), "4096 octets");
    write(&m, vec![annex(&limit, b"v")]);
    assert_eq!(read(&m, &limit), Some(b"v".to_vec()));
    let too_much = "a".repeat(4097);
    let e = error(validate_annex_key(&too_much), "4097 octets");
    assert!(is_key_invalid(&e), "{e:?}");
    let e = error(
        m.validate_commit(commit(vec![annex(&too_much, b"v")])),
        "commit",
    );
    assert!(is_key_invalid(&e), "{e:?}");
    // la longueur se compte en octets : 2048 « é » font 4096 octets, 2049 en font 4098
    succeeded(validate_annex_key(&"é".repeat(2048)), "2048 é");
    let e = error(validate_annex_key(&"é".repeat(2049)), "2049 é");
    assert!(is_key_invalid(&e), "{e:?}");
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_keys_by_prefix() {
    let m = store();
    write(
        &m,
        vec![
            annex("service_memoire/b", b"1"),
            annex("service_memoire/a", b"2"),
            annex("service_donnees/a", b"3"),
            annex("autre", b"4"),
        ],
    );
    assert_eq!(
        succeeded(m.annex_keys("service_memoire/"), "clés"),
        vec![
            "service_memoire/a".to_owned(),
            "service_memoire/b".to_owned()
        ]
    );
    assert_eq!(
        succeeded(m.annex_keys(""), "clés"),
        vec![
            "autre".to_owned(),
            "service_donnees/a".to_owned(),
            "service_memoire/a".to_owned(),
            "service_memoire/b".to_owned()
        ]
    );
    assert!(succeeded(m.annex_keys("zzz"), "clés").is_empty());
}

// exigence: NSO-SERVICE-FASTMAP-02
#[test]
fn annex_commit_number_of_last_write() {
    let m = store();
    assert_eq!(succeeded(m.commit_number_annex("k"), "absente"), None);
    let n1 = write(&m, vec![annex("k", b"v")]);
    write(&m, initial_values("pe1", "pe1"));
    assert_eq!(succeeded(m.commit_number_annex("k"), "inchangée"), Some(n1));
    let n3 = write(&m, vec![annex("k", b"v")]);
    assert_eq!(
        succeeded(m.commit_number_annex("k"), "réécrite à l'identique"),
        Some(n3)
    );
    write(&m, vec![removal("k")]);
    assert_eq!(succeeded(m.commit_number_annex("k"), "retirée"), None);
}

// ---------------------------------------------------------------------------------------
// Équipements, fiches, durabilité
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
#[test]
fn annex_absent_from_devices_and_records() {
    let m = store();
    let mut changes = initial_values("pe1", "pe1");
    changes.extend(initial_values("pe2", "pe2"));
    changes.push(annex("pe3", b"v"));
    write(&m, changes);
    assert_eq!(
        succeeded(m.devices(), "équipements"),
        vec![id("pe1"), id("pe2")]
    );
    let records = succeeded(m.records(), "fiches");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, id("pe1"));
    assert_eq!(records[1].0, id("pe2"));
}

// exigence: BRIEF-TECH-7
#[test]
fn annex_persists_after_reopening() {
    let folder = Folder::new();
    let path = folder.0.join("magasin.redb");
    // un fichier écrit avant la première annexe (comme un magasin de J2) s'ouvre sans migration
    let n1 = {
        let m = succeeded(
            Store::open(&path, StoreOptions::default()),
            "ouverture",
        );
        write(&m, initial_values("pe1", "pe1"))
    };
    let n2 = {
        let m = succeeded(
            Store::open(&path, StoreOptions::default()),
            "réouverture 1",
        );
        assert_eq!(read(&m, "k"), None);
        assert!(succeeded(m.annex_keys(""), "clés").is_empty());
        let mut changes = vec![annex("k", b"durable")];
        changes.push(DeviceChange::Record {
            device: id("pe1"),
            record: Some(b"fiche2".to_vec()),
        });
        write(&m, changes)
    };
    let m = succeeded(
        Store::open(&path, StoreOptions::default()),
        "réouverture 2",
    );
    assert_eq!(read(&m, "k"), Some(b"durable".to_vec()));
    assert_eq!(succeeded(m.commit_number_annex("k"), "numéro"), Some(n2));
    let config = succeeded(m.read_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n1));
    assert_eq!(succeeded(m.last_commit(), "dernier"), Some(n2));
}

// ---------------------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TECH-8
#[test]
fn annex_change_device_is_none_for_annex() {
    // une annexe n'est pas un changement d'équipement : le commit enregistré ne la range pas parmi
    // ses `changes` (forme retenue, voir l'en-tête du fichier), elle est dans la liste à part
    let new = commit({
        let mut c = initial_values("pe1", "pe1");
        c.push(annex("k", b"v"));
        c
    });
    let annexes = RecordedAnnex::from_commit(&new);
    assert_eq!(annexes, vec![stored("k", Some(b"v"))]);
    let recorded = RecordedCommit::from_commit(&new);
    assert_eq!(recorded.changes.len(), 2);
    assert!(
        recorded
            .changes
            .iter()
            .all(|c| c.device() == &id("pe1"))
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annex_visible_in_commit_detail() {
    let m = store();
    let mut changes = initial_values("pe1", "pe1");
    changes.push(annex("k", b"v"));
    let n = write(&m, changes);
    let schemas = ctx();
    // le détail et le journal restent lisibles et ne comptent pas l'annexe parmi les équipements
    let detail = succeeded(m.detail_commit(n, &schemas), "détail");
    let detail = detail.unwrap_or_else(|| panic!("détail absent"));
    assert_eq!(detail.changes.len(), 2);
    assert_eq!(detail.summary.devices, vec![id("pe1")]);
    let log = succeeded(m.log(&LogFilter::default()), "journal");
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].devices, vec![id("pe1")]);
    // l'annexe est lue dans la liste à part, à sa clé
    assert_eq!(
        succeeded(m.commit_annexes(n, &schemas), "annexes"),
        Some(vec![stored("k", Some(b"v"))])
    );
    assert_eq!(
        succeeded(
            m.commit_annexes(CommitNumber(n.0 + 1), &schemas),
            "inexistant"
        ),
        None
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annex_log_round_trip_and_bytes_j1() {
    let schemas = ctx();
    let e = entry_j1();
    // (a) sans annexe : exactement les octets de J1
    let j1 = bytes_j1();
    assert_eq!(succeeded(encode_entry(&e), "encodage J1"), j1);
    assert_eq!(
        succeeded(encode_entry_with_annexes(&e, &[]), "sans annexe"),
        j1
    );
    let (reread_entry, annexes) = succeeded(decode_entry_with_annexes(&j1, &schemas), "décodage J1");
    assert_eq!(reread_entry, e);
    assert!(annexes.is_empty());
    // (b) avec annexes : aller-retour exact, octets stables
    let list = vec![
        stored("a", Some(&[1, 2])),
        stored("b", None),
        stored("a", Some(&[])),
    ];
    let bytes = succeeded(encode_entry_with_annexes(&e, &list), "avec annexes");
    assert_ne!(bytes, j1);
    assert_eq!(
        succeeded(encode_entry_with_annexes(&e, &list), "deuxième encodage"),
        bytes
    );
    let (reread_entry, annexes) = succeeded(decode_entry_with_annexes(&bytes, &schemas), "décodage");
    assert_eq!(reread_entry, e);
    assert_eq!(annexes, list);
    // un lecteur de J1 refuse une entrée avec annexe
    let denial = error(decode_entry(&bytes, &schemas), "lecteur de J1");
    assert!(
        matches!(denial, StorageError::Corrupted { .. }),
        "{denial:?}"
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annex_reconstruction_from_log() {
    let m = store();
    let schemas = ctx();
    let commits = vec![
        {
            let mut c = initial_values("pe1", "pe1");
            c.push(annex("a", &[1]));
            c
        },
        vec![annex("a", &[2]), annex("b", &[3])],
        vec![removal("a")],
    ];
    let mut state = AppliedState::empty();
    for (i, changes) in commits.into_iter().enumerate() {
        let new = commit(changes);
        let n = succeeded(m.validate_commit(new.clone()), "commit");
        let entry = LogEntry {
            index: i as u64 + 1,
            term: 0,
            commit: RecordedCommit::from_commit(&new),
        };
        let annexes = RecordedAnnex::from_commit(&new);
        succeeded(
            state.apply_with_annexes(&entry, &annexes, &schemas),
            "rejeu",
        );
        assert_eq!(n.0, i as u64 + 1);
        for key in ["a", "b"] {
            assert_eq!(
                state.annexes().get(key).cloned(),
                read(&m, key),
                "clé {key} après l'entrée {n}"
            );
        }
    }
    succeeded(
        m.rebuild_from_log(&schemas),
        "reconstruction complète",
    );
}
