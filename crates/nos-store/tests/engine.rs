//! Tests d'acceptation (WP116T) : moteur de stockage `Store` de `nos_store::engine`.
//!
//! Les tests suivent le contrat accepté (`contrats/nos-store/store.md`) : une écriture est un
//! commit (`validate_commit` ou `TransactionWrite`), pas une écriture directe de config. Le module
//! YANG est inventé pour ces tests. Les tests de durabilité utilisent des dossiers temporaires
//! nettoyés à la fin (`Folder`).
//!
//! Là où la spec WP116T et le contrat divergent, le test suit le contrat :
//! - double ouverture : le contrat (§6.8) rend `Engine`, pas une variante « base déjà ouverte » ;
//! - dernier index du journal : `last_commit()` rend `None` pour un journal vide (pas 0) ;
//! - fichier de taille 0 : c'est une base neuve (§5, `open`).

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::VERSION_FORMAT;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const T_STORE: &str = r#"
module t-store {
  yang-version 1.1; namespace "urn:nos:test:store"; prefix ts;
  container systeme {
    leaf nom-hote { type string; }
    leaf actif { type boolean; }
    container ntp { presence "ntp actif"; leaf serveur { type string; } }
  }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf mtu { type uint16; }
    leaf boucle { type empty; }
    leaf-list groupes { type string; ordered-by user; }
    leaf-list etiquettes { type string; }
  }
}
"#;

const T_OTHER: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix tx;
  container extra { leaf valeur { type string; } }
}
"#;

fn succeeded<T, E: Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn error<T: Debug, E>(r: Result<T, E>, what: &str) -> E {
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
            "module t-store",
        );
        Arc::new(succeeded(b.compile(), "compilation de t-store"))
    }))
}

/// Contexte d'empreinte différente de `ctx()`.
fn ctx_other() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        let b = succeeded(
            b.add_module_text(T_OTHER, FormatSource::Yang),
            "module t-autre",
        );
        Arc::new(succeeded(b.compile(), "compilation de t-store + t-autre"))
    }))
}

fn id(text: &str) -> DeviceId {
    succeeded(DeviceId::new(text), "identifiant d'équipement")
}

fn tree(nodes: &[(&str, Option<&str>)]) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (path, value) in nodes {
        let c = succeeded(DataPath::parse(path), path);
        match value {
            Some(text) => succeeded(a.define_text(&c, text), path),
            None => {
                let _ = succeeded(a.create(&c), path);
            }
        }
    }
    a
}

/// Config de `r1`, première version : trois feuilles.
fn r1_v1() -> DataTree {
    tree(&[
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:interface[nom='eth0']/mtu", Some("1500")),
    ])
}

/// Config de `r1`, seconde version (différente de la première).
fn r1_v2() -> DataTree {
    tree(&[
        ("/t-store:systeme/nom-hote", Some("r1-bis")),
        ("/t-store:interface[nom='eth0']/mtu", Some("9000")),
        ("/t-store:interface[nom='eth1']/boucle", None),
        ("/t-store:interface[nom='eth1']/groupes[.='b']", None),
        ("/t-store:interface[nom='eth1']/groupes[.='a']", None),
    ])
}

fn r2_v1() -> DataTree {
    tree(&[("/t-store:systeme/nom-hote", Some("r2"))])
}

fn r2_v2() -> DataTree {
    tree(&[
        ("/t-store:systeme/nom-hote", Some("r2")),
        ("/t-store:systeme/ntp", None),
    ])
}

fn record_of(device: &str) -> Vec<u8> {
    format!("fiche-{device}").into_bytes()
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "alice".to_owned(),
        message: "test".to_owned(),
        timestamp: Timestamp(1_000),
        changes,
    }
}

/// Premier commit d'un équipement : sa fiche et sa config, dans un seul commit.
fn initial_changes(device: &str, config: &DataTree) -> Vec<DeviceChange> {
    let empty = DataTree::new(ctx());
    vec![
        DeviceChange::Record {
            device: id(device),
            record: Some(record_of(device)),
        },
        DeviceChange::Config {
            device: id(device),
            base: None,
            difference: succeeded(diff(&empty, config), "différence depuis l'arbre vide"),
        },
    ]
}

fn change_sequence(
    device: &str,
    base: u64,
    old: &DataTree,
    new: &DataTree,
) -> DeviceChange {
    DeviceChange::Config {
        device: id(device),
        base: Some(CommitNumber(base)),
        difference: succeeded(diff(old, new), "différence entre deux versions"),
    }
}

fn write_initial(m: &Store, device: &str, config: &DataTree) -> CommitNumber {
    succeeded(
        m.validate_commit(commit(initial_changes(device, config))),
        "premier commit",
    )
}

fn write_sequence(
    m: &Store,
    device: &str,
    base: u64,
    old: &DataTree,
    new: &DataTree,
) -> CommitNumber {
    succeeded(
        m.validate_commit(commit(vec![change_sequence(
            device, base, old, new,
        )])),
        "commit suivant",
    )
}

/// Vérifie que la config lue de `device` est `expected`, à la version `version`.
fn verify_config(m: &Store, device: &str, expected: &DataTree, version: u64) {
    let read_data = succeeded(
        m.read_config(&id(device), &ctx()),
        "lecture de la config",
    );
    let read_data = read_data.unwrap_or_else(|| panic!("config de {device} absente"));
    assert!(
        read_data.tree == *expected,
        "config de {device} différente de celle écrite"
    );
    assert_eq!(
        read_data.version,
        CommitNumber(version),
        "version de {device}"
    );
    assert_eq!(
        read_data.fingerprint_schema,
        ctx().fingerprint(),
        "empreinte de {device}"
    );
}

fn config_absent(m: &Store, device: &str) -> bool {
    succeeded(
        m.read_config(&id(device), &ctx()),
        "lecture de la config",
    )
    .is_none()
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
            std::env::temp_dir().join(format!("nos-store-moteur-{}-{n}-{t}", std::process::id()));
        succeeded(
            std::fs::create_dir_all(&path),
            "création du dossier temporaire",
        );
        Folder(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ferme (détruit) une valeur.
fn close<T>(_value: T) {}

fn open(path: &std::path::Path) -> Result<Store, StorageError> {
    Store::open(path, StoreOptions::default())
}

/// Octets pseudo-aléatoires reproductibles (xorshift64, graine fixe).
fn pseudo_random_bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed;
    let mut output = Vec::with_capacity(n);
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        output.push((x >> 24) as u8);
    }
    output
}

fn is_file_denial(e: &StorageError) -> bool {
    matches!(
        e,
        StorageError::Engine { .. }
            | StorageError::Corrupted { .. }
            | StorageError::UnknownFormat { .. }
    )
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_new_empty_base() {
    let d = Folder::new();
    let path = d.file("base.nos");
    let m = succeeded(open(&path), "ouverture dans un dossier vide");
    assert!(
        path.is_file(),
        "le fichier de la base doit exister après l'ouverture"
    );
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert!(succeeded(m.records(), "fiches").is_empty());
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    let snapshot = succeeded(m.reading(), "lecture");
    assert_eq!(succeeded(snapshot.last_commit(), "dernier_commit"), None);
    // Le journal vide est cohérent avec l'état vide (S1).
    succeeded(
        m.rebuild_from_log(&ctx()),
        "reconstruction du journal vide",
    );
    close(snapshot);
    close(m);
    // Une base neuve se rouvre telle quelle : la création est complète, pas à moitié faite.
    let m = succeeded(open(&path), "réouverture d'une base neuve");
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    assert!(succeeded(m.devices(), "equipements").is_empty());
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn engine_write_then_read() {
    let d = Folder::new();
    let m = succeeded(open(&d.file("base.nos")), "ouverture");
    let written = r1_v1();
    let number_value = write_initial(&m, "r1", &written);
    assert_eq!(number_value, CommitNumber(1));
    verify_config(&m, "r1", &written, 1);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "fiche"),
        Some(record_of("r1"))
    );
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r1")]);
    assert_eq!(
        succeeded(m.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
    // Une seconde écriture remplace la config et fait avancer la version.
    let new_value = r1_v2();
    let number_value = write_sequence(&m, "r1", 1, &written, &new_value);
    assert_eq!(number_value, CommitNumber(2));
    verify_config(&m, "r1", &new_value, 2);
    succeeded(
        m.rebuild_from_log(&ctx()),
        "S1 après deux commits",
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_persistence_after_reopening() {
    let d = Folder::new();
    let path = d.file("base.nos");
    let r1 = r1_v1();
    let r2 = r2_v1();
    {
        let m = succeeded(open(&path), "ouverture");
        assert_eq!(write_initial(&m, "r1", &r1), CommitNumber(1));
        assert_eq!(write_initial(&m, "r2", &r2), CommitNumber(2));
    }
    let m = succeeded(open(&path), "réouverture du même fichier");
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2, 2);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "fiche"),
        Some(record_of("r1"))
    );
    assert_eq!(
        succeeded(m.last_commit(), "dernier_commit"),
        Some(CommitNumber(2))
    );
    assert_eq!(
        succeeded(m.devices(), "equipements"),
        vec![id("r1"), id("r2")]
    );
    succeeded(
        m.rebuild_from_log(&ctx()),
        "S1 après réouverture",
    );
    // La numérotation continue sans trou après la réouverture.
    assert_eq!(write_sequence(&m, "r1", 1, &r1, &r1_v2()), CommitNumber(3));
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_abort_without_effect() {
    let d = Folder::new();
    let m = succeeded(open(&d.file("base.nos")), "ouverture");
    // Transaction détruite sans validation.
    {
        let mut t = succeeded(m.writing(), "ouverture d'une transaction d'écriture");
        assert_eq!(t.number_value(), CommitNumber(1));
        for c in initial_changes("r1", &r1_v1()) {
            succeeded(t.add(c), "ajout d'un changement");
        }
        // Rien n'est visible avant la validation.
        assert!(config_absent(&m, "r1"));
        assert_eq!(succeeded(m.read_record(&id("r1")), "fiche"), None);
        assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    }
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.read_record(&id("r1")), "fiche"), None);
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    // Transaction abandonnée explicitement.
    {
        let mut t = succeeded(m.writing(), "ouverture d'une transaction d'écriture");
        for c in initial_changes("r1", &r1_v1()) {
            succeeded(t.add(c), "ajout d'un changement");
        }
        t.abandon();
    }
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    // Les abandons n'ont consommé aucun numéro (M3).
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    verify_config(&m, "r1", &r1_v1(), 1);
    // Une transaction validée devient visible, avec le numéro annoncé.
    let mut t = succeeded(m.writing(), "ouverture d'une transaction d'écriture");
    assert_eq!(t.number_value(), CommitNumber(2));
    for c in initial_changes("r2", &r2_v1()) {
        succeeded(t.add(c), "ajout d'un changement");
    }
    assert!(config_absent(&m, "r2"));
    let number_value = succeeded(
        t.validate("alice".to_owned(), "deuxième".to_owned(), Timestamp(2_000)),
        "validation",
    );
    assert_eq!(number_value, CommitNumber(2));
    verify_config(&m, "r2", &r2_v1(), 2);
    succeeded(m.rebuild_from_log(&ctx()), "S1 après abandons");
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_reader_sees_snapshot() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    let v1 = r1_v1();
    assert_eq!(write_initial(&m, "r1", &v1), CommitNumber(1));
    let reader = succeeded(m.reading(), "ouverture d'un lecteur");
    let number_value = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let old = r1_v1();
            let new = r1_v2();
            write_sequence(&m, "r1", 1, &old, &new)
        });
        match h.join() {
            Ok(n) => n,
            Err(_) => panic!("le fil d'écriture a paniqué"),
        }
    });
    assert_eq!(number_value, CommitNumber(2));
    // Le lecteur ouvert avant l'écriture voit l'état d'avant, tout entier.
    let old = succeeded(
        reader.read_config(&id("r1"), &ctx()),
        "lecture dans l'instantané",
    );
    let old = old.unwrap_or_else(|| panic!("config absente de l'instantané"));
    assert!(old.tree == v1, "l'instantané doit rester figé");
    assert_eq!(old.version, CommitNumber(1));
    assert_eq!(
        succeeded(reader.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
    assert_eq!(
        succeeded(reader.read_record(&id("r1")), "fiche"),
        Some(record_of("r1"))
    );
    // Un nouveau lecteur voit la nouvelle config.
    verify_config(&m, "r1", &r1_v2(), 2);
    let new = succeeded(m.reading(), "nouveau lecteur");
    assert_eq!(
        succeeded(new.last_commit(), "dernier_commit"),
        Some(CommitNumber(2))
    );
    let new = succeeded(new.read_config(&id("r1"), &ctx()), "lecture");
    let new = new.unwrap_or_else(|| panic!("config absente"));
    assert!(new.tree == r1_v2());
    // Le lecteur ancien est toujours figé après toutes ces lectures.
    assert_eq!(
        succeeded(reader.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_device_absent() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    // Base vide : « absent », pas une erreur.
    assert!(config_absent(&m, "jamais-ecrit"));
    assert_eq!(succeeded(m.read_record(&id("jamais-ecrit")), "fiche"), None);
    // Base non vide : un autre équipement reste absent.
    write_initial(&m, "r1", &r1_v1());
    assert!(config_absent(&m, "jamais-ecrit"));
    assert_eq!(succeeded(m.read_record(&id("jamais-ecrit")), "fiche"), None);
    let reader = succeeded(m.reading(), "lecture");
    assert!(succeeded(reader.read_config(&id("jamais-ecrit"), &ctx()), "lecture").is_none());
    assert_eq!(
        succeeded(reader.read_record(&id("jamais-ecrit")), "fiche"),
        None
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_two_independent_devices() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    let (r1, r2) = (r1_v1(), r2_v1());
    assert_eq!(write_initial(&m, "r1", &r1), CommitNumber(1));
    assert_eq!(write_initial(&m, "r2", &r2), CommitNumber(2));
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2, 2);
    // Modifier r2 ne change pas r1.
    let r2b = r2_v2();
    assert_eq!(write_sequence(&m, "r2", 2, &r2, &r2b), CommitNumber(3));
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2b, 3);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "fiche"),
        Some(record_of("r1"))
    );
    assert_eq!(
        succeeded(m.read_record(&id("r2")), "fiche"),
        Some(record_of("r2"))
    );
    // Modifier r1 ne change pas r2.
    let r1b = r1_v2();
    assert_eq!(write_sequence(&m, "r1", 1, &r1, &r1b), CommitNumber(4));
    verify_config(&m, "r1", &r1b, 4);
    verify_config(&m, "r2", &r2b, 3);
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_sorted_lists() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    for name in ["r2", "r10", "r1"] {
        write_initial(&m, name, &r2_v1());
    }
    // Ordre des octets du texte de l'identifiant.
    assert_eq!(
        succeeded(m.devices(), "equipements"),
        vec![id("r1"), id("r10"), id("r2")]
    );
    let records = succeeded(m.records(), "fiches");
    assert_eq!(
        records,
        vec![
            (id("r1"), record_of("r1")),
            (id("r10"), record_of("r10")),
            (id("r2"), record_of("r2")),
        ]
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_double_opening_denied() {
    let d = Folder::new();
    let path = d.file("base.nos");
    let first = succeeded(open(&path), "première ouverture");
    let e = error(open(&path), "seconde ouverture du même fichier");
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    // Le premier magasin reste utilisable.
    assert_eq!(write_initial(&first, "r1", &r1_v1()), CommitNumber(1));
    verify_config(&first, "r1", &r1_v1(), 1);
    // Une fois le premier fermé, le fichier s'ouvre de nouveau, avec ses données.
    close(first);
    let second = succeeded(open(&path), "ouverture après fermeture");
    verify_config(&second, "r1", &r1_v1(), 1);
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_invalid_path() {
    let d = Folder::new();
    // Parent qui est un fichier ordinaire.
    let file = d.file("simple");
    succeeded(
        std::fs::write(&file, b"pas un dossier"),
        "écriture du fichier ordinaire",
    );
    let path = file.join("base.nos");
    let e = error(open(&path), "ouverture sous un fichier ordinaire");
    match &e {
        StorageError::Io { path, .. } => {
            assert!(
                path.to_string_lossy().contains("simple"),
                "le chemin de l'erreur doit désigner le fichier fautif : {path:?}"
            );
        }
        other => panic!("erreur d'entrée-sortie attendue, obtenu : {other:?}"),
    }
    assert!(e.to_string().contains("simple"), "message : {e}");
    // Parent qui n'existe pas : le magasin ne crée pas le dossier.
    let absent = d.file("absent");
    let e = error(
        open(&absent.join("base.nos")),
        "ouverture sous un dossier absent",
    );
    assert!(matches!(e, StorageError::Io { .. }), "obtenu : {e:?}");
    assert!(!absent.exists(), "le dossier parent ne doit pas être créé");
    // Le fichier ordinaire n'a pas été modifié.
    assert_eq!(
        succeeded(std::fs::read(&file), "relecture"),
        b"pas un dossier".to_vec()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_file_corrupted() {
    let d = Folder::new();
    let path = d.file("hasard.nos");
    let content = pseudo_random_bytes(0x9E37_79B9_7F4A_7C15, 4096);
    succeeded(
        std::fs::write(&path, &content),
        "écriture du fichier de hasard",
    );
    let e = error(open(&path), "ouverture d'octets pseudo-aléatoires");
    assert!(
        is_file_denial(&e),
        "erreur typée attendue, obtenu : {e:?}"
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_no_panic_on_bytes() {
    let d = Folder::new();
    // Fichier de taille 0 : le contrat en fait une base neuve.
    let empty = d.file("vide.nos");
    succeeded(std::fs::write(&empty, b""), "création du fichier vide");
    {
        let m = succeeded(open(&empty), "un fichier de taille 0 est une base neuve");
        assert!(succeeded(m.devices(), "equipements").is_empty());
        assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
        assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    }
    let m = succeeded(open(&empty), "réouverture de l'ancien fichier vide");
    verify_config(&m, "r1", &r1_v1(), 1);
    close(m);
    // Fichier d'un seul octet : erreur typée, fichier intact.
    let one = d.file("un.nos");
    succeeded(
        std::fs::write(&one, [0x42u8]),
        "création du fichier d'un octet",
    );
    let e = error(open(&one), "ouverture d'un fichier d'un octet");
    assert!(
        is_file_denial(&e),
        "erreur typée attendue, obtenu : {e:?}"
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_foreign_file_refused_without_modification() {
    let d = Folder::new();
    let path = d.file("etranger.redb");
    {
        // Une base redb qui n'est pas la nôtre : une table inconnue, pas notre `meta`.
        let base = succeeded(
            redb::Database::create(&path),
            "création d'une base redb étrangère",
        );
        let writing = succeeded(base.begin_write(), "transaction d'écriture étrangère");
        {
            let definition = redb::TableDefinition::<&str, &str>::new("autre");
            let mut table = succeeded(writing.open_table(definition), "table étrangère");
            let _ = succeeded(table.insert("a", "b"), "insertion étrangère");
        }
        succeeded(writing.commit(), "validation étrangère");
    }
    let prior = succeeded(std::fs::read(&path), "lecture avant");
    let e = error(open(&path), "ouverture d'une base étrangère");
    match e {
        StorageError::UnknownFormat { found_entry, expected_value } => {
            assert_eq!(found_entry, 0);
            assert_eq!(expected_value, VERSION_FORMAT);
        }
        other => panic!("FormatInconnu attendu, obtenu : {other:?}"),
    }
    let after = succeeded(std::fs::read(&path), "lecture après");
    assert!(
        prior == after,
        "le fichier étranger ne doit pas être modifié"
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_redb_base_without_table_is_new() {
    let d = Folder::new();
    let path = d.file("sans-table.redb");
    {
        let _base = succeeded(
            redb::Database::create(&path),
            "création d'une base redb vide",
        );
    }
    let m = succeeded(
        open(&path),
        "une base redb sans aucune table est une base neuve",
    );
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    close(m);
    let m = succeeded(open(&path), "réouverture");
    verify_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_second_write_same_thread_refused() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    let mut first_one = succeeded(m.writing(), "première transaction");
    for c in initial_changes("r1", &r1_v1()) {
        succeeded(first_one.add(c), "ajout d'un changement");
    }
    // Le contrat : rendre `Engine` tout de suite, au lieu de se bloquer.
    let e = error(m.writing(), "seconde transaction dans le même fil");
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    let e = error(
        m.validate_commit(commit(initial_changes("r2", &r2_v1()))),
        "valider_commit pendant une transaction ouverte",
    );
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    // Ce refus n'a rien écrit et n'a pas cassé la première transaction.
    assert!(config_absent(&m, "r2"));
    let number_value = succeeded(
        first_one.validate("alice".to_owned(), "première".to_owned(), Timestamp(1)),
        "validation de la première transaction",
    );
    assert_eq!(number_value, CommitNumber(1));
    verify_config(&m, "r1", &r1_v1(), 1);
    // Une fois la première terminée, l'écriture est de nouveau possible.
    assert_eq!(write_initial(&m, "r2", &r2_v1()), CommitNumber(2));
    // Même chose après un abandon.
    let t = succeeded(m.writing(), "transaction à abandonner");
    t.abandon();
    assert_eq!(
        write_sequence(&m, "r2", 2, &r2_v1(), &r2_v2()),
        CommitNumber(3)
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_numbers_without_gap_after_failures() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    // Auteur vide : refusé, aucun numéro consommé.
    let mut bad = commit(initial_changes("r2", &r2_v1()));
    bad.author = String::new();
    let e = error(m.validate_commit(bad), "auteur vide");
    assert!(
        matches!(e, StorageError::InvalidIdentifier { .. }),
        "obtenu : {e:?}"
    );
    // Config sans fiche préalable : refusée.
    let without_record = commit(vec![DeviceChange::Config {
        device: id("inconnu"),
        base: None,
        difference: succeeded(diff(&DataTree::new(ctx()), &r2_v1()), "différence"),
    }]);
    let e = error(m.validate_commit(without_record), "config sans fiche");
    match e {
        StorageError::UnknownDevice { device } => assert_eq!(device, id("inconnu")),
        other => panic!("EquipementInconnu attendu, obtenu : {other:?}"),
    }
    assert_eq!(
        succeeded(m.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
    assert!(
        succeeded(m.records(), "fiches")
            .iter()
            .all(|(i, _)| *i == id("r1"))
    );
    // Le magasin reste utilisable (aucune erreur d'entrée-sortie) et la numérotation n'a pas de trou.
    assert_eq!(write_initial(&m, "r2", &r2_v1()), CommitNumber(2));
    succeeded(
        m.rebuild_from_log(&ctx()),
        "S1 après des commits refusés",
    );
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_obsolete_base_without_effect() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    let v1 = r1_v1();
    assert_eq!(write_initial(&m, "r1", &v1), CommitNumber(1));
    let v2 = r1_v2();
    // Deux commits sur la même base : le second échoue sans rien écrire (M8).
    let first = change_sequence("r1", 1, &v1, &v2);
    let other = tree(&[("/t-store:systeme/nom-hote", Some("autre"))]);
    let second = change_sequence("r1", 1, &v1, &other);
    assert_eq!(
        succeeded(m.validate_commit(commit(vec![first])), "premier commit"),
        CommitNumber(2)
    );
    let e = error(
        m.validate_commit(commit(vec![second])),
        "commit sur une base obsolète",
    );
    match e {
        StorageError::BaseObsolete {
            device,
            expected_value,
            present,
        } => {
            assert_eq!(device, id("r1"));
            assert_eq!(expected_value, Some(CommitNumber(1)));
            assert_eq!(present, Some(CommitNumber(2)));
        }
        other => panic!("BaseObsolete attendu, obtenu : {other:?}"),
    }
    assert_eq!(
        succeeded(m.last_commit(), "dernier_commit"),
        Some(CommitNumber(2))
    );
    verify_config(&m, "r1", &v2, 2);
    // Une erreur de validation n'est pas une erreur d'entrée-sortie : le magasin reste utilisable.
    assert_eq!(write_sequence(&m, "r1", 2, &v2, &v1), CommitNumber(3));
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_device_identifier() {
    let long_64 = "a".repeat(64);
    let long_65 = "a".repeat(65);
    for valid in ["r1", "A.b_c-9", long_64.as_str()] {
        let i = succeeded(DeviceId::new(valid), valid);
        assert_eq!(i.as_str(), valid);
    }
    for invalid in ["", "a b", "é", "a/b", long_65.as_str()] {
        let e = error(DeviceId::new(invalid), invalid);
        assert!(
            matches!(e, StorageError::InvalidIdentifier { .. }),
            "{invalid:?} : {e:?}"
        );
    }
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn engine_schema_incompatible_on_read() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    write_initial(&m, "r1", &r1_v1());
    assert_ne!(ctx().fingerprint(), ctx_other().fingerprint());
    let e = error(
        m.read_config(&id("r1"), &ctx_other()),
        "lecture avec un schéma d'empreinte différente",
    );
    match e {
        StorageError::SchemaIncompatible {
            device,
            stored,
            requested,
        } => {
            assert_eq!(device, id("r1"));
            assert_eq!(stored, ctx().fingerprint());
            assert_eq!(requested, ctx_other().fingerprint());
        }
        other => panic!("SchemaIncompatible attendu, obtenu : {other:?}"),
    }
    // La config n'a pas été abîmée par ce refus.
    verify_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn engine_record_removal_removes_config() {
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    write_initial(&m, "r1", &r1_v1());
    write_initial(&m, "r2", &r2_v1());
    let removal = commit(vec![DeviceChange::Record {
        device: id("r1"),
        record: None,
    }]);
    assert_eq!(
        succeeded(m.validate_commit(removal), "retrait"),
        CommitNumber(3)
    );
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.read_record(&id("r1")), "fiche"), None);
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r2")]);
    verify_config(&m, "r2", &r2_v1(), 2);
    // Retirer la fiche d'un équipement qui n'en a pas est permis, sans effet sur l'état.
    let still = commit(vec![DeviceChange::Record {
        device: id("fantome"),
        record: None,
    }]);
    assert_eq!(
        succeeded(m.validate_commit(still), "retrait sans fiche"),
        CommitNumber(4)
    );
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r2")]);
    succeeded(m.rebuild_from_log(&ctx()), "S1 après retrait");
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_in_memory_independent() {
    let a = succeeded(Store::in_memory(), "premier magasin en mémoire");
    let b = succeeded(Store::in_memory(), "second magasin en mémoire");
    assert_eq!(write_initial(&a, "r1", &r1_v1()), CommitNumber(1));
    assert!(config_absent(&b, "r1"));
    assert_eq!(succeeded(b.last_commit(), "dernier_commit"), None);
    assert_eq!(
        succeeded(a.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
}
