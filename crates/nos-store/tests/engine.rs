//! WP116T acceptance tests: storage engine `Store` of `nos_store::engine`.
//!
//! The tests follow the accepted contract (`contrats/nos-store/store.md`): a write is a
//! commit (`validate_commit` or `TransactionWrite`), not a direct config write. The YANG module
//! is invented for these tests. Durability tests use temporary directories
//! cleaned up at the end (`Folder`).
//!
//! Where the WP116T spec and the contract diverge, the test follows the contract:
//! - double open: the contract (§6.8) returns `Engine`, not a "base already open" variant;
//! - last log index: `last_commit()` returns `None` for an empty log (not 0);
//! - zero-size file: it is a fresh base (§5, `open`).

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::engine::{
    CommitNumber, DeviceChange, DeviceId, NewCommit, Store, StoreOptions, Timestamp,
};
use nos_store::errors::StorageError;
use nos_store::format::VERSION_FORMAT;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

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
        Ok(v) => panic!("{what}: unexpected success ({v:?})"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        Arc::new(succeeded(b.compile(), "compiling t-store"))
    }))
}

/// Context with a fingerprint different from `ctx()`.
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
        Arc::new(succeeded(b.compile(), "compiling t-store + t-autre"))
    }))
}

fn id(text: &str) -> DeviceId {
    succeeded(DeviceId::new(text), "device identifier")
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

/// Config of `r1`, first version: three leaves.
fn r1_v1() -> DataTree {
    tree(&[
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:interface[nom='eth0']/mtu", Some("1500")),
    ])
}

/// Config of `r1`, second version (different from the first).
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
    format!("record-{device}").into_bytes()
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "alice".to_owned(),
        message: "test".to_owned(),
        timestamp: Timestamp(1_000),
        changes,
    }
}

/// First commit of a device: its record and its config, in a single commit.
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
            difference: succeeded(diff(&empty, config), "difference from the empty tree"),
        },
    ]
}

fn change_sequence(device: &str, base: u64, old: &DataTree, new: &DataTree) -> DeviceChange {
    DeviceChange::Config {
        device: id(device),
        base: Some(CommitNumber(base)),
        difference: succeeded(diff(old, new), "difference between two versions"),
    }
}

fn write_initial(m: &Store, device: &str, config: &DataTree) -> CommitNumber {
    succeeded(
        m.validate_commit(commit(initial_changes(device, config))),
        "first commit",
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
        m.validate_commit(commit(vec![change_sequence(device, base, old, new)])),
        "commit suivant",
    )
}

/// Checks that the config read from `device` is `expected`, at version `version`.
fn verify_config(m: &Store, device: &str, expected: &DataTree, version: u64) {
    let read_data = succeeded(m.read_config(&id(device), &ctx()), "reading the config");
    let read_data = read_data.unwrap_or_else(|| panic!("config of {device} absent"));
    assert!(
        read_data.tree == *expected,
        "config of {device} differs from the one written"
    );
    assert_eq!(
        read_data.version,
        CommitNumber(version),
        "version of {device}"
    );
    assert_eq!(
        read_data.fingerprint_schema,
        ctx().fingerprint(),
        "fingerprint of {device}"
    );
}

fn config_absent(m: &Store, device: &str) -> bool {
    succeeded(m.read_config(&id(device), &ctx()), "reading the config").is_none()
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory, deleted on destruction.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("nos-store-engine-{}-{n}-{t}", std::process::id()));
        succeeded(
            std::fs::create_dir_all(&path),
            "creating the temporary folder",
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

/// Closes (destroys) a value.
fn close<T>(_value: T) {}

fn open(path: &std::path::Path) -> Result<Store, StorageError> {
    Store::open(path, StoreOptions::default())
}

/// Reproducible pseudo-random bytes (xorshift64, fixed seed).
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
    let m = succeeded(open(&path), "opening in an empty folder");
    assert!(path.is_file(), "the database file must exist after opening");
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert!(succeeded(m.records(), "records").is_empty());
    assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    let snapshot = succeeded(m.reading(), "reading");
    assert_eq!(succeeded(snapshot.last_commit(), "last_commit"), None);
    // The empty log is consistent with the empty state (S1).
    succeeded(m.rebuild_from_log(&ctx()), "rebuilding the empty log");
    close(snapshot);
    close(m);
    // A fresh base reopens as is: creation is complete, not half done.
    let m = succeeded(open(&path), "reopening a new database");
    assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    assert!(succeeded(m.devices(), "equipements").is_empty());
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn engine_write_then_read() {
    let d = Folder::new();
    let m = succeeded(open(&d.file("base.nos")), "opening");
    let written = r1_v1();
    let number_value = write_initial(&m, "r1", &written);
    assert_eq!(number_value, CommitNumber(1));
    verify_config(&m, "r1", &written, 1);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "record"),
        Some(record_of("r1"))
    );
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r1")]);
    assert_eq!(
        succeeded(m.last_commit(), "last_commit"),
        Some(CommitNumber(1))
    );
    // A second write replaces the config and advances the version.
    let new_value = r1_v2();
    let number_value = write_sequence(&m, "r1", 1, &written, &new_value);
    assert_eq!(number_value, CommitNumber(2));
    verify_config(&m, "r1", &new_value, 2);
    succeeded(m.rebuild_from_log(&ctx()), "S1 after two commits");
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_persistence_after_reopening() {
    let d = Folder::new();
    let path = d.file("base.nos");
    let r1 = r1_v1();
    let r2 = r2_v1();
    {
        let m = succeeded(open(&path), "opening");
        assert_eq!(write_initial(&m, "r1", &r1), CommitNumber(1));
        assert_eq!(write_initial(&m, "r2", &r2), CommitNumber(2));
    }
    let m = succeeded(open(&path), "reopening the same file");
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2, 2);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "record"),
        Some(record_of("r1"))
    );
    assert_eq!(
        succeeded(m.last_commit(), "last_commit"),
        Some(CommitNumber(2))
    );
    assert_eq!(
        succeeded(m.devices(), "equipements"),
        vec![id("r1"), id("r2")]
    );
    succeeded(m.rebuild_from_log(&ctx()), "S1 after reopening");
    // Numbering continues without gap after reopening.
    assert_eq!(write_sequence(&m, "r1", 1, &r1, &r1_v2()), CommitNumber(3));
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_abort_without_effect() {
    let d = Folder::new();
    let m = succeeded(open(&d.file("base.nos")), "opening");
    // Transaction destroyed without commit.
    {
        let mut t = succeeded(m.writing(), "opening a write transaction");
        assert_eq!(t.number_value(), CommitNumber(1));
        for c in initial_changes("r1", &r1_v1()) {
            succeeded(t.add(c), "adding a change");
        }
        // Nothing is visible before commit.
        assert!(config_absent(&m, "r1"));
        assert_eq!(succeeded(m.read_record(&id("r1")), "record"), None);
        assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    }
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.read_record(&id("r1")), "record"), None);
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    // Transaction explicitly aborted.
    {
        let mut t = succeeded(m.writing(), "opening a write transaction");
        for c in initial_changes("r1", &r1_v1()) {
            succeeded(t.add(c), "adding a change");
        }
        t.abandon();
    }
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    // Aborts consumed no number (M3).
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    verify_config(&m, "r1", &r1_v1(), 1);
    // A committed transaction becomes visible, with the announced number.
    let mut t = succeeded(m.writing(), "opening a write transaction");
    assert_eq!(t.number_value(), CommitNumber(2));
    for c in initial_changes("r2", &r2_v1()) {
        succeeded(t.add(c), "adding a change");
    }
    assert!(config_absent(&m, "r2"));
    let number_value = succeeded(
        t.validate("alice".to_owned(), "second".to_owned(), Timestamp(2_000)),
        "validation",
    );
    assert_eq!(number_value, CommitNumber(2));
    verify_config(&m, "r2", &r2_v1(), 2);
    succeeded(m.rebuild_from_log(&ctx()), "S1 after aborts");
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_reader_sees_snapshot() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    let v1 = r1_v1();
    assert_eq!(write_initial(&m, "r1", &v1), CommitNumber(1));
    let reader = succeeded(m.reading(), "opening a reader");
    let number_value = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let old = r1_v1();
            let new = r1_v2();
            write_sequence(&m, "r1", 1, &old, &new)
        });
        match h.join() {
            Ok(n) => n,
            Err(_) => panic!("the write thread panicked"),
        }
    });
    assert_eq!(number_value, CommitNumber(2));
    // The reader opened before the write sees the entire previous state.
    let old = succeeded(
        reader.read_config(&id("r1"), &ctx()),
        "reading in the snapshot",
    );
    let old = old.unwrap_or_else(|| panic!("config absent from the snapshot"));
    assert!(old.tree == v1, "the snapshot must stay frozen");
    assert_eq!(old.version, CommitNumber(1));
    assert_eq!(
        succeeded(reader.last_commit(), "last_commit"),
        Some(CommitNumber(1))
    );
    assert_eq!(
        succeeded(reader.read_record(&id("r1")), "record"),
        Some(record_of("r1"))
    );
    // A new reader sees the new config.
    verify_config(&m, "r1", &r1_v2(), 2);
    let new = succeeded(m.reading(), "new reader");
    assert_eq!(
        succeeded(new.last_commit(), "last_commit"),
        Some(CommitNumber(2))
    );
    let new = succeeded(new.read_config(&id("r1"), &ctx()), "reading");
    let new = new.unwrap_or_else(|| panic!("config absent"));
    assert!(new.tree == r1_v2());
    // The old reader is still frozen after all these reads.
    assert_eq!(
        succeeded(reader.last_commit(), "last_commit"),
        Some(CommitNumber(1))
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_device_absent() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    // Empty base: "absent", not an error.
    assert!(config_absent(&m, "never-written"));
    assert_eq!(
        succeeded(m.read_record(&id("never-written")), "record"),
        None
    );
    // Non-empty base: another device remains absent.
    write_initial(&m, "r1", &r1_v1());
    assert!(config_absent(&m, "never-written"));
    assert_eq!(
        succeeded(m.read_record(&id("never-written")), "record"),
        None
    );
    let reader = succeeded(m.reading(), "reading");
    assert!(succeeded(reader.read_config(&id("never-written"), &ctx()), "reading").is_none());
    assert_eq!(
        succeeded(reader.read_record(&id("never-written")), "record"),
        None
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_two_independent_devices() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    let (r1, r2) = (r1_v1(), r2_v1());
    assert_eq!(write_initial(&m, "r1", &r1), CommitNumber(1));
    assert_eq!(write_initial(&m, "r2", &r2), CommitNumber(2));
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2, 2);
    // Modifying r2 does not change r1.
    let r2b = r2_v2();
    assert_eq!(write_sequence(&m, "r2", 2, &r2, &r2b), CommitNumber(3));
    verify_config(&m, "r1", &r1, 1);
    verify_config(&m, "r2", &r2b, 3);
    assert_eq!(
        succeeded(m.read_record(&id("r1")), "record"),
        Some(record_of("r1"))
    );
    assert_eq!(
        succeeded(m.read_record(&id("r2")), "record"),
        Some(record_of("r2"))
    );
    // Modifying r1 does not change r2.
    let r1b = r1_v2();
    assert_eq!(write_sequence(&m, "r1", 1, &r1, &r1b), CommitNumber(4));
    verify_config(&m, "r1", &r1b, 4);
    verify_config(&m, "r2", &r2b, 3);
}

// exigence: BRIEF-TEST-3
#[test]
fn engine_sorted_lists() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    for name in ["r2", "r10", "r1"] {
        write_initial(&m, name, &r2_v1());
    }
    // Byte order of the identifier text.
    assert_eq!(
        succeeded(m.devices(), "equipements"),
        vec![id("r1"), id("r10"), id("r2")]
    );
    let records = succeeded(m.records(), "records");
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
    let first = succeeded(open(&path), "first opening");
    let e = error(open(&path), "second opening of the same file");
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    // The first store remains usable.
    assert_eq!(write_initial(&first, "r1", &r1_v1()), CommitNumber(1));
    verify_config(&first, "r1", &r1_v1(), 1);
    // Once the first is closed, the file opens again, with its data.
    close(first);
    let second = succeeded(open(&path), "opening after closing");
    verify_config(&second, "r1", &r1_v1(), 1);
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_invalid_path() {
    let d = Folder::new();
    // Parent that is an ordinary file.
    let file = d.file("simple");
    succeeded(
        std::fs::write(&file, b"not a folder"),
        "writing the ordinary file",
    );
    let path = file.join("base.nos");
    let e = error(open(&path), "opening under an ordinary file");
    match &e {
        StorageError::Io { path, .. } => {
            assert!(
                path.to_string_lossy().contains("simple"),
                "the error path must designate the faulty file: {path:?}"
            );
        }
        other => panic!("I/O error expected, got: {other:?}"),
    }
    assert!(e.to_string().contains("simple"), "message : {e}");
    // Parent that does not exist: the store does not create the directory.
    let absent = d.file("absent");
    let e = error(
        open(&absent.join("base.nos")),
        "opening under a missing folder",
    );
    assert!(matches!(e, StorageError::Io { .. }), "obtenu : {e:?}");
    assert!(!absent.exists(), "the parent folder must not be created");
    // The ordinary file was not modified.
    assert_eq!(
        succeeded(std::fs::read(&file), "re-reading"),
        b"not a folder".to_vec()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_file_corrupted() {
    let d = Folder::new();
    let path = d.file("random.nos");
    let content = pseudo_random_bytes(0x9E37_79B9_7F4A_7C15, 4096);
    succeeded(std::fs::write(&path, &content), "writing the random file");
    let e = error(open(&path), "opening pseudo-random bytes");
    assert!(is_file_denial(&e), "typed error expected, got: {e:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_no_panic_on_bytes() {
    let d = Folder::new();
    // Zero-size file: the contract makes it a fresh base.
    let empty = d.file("empty.nos");
    succeeded(std::fs::write(&empty, b""), "creating the empty file");
    {
        let m = succeeded(open(&empty), "a zero-size file is a new database");
        assert!(succeeded(m.devices(), "equipements").is_empty());
        assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
        assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    }
    let m = succeeded(open(&empty), "reopening the old empty file");
    verify_config(&m, "r1", &r1_v1(), 1);
    close(m);
    // One-byte file: typed error, file intact.
    let one = d.file("one.nos");
    succeeded(std::fs::write(&one, [0x42u8]), "creating the one-byte file");
    let e = error(open(&one), "opening a one-byte file");
    assert!(is_file_denial(&e), "typed error expected, got: {e:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_foreign_file_refused_without_modification() {
    let d = Folder::new();
    let path = d.file("etranger.redb");
    {
        // A redb base that is not ours: an unknown table, not our `meta`.
        let base = succeeded(
            redb::Database::create(&path),
            "creating a foreign redb database",
        );
        let writing = succeeded(base.begin_write(), "foreign write transaction");
        {
            let definition = redb::TableDefinition::<&str, &str>::new("autre");
            let mut table = succeeded(writing.open_table(definition), "foreign table");
            let _ = succeeded(table.insert("a", "b"), "foreign insertion");
        }
        succeeded(writing.commit(), "foreign validation");
    }
    let prior = succeeded(std::fs::read(&path), "reading before");
    let e = error(open(&path), "opening a foreign database");
    match e {
        StorageError::UnknownFormat {
            found_entry,
            expected_value,
        } => {
            assert_eq!(found_entry, 0);
            assert_eq!(expected_value, VERSION_FORMAT);
        }
        other => panic!("UnknownFormat expected, got: {other:?}"),
    }
    let after = succeeded(std::fs::read(&path), "reading after");
    assert!(prior == after, "the foreign file must not be modified");
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_redb_base_without_table_is_new() {
    let d = Folder::new();
    let path = d.file("no-table.redb");
    {
        let _base = succeeded(
            redb::Database::create(&path),
            "creating an empty redb database",
        );
    }
    let m = succeeded(
        open(&path),
        "a redb database without any table is a new database",
    );
    assert!(succeeded(m.devices(), "equipements").is_empty());
    assert_eq!(succeeded(m.last_commit(), "last_commit"), None);
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    close(m);
    let m = succeeded(open(&path), "reopening");
    verify_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_second_write_same_thread_refused() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    let mut first_one = succeeded(m.writing(), "first transaction");
    for c in initial_changes("r1", &r1_v1()) {
        succeeded(first_one.add(c), "adding a change");
    }
    // The contract: return `Engine` immediately, instead of blocking.
    let e = error(m.writing(), "second transaction in the same thread");
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    let e = error(
        m.validate_commit(commit(initial_changes("r2", &r2_v1()))),
        "validate_commit during an open transaction",
    );
    assert!(matches!(e, StorageError::Engine { .. }), "obtenu : {e:?}");
    // This refusal wrote nothing and did not break the first transaction.
    assert!(config_absent(&m, "r2"));
    let number_value = succeeded(
        first_one.validate("alice".to_owned(), "first".to_owned(), Timestamp(1)),
        "validation of the first transaction",
    );
    assert_eq!(number_value, CommitNumber(1));
    verify_config(&m, "r1", &r1_v1(), 1);
    // Once the first is finished, writing is possible again.
    assert_eq!(write_initial(&m, "r2", &r2_v1()), CommitNumber(2));
    // Same after an abort.
    let t = succeeded(m.writing(), "transaction to abort");
    t.abandon();
    assert_eq!(
        write_sequence(&m, "r2", 2, &r2_v1(), &r2_v2()),
        CommitNumber(3)
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn engine_numbers_without_gap_after_failures() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    assert_eq!(write_initial(&m, "r1", &r1_v1()), CommitNumber(1));
    // Empty author: refused, no number consumed.
    let mut bad = commit(initial_changes("r2", &r2_v1()));
    bad.author = String::new();
    let e = error(m.validate_commit(bad), "empty author");
    assert!(
        matches!(e, StorageError::InvalidIdentifier { .. }),
        "obtenu : {e:?}"
    );
    // Config without prior record: refused.
    let without_record = commit(vec![DeviceChange::Config {
        device: id("unknown"),
        base: None,
        difference: succeeded(diff(&DataTree::new(ctx()), &r2_v1()), "difference"),
    }]);
    let e = error(m.validate_commit(without_record), "config without record");
    match e {
        StorageError::UnknownDevice { device } => assert_eq!(device, id("unknown")),
        other => panic!("UnknownDevice expected, got: {other:?}"),
    }
    assert_eq!(
        succeeded(m.last_commit(), "last_commit"),
        Some(CommitNumber(1))
    );
    assert!(
        succeeded(m.records(), "records")
            .iter()
            .all(|(i, _)| *i == id("r1"))
    );
    // The store remains usable (no I/O error) and numbering has no gap.
    assert_eq!(write_initial(&m, "r2", &r2_v1()), CommitNumber(2));
    succeeded(m.rebuild_from_log(&ctx()), "S1 after refused commits");
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn engine_obsolete_base_without_effect() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    let v1 = r1_v1();
    assert_eq!(write_initial(&m, "r1", &v1), CommitNumber(1));
    let v2 = r1_v2();
    // Two commits on the same base: the second fails without writing anything (M8).
    let first = change_sequence("r1", 1, &v1, &v2);
    let other = tree(&[("/t-store:systeme/nom-hote", Some("autre"))]);
    let second = change_sequence("r1", 1, &v1, &other);
    assert_eq!(
        succeeded(m.validate_commit(commit(vec![first])), "first commit"),
        CommitNumber(2)
    );
    let e = error(
        m.validate_commit(commit(vec![second])),
        "commit on an obsolete base",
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
        other => panic!("BaseObsolete expected, got: {other:?}"),
    }
    assert_eq!(
        succeeded(m.last_commit(), "last_commit"),
        Some(CommitNumber(2))
    );
    verify_config(&m, "r1", &v2, 2);
    // A validation error is not an I/O error: the store remains usable.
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
    let m = succeeded(Store::in_memory(), "in-memory store");
    write_initial(&m, "r1", &r1_v1());
    assert_ne!(ctx().fingerprint(), ctx_other().fingerprint());
    let e = error(
        m.read_config(&id("r1"), &ctx_other()),
        "reading with a different schema fingerprint",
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
        other => panic!("SchemaIncompatible expected, got: {other:?}"),
    }
    // The config was not damaged by this refusal.
    verify_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn engine_record_removal_removes_config() {
    let m = succeeded(Store::in_memory(), "in-memory store");
    write_initial(&m, "r1", &r1_v1());
    write_initial(&m, "r2", &r2_v1());
    let removal = commit(vec![DeviceChange::Record {
        device: id("r1"),
        record: None,
    }]);
    assert_eq!(
        succeeded(m.validate_commit(removal), "removal"),
        CommitNumber(3)
    );
    assert!(config_absent(&m, "r1"));
    assert_eq!(succeeded(m.read_record(&id("r1")), "record"), None);
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r2")]);
    verify_config(&m, "r2", &r2_v1(), 2);
    // Removing the record of a device that has none is allowed, with no effect on state.
    let still = commit(vec![DeviceChange::Record {
        device: id("fantome"),
        record: None,
    }]);
    assert_eq!(
        succeeded(m.validate_commit(still), "removal without record"),
        CommitNumber(4)
    );
    assert_eq!(succeeded(m.devices(), "equipements"), vec![id("r2")]);
    succeeded(m.rebuild_from_log(&ctx()), "S1 after removal");
}

// exigence: BRIEF-TECH-7
#[test]
fn engine_in_memory_independent() {
    let a = succeeded(Store::in_memory(), "first in-memory store");
    let b = succeeded(Store::in_memory(), "second in-memory store");
    assert_eq!(write_initial(&a, "r1", &r1_v1()), CommitNumber(1));
    assert!(config_absent(&b, "r1"));
    assert_eq!(succeeded(b.last_commit(), "last_commit"), None);
    assert_eq!(
        succeeded(a.last_commit(), "last_commit"),
        Some(CommitNumber(1))
    );
}
