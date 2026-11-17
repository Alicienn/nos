//! WP117T acceptance tests: minimal history of `nos-store` (commit log,
//! reading a past version).
//!
//! Signatures and rules come from the accepted contract `contrats/nos-store/store.md` (§2, §4.4,
//! §5); where the package spec and the contract diverge, the test follows the contract (see the report).
//! The YANG module is invented for these tests. Configurations are described by a small
//! in-memory model (`Model`: interface -> description) that serves as the oracle.
//!
//! The exact snapshot formula (contract §4.4) is not tested here: the interval tests
//! only verify through the public API that `read_version` remains correct for each version.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::{RecordedChange, SchemasProvider};
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, SchemaFingerprint, FormatSource};
use proptest::prelude::*;

const T_HISTORY: &str = r#"
module t-histo {
  yang-version 1.1; namespace "urn:nos:test:histo"; prefix th;
  container systeme {
    leaf nom-hote { type string; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string; }
    }
  }
}
"#;

/// Same module with one more leaf and a revision: a different schema fingerprint
/// (the nos-yang fingerprint depends on the name and revision of the modules, not on their text).
const T_HISTORY_OTHER: &str = r#"
module t-histo {
  yang-version 1.1; namespace "urn:nos:test:histo"; prefix th;
  revision 2026-11-10;
  container systeme {
    leaf nom-hote { type string; }
    leaf extra { type string; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string; }
    }
  }
}
"#;

const R: &str = "/t-histo:systeme";

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn compile(text: &str) -> Arc<YangContext> {
    let b = succeeded(
        ContextBuilder::new().add_module_text(text, FormatSource::Yang),
        "module de test",
    );
    Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(T_HISTORY)))
}

fn ctx_other() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(T_HISTORY_OTHER)))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn id(name: &str) -> DeviceId {
    succeeded(DeviceId::new(name), name)
}

fn n(x: u64) -> CommitNumber {
    CommitNumber(x)
}

/// Model of a config: interface -> description.
type Model = BTreeMap<String, String>;

fn model(pairs: &[(&str, &str)]) -> Model {
    pairs
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

fn tree_of(m: &Model) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (name, descr) in m {
        let path = cur_path(&format!("{R}/interface[nom='{name}']/description"));
        succeeded(a.define_text(&path, descr), "définir la description");
    }
    a
}

fn number_list(j: &[CommitSummary]) -> Vec<u64> {
    j.iter().map(|r| r.number_value.0).collect()
}

/// Unique temporary directory, deleted at the end of the test (even on failure).
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number_value = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "nos-store-wp117t-{}-{number_value}-{name}",
            std::process::id()
        ));
        succeeded(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn base(&self) -> PathBuf {
        self.0.join("base.redb")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One operation of a test commit.
#[derive(Debug, Clone)]
enum Op {
    /// Writes the config (creates the record if needed).
    Written(String, Model),
    /// Replaces or creates the record only.
    RecordOnly(String),
    /// `Record None`: removes the record and the config.
    Removed(String),
    /// `[Record None, Record Some, Config base None]`: removes then recreates in the same commit.
    Recreated(String, Model),
}

fn written(e: &str, m: Model) -> Op {
    Op::Written(e.to_owned(), m)
}

fn only_record(e: &str) -> Op {
    Op::RecordOnly(e.to_owned())
}

fn removes(e: &str) -> Op {
    Op::Removed(e.to_owned())
}

fn recreated(e: &str, m: Model) -> Op {
    Op::Recreated(e.to_owned(), m)
}

/// Model state after a commit.
#[derive(Debug, Clone, Default)]
struct State {
    versions: BTreeMap<String, u64>,
    models: BTreeMap<String, Model>,
    records: BTreeSet<String>,
}

/// Store and oracle: everything written is also recorded in the model.
struct Bench {
    store: Store,
    folder: Option<Folder>,
    options: StoreOptions,
    state: State,
    /// Per commit (index = number - 1): config written (`Some`) or removed (`None`) per device.
    writes_done: Vec<Vec<(String, Option<Model>)>>,
    /// Per commit: the changes sent to the store.
    sent_all: Vec<Vec<DeviceChange>>,
}

impl Bench {
    fn in_memory() -> Bench {
        Bench {
            store: succeeded(Store::in_memory(), "magasin en mémoire"),
            folder: None,
            options: StoreOptions::default(),
            state: State::default(),
            writes_done: Vec::new(),
            sent_all: Vec::new(),
        }
    }

    fn file(name: &str, interval: u32) -> Bench {
        let folder = Folder::new(name);
        let options = StoreOptions {
            interval_snapshots: interval,
            ..StoreOptions::default()
        };
        let store = succeeded(
            Store::open(&folder.base(), options.clone()),
            "ouverture",
        );
        Bench {
            store,
            folder: Some(folder),
            options,
            state: State::default(),
            writes_done: Vec::new(),
            sent_all: Vec::new(),
        }
    }

    fn path(&self) -> PathBuf {
        match &self.folder {
            Some(d) => d.base(),
            None => panic!("magasin en mémoire : pas de fichier"),
        }
    }

    /// Closes the store (the file is then free) then reopens it with the same options.
    fn reopen(&mut self) {
        self.close();
        let path = self.path();
        self.store = succeeded(
            Store::open(&path, self.options.clone()),
            "réouverture",
        );
    }

    /// Closes the store: it is replaced by an unrelated in-memory store.
    fn close(&mut self) {
        let _old = std::mem::replace(
            &mut self.store,
            succeeded(Store::in_memory(), "magasin de remplacement"),
        );
    }

    fn next(&self) -> u64 {
        self.writes_done.len() as u64 + 1
    }

    /// Builds the changes of a commit and the resulting model state.
    fn build(&self, ops: &[Op]) -> (Vec<DeviceChange>, State) {
        let mut state = self.state.clone();
        let mut changes = Vec::new();
        let number_value = self.next();
        for op in ops {
            match op {
                Op::Written(e, m) => {
                    if !state.records.contains(e) {
                        changes.push(DeviceChange::Record {
                            device: id(e),
                            record: Some(format!("fiche {e}").into_bytes()),
                        });
                        state.records.insert(e.clone());
                    }
                    let base = state.versions.get(e).copied().map(CommitNumber);
                    let empty = Model::new();
                    let prior = tree_of(state.models.get(e).unwrap_or(&empty));
                    let difference = succeeded(diff(&prior, &tree_of(m)), "différence");
                    changes.push(DeviceChange::Config {
                        device: id(e),
                        base,
                        difference,
                    });
                    state.versions.insert(e.clone(), number_value);
                    state.models.insert(e.clone(), m.clone());
                }
                Op::RecordOnly(e) => {
                    changes.push(DeviceChange::Record {
                        device: id(e),
                        record: Some(format!("fiche {e} remplacée au commit {number_value}").into_bytes()),
                    });
                    state.records.insert(e.clone());
                }
                Op::Removed(e) => {
                    changes.push(DeviceChange::Record {
                        device: id(e),
                        record: None,
                    });
                    state.records.remove(e);
                    state.versions.remove(e);
                    state.models.remove(e);
                }
                Op::Recreated(e, m) => {
                    changes.push(DeviceChange::Record {
                        device: id(e),
                        record: None,
                    });
                    changes.push(DeviceChange::Record {
                        device: id(e),
                        record: Some(format!("fiche {e} recréée").into_bytes()),
                    });
                    let difference = succeeded(
                        diff(&tree_of(&Model::new()), &tree_of(m)),
                        "différence depuis l'arbre vide",
                    );
                    changes.push(DeviceChange::Config {
                        device: id(e),
                        base: None,
                        difference,
                    });
                    state.records.insert(e.clone());
                    state.versions.insert(e.clone(), number_value);
                    state.models.insert(e.clone(), m.clone());
                }
            }
        }
        (changes, state)
    }

    fn new_commit(
        author: &str,
        message: &str,
        timestamp: u64,
        changes: Vec<DeviceChange>,
    ) -> NewCommit {
        NewCommit {
            author: author.to_owned(),
            message: message.to_owned(),
            timestamp: Timestamp(timestamp),
            changes,
        }
    }

    /// Attempts a commit without touching the model (for error cases).
    fn attempt(
        &self,
        author: &str,
        message: &str,
        timestamp: u64,
        ops: &[Op],
    ) -> Result<CommitNumber, StorageError> {
        let (changes, _) = self.build(ops);
        self.store.validate_commit(Bench::new_commit(
            author,
            message,
            timestamp,
            changes,
        ))
    }

    /// Successful commit: the returned number must be the next one, with no gap.
    fn commit(
        &mut self,
        author: &str,
        message: &str,
        timestamp: u64,
        ops: Vec<Op>,
    ) -> CommitNumber {
        let (changes, state) = self.build(&ops);
        let expected = CommitNumber(self.next());
        let number_value = succeeded(
            self.store.validate_commit(Bench::new_commit(
                author,
                message,
                timestamp,
                changes.clone(),
            )),
            "valider_commit",
        );
        assert_eq!(number_value, expected, "numéro rendu par valider_commit");
        let mut notes = Vec::new();
        for op in &ops {
            match op {
                Op::Written(e, m) | Op::Recreated(e, m) => notes.push((e.clone(), Some(m.clone()))),
                Op::Removed(e) => notes.push((e.clone(), None)),
                Op::RecordOnly(_) => {}
            }
        }
        self.writes_done.push(notes);
        self.sent_all.push(changes);
        self.state = state;
        number_value
    }

    /// Simple commit by author `test`.
    fn simple(&mut self, ops: Vec<Op>) -> CommitNumber {
        let h = 1_700_000_000_000 + self.next();
        self.commit("test", "commit de test", h, ops)
    }

    /// Expected config of `e` just after commit `i`: last write at or before `i`.
    fn expected(&self, e: &str, i: u64) -> Option<DataTree> {
        let mut current: Option<&Model> = None;
        for notes in self.writes_done.iter().take(i as usize) {
            for (name, m) in notes {
                if name == e {
                    current = m.as_ref();
                }
            }
        }
        current.map(tree_of)
    }

    fn known_devices(&self) -> BTreeSet<String> {
        self.writes_done
            .iter()
            .flatten()
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Diffs of `read_version` (store and snapshot) against the oracle, for every device and every commit.
    fn drifts_reread(&self) -> Vec<String> {
        let view = succeeded(self.store.reading(), "lecture");
        let schema = ctx();
        let mut drifts = Vec::new();
        for i in 1..=self.writes_done.len() as u64 {
            for e in self.known_devices() {
                let expected = self.expected(&e, i);
                let lu = succeeded(
                    self.store.read_version(&id(&e), n(i), &schema),
                    "read_version",
                );
                if lu != expected {
                    drifts.push(format!("{e} à la version {i}"));
                }
                let read_view = succeeded(view.read_version(&id(&e), n(i), &schema), "read_version");
                if read_view != expected {
                    drifts.push(format!("{e} à la version {i} (instantané)"));
                }
            }
        }
        drifts
    }

    /// Checks `read_version` for every device and every commit.
    fn verify_all_versions(&self) {
        assert_eq!(self.drifts_reread(), Vec::<String>::new());
    }

    fn log(&self) -> Vec<CommitSummary> {
        succeeded(self.store.log(&LogFilter::default()), "journal")
    }
}

fn filter(device: Option<&str>, since: Option<u64>, limit: Option<usize>) -> LogFilter {
    LogFilter {
        device: device.map(id),
        since: since.map(CommitNumber),
        limit,
    }
}

/// Schema provider that knows nothing.
struct WithoutSchema;

impl SchemasProvider for WithoutSchema {
    fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        None
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn history_empty() {
    let b = Bench::in_memory();
    assert!(b.log().is_empty(), "journal d'une base neuve");
    assert_eq!(succeeded(b.store.last_commit(), "dernier_commit"), None);
    assert_eq!(
        succeeded(b.store.detail_commit(n(1), &ctx()), "detail_commit"),
        None
    );
    assert!(matches!(
        b.store.read_version(&id("r1"), n(1), &ctx()),
        Err(StorageError::UnknownCommit { number_value }) if number_value == n(1)
    ));
    let view = succeeded(b.store.reading(), "lecture");
    assert!(
        succeeded(
            view.log(&LogFilter::default()),
            "journal de l'instantané"
        )
        .is_empty()
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn history_one_commit() {
    let mut b = Bench::in_memory();
    let number_value = b.commit(
        "alice",
        "premier",
        1_700_000_000_123,
        vec![written("r1", model(&[("e0", "uplink")]))],
    );
    assert_eq!(number_value, n(1));
    assert_eq!(
        b.log(),
        vec![CommitSummary {
            number_value: n(1),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_123),
            message: "premier".to_owned(),
            devices: vec![id("r1")],
        }]
    );
    assert_eq!(
        succeeded(b.store.last_commit(), "dernier_commit"),
        Some(n(1))
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn history_commit_order() {
    let mut b = Bench::in_memory();
    let n1 = b.simple(vec![written("r1", model(&[("e0", "a")]))]);
    let n2 = b.simple(vec![written("r1", model(&[("e0", "b")]))]);
    let n3 = b.simple(vec![written("r1", model(&[("e0", "c")]))]);
    assert_eq!((n1, n2, n3), (n(1), n(2), n(3)));
    // From newest to oldest (contract §5, `log`).
    assert_eq!(number_list(&b.log()), vec![3, 2, 1]);
    assert_eq!(
        succeeded(b.store.last_commit(), "dernier_commit"),
        Some(n(3))
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn history_author_and_message() {
    let long = "long ".repeat(2_000);
    let messages = [
        "été déployé — vérifié ✓\nsecond ligne avec \"guillemets\" et <balises> & co",
        "fin de ligne Windows\r\n\ttabulation et emoji 🚀 et e\u{0301} combiné",
        "",
        long.as_str(),
    ];
    let authors = ["bob", "Zoë O'Brien <zoe@example.org>", "bob", "carol-2"];
    let mut b = Bench::in_memory();
    for (i, (m, a)) in messages.iter().zip(authors.iter()).enumerate() {
        let name = format!("e{i}");
        b.commit(
            a,
            m,
            1_700_000_000_000,
            vec![written("r1", model(&[(&name, "x")]))],
        );
    }
    let log = b.log();
    assert_eq!(log.len(), 4);
    for (i, summary) in log.iter().rev().enumerate() {
        assert_eq!(
            summary.message.as_bytes(),
            messages[i].as_bytes(),
            "message du commit {}",
            i + 1
        );
        assert_eq!(
            summary.author.as_bytes(),
            authors[i].as_bytes(),
            "auteur du commit {}",
            i + 1
        );
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn history_timestamp() {
    let mut b = Bench::in_memory();
    // Clock injected by the caller: read back identically, to the millisecond.
    let instants = [1_700_000_000_000u64, 1_700_000_000_001, 1_700_086_400_999];
    for (i, instant) in instants.iter().enumerate() {
        b.commit(
            "alice",
            "horloge",
            *instant,
            vec![written("r1", model(&[("e0", &format!("v{i}"))]))],
        );
    }
    // An older timestamp than the previous commit's is allowed (contract §2); the order is
    // that of the numbers.
    b.commit(
        "alice",
        "horloge arrière",
        1_600_000_000_000,
        vec![written("r1", model(&[("e0", "v3")]))],
    );
    let log = b.log();
    assert_eq!(number_list(&log), vec![4, 3, 2, 1]);
    let reread_all: Vec<u64> = log.iter().rev().map(|r| r.timestamp.0).collect();
    assert_eq!(
        reread_all,
        vec![
            1_700_000_000_000,
            1_700_000_000_001,
            1_700_086_400_999,
            1_600_000_000_000
        ]
    );
    let detail = succeeded(b.store.detail_commit(n(3), &ctx()), "detail_commit");
    match detail {
        Some(d) => assert_eq!(d.summary.timestamp, Timestamp(1_700_086_400_999)),
        None => panic!("le commit 3 existe"),
    }
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn history_read_version() {
    let mut b = Bench::in_memory();
    let a = model(&[("e0", "A"), ("e1", "A1")]);
    let bb = model(&[("e0", "B"), ("e2", "B2")]);
    let c = model(&[("e0", "C")]);
    b.simple(vec![written("r1", a.clone())]);
    b.simple(vec![written("r1", bb.clone())]);
    b.simple(vec![written("r1", c.clone())]);
    let schema = ctx();
    let read = |v: u64| {
        succeeded(
            b.store.read_version(&id("r1"), n(v), &schema),
            "read_version",
        )
    };
    assert_eq!(read(1), Some(tree_of(&a)));
    assert_eq!(read(2), Some(tree_of(&bb)));
    assert_eq!(read(3), Some(tree_of(&c)));
    // The version of the last commit is the current config (contract M7).
    let current_entry = succeeded(b.store.read_config(&id("r1"), &schema), "lire_config");
    assert_eq!(current_entry.map(|c| c.tree), read(3));
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_read_version_before_creation() {
    let mut b = Bench::in_memory();
    b.simple(vec![written("r1", model(&[("e0", "A")]))]);
    b.simple(vec![written("r1", model(&[("e0", "B")]))]);
    let x = model(&[("e0", "X")]);
    b.simple(vec![written("r2", x.clone())]);
    let schema = ctx();
    for v in [1, 2] {
        assert_eq!(
            succeeded(
                b.store.read_version(&id("r2"), n(v), &schema),
                "read_version"
            ),
            None,
            "r2 n'existe pas encore à la version {v}"
        );
    }
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r2"), n(3), &schema),
            "read_version"
        ),
        Some(tree_of(&x))
    );
    // A never-seen device: "absent", not an error, as long as the commit exists.
    assert_eq!(
        succeeded(
            b.store.read_version(&id("jamais"), n(2), &schema),
            "read_version"
        ),
        None
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn history_unknown_version() {
    let mut b = Bench::in_memory();
    b.simple(vec![written("r1", model(&[("e0", "A")]))]);
    b.simple(vec![written("r1", model(&[("e0", "B")]))]);
    b.simple(vec![written("r1", model(&[("e0", "C")]))]);
    let schema = ctx();
    for unknown_entry in [99u64, 0, 4] {
        // Known or unknown device: the number is checked first (contract §5).
        for e in ["r1", "inconnu"] {
            match b.store.read_version(&id(e), n(unknown_entry), &schema) {
                Err(error @ StorageError::UnknownCommit { number_value }) => {
                    assert_eq!(number_value, n(unknown_entry));
                    assert!(
                        error.to_string().contains(&unknown_entry.to_string()),
                        "le message d'erreur contient le numéro"
                    );
                }
                other => {
                    panic!("version {unknown_entry} de {e} : CommitInconnu attendue, reçu {other:?}")
                }
            }
        }
    }
    // Existing commits remain readable.
    assert!(
        succeeded(
            b.store.read_version(&id("r1"), n(3), &schema),
            "version 3"
        )
        .is_some()
    );
    // Same rule for the snapshot.
    let view = succeeded(b.store.reading(), "lecture");
    assert!(matches!(
        view.read_version(&id("r1"), n(99), &schema),
        Err(StorageError::UnknownCommit { number_value }) if number_value == n(99)
    ));
}

// exigence: BRIEF-SIG-3
#[test]
fn history_persistence() {
    let mut b = Bench::file("persistance", 16);
    b.commit(
        "alice",
        "premier\nsur deux lignes",
        1_700_000_000_000,
        vec![written("r1", model(&[("e0", "A"), ("e1", "A1")]))],
    );
    b.commit(
        "bob",
        "second, accentué : é",
        1_700_000_060_000,
        vec![
            written("r1", model(&[("e0", "B")])),
            written("r2", model(&[("e5", "X")])),
        ],
    );
    let prior = b.log();
    assert_eq!(prior.len(), 2);
    b.reopen();
    assert_eq!(b.log(), prior, "le journal relu après réouverture");
    assert_eq!(
        succeeded(b.store.last_commit(), "dernier_commit"),
        Some(n(2))
    );
    b.verify_all_versions();
    // The next number continues without gap after reopening.
    b.simple(vec![written("r1", model(&[("e0", "C")]))]);
    assert_eq!(number_list(&b.log()), vec![3, 2, 1]);
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_consistent_with_state() {
    let mut b = Bench::in_memory();
    let schema = ctx();
    let sequences = [
        vec![written("r1", model(&[("e0", "A")]))],
        vec![written("r2", model(&[("e1", "X")]))],
        vec![
            written("r1", model(&[("e0", "B"), ("e2", "B2")])),
            written("r2", model(&[("e1", "Y")])),
        ],
        vec![written("r1", model(&[("e2", "B2")]))],
    ];
    for ops in sequences {
        let last = b.simple(ops);
        for e in ["r1", "r2"] {
            let current_entry = succeeded(b.store.read_config(&id(e), &schema), "lire_config");
            let has_version = succeeded(
                b.store.read_version(&id(e), last, &schema),
                "read_version",
            );
            match (&current_entry, &has_version) {
                (Some(c), Some(v)) => assert!(c.tree == *v, "{e} : courante et version {last}"),
                (None, None) => {}
                _ => {
                    panic!("{e} : courante {current_entry:?}, à la version {last} : {has_version:?}")
                }
            }
            if let (Some(c), Some(v)) = (&current_entry, b.state.versions.get(e)) {
                assert_eq!(c.version, n(*v), "version de la config courante de {e}");
            }
        }
    }
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_by_device() {
    let mut b = Bench::in_memory();
    let a = model(&[("e0", "A")]);
    let bb = model(&[("e0", "B")]);
    let x = model(&[("e1", "X")]);
    b.simple(vec![written("r1", a.clone())]);
    b.simple(vec![written("r2", x.clone())]);
    b.simple(vec![written("r1", bb.clone())]);
    b.simple(vec![written("r2", model(&[("e1", "Y")]))]);
    b.simple(vec![written("r2", model(&[("e1", "Z")]))]);
    let schema = ctx();
    let read = |e: &str, v: u64| {
        succeeded(
            b.store.read_version(&id(e), n(v), &schema),
            "read_version",
        )
    };
    // At versions 2, 4 and 5 only r2 changed: r1 keeps its last config.
    assert_eq!(read("r1", 2), Some(tree_of(&a)));
    assert_eq!(read("r1", 4), Some(tree_of(&bb)));
    assert_eq!(read("r1", 5), Some(tree_of(&bb)));
    assert_eq!(read("r2", 1), None);
    assert_eq!(read("r2", 3), Some(tree_of(&x)));
    // Log filtered by device: only the commits that touch it, from newest to oldest.
    let j1 = succeeded(
        b.store.log(&filter(Some("r1"), None, None)),
        "journal r1",
    );
    let j2 = succeeded(
        b.store.log(&filter(Some("r2"), None, None)),
        "journal r2",
    );
    assert_eq!(number_list(&j1), vec![3, 1]);
    assert_eq!(number_list(&j2), vec![5, 4, 2]);
    assert!(j1.iter().all(|r| r.devices == vec![id("r1")]));
    assert!(j2.iter().all(|r| r.devices == vec![id("r2")]));
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_empty_author_refused() {
    let mut b = Bench::in_memory();
    let schema = ctx();
    // Fresh base: no commit recorded after the refusal.
    let ops = vec![written("r1", model(&[("e0", "A")]))];
    assert!(matches!(
        b.attempt("", "sans auteur", 1_700_000_000_000, &ops),
        Err(StorageError::InvalidIdentifier { .. })
    ));
    assert!(b.log().is_empty());
    assert_eq!(succeeded(b.store.last_commit(), "dernier_commit"), None);
    assert!(succeeded(b.store.records(), "fiches").is_empty());
    assert!(succeeded(b.store.devices(), "equipements").is_empty());
    // Non-empty base: state unchanged, and the refusal did not consume a number.
    b.simple(ops);
    let log_before = b.log();
    let current_before = succeeded(b.store.read_config(&id("r1"), &schema), "lire_config");
    let ops2 = vec![
        written("r1", model(&[("e0", "B")])),
        written("r2", model(&[("e9", "Z")])),
    ];
    assert!(matches!(
        b.attempt("", "toujours sans auteur", 1_700_000_000_500, &ops2),
        Err(StorageError::InvalidIdentifier { .. })
    ));
    assert_eq!(b.log(), log_before);
    assert_eq!(
        succeeded(b.store.last_commit(), "dernier_commit"),
        Some(n(1))
    );
    let current_after = succeeded(b.store.read_config(&id("r1"), &schema), "lire_config");
    assert_eq!(
        current_after.map(|c| (c.tree, c.version)),
        current_before.map(|c| (c.tree, c.version))
    );
    assert!(succeeded(b.store.read_record(&id("r2")), "lire_fiche").is_none());
    assert_eq!(number_list(&b.log()), vec![1]);
    // The next valid commit receives number 2.
    assert_eq!(b.simple(ops2), n(2));
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_commit_without_change() {
    let mut b = Bench::in_memory();
    let schema = ctx();
    let a = model(&[("e0", "A"), ("e1", "A1")]);
    b.simple(vec![written("r1", a.clone())]);
    // Commit with no changes at all: recorded, next number, no device touched.
    let number_value = b.commit("alice", "à vide", 1_700_000_001_000, vec![]);
    assert_eq!(number_value, n(2));
    let j = b.log();
    assert_eq!(number_list(&j), vec![2, 1]);
    assert!(j[0].devices.is_empty());
    assert_eq!(j[0].message, "à vide");
    // Config identical to the previous one (empty diff): accepted, counts as a write.
    let number_value = b.simple(vec![written("r1", a.clone())]);
    assert_eq!(number_value, n(3));
    let j = b.log();
    assert_eq!(number_list(&j), vec![3, 2, 1]);
    assert_eq!(j[0].devices, vec![id("r1")]);
    let current_entry = succeeded(b.store.read_config(&id("r1"), &schema), "lire_config");
    match current_entry {
        Some(c) => {
            assert!(c.tree == tree_of(&a), "la config relue est inchangée");
            assert_eq!(c.version, n(3), "la version avance au numéro du commit");
        }
        None => panic!("r1 a une config"),
    }
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_log_filters() {
    let mut b = Bench::in_memory();
    b.simple(vec![written("r1", model(&[("e0", "A")]))]);
    b.simple(vec![written("r2", model(&[("e0", "X")]))]);
    b.simple(vec![only_record("r1")]);
    // A commit touching two devices, listed in reverse order: the summary sorts them.
    b.simple(vec![
        written("r2", model(&[("e0", "Y")])),
        written("r1", model(&[("e0", "B")])),
    ]);
    b.simple(vec![written("r2", model(&[("e0", "Z")]))]);
    let view = succeeded(b.store.reading(), "lecture");
    let case: Vec<(LogFilter, Vec<u64>)> = vec![
        (filter(None, None, None), vec![5, 4, 3, 2, 1]),
        // A commit that only touches the record counts for its device.
        (filter(Some("r1"), None, None), vec![4, 3, 1]),
        (filter(Some("r2"), None, None), vec![5, 4, 2]),
        // `since`: bound inclusive; 0 equals 1; beyond the last: empty list, no error.
        (filter(None, Some(0), None), vec![5, 4, 3, 2, 1]),
        (filter(None, Some(1), None), vec![5, 4, 3, 2, 1]),
        (filter(None, Some(3), None), vec![5, 4, 3]),
        (filter(None, Some(5), None), vec![5]),
        (filter(None, Some(6), None), vec![]),
        (filter(None, Some(1_000_000), None), vec![]),
        // `limit`: most recent first; `Some(0)`: empty list.
        (filter(None, None, Some(2)), vec![5, 4]),
        (filter(None, None, Some(0)), vec![]),
        (filter(None, None, Some(50)), vec![5, 4, 3, 2, 1]),
        // Combinations: `limit` applies after the other filters.
        (filter(Some("r1"), Some(2), Some(1)), vec![4]),
        (filter(Some("r2"), Some(3), None), vec![5, 4]),
        (filter(Some("r1"), Some(0), None), vec![4, 3, 1]),
        (filter(Some("r1"), None, Some(0)), vec![]),
        (filter(Some("r2"), Some(6), None), vec![]),
        // Unknown device: empty list, no error.
        (filter(Some("inconnu"), None, None), vec![]),
        (filter(Some("inconnu"), Some(0), Some(3)), vec![]),
    ];
    for (f, expected) in case {
        let by_store = succeeded(b.store.log(&f), "journal");
        assert_eq!(number_list(&by_store), expected, "filtre {f:?}");
        let by_view = succeeded(view.log(&f), "journal de l'instantané");
        assert_eq!(by_view, by_store, "instantané et magasin, filtre {f:?}");
    }
    let everything = b.log();
    assert_eq!(everything[1].devices, vec![id("r1"), id("r2")]);
    assert_eq!(everything[2].devices, vec![id("r1")]);
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn history_commit_detail() {
    let mut b = Bench::in_memory();
    b.commit(
        "alice",
        "création",
        1_700_000_000_000,
        vec![written(
            "r1",
            model(&[("e0", "A"), ("e1", "A1"), ("e3", "A3")]),
        )],
    );
    // Three changes in one diff (modified, deleted, created), plus a new device.
    b.commit(
        "bob",
        "évolution\nde plusieurs choses",
        1_700_000_060_000,
        vec![
            written("r1", model(&[("e0", "B"), ("e3", "A3"), ("e4", "B4")])),
            written("r2", model(&[("e7", "X")])),
        ],
    );
    b.commit(
        "carol",
        "retrait",
        1_700_000_120_000,
        vec![removes("r2"), only_record("r3")],
    );
    let log = b.log();
    let schema = ctx();
    for i in 1..=3usize {
        let detail = match succeeded(
            b.store.detail_commit(n(i as u64), &schema),
            "detail_commit",
        ) {
            Some(d) => d,
            None => panic!("le commit {i} existe"),
        };
        assert_eq!(detail.summary, log[3 - i], "résumé du commit {i}");
        let sent_all = &b.sent_all[i - 1];
        assert_eq!(detail.changes.len(), sent_all.len(), "commit {i}");
        for (lu, sent) in detail.changes.iter().zip(sent_all.iter()) {
            match (lu, sent) {
                (
                    RecordedChange::Config {
                        device,
                        base,
                        fingerprint_schema,
                        difference,
                    },
                    DeviceChange::Config {
                        device: e0,
                        base: b0,
                        difference: d0,
                    },
                ) => {
                    assert_eq!(device, e0);
                    assert_eq!(base, b0);
                    assert_eq!(*fingerprint_schema, schema.fingerprint());
                    assert!(
                        difference == d0,
                        "différence égale (ensemble) au commit {i}"
                    );
                    // The order of the changes is written as is (contract M5).
                    assert_eq!(difference.changes(), d0.changes());
                    assert!(!d0.is_empty());
                }
                (
                    RecordedChange::Record { device, record },
                    DeviceChange::Record {
                        device: e0,
                        record: f0,
                    },
                ) => {
                    assert_eq!(device, e0);
                    assert_eq!(record, f0);
                }
                (lu, sent) => panic!("commit {i} : lu {lu:?}, envoyé {sent:?}"),
            }
        }
    }
    // Non-existent number: `Ok(None)`.
    for nonexistent in [0u64, 4, 99] {
        assert_eq!(
            succeeded(
                b.store.detail_commit(n(nonexistent), &schema),
                "detail_commit"
            ),
            None
        );
    }
    // Without the schema of a config change: `SchemaAbsent` with the requested fingerprint.
    assert!(matches!(
        b.store.detail_commit(n(2), &WithoutSchema),
        Err(StorageError::SchemaAbsent { fingerprint }) if fingerprint == schema.fingerprint()
    ));
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn history_device_removal() {
    let mut b = Bench::in_memory();
    let a = model(&[("e0", "A")]);
    let bb = model(&[("e0", "B")]);
    let c = model(&[("e0", "C"), ("e1", "C1")]);
    b.simple(vec![written("r1", a.clone())]);
    b.simple(vec![written("r1", bb.clone())]);
    b.simple(vec![removes("r1")]);
    let schema = ctx();
    // Before the removal the config can be read back; at the removal commit and after: "absent".
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(2), &schema),
            "version 2"
        ),
        Some(tree_of(&bb))
    );
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(3), &schema),
            "version 3"
        ),
        None
    );
    assert!(succeeded(b.store.read_config(&id("r1"), &schema), "lire_config").is_none());
    // Recreation: the history keeps everything.
    b.simple(vec![written("r1", c.clone())]);
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(3), &schema),
            "version 3"
        ),
        None
    );
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(4), &schema),
            "version 4"
        ),
        Some(tree_of(&c))
    );
    let j = succeeded(
        b.store.log(&filter(Some("r1"), None, None)),
        "journal r1",
    );
    assert_eq!(number_list(&j), vec![4, 3, 2, 1]);
    // Removal and recreation in a single commit: one version, the new config.
    b.simple(vec![recreated("r1", a.clone())]);
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(4), &schema),
            "version 4"
        ),
        Some(tree_of(&c))
    );
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r1"), n(5), &schema),
            "version 5"
        ),
        Some(tree_of(&a))
    );
    b.verify_all_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn history_record_removed_without_record() {
    let mut b = Bench::file("fiche-sans-fiche", 16);
    b.simple(vec![written("r1", model(&[("e0", "A")]))]);
    // `Record None` on a device that has no record: allowed (contract §2), no effect on state,
    // but written to the log.
    let number_value = b.simple(vec![removes("r9")]);
    assert_eq!(number_value, n(2));
    let j = b.log();
    assert_eq!(number_list(&j), vec![2, 1]);
    assert_eq!(j[0].devices, vec![id("r9")]);
    let schema = ctx();
    assert!(succeeded(b.store.read_record(&id("r9")), "lire_fiche").is_none());
    let records = succeeded(b.store.records(), "fiches");
    assert_eq!(
        records.iter().map(|(e, _)| e.clone()).collect::<Vec<_>>(),
        vec![id("r1")]
    );
    assert_eq!(
        succeeded(b.store.devices(), "equipements"),
        vec![id("r1")]
    );
    assert_eq!(
        succeeded(
            b.store.read_version(&id("r9"), n(2), &schema),
            "read_version"
        ),
        None
    );
    let j9 = succeeded(
        b.store.log(&filter(Some("r9"), None, None)),
        "journal r9",
    );
    assert_eq!(number_list(&j9), vec![2]);
}

// exigence: BRIEF-SIG-3
#[test]
fn history_snapshot_frozen() {
    let mut b = Bench::in_memory();
    let a = model(&[("e0", "A")]);
    b.simple(vec![written("r1", a.clone())]);
    b.simple(vec![written("r1", model(&[("e0", "B")]))]);
    let schema = ctx();
    let view = succeeded(b.store.reading(), "lecture");
    succeeded(
        b.attempt(
            "test",
            "c",
            1_700_000_000_003,
            &[written("r1", model(&[("e0", "C")]))],
        ),
        "commit 3",
    );
    // The snapshot opened before commit 3 sees the state from before.
    assert_eq!(
        number_list(&succeeded(view.log(&LogFilter::default()), "journal")),
        vec![2, 1]
    );
    assert_eq!(
        succeeded(view.detail_commit(n(3), &schema), "detail_commit"),
        None
    );
    assert!(matches!(
        view.read_version(&id("r1"), n(3), &schema),
        Err(StorageError::UnknownCommit { number_value }) if number_value == n(3)
    ));
    assert_eq!(
        succeeded(view.read_version(&id("r1"), n(1), &schema), "version 1"),
        Some(tree_of(&a))
    );
    let detail = match succeeded(view.detail_commit(n(1), &schema), "detail_commit") {
        Some(d) => d,
        None => panic!("le commit 1 existe"),
    };
    assert_eq!(detail.summary.number_value, n(1));
    // The store, however, sees commit 3.
    assert_eq!(number_list(&b.log()), vec![3, 2, 1]);
    assert!(succeeded(b.store.detail_commit(n(3), &schema), "detail_commit").is_some());
}

// exigence: BRIEF-SIG-3
#[test]
fn history_read_version_check_order() {
    let mut b = Bench::in_memory();
    b.simple(vec![written("r1", model(&[("e0", "A")]))]);
    b.simple(vec![written("r1", model(&[("e0", "B")]))]);
    b.simple(vec![written("r2", model(&[("e1", "X")]))]);
    b.simple(vec![removes("r1")]);
    let correct = ctx();
    let other = ctx_other();
    assert_ne!(correct.fingerprint(), other.fingerprint());
    // (1) The number is checked first, even with another schema and an unknown device.
    for e in ["r1", "r2", "inconnu"] {
        for unknown in [0u64, 5, 99] {
            assert!(
                matches!(
                    b.store.read_version(&id(e), n(unknown), &other),
                    Err(StorageError::UnknownCommit { number_value }) if number_value == n(unknown)
                ),
                "{e} à la version {unknown}"
            );
        }
    }
    // (2) No config at that moment: `Ok(None)`, without schema check.
    for (e, v) in [("r2", 1), ("r2", 2), ("inconnu", 3), ("r1", 4)] {
        assert_eq!(
            succeeded(b.store.read_version(&id(e), n(v), &other), "read_version"),
            None,
            "{e} à la version {v} avec un autre schéma"
        );
    }
    // (3) A config exists but was written with another fingerprint: `SchemaIncompatible`.
    for (e, v) in [("r1", 1), ("r1", 2), ("r1", 3), ("r2", 3), ("r2", 4)] {
        match b.store.read_version(&id(e), n(v), &other) {
            Err(StorageError::SchemaIncompatible {
                device,
                stored,
                requested,
            }) => {
                assert_eq!(device, id(e));
                assert_eq!(stored, correct.fingerprint());
                assert_eq!(requested, other.fingerprint());
            }
            autre_resultat => panic!("{e} à la version {v} : {autre_resultat:?}"),
        }
    }
    // Same order on the snapshot.
    let view = succeeded(b.store.reading(), "lecture");
    assert!(matches!(
        view.read_version(&id("r1"), n(99), &other),
        Err(StorageError::UnknownCommit { .. })
    ));
    assert!(matches!(
        view.read_version(&id("r1"), n(4), &other),
        Ok(None)
    ));
    assert!(matches!(
        view.read_version(&id("r1"), n(2), &other),
        Err(StorageError::SchemaIncompatible { .. })
    ));
}

fn next(counter: &mut u32) -> Model {
    *counter += 1;
    let mut m = Model::new();
    m.insert(format!("e{}", *counter % 3), format!("v{counter}"));
    m.insert("fixe".to_owned(), "constante".to_owned());
    m
}

/// Scenario crossing several snapshot intervals, with a record alone just before the limit
/// and a removal in the middle. Returns (number of commits, replay diffs on all versions).
fn scenario_interval(interval: u32) -> (u64, Vec<String>) {
    let m = interval.max(1);
    let mut b = Bench::file(&format!("instantanes-{interval}"), interval);
    let mut k = 0u32;
    // First life: `m` writes of r1 (the next one falls on the limit), r2 interleaved.
    for i in 0..m {
        let mut ops = vec![written("r1", next(&mut k))];
        if i % 4 == 0 {
            ops.push(written("r2", next(&mut k)));
        }
        b.simple(ops);
    }
    // Record alone just before the limit: it does not count for the interval.
    b.simple(vec![only_record("r1")]);
    // Two full intervals of writes, then one more.
    for _ in 0..(2 * m + 1) {
        b.simple(vec![written("r1", next(&mut k))]);
    }
    // Removal in the middle (then a second one without config), and second life.
    b.simple(vec![removes("r1")]);
    b.simple(vec![removes("r1")]);
    for _ in 0..(m + 2) {
        b.simple(vec![
            written("r1", next(&mut k)),
            written("r2", next(&mut k)),
        ]);
    }
    b.simple(vec![only_record("r1")]);
    // Removal then recreation in the same commit, and again two intervals.
    b.simple(vec![recreated("r1", next(&mut k))]);
    for _ in 0..(2 * m + 1) {
        b.simple(vec![written("r1", next(&mut k))]);
    }
    let commits = b.writes_done.len() as u64;
    let drifts = b.drifts_reread();
    // Same replay after closing and reopening the file.
    b.reopen();
    let mut after = b.drifts_reread();
    let mut all = drifts;
    all.append(&mut after);
    (commits, all)
}

// exigence: BRIEF-SIG-3
#[test]
fn history_snapshots_interval_1() {
    let (commits, drifts) = scenario_interval(1);
    assert!(commits >= 6u64, "au moins deux intervalles franchis");
    assert_eq!(drifts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn history_snapshots_interval_0_equals_1() {
    let (commits, drifts) = scenario_interval(0);
    assert!(commits >= 6u64, "au moins deux intervalles franchis");
    assert_eq!(drifts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn history_snapshots_interval_16() {
    let (commits, drifts) = scenario_interval(16);
    assert!(commits >= 96u64, "au moins deux intervalles franchis");
    assert_eq!(drifts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn history_snapshots_interval_17() {
    let (commits, drifts) = scenario_interval(17);
    assert!(commits >= 102u64, "au moins deux intervalles franchis");
    assert_eq!(drifts, Vec::<String>::new());
}

fn model_strategy() -> impl Strategy<Value = Model> {
    prop::collection::btree_map("[a-z][a-z0-9]{0,3}", "[a-z0-9]{1,6}", 1..=3)
}

/// One commit: 1 to 3 writes on devices among `r0`, `r1`, `r2`.
fn strat_commit() -> impl Strategy<Value = Vec<(usize, Model)>> {
    prop::collection::vec((0usize..3, model_strategy()), 1..=3)
}

fn ops_of(writes: Vec<(usize, Model)>) -> Vec<Op> {
    let mut seen_items = BTreeSet::new();
    let mut ops = Vec::new();
    for (i, m) in writes {
        if seen_items.insert(i) {
            ops.push(Op::Written(format!("r{i}"), m));
        }
    }
    ops
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-SIG-3, BRIEF-TEST-2
    #[test]
    fn prop_historique_relire_chaque_version(
        commits in prop::collection::vec(strat_commit(), 1..=15),
        interval in prop::sample::select(vec![1u32, 2, 3, 16]),
    ) {
        let mut b = Bench::file("prop-versions", interval);
        for writes in commits {
            b.simple(ops_of(writes));
        }
        // For each version and each device: the last config written at or before the version.
        let drifts = b.drifts_reread();
        prop_assert_eq!(drifts, Vec::<String>::new());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_historique_numeros_croissants(
        commits in prop::collection::vec(prop::option::of(strat_commit()), 1..=30),
    ) {
        let mut b = Bench::in_memory();
        let total = commits.len() as u64;
        let mut rendered_items = Vec::new();
        for writes in commits {
            let ops = match writes {
                Some(e) => ops_of(e),
                None => Vec::new(),
            };
            rendered_items.push(b.simple(ops).0);
        }
        let expected_all: Vec<u64> = (1..=total).collect();
        prop_assert_eq!(&rendered_items, &expected_all);
        let mut log = number_list(&b.log());
        log.reverse();
        prop_assert_eq!(&log, &expected_all);
        prop_assert_eq!(
            succeeded(b.store.last_commit(), "dernier_commit"),
            Some(CommitNumber(total))
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-SIG-3, BRIEF-TEST-2
    #[test]
    fn prop_historique_relire_chaque_version_en_memoire(
        commits in prop::collection::vec(strat_commit(), 1..=40),
    ) {
        // In-memory store (default interval): enough commits to cross a snapshot.
        let mut b = Bench::in_memory();
        for writes in commits {
            b.simple(ops_of(writes));
        }
        let drifts = b.drifts_reread();
        prop_assert_eq!(drifts, Vec::<String>::new());
    }
}
