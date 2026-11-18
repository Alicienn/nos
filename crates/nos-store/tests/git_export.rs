//! WP719T acceptance tests for local export to Git.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::audit::{ActorIdentity, EntryListener, MaskingRules};
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::errors::GitError;
use nos_store::git_export::{
    ConfigExportGit, ConfigTree, ExportGit, ExportObserver, GitFileExport, IdService,
    SnapshotConfig, SnapshotSource,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const SCHEMA: &str = r#"
module t-git-export {
  yang-version 1.1; namespace "urn:nos:test:git-export"; prefix tge;
  container systeme {
    leaf nom-hote { type string; }
    leaf mot-de-passe { type string; }
    leaf cle-partagee { type string; }
  }
}
"#;

// exigence: BRIEF-SIG-3
fn context() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let builder = ContextBuilder::new()
            .add_module_text(SCHEMA, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("invalid test YANG module: {e:?}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("YANG test module compilation: {e:?}")),
        )
    }))
}

// exigence: BRIEF-SIG-3
fn succeeded<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    match outcome {
        Ok(value) => value,
        Err(error) => panic!("{context}: {error:?}"),
    }
}

// exigence: BRIEF-SEC-5
fn tree(name: &str, password: Option<&str>, key: Option<&str>) -> DataTree {
    let mut tree = DataTree::new(context());
    for (path, value) in [
        ("/t-git-export:systeme/nom-hote", Some(name)),
        ("/t-git-export:systeme/mot-de-passe", password),
        ("/t-git-export:systeme/cle-partagee", key),
    ] {
        if let Some(value) = value {
            let path = DataPath::parse(path).unwrap_or_else(|e| panic!("test YANG path: {e:?}"));
            tree.define_text(&path, value)
                .unwrap_or_else(|e| panic!("test YANG value: {e:?}"));
        }
    }
    tree
}

// exigence: BRIEF-SIG-3
fn temporary(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let number_value = COUNTER.fetch_add(1, Ordering::Relaxed);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("nos-wp719t-{name}-{timestamp}-{number_value}"))
}

// exigence: BRIEF-SIG-3
fn export(name: &str) -> (ExportGit, PathBuf) {
    let path = temporary(name);
    let repository = ExportGit::new(ConfigExportGit::new_value(path.clone()))
        .unwrap_or_else(|e| panic!("test repository creation: {e:?}"));
    (repository, path)
}

// exigence: BRIEF-SIG-3
fn actor() -> ActorIdentity {
    ActorIdentity::new_value("operator-test", EntryListener::Internal)
        .unwrap_or_else(|e| panic!("test identity: {e:?}"))
}

// exigence: BRIEF-SIG-3
fn snapshot(number_value: u64, name: &str) -> SnapshotConfig {
    let mut tree_config = ConfigTree::default();
    tree_config.devices.insert(
        succeeded(DeviceId::new("router-test"), "valid static identifier"),
        Some(tree(name, None, None)),
    );
    SnapshotConfig {
        commit: CommitNumber(number_value),
        timestamp: Timestamp(1_800_000_000_000 + number_value),
        transaction: Some(format!("txn-{number_value}")),
        trace: Some(format!("trace-{number_value}")),
        tree: tree_config,
    }
}

#[derive(Clone)]
struct FixedSource {
    snapshots: BTreeMap<u64, SnapshotConfig>,
}

impl SnapshotSource for FixedSource {
    // exigence: BRIEF-TEST-6
    fn last_commit(&self) -> Result<Option<CommitNumber>, GitError> {
        Ok(self.snapshots.keys().next_back().copied().map(CommitNumber))
    }

    // exigence: BRIEF-TEST-6
    fn snapshot(
        &self,
        number_value: CommitNumber,
    ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError> {
        self.snapshots
            .get(&number_value.0)
            .cloned()
            .map(|i| (i, actor(), format!("export {}", number_value.0)))
            .ok_or_else(|| GitError::Source {
                message: format!("test snapshot missing: {}", number_value.0),
            })
    }
}

// exigence: BRIEF-TEST-6
fn source_until(count: u64) -> FixedSource {
    FixedSource {
        snapshots: (1..=count)
            .map(|n| (n, snapshot(n, &format!("configuration-{n}"))))
            .collect(),
    }
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_three_transactions_ordered() {
    let (repository, _path) = export("order");
    for n in 1..=3 {
        let outcome = repository
            .export(
                &snapshot(n, &format!("value-{n}")),
                &actor(),
                &format!("commit {n}"),
            )
            .expect("transaction export");
        assert!(outcome.commit_git.is_some());
    }
    let history_log = repository
        .list_entries(None, 10)
        .expect("reading the history");
    assert_eq!(history_log.len(), 3);
    assert_eq!(
        history_log
            .iter()
            .map(|r| r.commit_nos.0)
            .collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(
        repository.last_exported().expect("exported head"),
        Some(CommitNumber(3))
    );
    let git_repository = gix::open(_path).expect("opening the repository with gix");
    for report in &history_log {
        let identifier = report
            .commit_git
            .as_deref()
            .expect("each transaction changes the configuration");
        let object_value = gix::ObjectId::from_hex(identifier.as_bytes()).expect("valid OID");
        let commit = git_repository
            .find_object(object_value)
            .and_then(|object_value| object_value.try_into_commit())
            .expect("readable Git commit");
        let author = commit.author().expect("Git author");
        let message = commit.message_raw().expect("Git message").to_string();
        assert_eq!(author.name.to_string(), "operator-test");
        assert!(message.contains(&format!("nos-commit: {}", report.commit_nos.0)));
        assert!(message.contains(&format!("nos-transaction: txn-{}", report.commit_nos.0)));
        assert!(message.contains(&format!("nos-trace: trace-{}", report.commit_nos.0)));
    }
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_tree_files() {
    let (repository, _path) = export("tree");
    let mut content = snapshot(1, "router-target");
    content.tree.services.insert(
        IdService {
            type_service: "liaison".into(),
            instance: "site-a".into(),
        },
        Some(tree("site-a", None, None)),
    );
    let outcome = repository
        .export(&content, &actor(), "targeted addition")
        .expect("export");
    assert_eq!(
        outcome.modified_files,
        vec!["equipements/router-test.xml", "services/liaison/site-a.xml"]
    );
    let files = repository
        .read_branch("nos-config")
        .expect("reading the files");
    assert_eq!(files.files.len(), 2);
    assert!(files.files.contains_key("equipements/router-test.xml"));
    assert!(files.files.contains_key("services/liaison/site-a.xml"));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_determinism_bytes() {
    let (a, _pa) = export("determinism-a");
    let (b, _pb) = export("determinism-b");
    let content = snapshot(7, "meme-configuration");
    let ra = a
        .export(&content, &actor(), "same request")
        .expect("export A");
    let rb = b
        .export(&content, &actor(), "same request")
        .expect("export B");
    let fa = a.read_branch("nos-config").expect("files A");
    let fb = b.read_branch("nos-config").expect("files B");
    assert_eq!(fa, fb);
    assert_eq!(ra.commit_git, rb.commit_git);
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_transaction_without_change() {
    let (repository, _path) = export("no-change");
    let initial = snapshot(1, "stable");
    assert!(
        repository
            .export(&initial, &actor(), "first")
            .expect("first export")
            .commit_git
            .is_some()
    );
    let empty = SnapshotConfig {
        commit: CommitNumber(2),
        timestamp: Timestamp(2),
        transaction: None,
        trace: None,
        tree: ConfigTree::default(),
    };
    let outcome = repository
        .export(&empty, &actor(), "no delta")
        .expect("empty export");
    assert_eq!(outcome.commit_git, None);
    assert_eq!(
        repository.list_entries(None, 10).expect("historique").len(),
        1
    );
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_masking_secrets_absolute() {
    let (repository, _path) = export("secrets");
    let mut content = snapshot(1, "router-secret");
    content.tree.devices.insert(
        succeeded(DeviceId::new("router-test"), "valid identifier"),
        Some(tree(
            "router-secret",
            Some("confidential-value-a"),
            Some("confidential-value-b"),
        )),
    );
    let outcome = repository
        .export(&content, &actor(), "protected configuration")
        .expect("export secret");
    assert!(outcome.commit_git.is_some());
    let files = repository
        .read_branch("nos-config")
        .expect("lecture branche");
    let xml =
        String::from_utf8(files.files["equipements/router-test.xml"].clone()).expect("XML UTF-8");
    assert!(xml.contains("***"));
    assert!(!xml.contains("confidential-value-a"));
    assert!(!xml.contains("confidential-value-b"));
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_catch_up_after_stop() {
    let (repository, _path) = export("catch-up");
    let source = source_until(2);
    let reports = repository.catch_up(&source).expect("rattrapage");
    assert_eq!(
        reports.iter().map(|r| r.commit_nos.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        repository.last_exported().expect("head"),
        Some(CommitNumber(2))
    );
    assert!(
        repository
            .catch_up(&source)
            .expect("rattrapage idempotent")
            .is_empty()
    );
}

struct BlockedWrite {
    state: Arc<(Mutex<(bool, bool)>, Condvar)>,
}

impl ExportObserver for BlockedWrite {
    // exigence: BRIEF-SIG-3
    fn before_write(&self, _commit: CommitNumber) {
        let (lock, condvar) = &*self.state;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.0 = true;
        condvar.notify_all();
        while !state.1 {
            state = condvar
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[tokio::test]
// exigence: BRIEF-SIG-3
async fn test_git_asynchrony_non_blocking() {
    let (repository, _path) = export("asynchronous");
    let state = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let repository = Arc::new(repository.with_observer(Arc::new(BlockedWrite {
        state: Arc::clone(&state),
    })));
    let source = Arc::new(FixedSource {
        snapshots: [(1, snapshot(1, "background"))].into(),
    });
    let file = GitFileExport::start(Arc::clone(&repository), source).expect("starting the queue");
    file.submit(CommitNumber(1)).expect("soumission rapide");
    let (lock, condvar) = &*state;
    {
        let mut active = lock.lock().expect("test lock");
        let limit = Instant::now() + Duration::from_secs(2);
        while !active.0 {
            let remaining = limit.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "the background Git write did not start"
            );
            let (new, outcome) = condvar
                .wait_timeout(active, remaining)
                .expect("bounded wait");
            active = new;
            assert!(
                !outcome.timed_out() || active.0,
                "observation timeout exceeded"
            );
        }
    }
    let start = Instant::now();
    file.submit(CommitNumber(1))
        .expect("second non-blocking submission");
    assert!(start.elapsed() < Duration::from_millis(50));
    {
        let mut active = lock.lock().expect("test lock");
        active.1 = true;
        condvar.notify_all();
    }
    file.stop().await.expect("clean stop of the queue");
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_resilience_locked_repository() {
    let (repository, path) = export("locked");
    std::fs::write(path.join(".git/index.lock"), b"test lock").expect("lock creation");
    let outcome = repository.export(&snapshot(1, "after-lock"), &actor(), "attempt");
    assert!(matches!(outcome, Err(GitError::Locked { .. })));
    assert_eq!(
        repository.last_exported().expect("head after failure"),
        None
    );
    std::fs::remove_file(path.join(".git/index.lock")).expect("lock release");
    assert!(
        repository
            .export(&snapshot(1, "after-lock"), &actor(), "retry")
            .is_ok()
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_export_existing_history() {
    let (repository, _path) = export("long-history");
    let source = source_until(1_000);
    let start = Instant::now();
    let reports = repository.catch_up(&source).expect("history export");
    let duration = start.elapsed();
    assert_eq!(reports.len(), 1_000);
    assert_eq!(reports.first().map(|r| r.commit_nos.0), Some(1));
    assert_eq!(reports.last().map(|r| r.commit_nos.0), Some(1_000));
    assert!(
        duration < Duration::from_secs(60),
        "export of 1,000 versions too long: {duration:?}"
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_rollback_adds_commit() {
    let (repository, _path) = export("rollback");
    let first = snapshot(1, "configuration-initiale");
    let second = snapshot(2, "modified-configuration");
    repository
        .export(&first, &actor(), "initial state")
        .expect("first export");
    repository
        .export(&second, &actor(), "change")
        .expect("second export");
    let returned = SnapshotConfig {
        commit: CommitNumber(3),
        timestamp: Timestamp(3),
        transaction: Some("txn-retour".into()),
        trace: None,
        tree: first.tree,
    };
    let outcome = repository
        .export(&returned, &actor(), "rollback")
        .expect("rollback export");
    assert!(outcome.commit_git.is_some());
    assert_eq!(
        repository
            .list_entries(None, 10)
            .expect("historique additif")
            .len(),
        3
    );
    assert_eq!(
        repository.last_exported().expect("head after rollback"),
        Some(CommitNumber(3))
    );
    let git_repository = gix::open(_path).expect("opening the repository with gix");
    let identifier = outcome.commit_git.expect("OID of the rollback commit");
    let commit = git_repository
        .find_object(gix::ObjectId::from_hex(identifier.as_bytes()).expect("valid OID"))
        .and_then(|object_value| object_value.try_into_commit())
        .expect("readable rollback commit");
    assert_eq!(commit.parent_ids().count(), 1);
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_prohibition_push_remote() {
    let (repository, path) = export("no-remote");
    let outcome = repository
        .export(&snapshot(1, "local"), &actor(), "local only")
        .expect("local export");
    assert!(outcome.commit_git.is_some());
    let config =
        std::fs::read_to_string(path.join(".git/config")).expect("local Git configuration");
    assert!(!config.contains("[remote "));
    assert!(repository.read_branch("nos-config").is_ok());
}

#[test]
// exigence: BRIEF-PERF-8
fn test_git_limits_prepare_before_allocation() {
    let mut tree_config = ConfigTree::default();
    for n in 0..20_001 {
        let name = format!("equipement-{n:05}");
        tree_config.devices.insert(
            DeviceId::new(&name).expect("valid generated identifier"),
            None,
        );
    }
    let error =
        nos_store::git_export::DisposeFiles::prepare(&tree_config, &MaskingRules::by_default())
            .expect_err("the path limit must be refused");
    assert!(matches!(error, GitError::LimitExceeded { .. }));

    let schema_load = r#"
module t-git-charge {
  yang-version 1.1; namespace "urn:nos:test:git-charge"; prefix tgc;
  container charge { list feuille { key id; leaf id { type uint16; } leaf valeur { type string; } } }
}
"#;
    let loaded_context = Arc::new(
        ContextBuilder::new()
            .add_module_text(schema_load, FormatSource::Yang)
            .expect("valid load YANG module")
            .compile()
            .expect("load YANG module compilation"),
    );
    let build_loaded_tree = |leaf_count: usize, leaf_size: usize| {
        let mut tree = DataTree::new(Arc::clone(&loaded_context));
        let value = "x".repeat(leaf_size);
        for n in 0..leaf_count {
            let path = DataPath::parse(&format!("/t-git-charge:charge/feuille[id='{n}']/valeur"))
                .expect("valid load leaf path");
            tree.define_text(&path, &value)
                .expect("leaf value under the nos-data limit");
        }
        tree
    };

    let mut tree_config = ConfigTree::default();
    tree_config.devices.insert(
        succeeded(DeviceId::new("file-too-large"), "valid identifier"),
        Some(build_loaded_tree(17, 1024 * 1024)),
    );
    let error =
        nos_store::git_export::DisposeFiles::prepare(&tree_config, &MaskingRules::by_default())
            .expect_err("the per-file limit must be refused");
    assert!(matches!(error, GitError::LimitExceeded { .. }));

    let mut tree_config = ConfigTree::default();
    for n in 0..17 {
        let name = format!("file-total-{n:02}");
        tree_config.devices.insert(
            succeeded(DeviceId::new(&name), "valid identifier"),
            Some(build_loaded_tree(16, 990_000)),
        );
    }
    let error =
        nos_store::git_export::DisposeFiles::prepare(&tree_config, &MaskingRules::by_default())
            .expect_err("the total limit must be refused");
    assert!(matches!(error, GitError::LimitExceeded { .. }));
}
