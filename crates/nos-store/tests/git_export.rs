//! Tests d'acceptation WP719T pour l'export local dans Git.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_store::audit::{ActorIdentity, EntryListener, MaskingRules};
use nos_store::errors::GitError;
use nos_store::git_export::{
    ConfigTree, ConfigExportGit, ExportGit, GitFileExport, IdService, SnapshotConfig,
    ExportObserver, SnapshotSource,
};
use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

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
            .unwrap_or_else(|e| panic!("module YANG de test invalide: {e:?}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("compilation du module YANG de test: {e:?}")),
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
            let path = DataPath::parse(path)
                .unwrap_or_else(|e| panic!("chemin YANG de test: {e:?}"));
            tree
                .define_text(&path, value)
                .unwrap_or_else(|e| panic!("valeur YANG de test: {e:?}"));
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
        .unwrap_or_else(|e| panic!("création du dépôt de test: {e:?}"));
    (repository, path)
}

// exigence: BRIEF-SIG-3
fn actor() -> ActorIdentity {
    ActorIdentity::new_value("operateur-test", EntryListener::Internal)
        .unwrap_or_else(|e| panic!("identité de test: {e:?}"))
}

// exigence: BRIEF-SIG-3
fn snapshot(number_value: u64, name: &str) -> SnapshotConfig {
    let mut tree_config = ConfigTree::default();
    tree_config.devices.insert(
        succeeded(
            DeviceId::new("routeur-test"),
            "identifiant statique valide",
        ),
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
        Ok(self
            .snapshots
            .keys()
            .next_back()
            .copied()
            .map(CommitNumber))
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
                message: format!("instantané de test absent: {}", number_value.0),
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
    let (repository, _path) = export("ordre");
    for n in 1..=3 {
        let outcome = repository
            .export(
                &snapshot(n, &format!("valeur-{n}")),
                &actor(),
                &format!("commit {n}"),
            )
            .expect("export de la transaction");
        assert!(outcome.commit_git.is_some());
    }
    let history_log = repository.list_entries(None, 10).expect("lecture de l'historique");
    assert_eq!(history_log.len(), 3);
    assert_eq!(
        history_log
            .iter()
            .map(|r| r.commit_nos.0)
            .collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(
        repository.last_exported().expect("tête exportée"),
        Some(CommitNumber(3))
    );
    let git_repository = gix::open(_path).expect("ouverture du dépôt avec gix");
    for report in &history_log {
        let identifier = report
            .commit_git
            .as_deref()
            .expect("chaque transaction modifie la configuration");
        let object_value = gix::ObjectId::from_hex(identifier.as_bytes()).expect("OID valide");
        let commit = git_repository
            .find_object(object_value)
            .and_then(|object_value| object_value.try_into_commit())
            .expect("commit Git lisible");
        let author = commit.author().expect("auteur Git");
        let message = commit.message_raw().expect("message Git").to_string();
        assert_eq!(author.name.to_string(), "operateur-test");
        assert!(message.contains(&format!("nos-commit: {}", report.commit_nos.0)));
        assert!(message.contains(&format!("nos-transaction: txn-{}", report.commit_nos.0)));
        assert!(message.contains(&format!("nos-trace: trace-{}", report.commit_nos.0)));
    }
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_tree_files() {
    let (repository, _path) = export("arborescence");
    let mut content = snapshot(1, "routeur-cible");
    content.tree.services.insert(
        IdService {
            type_service: "liaison".into(),
            instance: "site-a".into(),
        },
        Some(tree("site-a", None, None)),
    );
    let outcome = repository
        .export(&content, &actor(), "ajout ciblé")
        .expect("export");
    assert_eq!(
        outcome.modified_files,
        vec![
            "equipements/routeur-test.xml",
            "services/liaison/site-a.xml"
        ]
    );
    let files = repository
        .read_branch("nos-config")
        .expect("lecture des fichiers");
    assert_eq!(files.files.len(), 2);
    assert!(
        files
            .files
            .contains_key("equipements/routeur-test.xml")
    );
    assert!(
        files
            .files
            .contains_key("services/liaison/site-a.xml")
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_determinism_bytes() {
    let (a, _pa) = export("determinisme-a");
    let (b, _pb) = export("determinisme-b");
    let content = snapshot(7, "meme-configuration");
    let ra = a
        .export(&content, &actor(), "même demande")
        .expect("export A");
    let rb = b
        .export(&content, &actor(), "même demande")
        .expect("export B");
    let fa = a.read_branch("nos-config").expect("fichiers A");
    let fb = b.read_branch("nos-config").expect("fichiers B");
    assert_eq!(fa, fb);
    assert_eq!(ra.commit_git, rb.commit_git);
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_transaction_without_change() {
    let (repository, _path) = export("sans-changement");
    let initial = snapshot(1, "stable");
    assert!(
        repository
            .export(&initial, &actor(), "premier")
            .expect("premier export")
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
        .export(&empty, &actor(), "sans delta")
        .expect("export vide");
    assert_eq!(outcome.commit_git, None);
    assert_eq!(repository.list_entries(None, 10).expect("historique").len(), 1);
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_masking_secrets_absolute() {
    let (repository, _path) = export("secrets");
    let mut content = snapshot(1, "routeur-secret");
    content.tree.devices.insert(
        succeeded(DeviceId::new("routeur-test"), "identifiant valide"),
        Some(tree(
            "routeur-secret",
            Some("valeur-confidentielle-a"),
            Some("valeur-confidentielle-b"),
        )),
    );
    let outcome = repository
        .export(&content, &actor(), "configuration protégée")
        .expect("export secret");
    assert!(outcome.commit_git.is_some());
    let files = repository.read_branch("nos-config").expect("lecture branche");
    let xml = String::from_utf8(files.files["equipements/routeur-test.xml"].clone())
        .expect("XML UTF-8");
    assert!(xml.contains("***"));
    assert!(!xml.contains("valeur-confidentielle-a"));
    assert!(!xml.contains("valeur-confidentielle-b"));
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_catch_up_after_stop() {
    let (repository, _path) = export("rattrapage");
    let source = source_until(2);
    let reports = repository.catch_up(&source).expect("rattrapage");
    assert_eq!(
        reports.iter().map(|r| r.commit_nos.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        repository.last_exported().expect("tête"),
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
    let (repository, _path) = export("asynchrone");
    let state = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let repository = Arc::new(repository.with_observer(Arc::new(BlockedWrite {
        state: Arc::clone(&state),
    })));
    let source = Arc::new(FixedSource {
        snapshots: [(1, snapshot(1, "arrière-plan"))].into(),
    });
    let file = GitFileExport::start(Arc::clone(&repository), source).expect("démarrage de la file");
    file.submit(CommitNumber(1)).expect("soumission rapide");
    let (lock, condvar) = &*state;
    {
        let mut active = lock.lock().expect("verrou de test");
        let limit = Instant::now() + Duration::from_secs(2);
        while !active.0 {
            let remaining = limit.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "l'écriture Git de fond n'a pas démarré");
            let (new, outcome) = condvar
                .wait_timeout(active, remaining)
                .expect("attente bornée");
            active = new;
            assert!(
                !outcome.timed_out() || active.0,
                "délai d'observation dépassé"
            );
        }
    }
    let start = Instant::now();
    file.submit(CommitNumber(1))
        .expect("deuxième soumission non bloquante");
    assert!(start.elapsed() < Duration::from_millis(50));
    {
        let mut active = lock.lock().expect("verrou de test");
        active.1 = true;
        condvar.notify_all();
    }
    file.stop().await.expect("arrêt propre de la file");
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_resilience_locked_repository() {
    let (repository, path) = export("verrouille");
    std::fs::write(path.join(".git/index.lock"), b"verrou de test").expect("création du verrou");
    let outcome = repository.export(&snapshot(1, "apres-verrou"), &actor(), "essai");
    assert!(matches!(outcome, Err(GitError::Locked { .. })));
    assert_eq!(repository.last_exported().expect("tête après échec"), None);
    std::fs::remove_file(path.join(".git/index.lock")).expect("libération du verrou");
    assert!(
        repository
            .export(&snapshot(1, "apres-verrou"), &actor(), "reprise")
            .is_ok()
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_export_existing_history() {
    let (repository, _path) = export("historique-long");
    let source = source_until(1_000);
    let start = Instant::now();
    let reports = repository.catch_up(&source).expect("export de l'historique");
    let duration = start.elapsed();
    assert_eq!(reports.len(), 1_000);
    assert_eq!(reports.first().map(|r| r.commit_nos.0), Some(1));
    assert_eq!(reports.last().map(|r| r.commit_nos.0), Some(1_000));
    assert!(
        duration < Duration::from_secs(60),
        "export de 1 000 versions trop long: {duration:?}"
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_rollback_adds_commit() {
    let (repository, _path) = export("rollback");
    let first = snapshot(1, "configuration-initiale");
    let second = snapshot(2, "configuration-modifiée");
    repository
        .export(&first, &actor(), "état initial")
        .expect("premier export");
    repository
        .export(&second, &actor(), "modification")
        .expect("second export");
    let returned = SnapshotConfig {
        commit: CommitNumber(3),
        timestamp: Timestamp(3),
        transaction: Some("txn-retour".into()),
        trace: None,
        tree: first.tree,
    };
    let outcome = repository
        .export(&returned, &actor(), "retour arrière")
        .expect("export du retour");
    assert!(outcome.commit_git.is_some());
    assert_eq!(repository.list_entries(None, 10).expect("historique additif").len(), 3);
    assert_eq!(
        repository.last_exported().expect("tête après retour"),
        Some(CommitNumber(3))
    );
    let git_repository = gix::open(_path).expect("ouverture du dépôt avec gix");
    let identifier = outcome.commit_git.expect("OID du commit de retour");
    let commit = git_repository
        .find_object(gix::ObjectId::from_hex(identifier.as_bytes()).expect("OID valide"))
        .and_then(|object_value| object_value.try_into_commit())
        .expect("commit de retour lisible");
    assert_eq!(commit.parent_ids().count(), 1);
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_prohibition_push_remote() {
    let (repository, path) = export("sans-distant");
    let outcome = repository
        .export(&snapshot(1, "locale"), &actor(), "local seulement")
        .expect("export local");
    assert!(outcome.commit_git.is_some());
    let config =
        std::fs::read_to_string(path.join(".git/config")).expect("configuration Git locale");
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
            DeviceId::new(&name).expect("identifiant généré valide"),
            None,
        );
    }
    let error = nos_store::git_export::DisposeFiles::prepare(
        &tree_config,
        &MaskingRules::by_default(),
    )
    .expect_err("la limite de chemins doit être refusée");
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
            .expect("module YANG de charge valide")
            .compile()
            .expect("compilation du module YANG de charge"),
    );
    let build_loaded_tree = |leaf_count: usize, leaf_size: usize| {
        let mut tree = DataTree::new(Arc::clone(&loaded_context));
        let value = "x".repeat(leaf_size);
        for n in 0..leaf_count {
            let path =
                DataPath::parse(&format!("/t-git-charge:charge/feuille[id='{n}']/valeur"))
                    .expect("chemin de feuille de charge valide");
            tree
                .define_text(&path, &value)
                .expect("valeur de feuille sous la limite de nos-data");
        }
        tree
    };

    let mut tree_config = ConfigTree::default();
    tree_config.devices.insert(
        succeeded(
            DeviceId::new("fichier-trop-grand"),
            "identifiant valide",
        ),
        Some(build_loaded_tree(17, 1024 * 1024)),
    );
    let error = nos_store::git_export::DisposeFiles::prepare(
        &tree_config,
        &MaskingRules::by_default(),
    )
    .expect_err("la limite par fichier doit être refusée");
    assert!(matches!(error, GitError::LimitExceeded { .. }));

    let mut tree_config = ConfigTree::default();
    for n in 0..17 {
        let name = format!("fichier-total-{n:02}");
        tree_config.devices.insert(
            succeeded(DeviceId::new(&name), "identifiant valide"),
            Some(build_loaded_tree(16, 990_000)),
        );
    }
    let error = nos_store::git_export::DisposeFiles::prepare(
        &tree_config,
        &MaskingRules::by_default(),
    )
    .expect_err("la limite totale doit être refusée");
    assert!(matches!(error, GitError::LimitExceeded { .. }));
}
