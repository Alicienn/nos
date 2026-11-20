//! Export of service instances to Git: one file per instance, and removal of the file of a
//! deleted instance.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::audit::{ActorIdentity, EntryListener};
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::git_export::{ConfigExportGit, ConfigTree, ExportGit, IdService, SnapshotConfig};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const SCHEMA: &str = r#"
module t-git-services {
  yang-version 1.1; namespace "urn:nos:test:git-services"; prefix tgs;
  container systeme { leaf nom-hote { type string; } }
  container vpn { leaf site { type string; } }
}
"#;

fn context() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(SCHEMA, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test YANG module: {e:?}")),
        )
    }))
}

fn tree(path: &str, value: &str) -> DataTree {
    let mut tree = DataTree::new(context());
    let path = DataPath::parse(path).unwrap_or_else(|e| panic!("test path: {e:?}"));
    tree.define_text(&path, value)
        .unwrap_or_else(|e| panic!("test value: {e:?}"));
    tree
}

fn service(kind: &str, name: &str) -> IdService {
    IdService {
        type_service: kind.to_owned(),
        instance: name.to_owned(),
    }
}

fn repository() -> (ExportGit, PathBuf) {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "nos-gitsvc-{nanos}-{}",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let export = ExportGit::new(ConfigExportGit::new_value(path.clone()))
        .unwrap_or_else(|e| panic!("repository: {e:?}"));
    (export, path)
}

fn snapshot(number: u64, tree: ConfigTree) -> SnapshotConfig {
    SnapshotConfig {
        commit: CommitNumber(number),
        timestamp: Timestamp(1_800_000_000_000 + number),
        transaction: None,
        trace: None,
        tree,
    }
}

fn actor() -> ActorIdentity {
    ActorIdentity::new_value("operator-test", EntryListener::Internal)
        .unwrap_or_else(|e| panic!("identity: {e:?}"))
}

fn files(export: &ExportGit) -> BTreeMap<String, String> {
    export
        .read_branch("nos-config")
        .unwrap_or_else(|e| panic!("read branch: {e:?}"))
        .files
        .into_iter()
        .map(|(path, bytes)| (path, String::from_utf8_lossy(&bytes).into_owned()))
        .collect()
}

#[test]
fn services_are_exported_next_to_devices_and_a_deleted_one_loses_its_file() {
    let (export, _path) = repository();
    let a = service("vpn", "a");
    let b = service("vpn", "b");
    let device = DeviceId::new("r1").unwrap_or_else(|e| panic!("device id: {e:?}"));

    let mut first = ConfigTree::default();
    first
        .devices
        .insert(device, Some(tree("/t-git-services:systeme/nom-hote", "r1")));
    first
        .services
        .insert(a.clone(), Some(tree("/t-git-services:vpn/site", "paris")));
    first
        .services
        .insert(b.clone(), Some(tree("/t-git-services:vpn/site", "lyon")));
    first.services_present = Some([a.clone(), b.clone()].into());
    let report = export
        .export(&snapshot(1, first), &actor(), "create")
        .unwrap_or_else(|e| panic!("export 1: {e:?}"));
    assert_eq!(
        report.modified_files,
        vec![
            "equipements/r1.xml",
            "services/vpn/a.xml",
            "services/vpn/b.xml"
        ]
    );
    let content = files(&export);
    assert!(content["services/vpn/a.xml"].contains("paris"));
    assert!(content["services/vpn/b.xml"].contains("lyon"));

    // Instance `b` is deleted: the source only says what exists, not what it exported before.
    let second = ConfigTree {
        services_present: Some([a.clone()].into()),
        ..ConfigTree::default()
    };
    let report = export
        .export(&snapshot(2, second), &actor(), "delete b")
        .unwrap_or_else(|e| panic!("export 2: {e:?}"));
    assert_eq!(report.modified_files, vec!["services/vpn/b.xml"]);
    let content = files(&export);
    assert!(content.contains_key("services/vpn/a.xml"));
    assert!(!content.contains_key("services/vpn/b.xml"));
    assert!(
        content.contains_key("equipements/r1.xml"),
        "devices are kept"
    );

    // Deleting the last instance of a type leaves no empty folder and no stray file.
    let third = ConfigTree {
        services_present: Some(BTreeSet::new()),
        ..ConfigTree::default()
    };
    export
        .export(&snapshot(3, third), &actor(), "delete a")
        .unwrap_or_else(|e| panic!("export 3: {e:?}"));
    let content = files(&export);
    assert_eq!(
        content.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["equipements/r1.xml"]
    );
}

#[test]
fn an_instance_rewritten_later_is_kept_and_an_unchanged_set_makes_no_commit() {
    let (export, _path) = repository();
    let a = service("vpn", "a");
    let mut first = ConfigTree::default();
    first
        .services
        .insert(a.clone(), Some(tree("/t-git-services:vpn/site", "paris")));
    first.services_present = Some([a.clone()].into());
    export
        .export(&snapshot(1, first), &actor(), "create")
        .unwrap_or_else(|e| panic!("export 1: {e:?}"));

    // The instance exists but its newer version is not part of this snapshot: file untouched.
    let second = ConfigTree {
        services_present: Some([a].into()),
        ..ConfigTree::default()
    };
    let report = export
        .export(&snapshot(2, second), &actor(), "other")
        .unwrap_or_else(|e| panic!("export 2: {e:?}"));
    assert_eq!(report.commit_git, None);
    assert!(files(&export)["services/vpn/a.xml"].contains("paris"));
}

#[test]
fn without_a_present_set_nothing_is_cleaned() {
    let (export, _path) = repository();
    let a = service("vpn", "a");
    let mut first = ConfigTree::default();
    first
        .services
        .insert(a, Some(tree("/t-git-services:vpn/site", "paris")));
    export
        .export(&snapshot(1, first), &actor(), "create")
        .unwrap_or_else(|e| panic!("export 1: {e:?}"));
    let report = export
        .export(&snapshot(2, ConfigTree::default()), &actor(), "empty")
        .unwrap_or_else(|e| panic!("export 2: {e:?}"));
    assert_eq!(report.commit_git, None);
    assert!(files(&export).contains_key("services/vpn/a.xml"));
}
