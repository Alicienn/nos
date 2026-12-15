//! Locked scenarios for the migration of configurations between two YANG schemas.

use std::error::Error;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::engine::{
    CommitNumber, DeviceChange, DeviceId, GatewayWrite, NewCommit, ReplicatedWrite, Store,
    Timestamp,
};
use nos_store::errors::StorageError;
use nos_store::history_log::LogFilter;
use nos_store::migration::{
    ChangeKind, Migration, MigrationScope, MigrationState, OptionsMigration, PlanMigration,
    ProblemKind, Rename,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

type Outcome<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct TestGateway {
    store: Arc<Store>,
    next_commit: AtomicU64,
    proposals: Mutex<Vec<ReplicatedWrite>>,
    fail: AtomicBool,
    conflict: AtomicBool,
}

impl TestGateway {
    fn new_value(store: Arc<Store>) -> Outcome<TestGateway> {
        let next = store
            .last_commit()?
            .map_or(1, |number_value| number_value.0.saturating_add(1));
        Ok(TestGateway {
            store,
            next_commit: AtomicU64::new(next),
            proposals: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
            conflict: AtomicBool::new(false),
        })
    }
}

impl GatewayWrite for TestGateway {
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
        let mut proposals = self.proposals.lock().map_err(|_| StorageError::Engine {
            message: "gateway lock poisoned".to_owned(),
        })?;
        proposals.push(writing.clone());
        if self.conflict.swap(false, Ordering::SeqCst)
            && let Some(DeviceChange::Config { device, base, .. }) = writing
                .commit
                .changes
                .iter()
                .find(|change| matches!(change, DeviceChange::Config { .. }))
        {
            return Err(StorageError::BaseObsolete {
                device: device.clone(),
                expected_value: *base,
                present: base.map(|version| version.next()),
            });
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(StorageError::InsufficientSpace {
                message: "failure injected by the test".to_owned(),
            });
        }
        let number_value = CommitNumber(self.next_commit.load(Ordering::SeqCst));
        self.store.apply_replicated_entry(number_value, &writing)?;
        self.next_commit.fetch_add(1, Ordering::SeqCst);
        Ok(number_value)
    }
}

const MODULE_V1: &str = r#"
module ex-mig {
  yang-version 1.1;
  namespace "urn:nos:test:ex-mig";
  prefix em;
  container conf {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; default 1500; }
      leaf vitesse { type int8; }
      leaf mode { type enumeration { enum auto; enum fixe; } }
      leaf desc { type string; }
      container ancien { leaf x { type string; } }
    }
  }
}
"#;

// Orchestrator fix (WP826): the target schema carries a revision, otherwise its fingerprint
// (name + revision of the modules) is that of MODULE_V1.
fn module_v2(variant: char) -> String {
    let mtu_type = if variant == 'E' { "uint8" } else { "uint16" };
    let mtu_default = match variant {
        'G' => "9000",
        'E' => "100",
        _ => "1500",
    };
    let speed_type = if variant == 'D' { "int16" } else { "int8" };
    let extra_enum = if variant == 'D' { "enum rapide;" } else { "" };
    let addition = if variant == 'A' {
        "leaf qos { type string; default \"be\"; }"
    } else if variant == 'B' {
        "leaf obligatoire { type string; mandatory true; }"
    } else {
        ""
    };
    let desc = if variant == 'C' || variant == 'F' {
        ""
    } else {
        "leaf desc { type string; }"
    };
    let description = if variant == 'F' {
        "leaf description { type string; }"
    } else {
        ""
    };
    let old = if variant == 'C' {
        ""
    } else {
        "container ancien { leaf x { type string; } }"
    };
    format!(
        r#"
module ex-mig {{
  yang-version 1.1; namespace "urn:nos:test:ex-mig"; prefix em;
  revision 2026-11-16;
  container conf {{ list interface {{ key "name";
    leaf name {{ type string; }}
    leaf mtu {{ type {mtu_type}; default {mtu_default}; }}
    leaf vitesse {{ type {speed_type}; }}
    leaf mode {{ type enumeration {{ enum auto; enum fixe; {extra_enum} }} }}
    {desc} {description} {old} {addition}
  }} }}
}}
"#
    )
}

fn context(text: &str) -> Outcome<Arc<YangContext>> {
    let builder = ContextBuilder::new().add_module_text(text, FormatSource::Yang)?;
    Ok(Arc::new(builder.compile()?))
}

fn v1() -> Outcome<Arc<YangContext>> {
    context(MODULE_V1)
}
fn v2(variant: char) -> Outcome<Arc<YangContext>> {
    context(&module_v2(variant))
}

fn id(n: usize) -> Outcome<DeviceId> {
    Ok(DeviceId::new(&format!("e{n:06}"))?)
}

fn path(text: &str) -> Outcome<DataPath> {
    Ok(DataPath::parse(text)?)
}

fn tree(ctx: Arc<YangContext>, n: usize, mtu: u16, speed: i16) -> Outcome<DataTree> {
    tree_with_mtu(ctx, n, Some(mtu), speed)
}

fn tree_with_mtu(
    ctx: Arc<YangContext>,
    n: usize,
    mtu: Option<u16>,
    speed: i16,
) -> Outcome<DataTree> {
    tree_with_interfaces(ctx, n, mtu, speed, 3)
}

fn tree_with_interfaces(
    ctx: Arc<YangContext>,
    n: usize,
    mtu: Option<u16>,
    speed: i16,
    interfaces: usize,
) -> Outcome<DataTree> {
    let mut tree = DataTree::new(ctx);
    for i in 0..interfaces {
        let base = format!("/ex-mig:conf/interface[name='if{i}']");
        tree.define_text(&path(&format!("{base}/name"))?, &format!("if{i}"))?;
        if let Some(mtu) = mtu {
            tree.define_text(&path(&format!("{base}/mtu"))?, &mtu.to_string())?;
        }
        tree.define_text(&path(&format!("{base}/vitesse"))?, &speed.to_string())?;
        tree.define_text(&path(&format!("{base}/mode"))?, "auto")?;
        tree.define_text(&path(&format!("{base}/desc"))?, &format!("port-{n}-{i}"))?;
        tree.define_text(&path(&format!("{base}/ancien/x"))?, "legacy")?;
    }
    Ok(tree)
}

fn leaf_text(tree: &DataTree, path_target: &str) -> Option<String> {
    tree.browse()
        .find(|(path, _)| path.to_string() == path_target)
        .and_then(|(_, view)| view.value().map(|value| value.canonical_form()))
}

fn commit(changes: Vec<DeviceChange>, number_value: u64) -> NewCommit {
    NewCommit {
        author: "tests-migration".to_owned(),
        message: format!("configuration {number_value}"),
        timestamp: Timestamp(1_800_000_000_000 + number_value),
        changes,
    }
}

fn devices(
    store: &Store,
    ctx: &Arc<YangContext>,
    n: usize,
    mtu: u16,
    speed: i16,
) -> Outcome<Vec<DeviceId>> {
    let ids = (0..n).map(id).collect::<Result<Vec<_>, _>>()?;
    for batch in ids.chunks(100) {
        let mut changes = Vec::new();
        for (position, device) in batch.iter().enumerate() {
            let config = tree(Arc::clone(ctx), position, mtu, speed)?;
            let empty = DataTree::new(Arc::clone(ctx));
            changes.push(DeviceChange::Record {
                device: device.clone(),
                record: Some(b"inventaire-test".to_vec()),
            });
            changes.push(DeviceChange::Config {
                device: device.clone(),
                base: None,
                difference: diff(&empty, &config)?,
            });
        }
        store.validate_commit(commit(changes, batch[0].to_string().len() as u64))?;
    }
    Ok(ids)
}

fn plan(
    old: &Arc<YangContext>,
    new: &Arc<YangContext>,
    ids: Vec<DeviceId>,
    renames: Vec<Rename>,
) -> Result<PlanMigration, StorageError> {
    PlanMigration::new(
        old.fingerprint(),
        new.fingerprint(),
        MigrationScope::Devices(ids),
        renames,
    )
}

fn migration(
    store: Arc<Store>,
    old: Arc<YangContext>,
    new: Arc<YangContext>,
    ids: Vec<DeviceId>,
    renames: Vec<Rename>,
) -> Result<Migration, StorageError> {
    Migration::prepare(
        store,
        Arc::clone(&old),
        Arc::clone(&new),
        plan(&old, &new, ids, renames)?,
    )
}

fn finish(m: &Migration) -> Outcome<()> {
    m.launch(OptionsMigration::default())?;
    loop {
        match m.execute_batch()? {
            MigrationState::Terminated => return Ok(()),
            MigrationState::InProgress { .. } => {}
            other => return Err(format!("unexpected state: {other:?}").into()),
        }
    }
}

fn commit_count(m: &Store) -> Outcome<usize> {
    Ok(m.log(&LogFilter::default())?.len())
}

#[test]
fn mig_add_leaf_with_compatible_default() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-01
    // exigence: NSO-PKG-SCHEMA-02
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 5, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.report().compatible);
    finish(&m)?;
    let config = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    assert_eq!(
        leaf_text(&config.tree, "/ex-mig:conf/interface[name='if0']/qos").as_deref(),
        Some("be")
    );
    assert_eq!(
        leaf_text(&config.tree, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_add_mandatory_without_default_incompatible_before_any_change() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-02
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('B')?;
    let ids = devices(&store, &a, 5, 1500, 100)?;
    let prior = commit_count(&store)?;
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    assert!(!m.report().compatible);
    assert!(matches!(
        m.launch(OptionsMigration::default()),
        Err(StorageError::MigrationIncompatible { .. })
    ));
    assert_eq!(commit_count(&store)?, prior);
    Ok(())
}

#[test]
fn mig_deletion_removes_and_lists_data() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-02
    // exigence: BRIEF-SIG-3
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('C')?;
    let ids = devices(&store, &a, 1, 1500, 100)?;
    let m = migration(
        Arc::clone(&store),
        Arc::clone(&a),
        Arc::clone(&b),
        ids.clone(),
        vec![],
    )?;
    assert!(
        m.report()
            .changes
            .iter()
            .any(|c| matches!(c.kind, ChangeKind::Deletion))
    );
    assert!(m.report().removed_nodes >= 2);
    finish(&m)?;
    let config = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    assert!(leaf_text(&config.tree, "/ex-mig:conf/interface[name='if0']/desc").is_none());
    assert!(leaf_text(&config.tree, "/ex-mig:conf/interface[name='if0']/ancien/x").is_none());
    Ok(())
}

#[test]
fn mig_type_widening_without_loss() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-03
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = devices(&store, &a, 2, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.report().changes.iter().any(|c| matches!(&c.kind, ChangeKind::ConversionType { de, to } if de == "int8" && to == "int16")));
    finish(&m)?;
    let config = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    assert_eq!(
        leaf_text(&config.tree, "/ex-mig:conf/interface[name='if0']/vitesse").as_deref(),
        Some("100")
    );
    Ok(())
}

#[test]
fn mig_type_restriction_faulty_values_listed() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-03
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('E')?;
    let ids = devices(&store, &a, 4, 1500, 100)?;
    let prior = commit_count(&store)?;
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    assert!(!m.report().compatible);
    assert_eq!(
        m.report()
            .problems
            .iter()
            .filter(|p| matches!(&p.kind, ProblemKind::ValueOutOfType { value } if value == "1500"))
            .count(),
        12
    );
    assert_eq!(commit_count(&store)?, prior);
    Ok(())
}

#[test]
fn mig_rename_declared_moves_data() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('F')?;
    let ids = devices(&store, &a, 1, 1500, 100)?;
    let renames = vec![Rename {
        de: path("/ex-mig:conf/interface/desc")?,
        to: path("/ex-mig:conf/interface/description")?,
    }];
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), renames)?;
    assert!(m.report().compatible);
    finish(&m)?;
    let config = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    assert_eq!(
        leaf_text(
            &config.tree,
            "/ex-mig:conf/interface[name='if0']/description"
        )
        .as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_default_old_becomes_new_default() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-07
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('G')?;
    let ids = vec![id(0)?, id(1)?];
    for (index, device) in ids.iter().enumerate() {
        let config = tree_with_interfaces(
            Arc::clone(&a),
            index,
            if index == 0 { None } else { Some(1400) },
            100,
            3,
        )?;
        let empty = DataTree::new(Arc::clone(&a));
        store.validate_commit(commit(
            vec![
                DeviceChange::Record {
                    device: device.clone(),
                    record: Some(b"record".to_vec()),
                },
                DeviceChange::Config {
                    device: device.clone(),
                    base: None,
                    difference: diff(&empty, &config)?,
                },
            ],
            index as u64 + 1,
        ))?;
    }
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.report().compatible);
    finish(&m)?;
    let converted_entry = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    let explicit = store
        .read_config(&ids[1], &b)?
        .ok_or("configuration missing")?;
    assert_eq!(
        leaf_text(
            &converted_entry.tree,
            "/ex-mig:conf/interface[name='if0']/mtu"
        )
        .as_deref(),
        Some("9000")
    );
    assert_eq!(
        leaf_text(&explicit.tree, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("1400")
    );
    finish(&m)?;
    let converted_entry = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    let explicit = store
        .read_config(&ids[1], &b)?
        .ok_or("configuration missing")?;
    assert_eq!(
        leaf_text(
            &converted_entry.tree,
            "/ex-mig:conf/interface[name='if0']/mtu"
        )
        .as_deref(),
        Some("9000")
    );
    assert_eq!(
        leaf_text(&explicit.tree, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("1400")
    );
    Ok(())
}

#[test]
fn mig_prepare_modifies_nothing() -> Outcome<()> {
    // exigence: NSO-PKG-CHARGEMENT-05
    // exigence: BRIEF-TRACE-1
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let ids = devices(&store, &a, 2, 1500, 100)?;
    let prior = commit_count(&store)?;
    let _m = migration(Arc::clone(&store), a.clone(), v2('A')?, ids, vec![])?;
    assert_eq!(commit_count(&store)?, prior);
    assert!(store.read_auxiliary("migration", "etat")?.is_none());
    drop(store.writing()?);
    Ok(())
}

#[test]
fn mig_launch_refused_if_incompatible() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-02
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let ids = devices(&store, &a, 5, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, v2('B')?, ids, vec![])?;
    assert!(
        matches!(m.launch(OptionsMigration::default()), Err(StorageError::MigrationIncompatible { problems }) if problems.len() == 5)
    );
    assert_eq!(m.state()?, MigrationState::Prepared);
    Ok(())
}

#[test]
fn mig_batch_is_commit_with_state() -> Outcome<()> {
    // exigence: BRIEF-TECH-8
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    let prior = commit_count(&store)?;
    assert!(matches!(
        m.execute_batch()?,
        MigrationState::InProgress {
            done_batches: 1,
            ..
        }
    ));
    assert_eq!(commit_count(&store)?, prior + 1);
    assert!(matches!(
        m.execute_batch()?,
        MigrationState::InProgress {
            done_batches: 2,
            ..
        }
    ));
    assert_eq!(commit_count(&store)?, prior + 2);
    assert_eq!(m.execute_batch()?, MigrationState::Terminated);
    assert_eq!(commit_count(&store)?, prior + 3);
    Ok(())
}

#[test]
fn mig_reads_during_migration_never_mixed() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = devices(&store, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&store), a.clone(), b, ids.clone(), vec![])?;
    m.launch(OptionsMigration::default())?;
    let _ = m.execute_batch()?;
    for device in &ids {
        assert!(m.read_config_during(device)?.is_some());
    }
    assert!(matches!(
        store.read_config(&ids[0], &a),
        Err(StorageError::SchemaIncompatible { .. })
    ));
    Ok(())
}

#[test]
fn mig_schema_by_progress() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = devices(&store, &a, 60, 1500, 100)?;
    let m = migration(Arc::clone(&store), a.clone(), b, ids.clone(), vec![])?;
    m.launch(OptionsMigration::default())?;
    let _ = m.execute_batch()?;
    assert_ne!(m.schema_of(&ids[0])?, a.fingerprint());
    assert_eq!(m.schema_of(&ids[59])?, a.fingerprint());
    Ok(())
}

#[test]
fn mig_concurrent_write_base_conflict_replayed() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 2, 1500, 100)?;
    let gateway = Arc::new(TestGateway::new_value(Arc::clone(&store))?);
    store.attach_replication(gateway.clone())?;
    let m = migration(
        Arc::clone(&store),
        a.clone(),
        b.clone(),
        ids.clone(),
        vec![],
    )?;
    m.launch(OptionsMigration::default())?;
    gateway
        .proposals
        .lock()
        .map_err(|_| "proposals lock poisoned")?
        .clear();
    gateway.conflict.store(true, Ordering::SeqCst);
    assert_eq!(m.execute_batch()?, MigrationState::Terminated);
    let proposals = gateway
        .proposals
        .lock()
        .map_err(|_| "proposals lock poisoned")?;
    assert_eq!(proposals.len(), 2);
    let config = m
        .read_config_during(&ids[0])?
        .ok_or("migrated configuration missing")?;
    assert_eq!(
        leaf_text(&config, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_abrupt_stop_mid_migration_resumption() -> Outcome<()> {
    // exigence: BRIEF-TEST-6
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&store), a.clone(), b.clone(), ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    let _ = m.execute_batch()?;
    let _ = m.execute_batch()?;
    drop(m);
    let resumption = Migration::resume(Arc::clone(&store), a, b)?;
    assert!(matches!(
        resumption.state()?,
        MigrationState::InProgress {
            done_batches: 2,
            ..
        }
    ));
    finish(&resumption)?;
    assert_eq!(resumption.state()?, MigrationState::Terminated);
    Ok(())
}

#[test]
fn mig_abrupt_stop_then_cancel() -> Outcome<()> {
    // exigence: BRIEF-TEST-6
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 60, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    let _ = m.execute_batch()?;
    let _ = m.execute_batch()?;
    assert!(m.cancel().is_ok());
    Ok(())
}

#[test]
fn mig_cancel_reconverts_migrated_devices() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = devices(&store, &a, 60, 1500, 100)?;
    let original = store
        .read_config(&ids[0], &a)?
        .ok_or("old configuration missing")?
        .tree;
    let m = migration(Arc::clone(&store), a.clone(), b, ids.clone(), vec![])?;
    m.launch(OptionsMigration::default())?;
    let _ = m.execute_batch()?;
    m.cancel()?;
    assert_eq!(m.state()?, MigrationState::WasCancelled);
    let reconverted = store
        .read_config(&ids[0], &a)?
        .ok_or("reconverted configuration missing")?;
    assert_eq!(reconverted.tree, original);
    Ok(())
}

#[test]
fn mig_cancel_impossible_values_too_large() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = devices(&store, &a, 1, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b.clone(), ids.clone(), vec![])?;
    finish(&m)?;
    let present = store
        .read_config(&ids[0], &b)?
        .ok_or("configuration missing")?;
    let mut too_wide = present.tree.clone();
    too_wide.define_text(&path("/ex-mig:conf/interface[name='if0']/vitesse")?, "300")?;
    store.validate_commit(commit(
        vec![DeviceChange::Config {
            device: ids[0].clone(),
            base: Some(present.version),
            difference: diff(&present.tree, &too_wide)?,
        }],
        2,
    ))?;
    let before_cancel = commit_count(&store)?;
    assert!(matches!(
        m.cancel(),
        Err(StorageError::MigrationIncompatible { .. })
    ));
    assert_eq!(commit_count(&store)?, before_cancel);
    Ok(())
}

#[test]
fn mig_two_migrations_same_time_refused() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 60, 1500, 100)?;
    let m = migration(
        Arc::clone(&store),
        a.clone(),
        b.clone(),
        ids.clone(),
        vec![],
    )?;
    m.launch(OptionsMigration::default())?;
    let second = migration(Arc::clone(&store), a, b, ids, vec![])?;
    assert!(matches!(
        second.launch(OptionsMigration::default()),
        Err(StorageError::MigrationInProgress)
    ));
    Ok(())
}

#[test]
fn mig_resume_without_unknown_migration() -> Outcome<()> {
    // exigence: BRIEF-TEST-6
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    assert!(matches!(
        Migration::resume(store, a, b),
        Err(StorageError::MigrationUnknown)
    ));
    Ok(())
}

#[test]
fn mig_history_old_remains_readable_with_old_schema() -> Outcome<()> {
    // exigence: BRIEF-SIG-3
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let ids = devices(&store, &a, 1, 1500, 100)?;
    let old_commit: CommitNumber = store.last_commit()?.ok_or("commit missing")?;
    let m = migration(Arc::clone(&store), a.clone(), v2('C')?, ids.clone(), vec![])?;
    finish(&m)?;
    assert!(store.read_version(&ids[0], old_commit, &a)?.is_some());
    Ok(())
}

#[test]
fn mig_write_failure_during_batch_state_intact() -> Outcome<()> {
    // exigence: BRIEF-TEST-6
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    // Orchestrator fix (WP826): 120 devices, so that the second batch of 50 is a middle batch.
    let ids = devices(&store, &a, 120, 1500, 100)?;
    let gateway = Arc::new(TestGateway::new_value(Arc::clone(&store))?);
    store.attach_replication(gateway.clone())?;
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    assert!(matches!(
        m.execute_batch()?,
        MigrationState::InProgress {
            done_batches: 1,
            ..
        }
    ));
    let state = m.state()?;
    gateway.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        m.execute_batch(),
        Err(StorageError::InsufficientSpace { .. })
    ));
    assert_eq!(m.state()?, state);
    gateway.fail.store(false, Ordering::SeqCst);
    assert!(matches!(
        m.execute_batch()?,
        MigrationState::InProgress {
            done_batches: 2,
            ..
        }
    ));
    Ok(())
}

#[test]
fn mig_replica_mode_each_batch_passes_through_gateway() -> Outcome<()> {
    // exigence: BRIEF-TECH-8
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 1, 1500, 100)?;
    let gateway = Arc::new(TestGateway::new_value(Arc::clone(&store))?);
    store.attach_replication(gateway.clone())?;
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    gateway
        .proposals
        .lock()
        .map_err(|_| "proposals lock poisoned")?
        .clear();
    let _ = m.execute_batch()?;
    let proposals = gateway
        .proposals
        .lock()
        .map_err(|_| "proposals lock poisoned")?;
    assert_eq!(m.report().affected_devices, 1);
    assert_eq!(proposals.len(), 1);
    assert!(!proposals[0].commit.changes.is_empty());
    assert!(
        proposals[0]
            .auxiliaries
            .iter()
            .any(|operation| operation.space == "migration" && operation.key == "etat")
    );
    Ok(())
}

#[test]
fn mig_same_bytes_on_two_stores() -> Outcome<()> {
    // exigence: BRIEF-TECH-8
    let left = Arc::new(Store::in_memory()?);
    let right = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let ids_g = devices(&left, &a, 1, 1500, 100)?;
    let ids = devices(&right, &a, 1, 1500, 100)?;
    let b_g = v2('A')?;
    let b_dest = v2('A')?;
    let m_g = migration(
        Arc::clone(&left),
        a.clone(),
        b_g.clone(),
        ids_g.clone(),
        vec![],
    )?;
    let m_d = migration(Arc::clone(&right), a, b_dest.clone(), ids.clone(), vec![])?;
    assert_eq!(m_g.report().compatible, m_d.report().compatible);
    finish(&m_g)?;
    finish(&m_d)?;
    assert_eq!(
        left.log(&LogFilter::default())?,
        right.log(&LogFilter::default())?
    );
    let config_g = left
        .read_config(&ids_g[0], &b_g)?
        .ok_or("configuration missing")?;
    let config = right
        .read_config(&ids[0], &b_dest)?
        .ok_or("configuration missing")?;
    assert_eq!(config_g.tree, config.tree);
    Ok(())
}

#[test]
fn mig_device_without_config_ignored() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let id = id(1)?;
    store.validate_commit(commit(
        vec![DeviceChange::Record {
            device: id.clone(),
            record: Some(b"record".to_vec()),
        }],
        1,
    ))?;
    let m = migration(Arc::clone(&store), a, v2('A')?, vec![id], vec![])?;
    assert_eq!(m.report().affected_devices, 0);
    Ok(())
}

#[test]
fn mig_empty_scope_terminates_immediately() -> Outcome<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let m = migration(Arc::clone(&store), a, v2('A')?, vec![], vec![])?;
    m.launch(OptionsMigration::default())?;
    assert_eq!(m.execute_batch()?, MigrationState::Terminated);
    Ok(())
}

#[test]
fn mig_thousand_devices_batches_of_fifty_under_second() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 1000, 1500, 100)?;
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    m.launch(OptionsMigration::default())?;
    let batch_limit = if cfg!(debug_assertions) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(1)
    };
    let mut batches = 0;
    loop {
        let start = std::time::Instant::now();
        let state = m.execute_batch()?;
        assert!(start.elapsed() < batch_limit);
        batches += 1;
        if state == MigrationState::Terminated {
            break;
        }
        assert!(matches!(state, MigrationState::InProgress { .. }));
    }
    assert_eq!(batches, 20);
    Ok(())
}

#[test]
fn mig_reads_and_writes_during_migration_no_outage() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = devices(&store, &a, 400, 1500, 100)?;
    let m = migration(Arc::clone(&store), a.clone(), b, ids.clone(), vec![])?;
    m.launch(OptionsMigration::default())?;
    for batch in 0..8 {
        if batch == 7 {
            for (offset, device) in ids[398..400].iter().enumerate() {
                let present = store
                    .read_config(device, &a)?
                    .ok_or("old configuration missing")?;
                let mut altered = present.tree.clone();
                altered.define_text(
                    &path("/ex-mig:conf/interface[name='if0']/desc")?,
                    &format!("ecriture-{offset}"),
                )?;
                let number_value = store.validate_commit(commit(
                    vec![DeviceChange::Config {
                        device: device.clone(),
                        base: Some(present.version),
                        difference: diff(&present.tree, &altered)?,
                    }],
                    20 + offset as u64,
                ))?;
                assert_ne!(number_value, present.version);
            }
        }
        assert!(matches!(
            m.execute_batch()?,
            MigrationState::InProgress { .. } | MigrationState::Terminated
        ));
        for device in &ids {
            assert!(m.read_config_during(device)?.is_some());
        }
    }
    assert_eq!(m.state()?, MigrationState::Terminated);
    for (offset, device) in ids[398..400].iter().enumerate() {
        let config = m
            .read_config_during(device)?
            .ok_or("migrated configuration missing")?;
        assert_eq!(
            leaf_text(&config, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
            Some(if offset == 0 {
                "ecriture-0"
            } else {
                "ecriture-1"
            })
        );
    }
    Ok(())
}

#[test]
fn mig_million_machine_nodes() -> Outcome<()> {
    // exigence: BRIEF-PERF-7
    let store = Arc::new(Store::in_memory()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = (0..2000).map(id).collect::<Result<Vec<_>, _>>()?;
    for batch in ids.chunks(20) {
        let mut changes = Vec::new();
        for (position, device) in batch.iter().enumerate() {
            let config = tree_with_interfaces(Arc::clone(&a), position, Some(1500), 100, 63)?;
            let empty = DataTree::new(Arc::clone(&a));
            changes.push(DeviceChange::Record {
                device: device.clone(),
                record: Some(b"inventaire-test".to_vec()),
            });
            changes.push(DeviceChange::Config {
                device: device.clone(),
                base: None,
                difference: diff(&empty, &config)?,
            });
        }
        store.validate_commit(commit(changes, batch[0].to_string().len() as u64))?;
    }
    let m = migration(Arc::clone(&store), a, b, ids, vec![])?;
    assert_eq!(m.report().affected_devices, 2000);
    assert_eq!(m.report().removed_nodes, 0);
    m.launch(OptionsMigration::default())?;
    let batch_limit = if cfg!(debug_assertions) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(1)
    };
    let mut batches = 0;
    loop {
        let start = std::time::Instant::now();
        let state = m.execute_batch()?;
        assert!(start.elapsed() < batch_limit);
        batches += 1;
        if state == MigrationState::Terminated {
            break;
        }
        assert!(matches!(state, MigrationState::InProgress { .. }));
    }
    assert_eq!(batches, 40);
    Ok(())
}
