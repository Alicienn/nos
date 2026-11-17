//! WP213T acceptance tests: preparation of a rollback and freshness check of
//! `nos-store` (WP202 contract, § 4; WP213 body).
//!
//! The YANG module `example-rt` is invented for these tests. Each config is described by a small in-memory model
//! (`Model`: interface -> leaf -> value) that serves as the oracle. The store does not write
//! the rollback: the tests simulate the final step (the M4 transaction) with `validate_commit`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::{Difference, apply, diff};
use nos_store::errors::StorageError;
use nos_store::format::SchemasProvider;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_store::returned::{
    IgnoredDevice, ReturnScope, PrepareReturn, IgnoreReason, return_message,
};
use nos_yang::context::{ContextBuilder, YangContext, SchemaFingerprint, FormatSource};

const EXAMPLE_RT: &str = r#"
module ex-rt {
  yang-version 1.1; namespace "urn:nos:test:rt"; prefix rt;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type string; }
    }
  }
}
"#;

/// Same module with a revision: a different schema fingerprint.
const EXAMPLE_RT_OTHER: &str = r#"
module ex-rt {
  yang-version 1.1; namespace "urn:nos:test:rt"; prefix rt;
  revision 2026-11-10;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type string; }
    }
  }
}
"#;

const ROOT: &str = "/ex-rt:conf";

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
    Arc::clone(C.get_or_init(|| compile(EXAMPLE_RT)))
}

fn ctx_other() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(EXAMPLE_RT_OTHER)))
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

/// Model of a config: interface -> (leaf -> value).
type Model = BTreeMap<String, BTreeMap<String, String>>;

/// `model(&[("eth0", &[("description", "a")])])`.
fn model(entries: &[(&str, &[(&str, &str)])]) -> Model {
    entries
        .iter()
        .map(|(name, leaves)| {
            (
                (*name).to_owned(),
                leaves
                    .iter()
                    .map(|(f, v)| ((*f).to_owned(), (*v).to_owned()))
                    .collect(),
            )
        })
        .collect()
}

fn tree_with(schema: Arc<YangContext>, m: &Model) -> DataTree {
    let mut a = DataTree::new(schema);
    for (name, leaves) in m {
        for (leaf, value) in leaves {
            let path = cur_path(&format!("{ROOT}/interface[name='{name}']/{leaf}"));
            succeeded(a.define_text(&path, value), "définir une feuille");
        }
    }
    a
}

fn tree_of(m: &Model) -> DataTree {
    tree_with(ctx(), m)
}

fn leaf(interface: &str, name: &str) -> DataPath {
    cur_path(&format!("{ROOT}/interface[name='{interface}']/{name}"))
}

/// Applies a diff to a copy of the tree.
fn applied(tree: &DataTree, d: &Difference) -> DataTree {
    let mut copy = tree.clone();
    succeeded(apply(&mut copy, d), "application de la différence");
    copy
}

fn device_names(p: &PrepareReturn) -> Vec<String> {
    p.devices
        .iter()
        .map(|r| r.device.to_string())
        .collect()
}

fn ignored_names(p: &PrepareReturn) -> Vec<String> {
    p.ignored_fields.iter().map(|i| i.device.to_string()).collect()
}

/// What M4 writes at the end of a rollback: (device, base, diff) of each device.
fn return_operations(p: &PrepareReturn) -> Vec<(DeviceId, CommitNumber, Difference)> {
    p.devices
        .iter()
        .map(|r| {
            (
                r.device.clone(),
                r.current_version,
                r.difference.clone(),
            )
        })
        .collect()
}

/// In-memory store and oracle: everything written by `write` is also recorded in the model.
struct Bench {
    store: Store,
    last: u64,
    versions: BTreeMap<String, u64>,
    models: BTreeMap<String, Model>,
    records: BTreeSet<String>,
}

impl Bench {
    fn new() -> Bench {
        Bench {
            store: succeeded(Store::in_memory(), "magasin en mémoire"),
            last: 0,
            versions: BTreeMap::new(),
            models: BTreeMap::new(),
            records: BTreeSet::new(),
        }
    }

    fn validate(&mut self, message: &str, changes: Vec<DeviceChange>) -> CommitNumber {
        let number_value = succeeded(
            self.store.validate_commit(NewCommit {
                author: "test".to_owned(),
                message: message.to_owned(),
                timestamp: Timestamp(1_700_000_000_000 + self.last + 1),
                changes,
            }),
            "valider_commit",
        );
        self.last = number_value.0;
        number_value
    }

    /// A commit that writes the config of each given device (creates the record if needed).
    fn write(&mut self, ops: &[(&str, Model)]) -> CommitNumber {
        let mut changes = Vec::new();
        let number_value = self.last + 1;
        for (e, m) in ops {
            if !self.records.contains(*e) {
                changes.push(DeviceChange::Record {
                    device: id(e),
                    record: Some(format!("fiche {e}").into_bytes()),
                });
                self.records.insert((*e).to_owned());
            }
            let empty = Model::new();
            let prior = tree_of(self.models.get(*e).unwrap_or(&empty));
            changes.push(DeviceChange::Config {
                device: id(e),
                base: self.versions.get(*e).copied().map(CommitNumber),
                difference: succeeded(diff(&prior, &tree_of(m)), "différence"),
            });
            self.versions.insert((*e).to_owned(), number_value);
            self.models.insert((*e).to_owned(), m.clone());
        }
        self.validate("commit de test", changes)
    }

    /// A commit that removes the device's record (and therefore its config).
    fn remove(&mut self, e: &str) -> CommitNumber {
        self.records.remove(e);
        self.versions.remove(e);
        self.models.remove(e);
        self.validate(
            "retrait",
            vec![DeviceChange::Record {
                device: id(e),
                record: None,
            }],
        )
    }

    /// A commit that only restores the device's record (without config).
    fn restore_record(&mut self, e: &str) -> CommitNumber {
        self.records.insert(e.to_owned());
        self.validate(
            "fiche remise",
            vec![DeviceChange::Record {
                device: id(e),
                record: Some(b"fiche remise".to_vec()),
            }],
        )
    }

    /// Writes diffs as is (final step of a rollback), with their base version.
    fn write_differences(
        &mut self,
        message: &str,
        ops: Vec<(DeviceId, CommitNumber, Difference)>,
    ) -> CommitNumber {
        let number_value = self.last + 1;
        let mut changes = Vec::new();
        for (device, base, difference) in ops {
            self.versions.insert(device.to_string(), number_value);
            changes.push(DeviceChange::Config {
                device,
                base: Some(base),
                difference,
            });
        }
        self.validate(message, changes)
    }

    /// Config of `e` at version `k` (panics if the device has none).
    fn has_version(&self, e: &str, k: u64) -> DataTree {
        match succeeded(
            self.store.read_version(&id(e), n(k), &ctx()),
            "read_version",
        ) {
            Some(a) => a,
            None => panic!("{e} n'a pas de config à la version {k}"),
        }
    }

    fn present(&self, e: &str) -> DataTree {
        self.has_version(e, self.last)
    }

    fn log(&self) -> Vec<CommitSummary> {
        succeeded(self.store.log(&LogFilter::default()), "journal")
    }

    fn last_commit(&self) -> Option<CommitNumber> {
        succeeded(self.store.last_commit(), "dernier_commit")
    }

    fn prepare(&self, target: u64, scope: &ReturnScope) -> PrepareReturn {
        succeeded(
            self.store.prepare_return(n(target), scope, &ctx()),
            "preparer_retour",
        )
    }
}

/// v1, v2, v3 on `r1` and `r2` (one commit per version, both devices each time).
fn three_versions() -> Bench {
    let mut b = Bench::new();
    b.write(&[
        (
            "r1",
            model(&[
                ("eth0", &[("description", "a1")]),
                ("eth1", &[("mtu", "1500")]),
            ]),
        ),
        ("r2", model(&[("eth0", &[("description", "b1")])])),
    ]);
    b.write(&[
        (
            "r1",
            model(&[
                ("eth0", &[("description", "a2")]),
                ("eth1", &[("mtu", "1500")]),
                ("eth2", &[("description", "neuf")]),
            ]),
        ),
        (
            "r2",
            model(&[("eth0", &[("description", "b2"), ("mtu", "9000")])]),
        ),
    ]);
    b.write(&[
        (
            "r1",
            model(&[
                ("eth0", &[("description", "a3")]),
                ("eth1", &[("mtu", "1400")]),
            ]),
        ),
        (
            "r2",
            model(&[
                ("eth0", &[("description", "b3")]),
                ("eth5", &[("description", "z")]),
            ]),
        ),
    ]);
    b
}

/// v1, v2, v3 on `r1` and `r2`, with `r3` added in v3.
fn r3_added_in_v3() -> Bench {
    let mut b = Bench::new();
    b.write(&[
        ("r1", model(&[("eth0", &[("description", "a1")])])),
        ("r2", model(&[("eth0", &[("description", "b1")])])),
    ]);
    b.write(&[
        ("r1", model(&[("eth0", &[("description", "a2")])])),
        ("r2", model(&[("eth0", &[("description", "b2")])])),
    ]);
    b.write(&[
        ("r1", model(&[("eth0", &[("description", "a3")])])),
        ("r2", model(&[("eth0", &[("description", "b3")])])),
        ("r3", model(&[("eth0", &[("description", "c3")])])),
    ]);
    b
}

/// Provider that knows nothing.
struct WithoutSchema;

impl SchemasProvider for WithoutSchema {
    fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        None
    }
}

fn everything() -> ReturnScope {
    ReturnScope::All
}

fn devices(list: &[&str]) -> ReturnScope {
    ReturnScope::Devices(list.iter().map(|e| id(e)).collect())
}

#[test]
fn return_prepared_reverts_to_target() {
    // exigence: NSO-TXN-ROLLBACK-05
    let b = three_versions();
    let p = b.prepare(1, &everything());
    assert_eq!(p.commit_target, n(1));
    assert_eq!(device_names(&p), vec!["r1", "r2"]);
    assert!(p.ignored_fields.is_empty());
    for r in &p.devices {
        let e = r.device.to_string();
        assert_eq!(r.current_version, n(3), "version actuelle de {e}");
        let desired = b.has_version(&e, 1);
        assert_eq!(r.target, desired, "cible de {e}");
        assert_eq!(
            applied(&b.present(&e), &r.difference),
            desired,
            "appliquer(actuelle, difference) pour {e}"
        );
        assert!(
            !r.difference.is_empty(),
            "{e} a changé depuis v1 : la différence n'est pas vide"
        );
    }
    // Same result on a snapshot.
    let view = succeeded(b.store.reading(), "lecture");
    let p2 = succeeded(
        view.prepare_return(n(1), &everything(), &ctx()),
        "preparer_retour",
    );
    assert_eq!(device_names(&p2), vec!["r1", "r2"]);
    assert_eq!(p2.devices[0].target, p.devices[0].target);
}

#[test]
fn return_application_new_version_history_intact() {
    // exigence: BRIEF-SIG-3
    let mut b = three_versions();
    let before_log = b.log();
    let v2_r1 = b.has_version("r1", 2);
    let v3_r1 = b.has_version("r1", 3);
    let v2_r2 = b.has_version("r2", 2);
    let v3_r2 = b.has_version("r2", 3);
    let p = b.prepare(1, &everything());
    assert_eq!(return_message(n(1)), "retour vers la version 1");
    let number_value = b.write_differences(&return_message(n(1)), return_operations(&p));
    assert_eq!(number_value, n(4));
    assert_eq!(b.has_version("r1", 4), b.has_version("r1", 1));
    assert_eq!(b.has_version("r2", 4), b.has_version("r2", 1));
    // The history is intact.
    assert_eq!(b.has_version("r1", 2), v2_r1);
    assert_eq!(b.has_version("r1", 3), v3_r1);
    assert_eq!(b.has_version("r2", 2), v2_r2);
    assert_eq!(b.has_version("r2", 3), v3_r2);
    let after_log = b.log();
    assert_eq!(after_log.len(), before_log.len() + 1);
    // The log goes from newest to oldest: the rollback commit is at the head, the old history
    // is intact as a suffix.
    assert_eq!(after_log[0].number_value, n(4));
    assert_eq!(after_log[0].message, "retour vers la version 1");
    assert_eq!(after_log[1..], before_log[..]);
}

#[test]
fn return_partial_one_device() {
    // exigence: NSO-CLI-CONFIG-11
    let mut b = three_versions();
    let v3_r2 = b.present("r2");
    let p = b.prepare(1, &devices(&["r1"]));
    assert_eq!(device_names(&p), vec!["r1"]);
    assert!(p.ignored_fields.is_empty(), "r2 est hors portée : pas listé");
    let number_value = b.write_differences(&return_message(n(1)), return_operations(&p));
    assert_eq!(b.has_version("r1", number_value.0), b.has_version("r1", 1));
    assert_eq!(b.has_version("r2", number_value.0), v3_r2);
}

#[test]
fn return_to_empty_current_version() {
    // exigence: NSO-CLI-CONFIG-09
    let b = three_versions();
    let p = b.prepare(3, &everything());
    assert_eq!(device_names(&p), vec!["r1", "r2"]);
    assert!(p.devices.iter().all(|r| r.difference.is_empty()));
    assert!(p.is_empty(), "rien à appliquer");
}

#[test]
fn return_unknown_target() {
    // exigence: NSO-CLI-CONFIG-09
    let b = three_versions();
    for scope in [everything(), devices(&["r1"]), devices(&[])] {
        let r = b.store.prepare_return(n(99), &scope, &ctx());
        assert!(
            matches!(&r, Err(StorageError::UnknownCommit { number_value }) if *number_value == n(99)),
            "{scope:?} : {r:?}"
        );
    }
    let view = succeeded(b.store.reading(), "lecture");
    let r = view.prepare_return(n(99), &everything(), &ctx());
    assert!(matches!(r, Err(StorageError::UnknownCommit { .. })));
    assert_eq!(b.last_commit(), Some(n(3)));
}

#[test]
fn return_target_zero() {
    // exigence: NSO-CLI-CONFIG-09
    let b = three_versions();
    for scope in [everything(), devices(&["r1"]), devices(&[])] {
        let r = b.store.prepare_return(n(0), &scope, &ctx());
        assert!(
            matches!(&r, Err(StorageError::UnknownCommit { number_value }) if *number_value == n(0)),
            "{scope:?} : {r:?}"
        );
    }
}

#[test]
fn return_device_added_after_target_ignored() {
    // exigence: BRIEF-SIG-3
    let mut b = r3_added_in_v3();
    let config_r3 = b.present("r3");
    let p = b.prepare(1, &everything());
    assert_eq!(device_names(&p), vec!["r1", "r2"]);
    assert_eq!(
        p.ignored_fields,
        vec![IgnoredDevice {
            device: id("r3"),
            reason: IgnoreReason::WithoutTargetConfig,
        }]
    );
    // We apply the rollback: the config of r3 stays.
    let number_value = b.write_differences(&return_message(n(1)), return_operations(&p));
    assert_eq!(b.has_version("r3", number_value.0), config_r3);
}

#[test]
fn return_device_explicit_without_config_error() {
    // exigence: BRIEF-SIG-3
    let b = r3_added_in_v3();
    let r = b
        .store
        .prepare_return(n(1), &devices(&["r3"]), &ctx());
    assert!(
        matches!(&r, Err(StorageError::RollbackImpossible { device, .. }) if *device == id("r3")),
        "{r:?}"
    );
    // Named with others: the error is the same, nothing partial.
    let r = b
        .store
        .prepare_return(n(1), &devices(&["r1", "r3"]), &ctx());
    assert!(
        matches!(&r, Err(StorageError::RollbackImpossible { device, .. }) if *device == id("r3")),
        "{r:?}"
    );
}

#[test]
fn return_device_removed_since_ignored() {
    // exigence: BRIEF-SIG-3
    let mut b = Bench::new();
    b.write(&[
        ("r1", model(&[("eth0", &[("description", "a1")])])),
        ("r2", model(&[("eth0", &[("description", "b1")])])),
    ]);
    b.write(&[("r1", model(&[("eth0", &[("description", "a2")])]))]);
    b.remove("r2");
    let p = b.prepare(1, &everything());
    assert_eq!(device_names(&p), vec!["r1"]);
    assert_eq!(
        p.ignored_fields,
        vec![IgnoredDevice {
            device: id("r2"),
            reason: IgnoreReason::RemovedFrom,
        }]
    );
    let r = b
        .store
        .prepare_return(n(1), &devices(&["r2"]), &ctx());
    assert!(
        matches!(&r, Err(StorageError::RollbackImpossible { device, .. }) if *device == id("r2")),
        "{r:?}"
    );
}

#[test]
fn return_device_restored_without_config_ignored() {
    // exigence: BRIEF-SIG-3
    let mut b = Bench::new();
    b.write(&[
        ("r1", model(&[("eth0", &[("description", "a1")])])),
        ("r2", model(&[("eth0", &[("description", "b1")])])),
    ]);
    b.remove("r2");
    b.restore_record("r2");
    b.write(&[("r1", model(&[("eth0", &[("description", "a2")])]))]);
    let p = b.prepare(1, &everything());
    assert_eq!(device_names(&p), vec!["r1"]);
    assert_eq!(
        p.ignored_fields,
        vec![IgnoredDevice {
            device: id("r2"),
            reason: IgnoreReason::RemovedFrom,
        }]
    );
}

#[test]
fn return_device_added_then_removed_absent() {
    // exigence: BRIEF-SIG-3
    let mut b = Bench::new();
    b.write(&[("r1", model(&[("eth0", &[("description", "a1")])]))]);
    b.write(&[("r4", model(&[("eth0", &[("description", "d")])]))]);
    b.remove("r4");
    let p = b.prepare(1, &everything());
    assert_eq!(device_names(&p), vec!["r1"]);
    assert!(p.ignored_fields.is_empty(), "r4 est absent du résultat");
    let r = b
        .store
        .prepare_return(n(1), &devices(&["r4"]), &ctx());
    assert!(
        matches!(&r, Err(StorageError::RollbackImpossible { device, .. }) if *device == id("r4")),
        "{r:?}"
    );
}

#[test]
fn return_freshness_unchanged() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let b = three_versions();
    let p = b.prepare(1, &everything());
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    assert_eq!(targets.len(), 2);
    for (c, r) in targets.iter().zip(&p.devices) {
        assert_eq!(c.device, r.device);
        assert_eq!(c.base, r.current_version);
        assert_eq!(
            c.target, r.target,
            "version inchangée : cible de la préparation"
        );
    }
}

#[test]
fn return_conflict_same_branch() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = three_versions();
    let p = b.prepare(1, &devices(&["r1"]));
    // After preparation, a commit changes the leaf that the rollback must restore.
    b.write(&[(
        "r1",
        model(&[
            ("eth0", &[("description", "autre")]),
            ("eth1", &[("mtu", "1400")]),
        ]),
    )]);
    let r = p.verify_freshness(&b.store, &ctx());
    match r {
        Err(StorageError::VersionConflict {
            device,
            expected_value,
            found_entry,
            branches,
        }) => {
            assert_eq!(device, id("r1"));
            assert_eq!(expected_value, n(3));
            assert_eq!(found_entry, n(4));
            assert!(
                branches.contains(&leaf("eth0", "description")),
                "branches : {branches:?}"
            );
        }
        other => panic!("conflit attendu : {other:?}"),
    }
}

#[test]
fn return_write_elsewhere_accepted() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = three_versions();
    let p = b.prepare(1, &devices(&["r1"]));
    // Other branch of the same device: eth7 (the rollback touches eth0 and eth1).
    let v4 = b.write(&[(
        "r1",
        model(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth7", &[("mtu", "9")]),
        ]),
    )]);
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    assert_eq!(targets.len(), 1);
    let c = &targets[0];
    assert_eq!(c.device, id("r1"));
    assert_eq!(c.base, v4, "base = la version trouvée");
    // The target contains the rollback AND the write elsewhere.
    let expected = model(&[
        ("eth0", &[("description", "a1")]),
        ("eth1", &[("mtu", "1500")]),
        ("eth7", &[("mtu", "9")]),
    ]);
    assert_eq!(c.target, tree_of(&expected));
    // We write it as M4 does: diff(base re-read, target), with the base.
    let base_reread = b.has_version("r1", c.base.0);
    let d = succeeded(diff(&base_reread, &c.target), "différence");
    let v5 = b.write_differences(
        &return_message(n(1)),
        vec![(c.device.clone(), c.base, d)],
    );
    assert_eq!(b.has_version("r1", v5.0), tree_of(&expected));
}

#[test]
fn return_write_elsewhere_then_return_guard() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = three_versions();
    let p = b.prepare(1, &devices(&["r1"]));
    let elsewhere = model(&[
        ("eth0", &[("description", "a3")]),
        ("eth1", &[("mtu", "1400")]),
        ("eth9", &[("description", "ecrit ailleurs")]),
    ]);
    b.write(&[("r1", elsewhere)]);
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    let c = &targets[0];
    // The target stale from preparation does not contain the write elsewhere: sending it would erase it.
    assert_ne!(c.target, p.devices[0].target);
    let base_reread = b.has_version("r1", c.base.0);
    let d = succeeded(diff(&base_reread, &c.target), "différence");
    let v = b.write_differences(
        &return_message(n(1)),
        vec![(c.device.clone(), c.base, d)],
    );
    let expected = model(&[
        ("eth0", &[("description", "a1")]),
        ("eth1", &[("mtu", "1500")]),
        ("eth9", &[("description", "ecrit ailleurs")]),
    ]);
    assert_eq!(
        b.has_version("r1", v.0),
        tree_of(&expected),
        "l'écriture ailleurs reste"
    );
}

#[test]
fn return_target_rendered_guards_return_difference() {
    // exigence: NSO-TXN-CONCURRENCE-04
    // R11: diff(config found, target) touches the same paths as the rollback diff.
    let mut b = three_versions();
    let p = b.prepare(1, &devices(&["r1"]));
    b.write(&[(
        "r1",
        model(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth9", &[("mtu", "1")]),
        ]),
    )]);
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    let found_entry = b.present("r1");
    let d = succeeded(diff(&found_entry, &targets[0].target), "différence");
    assert_eq!(
        d.touched_paths(),
        p.devices[0].difference.touched_paths()
    );
    assert_eq!(
        applied(&found_entry, &p.devices[0].difference),
        targets[0].target
    );
}

#[test]
fn return_write_other_device_accepted() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let mut b = three_versions();
    let p = b.prepare(1, &devices(&["r1"]));
    b.write(&[("r2", model(&[("eth0", &[("description", "autre")])]))]);
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].device, id("r1"));
    assert_eq!(
        targets[0].base,
        n(3),
        "r1 n'a pas bougé : sa version d'origine"
    );
    assert_eq!(targets[0].target, p.devices[0].target);
}

#[test]
fn return_freshness_device_removed_since_prepare() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = three_versions();
    let p = b.prepare(1, &everything());
    b.remove("r2");
    let r = p.verify_freshness(&b.store, &ctx());
    assert!(
        matches!(&r, Err(StorageError::RollbackImpossible { device, .. }) if *device == id("r2")),
        "{r:?}"
    );
}

#[test]
fn return_modifies_nothing() {
    // exigence: BRIEF-TECH-8
    let b = three_versions();
    let last = b.last_commit();
    let log = b.log();
    let r1 = b.present("r1");
    let p = b.prepare(1, &everything());
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    assert_eq!(targets.len(), 2);
    assert_eq!(b.last_commit(), last);
    assert_eq!(b.last_commit(), Some(n(3)));
    assert_eq!(b.log(), log);
    assert_eq!(b.present("r1"), r1);
}

#[test]
fn return_empty_scope() {
    // exigence: NSO-CLI-CONFIG-11
    let b = three_versions();
    let p = b.prepare(1, &devices(&[]));
    assert!(p.devices.is_empty());
    assert!(p.ignored_fields.is_empty());
    assert!(p.is_empty());
    let targets = succeeded(p.verify_freshness(&b.store, &ctx()), "fraîcheur");
    assert!(targets.is_empty());
}

#[test]
fn return_scope_duplicates_counted_once() {
    // exigence: NSO-CLI-CONFIG-11
    let b = three_versions();
    let p = b.prepare(1, &devices(&["r2", "r1", "r1"]));
    assert_eq!(device_names(&p), vec!["r1", "r2"]);
}

#[test]
fn return_is_empty() {
    // exigence: NSO-CLI-CONFIG-09
    let b = three_versions();
    assert!(!b.prepare(1, &everything()).is_empty());
    assert!(b.prepare(3, &everything()).is_empty());
    // The ignored ones do not count: r1 unchanged since v1, r3 added afterwards.
    let mut c = Bench::new();
    c.write(&[("r1", model(&[("eth0", &[("description", "a1")])]))]);
    c.write(&[("r3", model(&[("eth0", &[("description", "c")])]))]);
    let p = c.prepare(1, &everything());
    assert_eq!(ignored_names(&p), vec!["r3"]);
    assert!(p.is_empty());
}

#[test]
fn return_incompatible_schema() {
    // exigence: BRIEF-SIG-3
    let mut b = Bench::new();
    // v1: r1 written with the other schema.
    let m1 = model(&[("eth0", &[("description", "a1")])]);
    let other = tree_with(ctx_other(), &m1);
    let empty_other = DataTree::new(ctx_other());
    b.validate(
        "autre schéma",
        vec![
            DeviceChange::Record {
                device: id("r1"),
                record: Some(b"fiche r1".to_vec()),
            },
            DeviceChange::Config {
                device: id("r1"),
                base: None,
                difference: succeeded(diff(&empty_other, &other), "différence"),
            },
        ],
    );
    // v2: r1 removed then recreated with the current schema, in the same commit.
    let m2 = model(&[("eth0", &[("description", "a2")])]);
    b.validate(
        "schéma courant",
        vec![
            DeviceChange::Record {
                device: id("r1"),
                record: None,
            },
            DeviceChange::Record {
                device: id("r1"),
                record: Some(b"fiche r1".to_vec()),
            },
            DeviceChange::Config {
                device: id("r1"),
                base: None,
                difference: succeeded(
                    diff(&DataTree::new(ctx()), &tree_of(&m2)),
                    "différence",
                ),
            },
        ],
    );
    let r = b.store.prepare_return(n(1), &everything(), &ctx());
    assert!(
        matches!(&r, Err(StorageError::SchemaIncompatible { device, .. }) if *device == id("r1")),
        "{r:?}"
    );
    let view = succeeded(b.store.reading(), "lecture");
    let r = view.prepare_return(n(1), &devices(&["r1"]), &ctx());
    assert!(matches!(r, Err(StorageError::SchemaIncompatible { .. })));
    assert_eq!(b.last_commit(), Some(n(2)), "rien n'a été écrit");
}

#[test]
fn return_absent_schema() {
    // exigence: BRIEF-SIG-3
    let mut b = three_versions();
    let r = b.store.prepare_return(n(1), &everything(), &WithoutSchema);
    assert!(matches!(r, Err(StorageError::SchemaAbsent { .. })));
    let p = b.prepare(1, &everything());
    // Write elsewhere on r1 (branch not touched by the rollback): the version has moved, so the check
    // must re-read the config, which requires the schema. Without a write, it would accept without schema.
    b.write(&[(
        "r1",
        model(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth9", &[("description", "x")]),
        ]),
    )]);
    let r = p.verify_freshness(&b.store, &WithoutSchema);
    assert!(
        matches!(r, Err(StorageError::SchemaAbsent { .. })),
        "{r:?}"
    );
}

#[test]
fn return_current_version_is_device_version() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let mut b = three_versions();
    b.write(&[("r2", model(&[("eth0", &[("description", "b4")])]))]);
    assert_eq!(b.last_commit(), Some(n(4)));
    let p = b.prepare(1, &everything());
    assert_eq!(p.devices[0].device, id("r1"));
    assert_eq!(
        p.devices[0].current_version,
        n(3),
        "r1 n'a pas bougé en v4"
    );
    assert_eq!(p.devices[1].device, id("r2"));
    assert_eq!(p.devices[1].current_version, n(4));
}

#[test]
fn return_deterministic_order() {
    // exigence: BRIEF-TECH-8
    let mut b = Bench::new();
    for e in ["eq3", "eq1", "eq2"] {
        b.write(&[(e, model(&[("eth0", &[("description", "v1")])]))]);
    }
    let target = b.last;
    for e in ["eq2", "eq3", "eq1"] {
        b.write(&[(e, model(&[("eth0", &[("description", "v2")])]))]);
    }
    // Added after the target, out of order: they will be ignored.
    for e in ["zz", "aa", "mm"] {
        b.write(&[(e, model(&[("eth0", &[("description", "x")])]))]);
    }
    let p1 = b.prepare(target, &everything());
    let p2 = b.prepare(target, &everything());
    assert_eq!(device_names(&p1), vec!["eq1", "eq2", "eq3"]);
    assert_eq!(device_names(&p1), device_names(&p2));
    assert_eq!(ignored_names(&p1), vec!["aa", "mm", "zz"]);
    assert_eq!(ignored_names(&p1), ignored_names(&p2));
    let named_values = b.prepare(target, &devices(&["eq3", "eq1", "eq2"]));
    assert_eq!(device_names(&named_values), vec!["eq1", "eq2", "eq3"]);
}

#[test]
fn return_many_devices() {
    // exigence: NSO-TXN-ROLLBACK-05
    let mut b = Bench::new();
    let dev_names: Vec<String> = (0..50).map(|i| format!("eq{i:02}")).collect();
    let v1: Vec<(&str, Model)> = dev_names
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                e.as_str(),
                model(&[("eth0", &[("description", &format!("d{i}"))])]),
            )
        })
        .collect();
    b.write(&v1);
    let v2: Vec<(&str, Model)> = dev_names
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                e.as_str(),
                model(&[
                    ("eth0", &[("description", &format!("e{i}"))]),
                    ("eth1", &[("mtu", "1500")]),
                ]),
            )
        })
        .collect();
    b.write(&v2);
    let p = b.prepare(1, &everything());
    assert_eq!(p.devices.len(), 50);
    assert!(p.ignored_fields.is_empty());
    for r in &p.devices {
        let e = r.device.to_string();
        assert_eq!(
            applied(&b.present(&e), &r.difference),
            b.has_version(&e, 1)
        );
    }
}

#[test]
fn return_types_send_sync() {
    // exigence: BRIEF-TECH-8
    let b = three_versions();
    let p = b.prepare(1, &everything());
    let (names, empty) = std::thread::scope(|s| {
        let h1 = s.spawn(|| device_names(&p));
        let h2 = s.spawn(|| p.is_empty());
        (h1.join(), h2.join())
    });
    assert_eq!(names.ok(), Some(vec!["r1".to_owned(), "r2".to_owned()]));
    assert_eq!(empty.ok(), Some(false));
}
