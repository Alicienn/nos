//! Acceptance tests (WP1016T) for cross-stage synchronization in the layered architecture:
//! `sync-from`, `check-sync` and `compare-config` run from the top NOS through lower nodes,
//! in parallel and without holding a transaction lock.
//!
//! Written against contract `WP1001` section 7 and the skeleton of `nos_devices::lsa_sync`.
//! The lower nodes are scripted doubles of `LowerSyncClient`; the top copy lives in an
//! in-memory `Store`. All identifiers are drawn at random at run time. Waits are driven by events
//! (a barrier inside the doubles), never by durations; the single timeout is a deadlock guard.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::tree::DataTree;
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::lsa::LowerNodeId;
use nos_devices::lsa_sync::{
    LowerDeviceActionKind, LowerDeviceActionResult, LowerSyncClient, LowerSyncStatus,
    LowerSyncTarget, LsaSync, LsaSyncError, MAX_SYNC_REASON_BYTES, SyncOptions,
};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};
use nos_store::history_log::LogFilter;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS: &str = "urn:nos:wp1016t";
const PROFILE: &str = "profile-wp1016t";
const FINGERPRINT: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const MODULE_YANG: &str = r#"module nos-wp1016t {
  yang-version 1.1;
  namespace "urn:nos:wp1016t";
  prefix w;
  revision 2026-11-16 { description "test"; }
  container svc {
    list item {
      key "name";
      leaf name { type string; }
      leaf value { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// General helpers (no unwrap nor expect)
// ---------------------------------------------------------------------------------------

/// Unwraps a `Result`, citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context}: {e:?}"))
}

/// Unwraps an `Option`, citing the context.
fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context}: absent"))
}

/// Random (hexadecimal) string prefixed with `prefix`, drawn at run time.
fn random(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write_u128(nanos);
    format!("{prefix}{:016x}", h.finish())
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "test module",
    );
    Arc::new(ok(builder.compile(), "module compilation"))
}

/// XML of the service container with the given `(name, value)` items.
fn svc_xml(items: &[(&str, u32)]) -> Vec<u8> {
    let mut xml = format!("<svc xmlns=\"{NS}\">");
    for (name, value) in items {
        xml.push_str(&format!(
            "<item><name>{name}</name><value>{value}</value></item>"
        ));
    }
    xml.push_str("</svc>");
    xml.into_bytes()
}

fn tree_of(schema: &Arc<YangContext>, items: &[(&str, u32)]) -> DataTree {
    ok(
        decoder_xml(schema, &svc_xml(items), &DecodingOptions::default()),
        "decoding of the service data",
    )
}

fn node_id(name: &str) -> LowerNodeId {
    ok(LowerNodeId::new(name), "lower node id")
}

fn device_result(
    device: &str,
    status: LowerSyncStatus,
    diff_text: Option<&str>,
) -> LowerDeviceActionResult {
    LowerDeviceActionResult {
        device: device.to_owned(),
        status,
        diff_text: diff_text.map(str::to_owned),
        reason: None,
    }
}

// ---------------------------------------------------------------------------------------
// Scripted lower nodes
// ---------------------------------------------------------------------------------------

/// Rendezvous inside the doubles: every read waits until all `N` nodes have started, then
/// checks that the top store can still be written (no transaction lock held across calls).
struct Rendezvous {
    barrier: tokio::sync::Barrier,
    store: Arc<Store>,
    started: AtomicUsize,
    store_free: Mutex<Vec<bool>>,
}

/// Scripted replies of `devices_action`, per `(node, action)`.
type ActionReplies = BTreeMap<(String, &'static str), Result<Vec<LowerDeviceActionResult>, String>>;

/// Scripted `LowerSyncClient`: replies per node, and a log of the calls (events).
struct Fake {
    store: Arc<Store>,
    /// Reply to `read_lower_service_config`: the XML, or an unreachable reason.
    configs: Mutex<BTreeMap<String, Result<Vec<u8>, String>>>,
    /// Reply to `devices_action` per `(node, action)`.
    actions: Mutex<ActionReplies>,
    /// `read:<node>:<last top commit>` and `devices:<action>:<node>:<devices joined by ,>`.
    events: Mutex<Vec<String>>,
    rendezvous: Option<Rendezvous>,
}

impl Fake {
    fn new(store: &Arc<Store>) -> Fake {
        Fake {
            store: Arc::clone(store),
            configs: Mutex::new(BTreeMap::new()),
            actions: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Vec::new()),
            rendezvous: None,
        }
    }

    fn with_rendezvous(store: &Arc<Store>, nodes: usize) -> Fake {
        let mut fake = Fake::new(store);
        fake.rendezvous = Some(Rendezvous {
            barrier: tokio::sync::Barrier::new(nodes),
            store: Arc::clone(store),
            started: AtomicUsize::new(0),
            store_free: Mutex::new(Vec::new()),
        });
        fake
    }

    fn script_config(&self, node: &LowerNodeId, items: &[(&str, u32)]) {
        ok(self.configs.lock(), "configs lock")
            .insert(node.as_str().to_owned(), Ok(svc_xml(items)));
    }

    fn script_unreachable(&self, node: &LowerNodeId, reason: &str) {
        ok(self.configs.lock(), "configs lock")
            .insert(node.as_str().to_owned(), Err(reason.to_owned()));
    }

    fn script_action(
        &self,
        node: &LowerNodeId,
        action: LowerDeviceActionKind,
        results: Vec<LowerDeviceActionResult>,
    ) {
        ok(self.actions.lock(), "actions lock")
            .insert((node.as_str().to_owned(), action.as_str()), Ok(results));
    }

    fn events(&self) -> Vec<String> {
        ok(self.events.lock(), "events lock").clone()
    }

    fn log(&self, event: String) {
        ok(self.events.lock(), "events lock").push(event);
    }
}

impl LowerSyncClient for Fake {
    fn read_lower_service_config<'a>(
        &'a self,
        node: &'a LowerNodeId,
        _filter_xml: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, LsaSyncError>> + Send + 'a>> {
        Box::pin(async move {
            let last = ok(self.store.last_commit(), "last commit").map_or(0, |c| c.0);
            self.log(format!("read:{}:{last}", node.as_str()));
            if let Some(rendezvous) = &self.rendezvous {
                rendezvous.started.fetch_add(1, Ordering::SeqCst);
                rendezvous.barrier.wait().await;
                let store = Arc::clone(&rendezvous.store);
                let free = tokio::task::spawn_blocking(move || store.writing().is_ok())
                    .await
                    .unwrap_or(false);
                ok(rendezvous.store_free.lock(), "probe lock").push(free);
            }
            let reply = ok(self.configs.lock(), "configs lock")
                .get(node.as_str())
                .cloned();
            match reply {
                Some(Ok(bytes)) => Ok(bytes),
                Some(Err(reason)) => Err(LsaSyncError::Unreachable {
                    node: node.clone(),
                    reason,
                }),
                None => Ok(svc_xml(&[])),
            }
        })
    }

    fn devices_action<'a>(
        &'a self,
        node: &'a LowerNodeId,
        action: LowerDeviceActionKind,
        devices: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LowerDeviceActionResult>, LsaSyncError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.log(format!(
                "devices:{}:{}:{}",
                action.as_str(),
                node.as_str(),
                devices.join(",")
            ));
            let reply = ok(self.actions.lock(), "actions lock")
                .get(&(node.as_str().to_owned(), action.as_str()))
                .cloned();
            match reply {
                Some(Ok(results)) => Ok(results),
                Some(Err(reason)) => Err(LsaSyncError::Unreachable {
                    node: node.clone(),
                    reason,
                }),
                None => Ok(Vec::new()),
            }
        })
    }
}

// ---------------------------------------------------------------------------------------
// Top store
// ---------------------------------------------------------------------------------------

/// Observable state of the top store for one lower node.
#[derive(Debug, PartialEq)]
struct State {
    last: Option<CommitNumber>,
    commits: usize,
    copy: Option<(CommitNumber, DataTree)>,
}

struct Lower {
    id: LowerNodeId,
    device: DeviceId,
    target: LowerSyncTarget,
}

struct Bench {
    store: Arc<Store>,
    schema: Arc<YangContext>,
    clock: AtomicU64,
}

impl Bench {
    fn new() -> Bench {
        Bench {
            store: Arc::new(ok(Store::in_memory(), "store")),
            schema: schema(),
            clock: AtomicU64::new(1),
        }
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp(1_700_000_000_000 + self.clock.fetch_add(1, Ordering::Relaxed))
    }

    fn lsa(&self) -> LsaSync {
        LsaSync::new(Arc::clone(&self.store))
    }

    /// Declares a lower node in the top inventory, optionally with a kept copy of its service data.
    fn node(&self, copy: Option<&[(&str, u32)]>) -> Lower {
        let id = node_id(&random("n"));
        let device = ok(id.to_device_id(), "device id");
        let record = ok(
            Device::new(
                id.as_str(),
                "127.0.0.1",
                PROFILE,
                CredentialsSource::Environment {
                    user: "NOS_WP1016T_USER".to_owned(),
                    password: "NOS_WP1016T_PASSWORD".to_owned(),
                },
                FINGERPRINT,
            ),
            "device record",
        );
        ok(
            Inventory::on(&self.store).add(record, &[PROFILE.to_owned()], "seed", self.timestamp()),
            "inventory add",
        );
        if let Some(items) = copy {
            let empty = DataTree::new(Arc::clone(&self.schema));
            let difference = ok(diff(&empty, &tree_of(&self.schema, items)), "seed diff");
            let mut tx = ok(self.store.writing(), "seed transaction");
            ok(
                tx.add(DeviceChange::Config {
                    device: device.clone(),
                    base: None,
                    difference,
                }),
                "seed add",
            );
            ok(
                tx.validate("seed".to_owned(), "seed copy".to_owned(), self.timestamp()),
                "seed commit",
            );
        }
        let target = LowerSyncTarget {
            lower_node: id.clone(),
            device_id: device.clone(),
            schema: Arc::clone(&self.schema),
            service_filter_xml: format!("<svc xmlns=\"{NS}\"/>"),
            default_mode: DefaultMode::Reduce,
            locked: false,
        };
        Lower { id, device, target }
    }

    fn state(&self, device: &DeviceId) -> State {
        State {
            last: ok(self.store.last_commit(), "last commit"),
            commits: ok(self.store.log(&LogFilter::default()), "log").len(),
            copy: ok(self.store.read_config(device, &self.schema), "read config")
                .map(|c| (c.version, c.tree)),
        }
    }

    fn options(&self) -> SyncOptions {
        SyncOptions {
            author: random("author-"),
            timestamp: self.timestamp(),
            ..SyncOptions::default()
        }
    }
}

fn targets(nodes: &[&Lower]) -> Vec<LowerSyncTarget> {
    nodes.iter().map(|n| n.target.clone()).collect()
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn lsy_sync_from_replaces_the_top_copy_of_the_lower_service_data() {
    // exigence: NSO-DEVICE-SYNCFROM-01
    let bench = Bench::new();
    let (a, b, c) = (random("a"), random("b"), random("c"));
    let lower = bench.node(Some(&[(&a, 1), (&b, 2)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[(&a, 10), (&c, 3)]);
    let before = bench.state(&lower.device);
    let options = bench.options();

    let report = ok(
        bench
            .lsa()
            .sync_from(&fake, &targets(&[&lower]), &options)
            .await,
        "sync_from",
    );

    let entry = present(
        report.nodes.iter().find(|n| n.lower_node == lower.id),
        "node entry",
    );
    let commit = present(entry.commit, "a commit was written");
    assert!(!entry.unchanged);
    assert_eq!(entry.status, LowerSyncStatus::InSync);
    assert_eq!(entry.summary.modifies, 1, "value of a changed");
    assert_eq!(entry.summary.created_items, 1, "c added");
    assert_eq!(entry.summary.deleted_items, 1, "b removed");
    let after = bench.state(&lower.device);
    assert_eq!(after.commits, before.commits + 1, "one more commit");
    assert_eq!(after.last, Some(commit));
    let copy = present(after.copy, "kept copy");
    assert_eq!(
        copy.1,
        tree_of(&bench.schema, &[(&a, 10), (&c, 3)]),
        "the top copy is the lower data"
    );
    let filter = LogFilter {
        device: Some(lower.device.clone()),
        ..LogFilter::default()
    };
    let log = ok(bench.store.log(&filter), "log of the lower node");
    assert_eq!(log[0].number_value, commit, "most recent first");
    assert_eq!(log[0].author, options.author, "author is the caller");
}

#[tokio::test]
async fn lsy_check_sync_is_in_sync_when_the_lower_service_data_is_equal() {
    // exigence: NSO-DEVICE-CHECKSYNC-03
    let bench = Bench::new();
    let (a, b) = (random("a"), random("b"));
    let lower = bench.node(Some(&[(&a, 1), (&b, 2)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[(&b, 2), (&a, 1)]);
    let before = bench.state(&lower.device);

    let report = ok(
        bench
            .lsa()
            .check_sync(&fake, &targets(&[&lower]), &bench.options())
            .await,
        "check_sync",
    );

    let entry = present(
        report.nodes.iter().find(|n| n.lower_node == lower.id),
        "node entry",
    );
    assert_eq!(entry.status, LowerSyncStatus::InSync);
    assert_eq!(entry.summary.modifies, 0);
    assert_eq!(entry.summary.created_items, 0);
    assert_eq!(entry.summary.deleted_items, 0);
    assert_eq!(
        bench.state(&lower.device),
        before,
        "check-sync writes nothing"
    );
    assert!(report.devices.is_empty(), "shallow mode: no device lines");
}

#[tokio::test]
async fn lsy_check_sync_is_out_of_sync_after_a_change_made_on_the_lower_node() {
    // exigence: NSO-DEVICE-CHECKSYNC-05
    let bench = Bench::new();
    let (a, b) = (random("a"), random("b"));
    let lower = bench.node(Some(&[(&a, 1), (&b, 2)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[(&a, 1), (&b, 99)]);
    let before = bench.state(&lower.device);

    let report = ok(
        bench
            .lsa()
            .check_sync(&fake, &targets(&[&lower]), &bench.options())
            .await,
        "check_sync",
    );

    let entry = present(
        report.nodes.iter().find(|n| n.lower_node == lower.id),
        "node entry",
    );
    assert_eq!(entry.status, LowerSyncStatus::OutOfSync);
    assert_eq!(entry.summary.modifies, 1, "the changed value is the gap");
    assert_eq!(entry.summary.created_items, 0);
    assert_eq!(entry.summary.deleted_items, 0);
    let lines = report.format_lines();
    assert!(lines.contains(lower.id.as_str()), "node named: {lines}");
    assert!(lines.contains("out-of-sync"), "state shown: {lines}");
    assert_eq!(
        bench.state(&lower.device),
        before,
        "the kept copy is left as it was"
    );
}

#[tokio::test]
async fn lsy_compare_config_reads_as_what_to_do_in_the_top_to_join_the_lower_node() {
    // exigence: NSO-DEVICE-COMPARE-02
    let bench = Bench::new();
    let (only_top, only_lower, common) = (random("t"), random("l"), random("c"));
    let differing = bench.node(Some(&[(&only_top, 1), (&common, 5)]));
    let equal = bench.node(Some(&[(&common, 5)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&differing.id, &[(&only_lower, 2), (&common, 5)]);
    fake.script_config(&equal.id, &[(&common, 5)]);

    let report = ok(
        bench
            .lsa()
            .compare_config(&fake, &targets(&[&differing, &equal]), &bench.options())
            .await,
        "compare_config",
    );

    let entry = present(
        report.nodes.iter().find(|n| n.lower_node == differing.id),
        "differing node",
    );
    assert_eq!(entry.status, LowerSyncStatus::OutOfSync);
    let added: Vec<&str> = entry
        .diff_text
        .lines()
        .filter(|l| l.starts_with('+'))
        .collect();
    let removed: Vec<&str> = entry
        .diff_text
        .lines()
        .filter(|l| l.starts_with('-'))
        .collect();
    assert!(
        added.iter().any(|l| l.contains(&only_lower)),
        "'+' lines are what the top lacks: {}",
        entry.diff_text
    );
    assert!(
        removed.iter().any(|l| l.contains(&only_top)),
        "'-' lines are what the top must drop: {}",
        entry.diff_text
    );
    assert!(!added.iter().any(|l| l.contains(&only_top)));
    assert!(!removed.iter().any(|l| l.contains(&only_lower)));
    assert!(
        !entry.diff_text.contains(&common),
        "common data is not listed"
    );
    let same = present(
        report.nodes.iter().find(|n| n.lower_node == equal.id),
        "equal node",
    );
    assert_eq!(same.status, LowerSyncStatus::InSync);
    assert!(same.diff_text.is_empty(), "no gap, no text");
}

#[tokio::test]
async fn lsy_deep_check_sync_reports_the_devices_below_as_node_slash_device() {
    // exigence: NSO-TXN-PARAM-09
    let bench = Bench::new();
    let (d1, d2) = (random("dev1-"), random("dev2-"));
    let lower = bench.node(Some(&[("x", 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[("x", 1)]);
    fake.script_action(
        &lower.id,
        LowerDeviceActionKind::CheckSync,
        vec![
            device_result(&d1, LowerSyncStatus::InSync, None),
            device_result(&d2, LowerSyncStatus::OutOfSync, None),
        ],
    );
    let options = SyncOptions {
        deep: true,
        ..bench.options()
    };

    let report = ok(
        bench
            .lsa()
            .check_sync(&fake, &targets(&[&lower]), &options)
            .await,
        "deep check_sync",
    );

    assert_eq!(report.devices.len(), 2, "one line per device below");
    for (device, status) in [
        (&d1, LowerSyncStatus::InSync),
        (&d2, LowerSyncStatus::OutOfSync),
    ] {
        let entry = present(
            report.devices.iter().find(|e| &e.device == device),
            "device entry",
        );
        assert_eq!(entry.qualified_name, format!("{}/{device}", lower.id));
        assert_eq!(entry.lower_node, lower.id);
        assert_eq!(entry.status, status);
    }
    let lines = report.format_lines();
    assert!(lines.contains(&format!("{}/{d1}", lower.id)), "{lines}");
    assert!(lines.contains(&format!("{}/{d2}", lower.id)), "{lines}");
    assert!(
        fake.events()
            .iter()
            .any(|e| e.starts_with(&format!("devices:check-sync:{}:", lower.id))),
        "the lower node was asked through devices_action"
    );
}

#[tokio::test]
async fn lsy_deep_report_keeps_the_node_state_apart_from_the_device_states() {
    // exigence: NSO-HA-LSA-02
    let bench = Bench::new();
    let (dev_bad, dev_good) = (random("bad-"), random("good-"));
    // Node 1: its own data is equal, but a device below is out of sync.
    let clean_node = bench.node(Some(&[("x", 1)]));
    // Node 2: its own data differs, but all devices below are in sync.
    let drifted_node = bench.node(Some(&[("x", 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&clean_node.id, &[("x", 1)]);
    fake.script_config(&drifted_node.id, &[("x", 2)]);
    fake.script_action(
        &clean_node.id,
        LowerDeviceActionKind::CheckSync,
        vec![device_result(&dev_bad, LowerSyncStatus::OutOfSync, None)],
    );
    fake.script_action(
        &drifted_node.id,
        LowerDeviceActionKind::CheckSync,
        vec![device_result(&dev_good, LowerSyncStatus::InSync, None)],
    );
    let options = SyncOptions {
        deep: true,
        ..bench.options()
    };

    let report = ok(
        bench
            .lsa()
            .check_sync(&fake, &targets(&[&clean_node, &drifted_node]), &options)
            .await,
        "deep check_sync",
    );

    let clean = present(
        report.nodes.iter().find(|n| n.lower_node == clean_node.id),
        "clean node",
    );
    assert_eq!(
        clean.status,
        LowerSyncStatus::InSync,
        "a device below out of sync does not alter the node"
    );
    let drifted = present(
        report
            .nodes
            .iter()
            .find(|n| n.lower_node == drifted_node.id),
        "drifted node",
    );
    assert_eq!(
        drifted.status,
        LowerSyncStatus::OutOfSync,
        "devices below in sync do not hide the node's own gap"
    );
    let bad = present(
        report.devices.iter().find(|e| e.device == dev_bad),
        "bad device",
    );
    assert_eq!(bad.status, LowerSyncStatus::OutOfSync);
    assert_eq!(bad.lower_node, clean_node.id);
    let good = present(
        report.devices.iter().find(|e| e.device == dev_good),
        "good device",
    );
    assert_eq!(good.status, LowerSyncStatus::InSync);
    assert_eq!(good.lower_node, drifted_node.id);
}

#[tokio::test]
async fn lsy_deep_compare_config_prefixes_the_device_names_with_the_lower_node() {
    // exigence: NSO-DEVICE-COMPARE-01
    let bench = Bench::new();
    let (d1, d2) = (random("dev1-"), random("dev2-"));
    let (marker1, marker2) = (random("m1-"), random("m2-"));
    let lower = bench.node(Some(&[("x", 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[("x", 1)]);
    fake.script_action(
        &lower.id,
        LowerDeviceActionKind::CompareConfig,
        vec![
            device_result(
                &d1,
                LowerSyncStatus::OutOfSync,
                Some(&format!("+ /iface/{marker1}\n")),
            ),
            device_result(
                &d2,
                LowerSyncStatus::OutOfSync,
                Some(&format!("- /iface/{marker2}\n")),
            ),
        ],
    );
    let options = SyncOptions {
        deep: true,
        ..bench.options()
    };

    let report = ok(
        bench
            .lsa()
            .compare_config(&fake, &targets(&[&lower]), &options)
            .await,
        "deep compare_config",
    );

    assert_eq!(report.devices.len(), 2);
    let first = present(report.devices.iter().find(|e| e.device == d1), "device 1");
    assert_eq!(first.qualified_name, format!("{}/{d1}", lower.id));
    assert_eq!(first.lower_node, lower.id);
    assert!(first.diff_text.contains(&marker1), "{}", first.diff_text);
    assert!(!first.diff_text.contains(&marker2));
    let second = present(report.devices.iter().find(|e| e.device == d2), "device 2");
    assert_eq!(second.qualified_name, format!("{}/{d2}", lower.id));
    assert!(second.diff_text.contains(&marker2), "{}", second.diff_text);
    let text = report.format_text();
    assert!(text.contains(&format!("{}/{d1}", lower.id)), "{text}");
    assert!(text.contains(&format!("{}/{d2}", lower.id)), "{text}");
    assert!(text.contains(&marker1) && text.contains(&marker2), "{text}");
    let node = present(
        report.nodes.iter().find(|n| n.lower_node == lower.id),
        "node entry",
    );
    assert_eq!(node.status, LowerSyncStatus::InSync);
    assert!(
        node.diff_text.is_empty(),
        "device diffs never leak into the node's own diff"
    );
}

#[tokio::test]
async fn lsy_unreachable_lower_node_is_unknown_and_does_not_stop_the_others() {
    // exigence: NSO-DEVICE-CHECKSYNC-04
    let bench = Bench::new();
    let (a, b) = (random("a"), random("b"));
    let down = bench.node(Some(&[(&a, 1)]));
    let up = bench.node(Some(&[(&a, 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_unreachable(&down.id, "connection refused");
    fake.script_config(&up.id, &[(&a, 1), (&b, 2)]);
    let all = targets(&[&down, &up]);

    let report = ok(
        bench.lsa().check_sync(&fake, &all, &bench.options()).await,
        "check_sync with an unreachable node",
    );

    assert_eq!(report.nodes.len(), 2, "both nodes are reported");
    let unreachable = present(
        report.nodes.iter().find(|n| n.lower_node == down.id),
        "unreachable node",
    );
    assert_eq!(unreachable.status, LowerSyncStatus::Unknown);
    let reason = present(unreachable.reason.as_ref(), "reason of the unknown state");
    assert!(reason.len() <= MAX_SYNC_REASON_BYTES);
    let reached = present(
        report.nodes.iter().find(|n| n.lower_node == up.id),
        "reachable node",
    );
    assert_eq!(reached.status, LowerSyncStatus::OutOfSync);

    // The same holds for `sync-from`: the reachable node is written, the other one untouched.
    let down_before = bench.state(&down.device);
    let synced = ok(
        bench.lsa().sync_from(&fake, &all, &bench.options()).await,
        "sync_from with an unreachable node",
    );
    let unreachable = present(
        synced.nodes.iter().find(|n| n.lower_node == down.id),
        "unreachable node",
    );
    assert_eq!(unreachable.status, LowerSyncStatus::Unknown);
    assert!(unreachable.commit.is_none());
    let reached = present(
        synced.nodes.iter().find(|n| n.lower_node == up.id),
        "reachable node",
    );
    assert!(reached.commit.is_some(), "the other node was processed");
    assert_eq!(
        bench.state(&down.device).copy,
        down_before.copy,
        "the unreachable node's copy is untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsy_sync_from_all_starts_every_lower_node_before_any_returns() {
    // exigence: NSO-DEVICE-SYNCFROM-11
    const NODES: usize = 3;
    let bench = Bench::new();
    let lowers: Vec<Lower> = (0..NODES).map(|_| bench.node(Some(&[("x", 1)]))).collect();
    let fake = Fake::with_rendezvous(&bench.store, NODES);
    for lower in &lowers {
        fake.script_config(&lower.id, &[("x", 2)]);
    }
    let all: Vec<LowerSyncTarget> = lowers.iter().map(|l| l.target.clone()).collect();
    let options = SyncOptions {
        selection_all: true,
        ..bench.options()
    };
    let lsa = bench.lsa();

    // The barrier only opens when all nodes are in flight at once. A sequential
    // implementation never opens it; the timeout is only a deadlock guard.
    let outcome = tokio::time::timeout(
        Duration::from_secs(60),
        lsa.sync_from(&fake, &all, &options),
    )
    .await;

    let report = ok(
        present(
            outcome.ok(),
            "sync_from deadlocked: lower nodes are not started in parallel",
        ),
        "sync_from",
    );
    let rendezvous = present(fake.rendezvous.as_ref(), "rendezvous");
    assert_eq!(rendezvous.started.load(Ordering::SeqCst), NODES);
    assert_eq!(report.nodes.len(), NODES);
    for lower in &lowers {
        let entry = present(
            report.nodes.iter().find(|n| n.lower_node == lower.id),
            "node entry",
        );
        assert!(entry.commit.is_some(), "node {} synced", lower.id);
    }
    let free = ok(rendezvous.store_free.lock(), "probe lock").clone();
    assert_eq!(free.len(), NODES);
    assert!(
        free.iter().all(|f| *f),
        "the top store stayed writable while the lower nodes were being called"
    );
}

#[tokio::test]
async fn lsy_deep_sync_from_syncs_the_devices_below_before_the_top_copy() {
    // exigence: NSO-DEVICE-SYNCFROM-07
    let bench = Bench::new();
    let d1 = random("dev1-");
    let lower = bench.node(Some(&[("x", 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[("x", 2)]);
    fake.script_action(
        &lower.id,
        LowerDeviceActionKind::SyncFrom,
        vec![device_result(&d1, LowerSyncStatus::InSync, None)],
    );
    let before = bench.state(&lower.device);
    let mut options = SyncOptions {
        deep: true,
        ..bench.options()
    };
    options
        .lower_devices
        .insert(lower.id.clone(), vec![d1.clone()]);

    let report = ok(
        bench
            .lsa()
            .sync_from(&fake, &targets(&[&lower]), &options)
            .await,
        "deep sync_from",
    );

    let events = fake.events();
    let node = lower.id.as_str();
    let devices_at = present(
        events
            .iter()
            .position(|e| e == &format!("devices:sync-from:{node}:{d1}")),
        "devices_action(sync-from) restricted to the requested subset",
    );
    let read_at = present(
        events
            .iter()
            .position(|e| e.starts_with(&format!("read:{node}:"))),
        "read of the lower service data",
    );
    assert!(
        devices_at < read_at,
        "devices first, then the top copy: {events:?}"
    );
    let last_at_read = before.last.map_or(0, |c| c.0);
    assert_eq!(
        events[read_at],
        format!("read:{node}:{last_at_read}"),
        "the top copy was not yet written when the lower data was read"
    );
    let after = bench.state(&lower.device);
    assert_eq!(
        after.commits,
        before.commits + 1,
        "then the top copy is written"
    );
    assert_eq!(
        present(after.copy, "kept copy").1,
        tree_of(&bench.schema, &[("x", 2)])
    );
    assert!(report.devices.iter().any(|e| e.device == d1
        && e.qualified_name == format!("{node}/{d1}")
        && e.status == LowerSyncStatus::InSync));
}

#[tokio::test]
async fn lsy_locked_lower_node_is_skipped_by_the_all_selection() {
    // exigence: NSO-DEVICE-SYNCFROM-02
    let bench = Bench::new();
    let locked = bench.node(Some(&[("x", 1)]));
    let free = bench.node(Some(&[("x", 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&locked.id, &[("x", 5)]);
    fake.script_config(&free.id, &[("x", 6)]);
    let mut all = targets(&[&locked, &free]);
    all[0].locked = true;
    let options = SyncOptions {
        selection_all: true,
        ..bench.options()
    };
    let locked_before = bench.state(&locked.device);

    let report = ok(
        bench.lsa().sync_from(&fake, &all, &options).await,
        "sync_from all",
    );

    let skipped = present(
        report.nodes.iter().find(|n| n.lower_node == locked.id),
        "locked node entry",
    );
    assert_eq!(skipped.status, LowerSyncStatus::Locked, "it says so");
    assert!(skipped.commit.is_none());
    assert!(skipped.reason.is_some(), "a reason is given");
    assert_eq!(
        bench.state(&locked.device).copy,
        locked_before.copy,
        "the locked node's copy is untouched"
    );
    assert!(
        !fake
            .events()
            .iter()
            .any(|e| e.starts_with(&format!("read:{}:", locked.id))),
        "the locked node is not even called"
    );
    let done = present(
        report.nodes.iter().find(|n| n.lower_node == free.id),
        "free node entry",
    );
    assert!(done.commit.is_some(), "the other node is synced");
}

#[tokio::test]
async fn lsy_sync_from_dry_run_writes_nothing() {
    // exigence: NSO-DEVICE-SYNCFROM-05
    let bench = Bench::new();
    let (a, b) = (random("a"), random("b"));
    let lower = bench.node(Some(&[(&a, 1)]));
    let fake = Fake::new(&bench.store);
    fake.script_config(&lower.id, &[(&a, 7), (&b, 2)]);
    fake.script_action(
        &lower.id,
        LowerDeviceActionKind::SyncFrom,
        vec![device_result(
            &random("dev-"),
            LowerSyncStatus::InSync,
            None,
        )],
    );
    let before = bench.state(&lower.device);
    let options = SyncOptions {
        dry_run: true,
        deep: true,
        ..bench.options()
    };

    let report = ok(
        bench
            .lsa()
            .sync_from(&fake, &targets(&[&lower]), &options)
            .await,
        "dry-run sync_from",
    );

    let entry = present(
        report.nodes.iter().find(|n| n.lower_node == lower.id),
        "node entry",
    );
    assert!(entry.commit.is_none(), "no commit in dry-run");
    assert!(!entry.unchanged);
    assert_eq!(
        entry.summary.modifies, 1,
        "what would be written: a changed"
    );
    assert_eq!(
        entry.summary.created_items, 1,
        "what would be written: b added"
    );
    assert_eq!(
        bench.state(&lower.device),
        before,
        "the top store is untouched"
    );
    assert!(
        !fake
            .events()
            .iter()
            .any(|e| e.starts_with("devices:sync-from")),
        "the devices below are not synced either: {:?}",
        fake.events()
    );
}
