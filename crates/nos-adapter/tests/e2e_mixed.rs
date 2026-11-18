//! End-to-end tests of J11 (WP1129): atomic transactions that mix a NETCONF router and devices
//! managed through adapters, with a failure and the return of both sides.
//!
//! The devices are the loopback simulators of `nos-testkit` (NETCONF router, `SimCli`, `SimTl1`,
//! `SimRestconf`), the scripted `nos-mock-adapter` process (one process per package, started by the
//! real `AdapterSupervisor`) and the Python example adapter. Every participant handed to the
//! transaction comes from the `AdapterRegistry` (stored-copy check of the synchronization, real
//! `Prepare` / `Commit` / `Abort` / `Revert` calls over gRPC or in process); a thin recording wrapper
//! (`common::Tap`) journals the calls the engine makes. The independent oracles are the NETCONF
//! simulator log and running datastore, the live configuration read through the adapter, the
//! simulators' own journals and the store.
//!
//! Choices made where the contract leaves room (also listed in `agentwork/reports/wp1129.md`):
//!
//! - the commit order is the one of the contract (NETCONF first, then the participants by guarantee
//!   difficulty, then by name), so a scenario that needs an adapter to be reverted makes a *later*
//!   participant fail its commit;
//! - an adapter with inverse commands is undone by its own `Revert` (the mock applies the inverses);
//! - out-of-band changes of a device go through its adapter backend, outside any NOS transaction;
//! - the crash of the server is simulated the way the store shows it: an open start marker, with the
//!   device left in a state NOS did not record.
//!
//! Every test re-runs its own binary with the credential variables set (see `common`).

// `common` is shared by two test binaries; each one uses a part of it.
#[allow(dead_code)]
mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::{
    AdapterDevice, AdapterDir, Bench, Ids, NetconfSpec, PackageSpec, R, Resync, Runtime, Sinks,
    compile, config_departure, config_of, device_name, failure, guard, json_tree, lock, logs,
    netconf_tree, ops_of, parent_or_child, rnd, same, section, succeeded, version_of, write_marker,
};
use nos_adapter::backend::{Change, ChangeOp};
use nos_adapter::events::{AlarmSink, EventSink, HubConfig, NotificationHub};
use nos_adapter::mock::{
    MockCapabilitiesSpec, MockFailPoint, MockFaultSpec, MockNotificationSpec, MockScript,
};
use nos_adapter::supervisor::AdapterStatus;
use nos_adapter::sync::{CheckSyncStatus, check_sync, compare_config, sync_from};
use nos_data::tree::DataTree;
use nos_devices::alarms::AlarmSeverity;
use nos_devices::drifts::SyncState;
use nos_store::engine::Timestamp;
use nos_testkit::sim_cli::{SimCli, SimCliConfig, SimCliHandle, SimCliTransportMode};
use nos_testkit::sim_restconf::{SimRestconf, SimRestconfConfig, SimRestconfHandle};
use nos_testkit::sim_tl1::{SimTl1, SimTl1Config, SimTl1Handle, SimulatedFailure};
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_txn::participant::{ExternalParticipant, Guarantee, RollbackStrategy};
use nos_txn::plan::PlanFingerprint;
use nos_txn::tracked::{IdTransaction, start_message, unfinished_transactions};
use nos_txn::transaction::resume_transactions;
use nos_yang::context::YangContext;
use serde_json::{Value, json};
use tokio::sync::Notify;

/// Runs the test body in a child process that holds the credential variables.
macro_rules! child {
    ($name:expr) => {
        match parent_or_child($name)? {
            Some(ids) => ids,
            None => return Ok(()),
        }
    };
}

// ------------------------------------------------------------------ the scripted adapter

const MOCK_YANG: &str = r#"module example-wp1129 {
  yang-version 1.1;
  namespace "urn:example:wp1129";
  prefix ex;
  container system {
    leaf name { type string; }
    leaf contact { type string; }
    leaf location { type string; }
  }
}
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// Atomic commit, native rollback: `Guarantee::TwoPhase`.
    Transactional,
    /// No atomic commit, rollback by inverse commands.
    Inverse,
    /// No atomic commit, no rollback.
    NoRollback,
}

/// One scripted adapter package and the devices it serves.
struct MockPack {
    name: String,
    flavor: Flavor,
    devices: Vec<String>,
    faults: Vec<MockFailPoint>,
    notifications: Vec<MockNotificationSpec>,
    crash_on: Option<String>,
}

impl MockPack {
    fn new(name: &str, flavor: Flavor, devices: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            flavor,
            devices: devices.iter().map(|d| (*d).to_owned()).collect(),
            faults: Vec::new(),
            notifications: Vec::new(),
            crash_on: None,
        }
    }

    fn with_fault(mut self, rpc: &str, device: &str, effect: &str) -> Self {
        self.faults.push(MockFailPoint {
            rpc: rpc.to_owned(),
            device: Some(device.to_owned()),
            nth: 1,
            fault: MockFaultSpec {
                code: "REJECTED_BY_DEVICE".to_owned(),
                message: "refused for the test".to_owned(),
                effect: effect.to_owned(),
                retryable: false,
            },
        });
        self
    }
}

fn mock_cfg(name: &str, contact: &str) -> Value {
    json!({ "example-wp1129:system": { "name": name, "contact": contact } })
}

fn contact_of(device: &str) -> String {
    format!("c-{device}")
}

fn mock_initial(device: &str) -> Value {
    mock_cfg(&format!("init-{device}"), &contact_of(device))
}

fn mock_spec(pack: &MockPack) -> PackageSpec {
    let capabilities = match pack.flavor {
        Flavor::Transactional => MockCapabilitiesSpec::default(),
        Flavor::Inverse => MockCapabilitiesSpec {
            atomic_commit: false,
            rollback: "inverse_commands".to_owned(),
            ..MockCapabilitiesSpec::default()
        },
        Flavor::NoRollback => MockCapabilitiesSpec {
            atomic_commit: false,
            rollback: "none".to_owned(),
            ..MockCapabilitiesSpec::default()
        },
    };
    let mut script = MockScript {
        capabilities: MockCapabilitiesSpec {
            notifications: !pack.notifications.is_empty(),
            ..capabilities
        },
        fail_points: pack.faults.clone(),
        notifications: pack.notifications.clone(),
        ..MockScript::default()
    };
    script.chaos.crash_on_call = pack.crash_on.clone();
    for device in &pack.devices {
        script.devices.insert(
            device.clone(),
            nos_adapter::mock::MockDeviceSpec {
                config: mock_initial(device),
                state: json!({}),
            },
        );
    }
    PackageSpec {
        name: pack.name.clone(),
        runtime: Runtime::Mock(Box::new(script)),
        yang: vec![("example-wp1129.yang".to_owned(), MOCK_YANG.to_owned())],
        files: Vec::new(),
    }
}

fn mock_device(package: &str, name: &str, schema: &Arc<YangContext>) -> AdapterDevice {
    AdapterDevice {
        name: name.to_owned(),
        package: package.to_owned(),
        schema: Arc::clone(schema),
        address: "192.0.2.10".to_owned(),
        port: 22,
        settings: json!({}),
        host_fingerprint: None,
        secrets: Vec::new(),
    }
}

/// A NETCONF router (or more) and scripted adapter devices, all synchronized.
struct Lab {
    bench: Bench,
    schema: Arc<YangContext>,
}

async fn mock_lab(
    ids: &Ids,
    routers: Vec<NetconfSpec>,
    packs: &[MockPack],
    fast_restarts: bool,
) -> R<Lab> {
    let mut dir = AdapterDir::new()?;
    dir.fast_restarts = fast_restarts;
    for pack in packs {
        dir.write_package(&mock_spec(pack))?;
    }
    let bench = Bench::create(ids, routers, Some(dir)).await?;
    let schema = compile(MOCK_YANG)?;
    for pack in packs {
        if pack.crash_on.is_some() {
            continue;
        }
        for device in &pack.devices {
            bench
                .add_adapter_device(mock_device(&pack.name, device, &schema), true)
                .await?;
        }
    }
    bench.settle()?;
    Ok(Lab { bench, schema })
}

impl Lab {
    fn router_wanted(&self, description: &str) -> R<DataTree> {
        netconf_tree(&self.bench.netconf_schema, &config_of(description))
    }

    fn router_departure(&self) -> R<DataTree> {
        netconf_tree(&self.bench.netconf_schema, &config_departure())
    }

    fn mock_wanted(&self, device: &str) -> R<DataTree> {
        json_tree(&self.schema, &mock_cfg(&rnd("new")?, &contact_of(device)))
    }

    fn mock_initial_tree(&self, device: &str) -> R<DataTree> {
        json_tree(&self.schema, &mock_initial(device))
    }

    /// Nothing durable happened: router, copies and external targets are as at the start.
    async fn assert_untouched(&self, router: &str, mocks: &[&str]) -> R {
        let bench = &self.bench;
        assert!(same(
            &bench.router_running(router)?,
            &self.router_departure()?
        )?);
        assert!(same(
            &bench.router_copy(router)?,
            &self.router_departure()?
        )?);
        for mock in mocks {
            assert!(
                same(&bench.live(mock).await?, &self.mock_initial_tree(mock)?)?,
                "{mock}: the live configuration changed"
            );
            assert!(
                same(
                    &bench.copy(mock, &self.schema)?.tree,
                    &self.mock_initial_tree(mock)?
                )?,
                "{mock}: the stored copy changed"
            );
        }
        assert!(bench.commits_config()?.is_empty(), "a config commit exists");
        Ok(())
    }
}

/// Fields of a `TxnError::DeviceFailure`.
fn device_failure(error: &TxnError) -> R<(String, String, EffectOnDevice)> {
    match error {
        TxnError::DeviceFailure {
            device,
            step,
            effect,
            ..
        } => Ok((device.to_string(), step.clone(), *effect)),
        other => Err(format!("DeviceFailure expected, got {other:?}").into()),
    }
}

/// A change of a leaf of the scripted device made through its adapter, outside any transaction.
async fn oob_merge(bench: &Bench, package: &str, device: &str, leaf: &str, value: &str) -> R {
    let backend = bench.backend(package).await?;
    let tx = rnd("oob")?;
    let change = Change {
        path: format!("/example-wp1129:system/{leaf}"),
        op: ChangeOp::Merge,
        value_json: json!(value).to_string(),
        order: 0,
    };
    let plan = guard(backend.prepare(device, &tx, &[change], None, false)).await??;
    guard(backend.commit(device, &tx, &plan.token)).await??;
    Ok(())
}

fn pid_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    match stat.rsplit_once(')') {
        Some((_, rest)) => {
            let state = rest.trim_start().chars().next();
            state != Some('Z') && state != Some('X')
        }
        None => false,
    }
}

// ------------------------------------------------------------------ transactional scenarios

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_mixed_netconf_and_adapter_commit_succeeds_with_one_store_commit() -> R {
    let ids = child!("e2e_mixed_netconf_and_adapter_commit_succeeds_with_one_store_commit");
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&m1])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    let (wanted_n, wanted_m) = (lab.router_wanted(&rnd("net")?)?, lab.mock_wanted(&m1)?);
    let txn = bench.transaction(&[(&n1, wanted_n.clone()), (&m1, wanted_m.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    let report = succeeded(outcome)?;

    let version = version_of(&report)?;
    let commits = bench.commits_config()?;
    assert_eq!(commits.len(), 1, "one single store commit");
    assert_eq!(commits[0].number_value, version);
    assert!(commits[0].devices.contains(&bench.id(&n1)?));
    assert!(commits[0].devices.contains(&bench.id(&m1)?));
    assert!(same(&bench.router_copy(&n1)?, &wanted_n)?);
    assert!(same(&bench.copy(&m1, &lab.schema)?.tree, &wanted_m)?);
    assert_eq!(bench.copy(&m1, &lab.schema)?.version, version);
    assert!(same(&bench.router_running(&n1)?, &wanted_n)?);
    assert!(same(&bench.live(&m1).await?, &wanted_m)?);
    assert_eq!(bench.journal.flow(&m1), ["prepare", "commit"]);
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_adapter_prepare_failure_leaves_netconf_and_store_unchanged() -> R {
    let ids = child!("e2e_adapter_prepare_failure_leaves_netconf_and_store_unchanged");
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    // `schedule` makes the first (dry-run) `Prepare`; the second one is the real preparation.
    let mut pack =
        MockPack::new("pk", Flavor::Transactional, &[&m1]).with_fault("Prepare", &m1, "UNCHANGED");
    if let Some(point) = pack.faults.first_mut() {
        point.nth = 2;
    }
    let lab = mock_lab(&ids, vec![NetconfSpec::new(&n1)], &[pack], false).await?;
    let bench = &lab.bench;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&m1, lab.mock_wanted(&m1)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;

    let (device, step, effect) = device_failure(&error)?;
    assert_eq!((device.as_str(), step.as_str()), (m1.as_str(), "prepare"));
    assert_eq!(effect, EffectOnDevice::Unchanged);
    assert!(!bench.journal.any_of(&["commit", "revert"]));
    assert!(
        !ops_of(bench.sim(&n1)?)
            .iter()
            .any(|o| o == "commit-confirmation"),
        "the router never receives its final confirmation"
    );
    lab.assert_untouched(&n1, &[&m1]).await
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_adapter_commit_failure_reverts_the_netconf_router_and_the_other_adapter() -> R {
    let ids = child!("e2e_adapter_commit_failure_reverts_the_netconf_router_and_the_other_adapter");
    let (n1, dev_a, mz) = (device_name("na")?, device_name("ma")?, device_name("mz")?);
    // Equal guarantees are committed in the order of the names: `ma` is committed, then `mz` fails.
    let pack = MockPack::new("pk", Flavor::Transactional, &[&dev_a, &mz]).with_fault(
        "Commit",
        &mz,
        "UNCHANGED",
    );
    let lab = mock_lab(&ids, vec![NetconfSpec::new(&n1)], &[pack], false).await?;
    let bench = &lab.bench;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&dev_a, lab.mock_wanted(&dev_a)?),
        (&mz, lab.mock_wanted(&mz)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;

    let (device, step, effect) = device_failure(&error)?;
    assert_eq!((device.as_str(), step.as_str()), (mz.as_str(), "commit"));
    assert_eq!(effect, EffectOnDevice::Unchanged);
    assert_eq!(bench.journal.flow(&dev_a), ["prepare", "commit", "revert"]);
    let flow = bench.journal.flow(&mz);
    assert_eq!(&flow[..2], ["prepare", "commit"]);
    assert!(
        !flow.contains(&"revert"),
        "nothing to undo on {mz}: {flow:?}"
    );
    lab.assert_untouched(&n1, &[&dev_a, &mz]).await
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_netconf_failure_aborts_the_adapter_preparations() -> R {
    let ids = child!("e2e_netconf_failure_aborts_the_adapter_preparations");
    let (n1, dev_a, mz) = (device_name("na")?, device_name("ma")?, device_name("mz")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1).rejecting_edit_config()],
        &[MockPack::new("pk", Flavor::Transactional, &[&dev_a, &mz])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    // The router only connects once both adapters are prepared: its refusal then finds them prepared.
    let journal = Arc::clone(&bench.journal);
    let (a, z) = (dev_a.clone(), mz.clone());
    bench.retain(
        &n1,
        Arc::new(move || journal.count(&a, "prepare") >= 1 && journal.count(&z, "prepare") >= 1),
    )?;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&dev_a, lab.mock_wanted(&dev_a)?),
        (&mz, lab.mock_wanted(&mz)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let _ = failure(outcome)?;

    for mock in [&dev_a, &mz] {
        assert_eq!(bench.journal.flow(mock), ["prepare", "abort"], "{mock}");
    }
    assert!(!bench.journal.any_of(&["commit", "revert"]));
    lab.assert_untouched(&n1, &[&dev_a, &mz]).await
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_non_transactional_adapter_is_marked_in_the_report_and_undone_by_inverse_commands() -> R
{
    let ids = child!(
        "e2e_non_transactional_adapter_is_marked_in_the_report_and_undone_by_inverse_commands"
    );
    let (n1, m1, m2) = (device_name("na")?, device_name("mi1")?, device_name("mi2")?);
    // Same guarantee, so committed by name: `m1` first, then `m2` fails and `m1` is undone.
    let pack =
        MockPack::new("pi", Flavor::Inverse, &[&m1, &m2]).with_fault("Commit", &m2, "UNCHANGED");
    let lab = mock_lab(&ids, vec![NetconfSpec::new(&n1)], &[pack], false).await?;
    let bench = &lab.bench;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&m1, lab.mock_wanted(&m1)?),
        (&m2, lab.mock_wanted(&m2)?),
    ])?;
    let (plan, outcome) = bench.run(&txn).await?;

    let label = Guarantee::Revertible(RollbackStrategy::InverseCommands).report_label();
    let display = plan.display();
    for mock in [&m1, &m2] {
        assert!(
            section(&display, mock).contains(&label),
            "{mock}: the guarantee {label} is not in its section:\n{display}"
        );
    }
    let error = failure(outcome)?;
    assert_eq!(device_failure(&error)?.0, m2);
    assert_eq!(bench.journal.flow(&m1), ["prepare", "commit", "revert"]);
    lab.assert_untouched(&n1, &[&m1, &m2]).await
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_best_effort_adapter_is_refused_unless_the_transaction_allows_it() -> R {
    let ids = child!("e2e_best_effort_adapter_is_refused_unless_the_transaction_allows_it");
    let (n1, m1) = (device_name("na")?, device_name("mb")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pb", Flavor::NoRollback, &[&m1])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    let requested = [
        (n1.as_str(), lab.router_wanted(&rnd("net")?)?),
        (m1.as_str(), lab.mock_wanted(&m1)?),
    ];

    // Refused by default, with the device named, before anything is sent.
    let txn = bench.transaction(&requested)?;
    let ctx = bench.ctx();
    let options = bench.options();
    let error = match txn.schedule(&ctx, &options) {
        Err(e) => e,
        Ok(plan) => failure(guard(txn.apply(&ctx, &plan, &options)).await?)?,
    };
    match &error {
        TxnError::InvalidSettings { field, reason } => {
            assert_eq!(field, "allow_best_effort");
            assert!(reason.contains(&m1), "the device is named: {reason}");
        }
        other => return Err(format!("InvalidSettings expected, got {other:?}").into()),
    }
    assert!(!bench.journal.any_of(&["prepare", "commit"]));
    assert!(bench.commits_config()?.is_empty());

    // Accepted when the transaction allows it, and marked.
    let allowed = bench.transaction(&requested)?.avec_allow_best_effort(true);
    let (plan, outcome) = bench.run(&allowed).await?;
    succeeded(outcome)?;
    assert!(section(&plan.display(), &m1).contains("best-effort"));
    assert!(same(&bench.live(&m1).await?, &requested[1].1)?);
    assert_eq!(bench.journal.flow(&m1), ["prepare", "commit"]);
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_failed_revert_reports_abandon_incomplete_and_the_device_is_out_of_sync() -> R {
    let ids = child!("e2e_failed_revert_reports_abandon_incomplete_and_the_device_is_out_of_sync");
    let (n1, dev_a, mz) = (device_name("na")?, device_name("ma")?, device_name("mz")?);
    let pack = MockPack::new("pk", Flavor::Transactional, &[&dev_a, &mz])
        .with_fault("Commit", &mz, "UNCHANGED")
        .with_fault("Revert", &dev_a, "UNCERTAIN");
    let lab = mock_lab(&ids, vec![NetconfSpec::new(&n1)], &[pack], false).await?;
    let bench = &lab.bench;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&dev_a, lab.mock_wanted(&dev_a)?),
        (&mz, lab.mock_wanted(&mz)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;

    match &error {
        TxnError::IncompleteAbandon { devices, .. } => {
            assert!(devices.contains(&bench.id(&dev_a)?), "{devices:?}");
        }
        other => return Err(format!("IncompleteAbandon expected, got {other:?}").into()),
    }
    assert!(
        error.to_string().contains(&dev_a),
        "the device is named: {error}"
    );
    let open = unfinished_transactions(&bench.store, Some(&bench.id(&dev_a)?))?;
    assert_eq!(open.len(), 1, "the marker of {dev_a} stays open");

    // The device kept the new values: its fingerprint is no longer the stored one.
    let backend = bench.backend("pk").await?;
    let report = guard(check_sync(
        &*backend,
        &bench.id(&dev_a)?,
        &lab.schema,
        &bench.store,
        false,
        false,
    ))
    .await??;
    assert_eq!(report.status, CheckSyncStatus::OutOfSync, "{report:?}");
    assert!(same(&bench.router_running(&n1)?, &lab.router_departure()?)?);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_adapter_process_killed_between_prepare_and_commit_is_a_clean_failure() -> R {
    let ids = child!("e2e_adapter_process_killed_between_prepare_and_commit_is_a_clean_failure");
    let (n1, m1) = (device_name("na")?, device_name("mk")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&m1])],
        true,
    )
    .await?;
    let bench = &lab.bench;
    let first_pid = *bench
        .adapter_pids()?
        .get("pk")
        .ok_or("the adapter process is running")?;

    // The process dies once the preparation is done.
    let kill = Arc::new(Notify::new());
    let killer = Arc::clone(&kill);
    bench.tap(&m1)?.set_after_prepare(Arc::new(move || {
        let killer = Arc::clone(&killer);
        Box::pin(async move {
            let _ = Command::new("kill")
                .arg("-9")
                .arg(first_pid.to_string())
                .status();
            while pid_alive(first_pid) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            killer.notify_one();
        })
    }));
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&m1, lab.mock_wanted(&m1)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    guard(kill.notified()).await?;

    let (device, step, effect) = device_failure(&error)?;
    assert_eq!((device.as_str(), step.as_str()), (m1.as_str(), "commit"));
    assert_eq!(
        effect,
        EffectOnDevice::Unchanged,
        "nothing reached the adapter"
    );
    assert!(same(&bench.router_running(&n1)?, &lab.router_departure()?)?);
    assert!(bench.commits_config()?.is_empty());

    // The adapter is started again by the supervisor; the server and the other devices live on.
    let backend = guard(async {
        loop {
            if let Ok(backend) = bench.backend("pk").await {
                break backend;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    drop(backend);
    let second_pid = *bench
        .adapter_pids()?
        .get("pk")
        .ok_or("the adapter process runs again")?;
    assert_ne!(first_pid, second_pid, "a new process");
    bench.reconnect_adapter_device(&m1).await?;
    let again = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&m1, lab.mock_wanted(&m1)?),
    ])?;
    let (_, outcome) = bench.run(&again).await?;
    succeeded(outcome)?;
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_server_crash_recovery_marks_the_adapter_device_and_never_guesses() -> R {
    let ids = child!("e2e_server_crash_recovery_marks_the_adapter_device_and_never_guesses");
    let (n1, dev_a, mb) = (device_name("na")?, device_name("ma")?, device_name("mb")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&dev_a, &mb])],
        false,
    )
    .await?;
    let bench = &lab.bench;

    // The server stopped in the middle of a transaction: both devices have an open start marker;
    // `ma` was already changed (its fingerprint is not the recorded one), `mb` was not.
    oob_merge(bench, "pk", &dev_a, "contact", &rnd("moved")?).await?;
    let live_before = bench.live(&dev_a).await?;
    let fingerprint = PlanFingerprint::from_bytes([7; 32]);
    for (number, device) in [(41, &dev_a), (42, &mb)] {
        write_marker(
            &bench.store,
            &start_message(
                IdTransaction::from_value(number),
                &bench.id(device)?,
                &fingerprint,
            ),
            1_700_000_900_000 + number,
        )?;
    }
    assert_eq!(unfinished_transactions(&bench.store, None)?.len(), 2);

    let ctx = bench.ctx();
    let resumed = guard(resume_transactions(&ctx, "alice", false)).await?;
    assert!(resumed.is_ok(), "the resumption failed: {resumed:?}");

    // The fingerprint (or the configuration) of each adapter device was read back.
    for device in [&dev_a, &mb] {
        let reads = bench.journal.count(device, "read_fingerprint")
            + bench.journal.count(device, "read_config");
        assert!(
            reads >= 1,
            "{device}: the device was not read at the resumption"
        );
    }
    // The device that differs stays marked: never guessed, never written.
    let open_a = unfinished_transactions(&bench.store, Some(&bench.id(&dev_a)?))?;
    assert_eq!(open_a.len(), 1, "{dev_a} is left to resolve");
    assert!(same(&bench.live(&dev_a).await?, &live_before)?);
    assert!(
        bench.journal.flow(&dev_a).is_empty(),
        "no write call on {dev_a}: {:?}",
        bench.journal.flow(&dev_a)
    );
    // The device that equals the recorded state is resolved.
    let open_b = unfinished_transactions(&bench.store, Some(&bench.id(&mb)?))?;
    assert!(open_b.is_empty(), "{mb} equals its record: {open_b:?}");
    assert!(bench.journal.flow(&mb).is_empty());
    Ok(())
}

// ------------------------------------------------------------------ synchronization

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_check_sync_after_commit_is_in_sync_and_after_an_out_of_band_change_is_out_of_sync() -> R
{
    let ids = child!(
        "e2e_check_sync_after_commit_is_in_sync_and_after_an_out_of_band_change_is_out_of_sync"
    );
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&m1])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&rnd("net")?)?),
        (&m1, lab.mock_wanted(&m1)?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;

    let backend = bench.backend("pk").await?;
    let id = bench.id(&m1)?;
    let report = guard(check_sync(
        &*backend,
        &id,
        &lab.schema,
        &bench.store,
        false,
        false,
    ))
    .await??;
    assert_eq!(report.status, CheckSyncStatus::InSync, "{report:?}");
    assert!(report.expected_signature.is_some(), "the annex is stored");
    assert_eq!(report.received_signature, report.expected_signature);

    oob_merge(bench, "pk", &m1, "location", &rnd("oob")?).await?;
    let report = guard(check_sync(
        &*backend,
        &id,
        &lab.schema,
        &bench.store,
        false,
        false,
    ))
    .await??;
    assert_eq!(report.status, CheckSyncStatus::OutOfSync, "{report:?}");
    let (received, expected) = (report.received_signature, report.expected_signature);
    assert!(
        received.is_some() && expected.is_some(),
        "both signatures are given"
    );
    assert_ne!(received, expected);
    Ok(())
}

// exigence: NSO-DEVICE-COMPARE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_sync_from_then_compare_config_is_empty() -> R {
    let ids = child!("e2e_sync_from_then_compare_config_is_empty");
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    let dir = AdapterDir::new()?;
    dir.write_package(&mock_spec(&MockPack::new(
        "pk",
        Flavor::Transactional,
        &[&m1],
    )))?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let schema = compile(MOCK_YANG)?;
    bench
        .add_adapter_device(mock_device("pk", &m1, &schema), false)
        .await?;
    oob_merge(&bench, "pk", &m1, "location", &rnd("lab")?).await?;

    let backend = bench.backend("pk").await?;
    let id = bench.id(&m1)?;
    let never = guard(compare_config(&*backend, &id, &schema, &bench.store)).await??;
    assert_eq!(never.state, SyncState::NeverSynced);

    let report = guard(sync_from(
        &*backend,
        &id,
        &schema,
        &bench.store,
        "alice",
        Timestamp(1_700_000_800_000),
        false,
    ))
    .await??;
    assert!(report.version.is_some(), "{report:?}");
    let drift = guard(compare_config(&*backend, &id, &schema, &bench.store)).await??;
    assert_eq!(drift.state, SyncState::InPhase);
    assert!(
        drift.difference.is_empty(),
        "compare-config output is empty"
    );

    oob_merge(&bench, "pk", &m1, "location", &rnd("later")?).await?;
    let drift = guard(compare_config(&*backend, &id, &schema, &bench.store)).await??;
    assert_eq!(drift.state, SyncState::Drift);
    assert!(!drift.difference.is_empty());
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_dry_run_native_shows_the_router_edit_config_and_the_adapter_plan_and_sends_nothing()
-> R {
    let ids = child!(
        "e2e_dry_run_native_shows_the_router_edit_config_and_the_adapter_plan_and_sends_nothing"
    );
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&m1])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    let description = rnd("desc")?;
    let wanted_m = lab.mock_wanted(&m1)?;
    let txn = bench.transaction(&[
        (&n1, lab.router_wanted(&description)?),
        (&m1, wanted_m.clone()),
    ])?;
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = txn.schedule(&ctx, &options)?;
    let again = txn.schedule(&ctx, &options)?;
    assert_eq!(plan.fingerprint, again.fingerprint, "the plan is stable");

    // Nothing was sent: the router saw no change, the adapter only had dry-run preparations.
    let sent = ops_of(bench.sim(&n1)?);
    assert!(
        !sent
            .iter()
            .any(|o| o.starts_with("edit-config") || o.starts_with("commit")),
        "{sent:?}"
    );
    assert!(
        bench.journal.flow(&m1).is_empty(),
        "{:?}",
        bench.journal.flow(&m1)
    );
    assert!(bench.journal.count(&m1, "dry_prepare") >= 1);
    assert!(same(&bench.live(&m1).await?, &lab.mock_initial_tree(&m1)?)?);

    // The plan shows the adapter's native steps and the router's edit.
    let display = plan.display();
    let native = section(&display, &m1);
    assert!(
        native.contains("replace /example-wp1129:system/name"),
        "{display}"
    );
    assert!(section(&display, &n1).contains(&description), "{display}");

    // What is applied is what was shown.
    let mut confirmed = options.clone();
    confirmed.fingerprint_expected = Some(plan.fingerprint);
    let report = succeeded(guard(txn.apply(&ctx, &plan, &confirmed)).await?)?;
    let committed = bench.tap(&m1)?.committed_plans();
    assert_eq!(committed.len(), 1);
    for step in &committed[0] {
        assert!(
            native.contains(step.as_str()),
            "{step} was applied but not shown"
        );
    }
    let edits: Vec<String> = report
        .sent
        .get(&bench.id(&n1)?)
        .map(|messages| {
            messages
                .iter()
                .map(|m| String::from_utf8_lossy(&m.bytes).into_owned())
                .filter(|text| text.contains("edit-config"))
                .collect()
        })
        .unwrap_or_default();
    assert!(!edits.is_empty(), "the router received an edit-config");
    assert!(edits.iter().all(|text| text.contains(&description)));
    assert!(same(&bench.live(&m1).await?, &wanted_m)?);
    Ok(())
}

// ------------------------------------------------------------------ built-in adapters

const CLI_MODEL: &str = r#"
module example-cli-device {
  yang-version 1.1;
  namespace "urn:example:cli-device";
  prefix ecd;
  container system {
    leaf hostname { type string; }
    leaf enable-secret { type string; }
    leaf probe { type string; }
  }
  container routes {
    list route {
      key prefix;
      leaf prefix { type string; }
      leaf via { type string; }
    }
  }
}
"#;

/// The declarative CLI of an invented device, with inverse commands for every rule.
const CLI_DECLARATION: &str = r#"name: @NAME@
prompts: { user: '^\S+>\s?$', privileged: '^\S+#\s?$', config: '^\S+\(config[^)]*\)#\s?$' }
modes: { enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }
errors: ['^% Invalid', '^ERROR:']
ignore: ['^! Last configuration change.*$', '^Uptime: \d+ days$']
command_timeout_ms: 20000
show:
  - path: /example-cli-device:system/hostname
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required HOSTNAME (\S+)

        Start
          ^hostname ${HOSTNAME} -> Record Start
  - path: /example-cli-device:routes/route
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required PREFIX (\S+)
        Value Required VIA (\S+)

        Start
          ^ip route ${PREFIX} ${VIA} -> Record Start
config:
  - path: /example-cli-device:routes/route
    key: prefix
    create: ["ip route {prefix} {via}"]
    delete: ["no ip route {prefix}"]
    inverse: { create: ["no ip route {prefix}"], delete: ["ip route {prefix} {via}"] }
    depends_on: []
  - path: /example-cli-device:system/hostname
    create: ["hostname {value}"]
    delete: ["no hostname"]
    inverse: { create: ["no hostname {value}"], delete: ["hostname {value}"] }
    depends_on: ["/example-cli-device:routes/route"]
  - path: /example-cli-device:system/probe
    create: ["show probe {value}"]
    delete: []
    inverse: { create: ["no show probe {value}"], delete: [] }
    depends_on: ["/example-cli-device:system/hostname"]
  - path: /example-cli-device:system/enable-secret
    create: ["enable secret {value}"]
    delete: ["no enable secret"]
    inverse: { create: ["no enable secret"], delete: ["enable secret {value}"] }
    depends_on: []
leaves: { /example-cli-device:system/enable-secret: { sensitive: true } }
"#;

fn cli_spec(package: &str) -> PackageSpec {
    PackageSpec {
        name: package.to_owned(),
        runtime: Runtime::Builtin("cli"),
        yang: vec![("example-cli-device.yang".to_owned(), CLI_MODEL.to_owned())],
        files: vec![(
            "cli.yaml".to_owned(),
            CLI_DECLARATION.replace("@NAME@", &format!("decl-{package}")),
        )],
    }
}

async fn cli_sim(ids: &Ids) -> R<SimCliHandle> {
    Ok(SimCli::start(SimCliConfig {
        name: rnd("cli")?,
        mode: SimCliTransportMode::Ssh,
        username: ids.user.clone(),
        password: ids.password.clone(),
        ..SimCliConfig::default()
    })
    .await?)
}

fn cli_device(package: &str, name: &str, dir: &Path, sim: &SimCliHandle) -> R<AdapterDevice> {
    Ok(AdapterDevice {
        name: name.to_owned(),
        package: package.to_owned(),
        schema: compile(CLI_MODEL)?,
        address: "127.0.0.1".to_owned(),
        port: sim.address().port(),
        settings: json!({
            "declaration_file": dir.join("cli.yaml").to_string_lossy(),
            "yang_dir": dir.join("yang").to_string_lossy(),
            "transport": "ssh",
            "allow_telnet": false,
        }),
        host_fingerprint: Some(sim.host_key_fingerprint().to_owned()),
        secrets: Vec::new(),
    })
}

fn cli_cfg(hostname: &str, route: (&str, &str), probe: Option<&str>) -> Value {
    let mut system = json!({ "hostname": hostname });
    if let (Some(probe), Some(object)) = (probe, system.as_object_mut()) {
        object.insert("probe".to_owned(), json!(probe));
    }
    json!({
        "example-cli-device:system": system,
        "example-cli-device:routes": { "route": [{ "prefix": route.0, "via": route.1 }] },
    })
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_cli_builtin_device_and_netconf_router_in_one_transaction() -> R {
    let ids = child!("e2e_cli_builtin_device_and_netconf_router_in_one_transaction");
    let (n1, c1) = (device_name("na")?, device_name("cl")?);
    let dir = AdapterDir::new()?;
    dir.write_package(&cli_spec("pcli"))?;
    let package_dir = dir.package_dir("pcli");
    let sim = cli_sim(&ids).await?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let device = cli_device("pcli", &c1, &package_dir, &sim)?;
    let schema = Arc::clone(&device.schema);
    bench.add_adapter_device(device, true).await?;
    bench.settle()?;
    let router_schema = Arc::clone(&bench.netconf_schema);
    let wanted_router = |d: &str| netconf_tree(&router_schema, &config_of(d));

    // Success: both devices take their new configuration, one commit in the store.
    let (host, prefix, via) = (rnd("h")?, rnd("p")?, rnd("v")?);
    let first_router = wanted_router(&rnd("net")?)?;
    let first_cli = json_tree(&schema, &cli_cfg(&host, (&prefix, &via), None))?;
    let txn = bench.transaction(&[(&n1, first_router.clone()), (&c1, first_cli.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert_eq!(bench.commits_config()?.len(), 1);
    let lines = sim.config().await;
    assert!(lines.contains(&format!("hostname {host}")), "{lines:?}");
    assert!(
        lines.contains(&format!("ip route {prefix} {via}")),
        "{lines:?}"
    );
    assert!(same(&bench.router_running(&n1)?, &first_router)?);
    assert!(same(&bench.live(&c1).await?, &first_cli)?);

    // Failure: the line of the leaf `probe` is refused by the device, after the hostname line went
    // through. The adapter undoes its own lines; the router goes back to its copy.
    let second_cli = json_tree(
        &schema,
        &cli_cfg(&rnd("h2")?, (&prefix, &via), Some(&rnd("q")?)),
    )?;
    let txn = bench.transaction(&[(&n1, wanted_router(&rnd("net2")?)?), (&c1, second_cli)])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    let (device_id, step, effect) = device_failure(&error)?;
    assert_eq!((device_id.as_str(), step.as_str()), (c1.as_str(), "commit"));
    assert_eq!(
        effect,
        EffectOnDevice::Unchanged,
        "the adapter undid its lines"
    );
    let sent = sim.log().await;
    assert!(
        sent.iter().any(|l| l.starts_with("show probe ")),
        "{sent:?}"
    );
    assert_eq!(
        sim.config().await,
        lines,
        "the device is back to its first state"
    );
    assert!(same(&bench.router_running(&n1)?, &first_router)?);
    assert!(same(&bench.router_copy(&n1)?, &first_router)?);
    assert!(same(&bench.live(&c1).await?, &first_cli)?);
    assert_eq!(
        bench.commits_config()?.len(),
        1,
        "no commit for the failure"
    );
    Ok(())
}

const TL1_MODEL: &str = r#"
module example-tl1 {
  yang-version 1.1;
  namespace "urn:example:tl1";
  prefix et;
  container ports {
    list port {
      key aid;
      leaf aid { type string; }
      leaf name { type string; }
      leaf admin-state { type string; }
      leaf speed { type uint32; }
      leaf password { type string; }
    }
  }
}
"#;

const TL1_MAPPING: &str = r#"name: @NAME@
login: { verb: ACT-USER, user_param: username, password_param: password, logout: CANC-USER }
errors: { denied: DENY }
resources:
  - path: /example-tl1:ports/port
    key: aid
    retrieve: { verb: RTRV-PORT, aid: "", data: 'AID:name=,admin-state=,speed=' }
    create: { verb: ENT-PORT, aid: "{aid}", params: ["name={name}", "admin-state={admin-state}", "speed={speed}", "password={password}"] }
    modify: { verb: ED-PORT, aid: "{aid}", params: ["{param}={value}"] }
    delete: { verb: DLT-PORT, aid: "{aid}" }
leaves: { /example-tl1:ports/port/password: { sensitive: true } }
autonomous:
  - match: { code: '^REPT ALM' }
    kind: ALARM
    severity_from: atag_class
  - match: { code: '^REPT EVT CFG' }
    kind: CONFIG_CHANGE
ignore: ['^\s*TIME=']
"#;

fn tl1_spec(package: &str) -> PackageSpec {
    PackageSpec {
        name: package.to_owned(),
        runtime: Runtime::Builtin("tl1"),
        yang: vec![("example-tl1.yang".to_owned(), TL1_MODEL.to_owned())],
        files: vec![(
            "tl1.yaml".to_owned(),
            TL1_MAPPING.replace("@NAME@", &format!("map-{package}")),
        )],
    }
}

/// Ports with the leaf `admin-state` only: the simulator replaces the whole entry on `ED`, so a
/// modified port keeps nothing but the leaves the command carries.
fn tl1_cfg(ports: &[(&str, &str)]) -> Value {
    let list: Vec<Value> = ports
        .iter()
        .map(|(aid, state)| json!({ "aid": aid, "admin-state": state }))
        .collect();
    json!({ "example-tl1:ports": { "port": list } })
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_tl1_builtin_device_and_netconf_router_in_one_transaction() -> R {
    let ids = child!("e2e_tl1_builtin_device_and_netconf_router_in_one_transaction");
    let (n1, t1) = (device_name("na")?, device_name("tl")?);
    let aid = format!("FAC-{}", common::random_hex(3)?);
    let tid = format!("TID-{}", common::random_hex(3)?);
    let dir = AdapterDir::new()?;
    dir.write_package(&tl1_spec("ptl1"))?;
    let package_dir = dir.package_dir("ptl1");
    let sim: SimTl1Handle = SimTl1::start(SimTl1Config {
        tid: tid.clone(),
        username: ids.user.clone(),
        password: ids.password.clone(),
        initial_inventory: BTreeMap::from([(
            format!("RTRV-PORT:{aid}"),
            vec![format!("{aid},admin-state=up")],
        )]),
    })
    .await?;
    let sim = Arc::new(sim);
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let schema = compile(TL1_MODEL)?;
    let tap = bench
        .add_adapter_device(
            AdapterDevice {
                name: t1.clone(),
                package: "ptl1".to_owned(),
                schema: Arc::clone(&schema),
                address: "127.0.0.1".to_owned(),
                port: sim.address().port(),
                settings: json!({
                    "mapping_file": package_dir.join("tl1.yaml").to_string_lossy(),
                    "yang_dir": package_dir.join("yang").to_string_lossy(),
                    "transport": "ssh",
                    "tid": tid,
                }),
                host_fingerprint: Some(sim.host_key_fingerprint().to_owned()),
                secrets: Vec::new(),
            },
            true,
        )
        .await?;
    bench.settle()?;
    let initial = json_tree(&schema, &tl1_cfg(&[(&aid, "up")]))?;
    assert!(same(&bench.live(&t1).await?, &initial)?, "the port is read");
    let router_departure = netconf_tree(&bench.netconf_schema, &config_departure())?;

    // Success: the port goes down, the router changes in the same transaction.
    let down = json_tree(&schema, &tl1_cfg(&[(&aid, "down")]))?;
    let router_new = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;
    let txn = bench.transaction(&[(&n1, router_new.clone()), (&t1, down.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert!(same(&bench.live(&t1).await?, &down)?);
    assert!(same(&bench.router_running(&n1)?, &router_new)?);

    // Failure: the device answers DENY to the first command of the commit.
    let target = Arc::clone(&sim);
    tap.set_after_prepare(Arc::new(move || {
        let target = Arc::clone(&target);
        Box::pin(async move {
            target
                .inject(SimulatedFailure::Deny {
                    code: "SROF".to_owned(),
                    comment: Some("service routine failed".to_owned()),
                })
                .await;
        })
    }));
    let up_again = json_tree(&schema, &tl1_cfg(&[(&aid, "up")]))?;
    let router_failed = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net2")?))?;
    let txn = bench.transaction(&[(&n1, router_failed), (&t1, up_again)])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    let (device_id, step, effect) = device_failure(&error)?;
    assert_eq!((device_id.as_str(), step.as_str()), (t1.as_str(), "commit"));
    assert_eq!(effect, EffectOnDevice::Unchanged);
    assert!(
        sim.log().await.iter().any(|l| l.contains("ED-PORT")),
        "the denied command was sent"
    );
    assert!(
        same(&bench.live(&t1).await?, &down)?,
        "the port is as before"
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    assert!(same(&bench.router_copy(&n1)?, &router_new)?);
    assert_ne!(router_new, router_departure);
    assert_eq!(bench.commits_config()?.len(), 1);
    Ok(())
}

const RESTCONF_MODEL: &str = r#"
module example-sys {
  yang-version 1.1;
  namespace "urn:example:sys";
  prefix es;
  container system {
    leaf hostname { type string; }
    leaf location { type string; }
    container ntp { leaf server-address { type string; } }
  }
  container system-state {
    config false;
    leaf uptime { type uint32; }
  }
}
"#;

fn restconf_cfg(host: &str, ntp: &str) -> Value {
    json!({ "example-sys:system": { "hostname": host, "ntp": { "server-address": ntp } } })
}

async fn restconf_sim(ids: &Ids, yang_patch: bool, host: &str, ntp: &str) -> R<SimRestconfHandle> {
    let modules = if yang_patch {
        json!(["example-sys", "ietf-yang-patch"])
    } else {
        json!(["example-sys"])
    };
    Ok(SimRestconf::start(SimRestconfConfig {
        initial_data: json!({
            "example-sys:system": { "hostname": host, "ntp": { "server-address": ntp } },
            "example-sys:system-state": { "uptime": 4242 },
            "nos-sim:options": { "yang-patch": yang_patch, "nonconfig": ["example-sys:system-state"] },
            "nos-sim:modules": modules,
        }),
        basic_users: BTreeMap::from([(ids.user.clone(), ids.password.clone())]),
        ..SimRestconfConfig::default()
    })
    .await?)
}

/// One run of the RESTCONF scenario, with or without YANG-patch on the device.
async fn restconf_case(ids: &Ids, yang_patch: bool) -> R {
    let (n1, r1) = (device_name("na")?, device_name("rc")?);
    let (host, ntp) = (rnd("host")?, rnd("ntp")?);
    let sim = Arc::new(restconf_sim(ids, yang_patch, &host, &ntp).await?);
    let dir = AdapterDir::new()?;
    dir.write_package(&PackageSpec {
        name: "prc".to_owned(),
        runtime: Runtime::Builtin("restconf"),
        yang: vec![("example-sys.yang".to_owned(), RESTCONF_MODEL.to_owned())],
        files: vec![(
            "ca.pem".to_owned(),
            String::from_utf8_lossy(sim.ca_pem()).into_owned(),
        )],
    })?;
    let ca_file = dir.package_dir("prc").join("ca.pem");
    let bench = Bench::create(ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let schema = compile(RESTCONF_MODEL)?;
    let tap = bench
        .add_adapter_device(
            AdapterDevice {
                name: r1.clone(),
                package: "prc".to_owned(),
                schema: Arc::clone(&schema),
                address: "localhost".to_owned(),
                port: sim.address().port(),
                settings: json!({
                    "auth": "basic",
                    "tls": { "ca_file": ca_file.to_string_lossy() },
                    "use_yang_patch": "auto",
                }),
                host_fingerprint: None,
                secrets: Vec::new(),
            },
            true,
        )
        .await?;
    assert_eq!(
        tap.guarantee(),
        if yang_patch {
            Guarantee::TwoPhase
        } else {
            Guarantee::Revertible(RollbackStrategy::InverseCommands)
        },
        "yang_patch={yang_patch}"
    );
    bench.settle()?;
    let (new_host, new_ntp) = (rnd("new")?, rnd("ntp")?);
    let wanted = json_tree(&schema, &restconf_cfg(&new_host, &new_ntp))?;
    let router_new = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;

    // Success in one transaction.
    let txn = bench.transaction(&[(&n1, router_new.clone()), (&r1, wanted.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert!(
        same(&bench.live(&r1).await?, &wanted)?,
        "yang_patch={yang_patch}"
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    let writes = sim
        .log()
        .await
        .into_iter()
        .filter(|e| !matches!(e.method.as_str(), "GET" | "HEAD" | "OPTIONS"))
        .count();
    assert!(
        if yang_patch { writes == 1 } else { writes >= 2 },
        "yang_patch={yang_patch}: {writes} write request(s)"
    );

    // Failure: somebody else changes the device between the preparation and the commit; the
    // adapter refuses with a conflict, the router goes back.
    let theirs = rnd("theirs")?;
    let target = Arc::clone(&sim);
    let (kept_ntp, hostname) = (new_ntp.clone(), theirs.clone());
    tap.set_after_prepare(Arc::new(move || {
        let (target, kept_ntp, hostname) = (Arc::clone(&target), kept_ntp.clone(), hostname.clone());
        Box::pin(async move {
            let _ = target
                .change_out_of_band(json!({
                    "example-sys:system": { "hostname": hostname, "ntp": { "server-address": kept_ntp } },
                    "example-sys:system-state": { "uptime": 4242 },
                }))
                .await;
        })
    }));
    let wanted_again = json_tree(&schema, &restconf_cfg(&rnd("mine")?, &new_ntp))?;
    let router_failed = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net2")?))?;
    let txn = bench.transaction(&[(&n1, router_failed), (&r1, wanted_again)])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    let (device_id, step, effect) = device_failure(&error)?;
    assert_eq!((device_id.as_str(), step.as_str()), (r1.as_str(), "commit"));
    assert_eq!(effect, EffectOnDevice::Unchanged, "yang_patch={yang_patch}");
    assert!(
        same(
            &bench.live(&r1).await?,
            &json_tree(&schema, &restconf_cfg(&theirs, &new_ntp))?
        )?,
        "only the other change is on the device"
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    assert!(same(&bench.router_copy(&n1)?, &router_new)?);
    assert_eq!(bench.commits_config()?.len(), 1);
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_restconf_builtin_device_and_netconf_router_in_one_transaction() -> R {
    let ids = child!("e2e_restconf_builtin_device_and_netconf_router_in_one_transaction");
    restconf_case(&ids, true).await?;
    restconf_case(&ids, false).await
}

// ------------------------------------------------------------------ the Python example adapter

fn example_adapter_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../adapters/example")
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_python_example_adapter_through_the_supervisor_in_a_mixed_transaction() -> R {
    let ids = child!("e2e_python_example_adapter_through_the_supervisor_in_a_mixed_transaction");
    // The Python device is committed before the scripted one (same guarantee, order of the names).
    let (n1, py, mz) = (device_name("na")?, device_name("pa")?, device_name("pz")?);
    let example = example_adapter_dir();
    let yang = std::fs::read_to_string(example.join("yang/example-system.yang"))?;
    let dir = AdapterDir::new()?;
    dir.write_package(&PackageSpec {
        name: "example-system".to_owned(),
        runtime: Runtime::Launcher(example.join("bin/nos-example-adapter").canonicalize()?),
        yang: vec![("example-system.yang".to_owned(), yang.clone())],
        files: Vec::new(),
    })?;
    dir.write_package(&mock_spec(
        &MockPack::new("pk", Flavor::Transactional, &[&mz]).with_fault("Commit", &mz, "UNCHANGED"),
    ))?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let py_schema = compile(&yang)?;
    let mock_schema = compile(MOCK_YANG)?;
    bench
        .add_adapter_device(
            AdapterDevice {
                name: py.clone(),
                package: "example-system".to_owned(),
                schema: Arc::clone(&py_schema),
                address: "192.0.2.20".to_owned(),
                port: 22,
                settings: json!({ "initial_hostname": rnd("start")? }),
                host_fingerprint: None,
                secrets: Vec::new(),
            },
            true,
        )
        .await?;
    bench
        .add_adapter_device(mock_device("pk", &mz, &mock_schema), true)
        .await?;

    bench.settle()?;
    // The Python adapter works with the router in one transaction.
    let backend = bench.backend("example-system").await?;
    let read: Value = serde_json::from_str(&guard(backend.get_config(&py, &[])).await??)?;
    let with_hostname = |hostname: &str| -> R<DataTree> {
        let mut value = read.clone();
        if let Some(system) = value
            .get_mut("example-system:system")
            .and_then(Value::as_object_mut)
        {
            system.insert("hostname".to_owned(), json!(hostname));
        }
        json_tree(&py_schema, &value)
    };
    let first = with_hostname(&rnd("host")?)?;
    let router_first = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;
    let txn = bench.transaction(&[(&n1, router_first.clone()), (&py, first.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert!(same(&bench.live(&py).await?, &first)?);
    assert_eq!(bench.journal.flow(&py), ["prepare", "commit"]);

    // The scripted device fails its commit: the Python device is reverted, and so is the router.
    let mock_cfg_new = json_tree(&mock_schema, &mock_cfg(&rnd("new")?, &contact_of(&mz)))?;
    let second = with_hostname(&rnd("host2")?)?;
    let txn = bench.transaction(&[
        (
            &n1,
            netconf_tree(&bench.netconf_schema, &config_of(&rnd("net2")?))?,
        ),
        (&py, second),
        (&mz, mock_cfg_new),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    assert_eq!(device_failure(&error)?.0, mz);
    assert_eq!(
        &bench.journal.flow(&py)[2..],
        ["prepare", "commit", "revert"]
    );
    assert!(
        same(&bench.live(&py).await?, &first)?,
        "the Python device is back"
    );
    assert!(same(&bench.router_running(&n1)?, &router_first)?);
    assert!(same(&bench.router_copy(&n1)?, &router_first)?);
    assert_eq!(bench.commits_config()?.len(), 1);
    Ok(())
}

// ------------------------------------------------------------------ notifications

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_adapter_notifications_become_alarms_and_trigger_a_resync() -> R {
    let ids = child!("e2e_adapter_notifications_become_alarms_and_trigger_a_resync");
    let (n1, m1) = (device_name("na")?, device_name("mn")?);
    let mut pack = MockPack::new("pn", Flavor::Transactional, &[&m1]);
    pack.notifications = vec![
        MockNotificationSpec {
            after_ms: 0,
            device: m1.clone(),
            kind: "ALARM".to_owned(),
            severity: "major".to_owned(),
            payload: json!({}),
            native_text: "link down".to_owned(),
        },
        MockNotificationSpec {
            after_ms: 50,
            device: m1.clone(),
            kind: "CONFIG_CHANGE".to_owned(),
            severity: "warning".to_owned(),
            payload: json!({}),
            native_text: "changed by someone".to_owned(),
        },
    ];
    // The adapter is started by the first use; the configuration of the device differs from the
    // stored copy by the time the change notification arrives.
    let lab = mock_lab(&ids, vec![NetconfSpec::new(&n1)], &[pack], false).await?;
    let bench = &lab.bench;
    oob_merge(bench, "pn", &m1, "location", &rnd("oob")?).await?;

    let sinks = Arc::new(Sinks::default());
    let backend = bench.backend("pn").await?;
    let hub = NotificationHub::new(
        HubConfig::default(),
        Arc::clone(&sinks) as Arc<dyn AlarmSink>,
        Arc::clone(&sinks) as Arc<dyn EventSink>,
        Arc::new(Resync::new(
            &sinks,
            Arc::clone(&backend),
            Arc::clone(&bench.store),
            Arc::clone(&lab.schema),
        )),
    );
    guard(hub.attach("pn", backend, vec![bench.id(&m1)?], Arc::clone(&lab.schema))).await??;
    guard(sinks.wait(|s| !lock(&s.alarms).is_empty() && !lock(&s.statuses).is_empty())).await?;

    assert_eq!(*lock(&sinks.alarms), [(m1.clone(), AlarmSeverity::Major)]);
    assert_eq!(
        lock(&sinks.resyncs).as_slice(),
        std::slice::from_ref(&m1),
        "one single resynchronization"
    );
    assert_eq!(*lock(&sinks.statuses), [CheckSyncStatus::OutOfSync]);
    hub.detach("pn").await;
    Ok(())
}

// ------------------------------------------------------------------ locks, secrets, crashes

// exigence: NSO-TXN-VERROU-05
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_concurrent_transactions_on_the_same_adapter_device_conflict() -> R {
    let ids = child!("e2e_concurrent_transactions_on_the_same_adapter_device_conflict");
    let (n1, m1) = (device_name("na")?, device_name("ma")?);
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[MockPack::new("pk", Flavor::Transactional, &[&m1])],
        false,
    )
    .await?;
    let bench = &lab.bench;
    let first = bench.transaction(&[(&m1, lab.mock_wanted(&m1)?)])?;
    let second = bench.transaction(&[(&m1, lab.mock_wanted(&m1)?)])?;
    let ctx = bench.ctx();
    let options = bench.options();
    let plan_first = first.schedule(&ctx, &options)?;
    let plan_second = second.schedule(&ctx, &options)?;

    // The first transaction stops in its preparation, holding the lock of the device.
    let release = Arc::new(Notify::new());
    let gate = Arc::clone(&release);
    bench.tap(&m1)?.set_before_prepare(Arc::new(move || {
        let gate = Arc::clone(&gate);
        Box::pin(async move { gate.notified().await })
    }));
    let running = first.apply(&ctx, &plan_first, &options);
    tokio::pin!(running);
    tokio::select! {
        _ = &mut running => return Err("the first transaction cannot end before its release".into()),
        waited = bench.journal.wait_for(|events| {
            events.iter().any(|e| e.device == m1 && e.kind == "prepare")
        }) => { let () = waited; }
    }

    let mut impatient = bench.ctx();
    impatient.settings.lock_timeout = Some(Duration::ZERO);
    let refused = failure(guard(second.apply(&impatient, &plan_second, &options)).await?)?;
    match &refused {
        TxnError::LockNotObtained { device, .. } | TxnError::TransactionConflict { device, .. } => {
            assert_eq!(device, &bench.id(&m1)?);
        }
        other => return Err(format!("LockNotObtained expected, got {other:?}").into()),
    }
    assert_eq!(
        bench.journal.count(&m1, "prepare"),
        1,
        "the second never prepared"
    );

    release.notify_one();
    succeeded(guard(running).await?)?;
    assert!(same(
        &bench.live(&m1).await?,
        &lab.schema_tree_of(bench, &m1)?
    )?);
    Ok(())
}

impl Lab {
    /// The stored copy of a scripted device (what the first transaction committed).
    fn schema_tree_of(&self, bench: &Bench, device: &str) -> R<DataTree> {
        Ok(bench.copy(device, &self.schema)?.tree)
    }
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_credentials_never_appear_in_any_log_plan_report_or_error() -> R {
    let ids = child!("e2e_credentials_never_appear_in_any_log_plan_report_or_error");
    common::init_logs();
    let (n1, c1) = (device_name("na")?, device_name("cl")?);
    let (dev_a, mz) = (device_name("ma")?, device_name("mz")?);
    let dir = AdapterDir::new()?;
    dir.write_package(&cli_spec("pcli"))?;
    dir.write_package(&mock_spec(
        &MockPack::new("pk", Flavor::Transactional, &[&dev_a, &mz]).with_fault(
            "Commit",
            &mz,
            "UNCHANGED",
        ),
    ))?;
    let package_dir = dir.package_dir("pcli");
    let sim = cli_sim(&ids).await?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let cli = cli_device("pcli", &c1, &package_dir, &sim)?;
    let cli_schema = Arc::clone(&cli.schema);
    let mock_schema = compile(MOCK_YANG)?;
    bench.add_adapter_device(cli, true).await?;
    for device in [&dev_a, &mz] {
        bench
            .add_adapter_device(mock_device("pk", device, &mock_schema), true)
            .await?;
    }
    bench.settle()?;
    let mut collected: Vec<String> = Vec::new();

    // A success, then a failure: every text they produce is collected.
    let cfg = cli_cfg(&rnd("h")?, (&rnd("p")?, &rnd("v")?), None);
    let router = |d: &str| netconf_tree(&bench.netconf_schema, &config_of(d));
    let txn = bench.transaction(&[
        (&n1, router(&rnd("net")?)?),
        (&c1, json_tree(&cli_schema, &cfg)?),
        (
            &dev_a,
            json_tree(&mock_schema, &mock_cfg(&rnd("n")?, &contact_of(&dev_a)))?,
        ),
    ])?;
    let (plan, outcome) = bench.run(&txn).await?;
    collected.push(plan.display());
    let report = succeeded(outcome)?;
    collected.push(format!("{report:?}"));
    assert!(
        !sim.config().await.is_empty(),
        "the device received the lines"
    );

    let txn = bench.transaction(&[
        (&n1, router(&rnd("net2")?)?),
        (
            &dev_a,
            json_tree(&mock_schema, &mock_cfg(&rnd("n2")?, &contact_of(&dev_a)))?,
        ),
        (
            &mz,
            json_tree(&mock_schema, &mock_cfg(&rnd("n3")?, &contact_of(&mz)))?,
        ),
    ])?;
    let (plan, outcome) = bench.run(&txn).await?;
    collected.push(plan.display());
    let error = failure(outcome)?;
    collected.push(error.to_string());
    collected.push(format!("{error:?}"));
    collected.push(format!("{:?}", bench.adapters()?.registry.status()));
    collected.push(logs());

    for text in &collected {
        assert!(!text.contains(&ids.password), "the password leaked");
    }
    assert!(!logs().is_empty(), "the log capture works");
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_adapter_crash_does_not_stop_other_devices_or_the_server() -> R {
    let ids = child!("e2e_adapter_crash_does_not_stop_other_devices_or_the_server");
    let (n1, ok_device) = (device_name("na")?, device_name("ma")?);
    let mut crashing = MockPack::new("pc", Flavor::Transactional, &[]);
    crashing.crash_on = Some("Describe".to_owned());
    let lab = mock_lab(
        &ids,
        vec![NetconfSpec::new(&n1)],
        &[
            MockPack::new("pk", Flavor::Transactional, &[&ok_device]),
            crashing,
        ],
        true,
    )
    .await?;
    let bench = &lab.bench;

    // The adapter dies at every start: after five failures it is `Failed`, for good.
    assert!(bench.backend("pc").await.is_err());
    guard(async {
        loop {
            let failed = bench
                .adapters()?
                .registry
                .status()
                .into_iter()
                .any(|r| r.name == "pc" && r.status == AdapterStatus::Failed);
            if failed {
                break Ok::<(), Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    assert!(bench.backend("pc").await.is_err(), "Failed is final");

    // The router and the healthy adapter go on working, in the same transaction.
    let wanted_n = lab.router_wanted(&rnd("net")?)?;
    let wanted_m = lab.mock_wanted(&ok_device)?;
    let txn = bench.transaction(&[(&n1, wanted_n.clone()), (&ok_device, wanted_m.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert!(same(&bench.router_running(&n1)?, &wanted_n)?);
    assert!(same(&bench.live(&ok_device).await?, &wanted_m)?);
    let router_only = bench.transaction(&[(&n1, lab.router_wanted(&rnd("net2")?)?)])?;
    let (_, outcome) = bench.run(&router_only).await?;
    succeeded(outcome)?;
    Ok(())
}
