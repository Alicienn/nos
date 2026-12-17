//! The queue of a lower NOS node survives a restart (J10 follow-up to `lsa_lower_core`).
//!
//! The contents of the queue items, the previous configurations and the `(user, label)` table are kept
//! in the store of the node, so after a restart:
//!
//! - an item that was waiting or executing when the process died runs (it is not locked) and ends;
//! - an item that finished before the restart still answers `queue-item-status`;
//! - `queue-item-rollback` of an item executed by the earlier process restores its previous
//!   configuration, and so does the one of an item that the restarted process ran itself;
//! - a label used before the restart still names the same item.
//!
//! The first process runs on its own tokio runtime. Dropping that runtime in the middle of an item is
//! the crash: its scheduler task stops where it stands, the item stays "executing" in the store. The
//! simulated device lives on the runtime of the test, so it survives the crash like an external endpoint.

use std::collections::hash_map::RandomState;
use std::error::Error;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use nos_data::path::DataPath;
use nos_north::tls::{
    Core, Datastore, DeviceRequest, Identity, Listener, Method, NorthDeviceRecord,
    NorthboundModification, NorthboundTarget, QueueItemState, QueueItemStatus, QueuedCommitRequest,
    ReadVersion,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_store::engine::DeviceId;
use nos_testkit::sim_netconf::{ConfigSimulator, ModuleYang, Simulator};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::{Datastore as SimDatastore, NodeXml};
use nos_txn::plan::ModificationTarget;
use nos_yang::context::{ContextBuilder, FormatSource};

type Res = Result<(), Box<dyn Error>>;

const CAP_NOKIA: &str = "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";
const INITIAL_LOCATION: &str = "test-lab";
const INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system></configure></data>";
const LOCATION_PATH: &str = "/nokia-conf:configure/nokia-conf:system/nokia-conf:location";
/// Upper bound of the polls of one wait (a guard against a hang, not a duration that decides a result).
const POLLS_MAX: usize = 3_000;

static COUNTER: AtomicU64 = AtomicU64::new(0);
static SESSIONS: AtomicU32 = AtomicU32::new(1);

fn random_suffix() -> String {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::SeqCst));
    hasher.write_u32(std::process::id());
    format!("{:08x}", hasher.finish() % 0xffff_ffff)
}

fn identity(user: &str) -> Identity {
    Identity::new_value(
        user,
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    )
    .with_session(SESSIONS.fetch_add(1, Ordering::SeqCst))
}

/// One run of the server on the data folder: opens the store, builds the core.
fn open_core(folder: &std::path::Path) -> Result<Arc<ServerCore>, Box<dyn Error>> {
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration)?);
    let schema = Arc::new(
        ContextBuilder::new()
            .add_module_text(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)?
            .compile()?,
    );
    Ok(Arc::new(ServerCore::new(server, schema)))
}

/// Opens the core again after a crash: the dead process may take a moment to let go of the store.
async fn reopen_core(folder: &std::path::Path) -> Result<Arc<ServerCore>, Box<dyn Error>> {
    let mut last = None;
    for _ in 0..200 {
        match open_core(folder) {
            Ok(core) => return Ok(core),
            Err(error) => last = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(last.unwrap_or_else(|| "the store never opened".into()))
}

async fn set_location(core: &ServerCore, who: &Identity, id: &DeviceId, value: &str) -> Res {
    let target = NorthboundTarget::Device {
        id: id.clone(),
        path: DataPath::root(),
    };
    let mut tree = core
        .read_config(who, Datastore::Candidate, &target, ReadVersion::Current)
        .await?
        .ok_or("candidate absent")?;
    tree.define_text(&DataPath::parse(LOCATION_PATH)?, value)?;
    core.modify_candidate(
        who,
        vec![NorthboundModification {
            device: Some(id.clone()),
            target: ModificationTarget::Wanted(tree),
        }],
    )
    .await?;
    Ok(())
}

async fn wait_for(
    core: &ServerCore,
    who: &Identity,
    item: u64,
    done: impl Fn(&QueueItemStatus) -> bool,
) -> Result<QueueItemStatus, Box<dyn Error>> {
    for _ in 0..POLLS_MAX {
        let status = core.queue_item_status(who, item).await?;
        if done(&status) {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("item {item} never reached the awaited state").into())
}

async fn wait_completed(core: &ServerCore, who: &Identity, item: u64) -> Res {
    let status = wait_for(core, who, item, |s| {
        matches!(
            s.state,
            QueueItemState::Completed | QueueItemState::Failed | QueueItemState::Locked
        )
    })
    .await?;
    assert_eq!(
        status.state,
        QueueItemState::Completed,
        "item {item}: {status:?}"
    );
    Ok(())
}

/// What the first process leaves behind when it dies.
struct Before {
    device: DeviceId,
    first: u64,
    second: u64,
    third: u64,
    labelled: u64,
}

// exigence: NSO-TXN-COMMITQUEUE-05
#[tokio::test(flavor = "multi_thread")]
async fn lsr_items_resume_and_finished_items_roll_back_after_a_restart() -> Res {
    let folder = std::env::temp_dir().join(format!(
        "nos-lsa-restart-{}-{}",
        std::process::id(),
        random_suffix()
    ));
    std::fs::create_dir_all(&folder)?;
    let result = scenario(&folder).await;
    let _ = std::fs::remove_dir_all(&folder);
    result
}

async fn scenario(folder: &std::path::Path) -> Res {
    let user_variable = "CARGO_PKG_NAME";
    let secret_variable = "CARGO_MANIFEST_DIR";
    let user = std::env::var(user_variable)?;
    let secret = std::env::var(secret_variable)?;
    let device = DeviceId::new(&format!("lower-{}", random_suffix()))?;

    // The simulated device answers slowly: the second item is still executing when the process dies.
    let mut config: ConfigSimulator = config_sros(device.as_str(), &user, &secret);
    config.with_validate = true;
    config.capabilities_additional.push(CAP_NOKIA.to_owned());
    config.modules.push(ModuleYang {
        name: "nokia-conf".to_owned(),
        revision: "2025-10-01".to_owned(),
        namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
        text: MODULE_NOKIA_CONF_TEST.to_owned(),
    });
    config.config_initial = Some(Arc::new(NodeXml::parse(INITIAL_XML)?));
    config.behaviors.latency.fixed = Duration::from_millis(250);
    let sim = Simulator::start(config).await?;
    let record = NorthDeviceRecord {
        id: device.clone(),
        address: Some("127.0.0.1".to_owned()),
        port: Some(sim.address().port()),
        profile: Some("nokia-sros".to_owned()),
        identifiers: Some((user_variable.to_owned(), secret_variable.to_owned())),
    };

    let alice = identity(&format!("alice-{}", random_suffix()));
    let values = [
        format!("loc-a-{}", random_suffix()),
        format!("loc-b-{}", random_suffix()),
        format!("loc-c-{}", random_suffix()),
        format!("loc-d-{}", random_suffix()),
    ];
    let label = format!("label-{}", random_suffix());

    // First process, on its own runtime.
    let first_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let before = {
        let folder = folder.to_path_buf();
        let device = device.clone();
        let alice = alice.clone();
        let values = values.clone();
        let label = label.clone();
        first_runtime
            .spawn(async move {
                let core = open_core(&folder).map_err(|e| e.to_string())?;
                let setup = identity("setup");
                for step in [
                    DeviceRequest::Declare(record),
                    DeviceRequest::RecoverHostKeys(device.clone()),
                    DeviceRequest::SyncFrom(device.clone()),
                ] {
                    let result = core
                        .manage_device(&setup, step)
                        .await
                        .map_err(|e| e.to_string())?;
                    assert!(result.succeeded, "device setup: {}", result.text);
                }
                let queue = |value: &str, label: Option<String>| {
                    let core = Arc::clone(&core);
                    let alice = alice.clone();
                    let device = device.clone();
                    let value = value.to_owned();
                    async move {
                        set_location(&core, &alice, &device, &value)
                            .await
                            .map_err(|e| e.to_string())?;
                        core.commit_queued(
                            &alice,
                            QueuedCommitRequest {
                                label,
                                ..QueuedCommitRequest::default()
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())
                    }
                };
                // The first item finishes before the crash.
                let first = queue(&values[0], None).await?;
                wait_completed(&core, &alice, first)
                    .await
                    .map_err(|e| e.to_string())?;
                // The second one is executing at the crash, the third and the fourth are waiting.
                let second = queue(&values[1], None).await?;
                let third = queue(&values[2], None).await?;
                let labelled = queue(&values[3], Some(label)).await?;
                wait_for(&core, &alice, second, |s| {
                    s.state == QueueItemState::Executing
                })
                .await
                .map_err(|e| e.to_string())?;
                Ok::<Before, String>(Before {
                    device,
                    first,
                    second,
                    third,
                    labelled,
                })
            })
            .await??
    };
    // The crash: the scheduler of the first process stops where it stands.
    first_runtime.shutdown_background();

    let running = |sim: &nos_testkit::sim_netconf::SimulatorHandle| {
        format!("{:?}", sim.config(SimDatastore::Running))
    };
    assert!(
        !running(&sim).contains(&values[2]),
        "the third item had not run before the crash"
    );

    // Second process. The crash left the transaction of the second item open on the device: the
    // safety rule of J2 refuses any new transaction on it until the operator has closed it with
    // `sync-from`. The queue is only opened by the first call below, so the items wait until then.
    let core = reopen_core(folder).await?;
    let closed = core
        .manage_device(
            &identity("setup"),
            DeviceRequest::SyncFrom(before.device.clone()),
        )
        .await?;
    assert!(
        closed.succeeded,
        "sync-from after the crash: {}",
        closed.text
    );
    // An item that finished before the restart still answers.
    let status = core.queue_item_status(&alice, before.first).await?;
    assert_eq!(status.state, QueueItemState::Completed, "{status:?}");
    // The items found in the queue run: none is locked.
    wait_completed(&core, &alice, before.second).await?;
    wait_completed(&core, &alice, before.third).await?;
    wait_completed(&core, &alice, before.labelled).await?;
    assert!(
        running(&sim).contains(&values[3]),
        "the last item of the queue was applied: {}",
        running(&sim)
    );
    // The label used before the restart names the same item.
    let again = core
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(label),
                ..QueuedCommitRequest::default()
            },
        )
        .await?;
    assert_eq!(
        again, before.labelled,
        "same user, same label, after a restart"
    );

    // Rollback of an item executed by the first process: the configuration it started from.
    let rollback = core.queue_item_rollback(&alice, before.first).await?;
    wait_completed(&core, &alice, rollback).await?;
    let text = running(&sim);
    assert!(
        text.contains(INITIAL_LOCATION) && !text.contains(&values[3]),
        "the first item is rolled back to the initial location: {text}"
    );
    // Rollback of an item that the second process ran itself (it was executing at the crash).
    let rollback = core.queue_item_rollback(&alice, before.second).await?;
    wait_completed(&core, &alice, rollback).await?;
    let text = running(&sim);
    assert!(
        text.contains(&values[0]),
        "the second item is rolled back to what the first one left: {text}"
    );
    // An item that never existed is unknown, also after the restart.
    assert!(core.queue_item_rollback(&alice, 1_000_000).await.is_err());
    Ok(())
}
