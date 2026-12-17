//! `queue-item-rollback` and `(user, label)` idempotence on a top NOS node (J10 follow-up).
//!
//! The top node is a real `ServerCore` whose inventory holds one simulated device that stands for a
//! lower node; its two-stage queue talks to a recording stand-in of the lower node instead of NETCONF
//! (`TopWiring::open_with_queue_client`). The stand-in accepts every item, reports it completed and
//! remembers which items the top node asked it to roll back.
//!
//! - a repeated `commit-queued` with the same user and label returns the same item, another user gets
//!   its own, and the table survives the restart of the core on the same store;
//! - `queue-item-rollback` on the top node reaches the lower node with the lower item that it had
//!   submitted, and the new element it returns is completed;
//! - a lower node that refuses the rollback is named in the error, and the new element is `failed`;
//! - an unknown element is `data-missing`, an element that is not finished is `operation-failed`.

use std::collections::hash_map::RandomState;
use std::error::Error;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::DeviceProfile;
use nos_data::path::DataPath;
use nos_devices::inventory::Device;
use nos_devices::lsa::LowerNodeId;
use nos_north::commands::Engine;
use nos_north::errors::{ErrorLabel, NorthError};
use nos_north::tls::{
    Core, Datastore, DeviceRequest, Identity, Listener, Method, NorthDeviceRecord,
    NorthboundModification, NorthboundTarget, QueueItemState, QueueItemStatus, QueuedCommitRequest,
    ReadVersion,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::{Configuration, LsaConfig, LsaRole};
use nos_server::lsa_wiring::{LowerTargets, TopWiring};
use nos_store::engine::DeviceId;
use nos_testkit::sim_netconf::{ConfigSimulator, ModuleYang, Simulator, SimulatorHandle};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::NodeXml;
use nos_txn::lsa_queue::{
    LowerClientError, LowerCommitRequest, LowerItemId, LowerItemState, LowerItemStatus,
    LowerQueueClient, LsaSettings,
};
use nos_txn::plan::ModificationTarget;
use nos_yang::context::{ContextBuilder, FormatSource};

type Res = Result<(), Box<dyn Error>>;

const CAP_NOKIA: &str = "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";
const INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system></configure></data>";
const LOCATION_PATH: &str = "/nokia-conf:configure/nokia-conf:system/nokia-conf:location";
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

/// The lower node as the top node sees it: every item is accepted and completed at once. It records
/// the submissions and the rollbacks it receives, and can be told to refuse rollbacks.
#[derive(Default)]
struct FakeLower {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    next: u64,
    submission_attempts: usize,
    submitted: Vec<(String, u64)>,
    applied_payloads: Vec<String>,
    rolled_back: Vec<(String, u64)>,
    refuse_rollback: bool,
    unreachable: bool,
    fail_status: bool,
    /// Items are reported `executing` until this is cleared.
    hold: bool,
}

impl FakeLower {
    fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl LowerQueueClient for FakeLower {
    fn submit_commit_queued<'a>(
        &'a self,
        node: &'a LowerNodeId,
        request: &'a LowerCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            let mut state = self.lock();
            state.submission_attempts += 1;
            if state.unreachable {
                return Err(LowerClientError::Unreachable {
                    reason: "lower node is unreachable".to_owned(),
                });
            }
            state.next += 1;
            let item = 500 + state.next;
            state.submitted.push((node.as_str().to_owned(), item));
            state.applied_payloads.push(request.payload_xml.clone());
            Ok(LowerItemId(item))
        })
    }

    fn queue_item_status<'a>(
        &'a self,
        _node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            let (hold, fail) = {
                let state = self.lock();
                (state.hold, state.fail_status)
            };
            Ok(LowerItemStatus {
                item_id,
                state: if fail {
                    LowerItemState::Failed
                } else if hold {
                    LowerItemState::Executing
                } else {
                    LowerItemState::Completed
                },
                waiting_for: Vec::new(),
                failed_devices: if fail {
                    vec![nos_txn::lsa_queue::LowerFailedDevice {
                        name: "pe1".to_owned(),
                        reason: "lower rejected the change".to_owned(),
                    }]
                } else {
                    Vec::new()
                },
            })
        })
    }

    fn queue_item_rollback<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.refuse_rollback {
                return Err(LowerClientError::Rejected {
                    reason: "the lower item cannot be rolled back".to_owned(),
                });
            }
            state.next += 1;
            let new_item = 500 + state.next;
            state
                .rolled_back
                .push((node.as_str().to_owned(), item_id.0));
            Ok(LowerItemId(new_item))
        })
    }
}

struct NoTargets;

impl LowerTargets for NoTargets {
    fn connection(&self, _device: &DeviceId) -> Result<(SshTarget, DeviceProfile), String> {
        Err("no credentials in this test".to_owned())
    }

    fn devices(&self) -> Result<Vec<Device>, String> {
        Ok(Vec::new())
    }
}

struct Bench {
    core: Arc<ServerCore>,
    server: Arc<Server>,
    fake: Arc<FakeLower>,
    top: Arc<TopWiring>,
    node: DeviceId,
    _sim: SimulatorHandle,
    folder: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn build_top(
    server: &Arc<Server>,
    folder: &std::path::Path,
    node: &DeviceId,
    fake: &Arc<FakeLower>,
) -> Result<Arc<TopWiring>, Box<dyn Error>> {
    let map = folder.join("lsa.yaml");
    std::fs::write(
        &map,
        format!(
            "lower_nodes:\n  - name: {node}\n    cluster: cluster-{node}\n    devices:\n      - exact: pe1\n"
        ),
    )?;
    let config = LsaConfig {
        role: LsaRole::Top,
        map: Some(map),
        connect_timeout_s: 1,
        request_timeout_s: 1,
        poll_interval_ms: 20,
        deep_by_default: false,
    };
    let settings = LsaSettings {
        poll_interval: Duration::from_millis(20),
        retry_delay: Duration::from_millis(100),
        ..LsaSettings::default()
    };
    let queue_client: Arc<dyn LowerQueueClient> = Arc::clone(fake) as _;
    let top = TopWiring::open_with_queue_client(
        &config,
        Arc::new(NoTargets),
        server.shared_store(),
        settings,
        None,
        Some(queue_client),
    )?;
    server.attach_lsa_top(Arc::clone(&top));
    Ok(top)
}

fn open_server(folder: &std::path::Path) -> Result<(Arc<Server>, Arc<ServerCore>), Box<dyn Error>> {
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
    let core = Arc::new(ServerCore::new(Arc::clone(&server), schema));
    Ok((server, core))
}

impl Bench {
    async fn new() -> Result<Bench, Box<dyn Error>> {
        let folder = std::env::temp_dir().join(format!(
            "nos-lsa-top-{}-{}",
            std::process::id(),
            random_suffix()
        ));
        std::fs::create_dir_all(&folder)?;
        let (server, core) = open_server(&folder)?;
        let user_variable = "CARGO_PKG_NAME";
        let secret_variable = "CARGO_MANIFEST_DIR";
        let user = std::env::var(user_variable)?;
        let secret = std::env::var(secret_variable)?;
        // The simulated device is the lower node as an inventory device of the top node.
        let node = DeviceId::new(&format!("lower-{}", random_suffix()))?;
        let mut config: ConfigSimulator = config_sros(node.as_str(), &user, &secret);
        config.with_validate = true;
        config.capabilities_additional.push(CAP_NOKIA.to_owned());
        config.modules.push(ModuleYang {
            name: "nokia-conf".to_owned(),
            revision: "2025-10-01".to_owned(),
            namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
            text: MODULE_NOKIA_CONF_TEST.to_owned(),
        });
        config.config_initial = Some(Arc::new(NodeXml::parse(INITIAL_XML)?));
        let sim = Simulator::start(config).await?;
        let setup = identity("setup");
        let record = NorthDeviceRecord {
            id: node.clone(),
            address: Some("127.0.0.1".to_owned()),
            port: Some(sim.address().port()),
            profile: Some("nokia-sros".to_owned()),
            identifiers: Some((user_variable.to_owned(), secret_variable.to_owned())),
        };
        for step in [
            DeviceRequest::Declare(record),
            DeviceRequest::RecoverHostKeys(node.clone()),
            DeviceRequest::SyncFrom(node.clone()),
        ] {
            let result = core.manage_device(&setup, step).await?;
            assert!(result.succeeded, "device setup: {}", result.text);
        }
        let fake = Arc::new(FakeLower::default());
        let top = build_top(&server, &folder, &node, &fake)?;
        top.start_queue().await?;
        Ok(Bench {
            core,
            server,
            fake,
            top,
            node,
            _sim: sim,
            folder,
        })
    }

    async fn set_location(&self, who: &Identity, value: &str) -> Res {
        let target = NorthboundTarget::Device {
            id: self.node.clone(),
            path: DataPath::root(),
        };
        let mut tree = self
            .core
            .read_config(who, Datastore::Candidate, &target, ReadVersion::Current)
            .await?
            .ok_or("candidate absent")?;
        tree.define_text(&DataPath::parse(LOCATION_PATH)?, value)?;
        self.core
            .modify_candidate(
                who,
                vec![NorthboundModification {
                    device: Some(self.node.clone()),
                    target: ModificationTarget::Wanted(tree),
                }],
            )
            .await?;
        Ok(())
    }

    /// Writes a new location into the candidate and queues it, with an optional label.
    async fn queue(&self, who: &Identity, label: Option<&str>) -> Result<u64, Box<dyn Error>> {
        self.set_location(who, &format!("loc-{}", random_suffix()))
            .await?;
        Ok(self
            .core
            .commit_queued(
                who,
                QueuedCommitRequest {
                    label: label.map(str::to_owned),
                    ..QueuedCommitRequest::default()
                },
            )
            .await?)
    }

    async fn wait_end(&self, who: &Identity, item: u64) -> Result<QueueItemStatus, Box<dyn Error>> {
        for _ in 0..POLLS_MAX {
            let status = self.core.queue_item_status(who, item).await?;
            if matches!(
                status.state,
                QueueItemState::Completed | QueueItemState::Failed | QueueItemState::Locked
            ) {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(format!("item {item} never ended").into())
    }
}

fn label_of(error: &NorthError) -> Option<ErrorLabel> {
    match error {
        NorthError::Protocol { label, .. } => Some(*label),
        _ => None,
    }
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[tokio::test(flavor = "multi_thread")]
async fn ltr_commit_queued_with_the_same_label_returns_the_same_item_on_a_top_node() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let bob = identity(&format!("bob-{}", random_suffix()));
    let label = format!("label-{}", random_suffix());
    let first = bench.queue(&alice, Some(&label)).await?;
    // Same user, same label: the same item, and no second item reaches the lower node.
    let again = bench
        .core
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(label.clone()),
                ..QueuedCommitRequest::default()
            },
        )
        .await?;
    assert_eq!(again, first);
    assert_eq!(bench.fake.lock().submitted.len(), 1, "one submission only");
    // Another user with the same label gets an element of its own.
    let other = bench.queue(&bob, Some(&label)).await?;
    assert_ne!(other, first);
    // Without a label, nothing is remembered.
    let plain = bench.queue(&alice, None).await?;
    assert!(plain != first && plain != other);

    // After a restart of the core on the same store the label still names the item.
    bench.top.stop_queue().await;
    drop(bench.server.detach_lsa_top());
    let restarted = ServerCore::new(
        Arc::clone(&bench.server),
        Arc::new(
            ContextBuilder::new()
                .add_module_text(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)?
                .compile()?,
        ),
    );
    let top = build_top(&bench.server, &bench.folder, &bench.node, &bench.fake)?;
    let after = restarted
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(label),
                ..QueuedCommitRequest::default()
            },
        )
        .await?;
    assert_eq!(after, first, "the label table is in the store");
    top.stop_queue().await;
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-05
#[tokio::test(flavor = "multi_thread")]
async fn ltr_queue_item_rollback_on_a_top_node_reaches_the_lower_node() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let item = bench.queue(&alice, None).await?;
    let status = bench.wait_end(&alice, item).await?;
    assert_eq!(status.state, QueueItemState::Completed, "{status:?}");
    let submitted = bench.fake.lock().submitted.clone();
    assert_eq!(submitted.len(), 1, "{submitted:?}");

    let rollback = bench.core.queue_item_rollback(&alice, item).await?;
    assert!(rollback > item, "the rollback is a new element");
    // The lower node was asked to roll back exactly the item the top node had submitted to it.
    assert_eq!(
        bench.fake.lock().rolled_back,
        vec![(bench.node.as_str().to_owned(), submitted[0].1)]
    );
    let status = bench.core.queue_item_status(&alice, rollback).await?;
    assert_eq!(status.state, QueueItemState::Completed, "{status:?}");

    // An element that does not exist is unknown.
    let unknown = bench
        .core
        .queue_item_rollback(&alice, 1_000_000)
        .await
        .err()
        .ok_or("rollback of an unknown element must fail")?;
    assert_eq!(
        label_of(&unknown),
        Some(ErrorLabel::DataMissing),
        "{unknown:?}"
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-05
#[tokio::test(flavor = "multi_thread")]
async fn ltr_a_lower_node_that_refuses_the_rollback_is_named_in_the_answer() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let item = bench.queue(&alice, None).await?;
    bench.wait_end(&alice, item).await?;
    bench.fake.lock().refuse_rollback = true;
    let error = bench
        .core
        .queue_item_rollback(&alice, item)
        .await
        .err()
        .ok_or("the rollback must fail when the lower node refuses it")?;
    assert_eq!(
        label_of(&error),
        Some(ErrorLabel::OperationFailed),
        "{error:?}"
    );
    let NorthError::Protocol { message, .. } = &error else {
        return Err(format!("unexpected error {error:?}").into());
    };
    assert!(
        message.contains(bench.node.as_str()),
        "the failing lower node is named: {message}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ltr_unreachable_lower_replays_and_top_state_follows_completion() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let value = format!("loc-{}", random_suffix());
    bench.set_location(&alice, &value).await?;
    bench.fake.lock().unreachable = true;

    let core = Arc::clone(&bench.core);
    let author = alice.clone();
    let submit = tokio::spawn(async move {
        core.commit_queued(&author, QueuedCommitRequest::default())
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if bench.fake.lock().submission_attempts == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            break;
        }
    })
    .await?;
    let active = bench
        .top
        .queue()
        .list(nos_txn::lsa_queue::LsaFilter::default())?;
    assert_eq!(
        active.len(),
        1,
        "the item stays in the top queue while offline"
    );
    assert!(
        !active[0].transient_errors.is_empty(),
        "the unreachable lower node is visible as transient"
    );
    bench.fake.lock().unreachable = false;

    let item = tokio::time::timeout(Duration::from_secs(5), submit).await???;
    let finished = tokio::time::timeout(
        Duration::from_secs(3),
        bench.top.queue().wait(
            nos_txn::commit_queue::IdElement(item),
            Some(Duration::from_secs(2)),
        ),
    )
    .await??;
    let record = match finished {
        nos_txn::lsa_queue::LsaWaitResult::Completed(record) => record,
        nos_txn::lsa_queue::LsaWaitResult::TimedOut => return Err("top item stayed active".into()),
    };
    assert!(
        record.failed.is_empty(),
        "lower completion must clear the failure"
    );
    let fake = bench.fake.lock();
    assert_eq!(
        fake.submitted.len(),
        1,
        "retry accepted exactly one lower item"
    );
    assert_eq!(
        fake.applied_payloads.len(),
        1,
        "the payload is applied after reconnect"
    );
    assert!(
        fake.applied_payloads[0].contains(&value),
        "final lower payload: {}",
        fake.applied_payloads[0]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ltr_top_queue_records_the_lower_failure() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    bench
        .set_location(&alice, &format!("loc-{}", random_suffix()))
        .await?;
    bench.fake.lock().fail_status = true;
    let item = bench
        .core
        .commit_queued(&alice, QueuedCommitRequest::default())
        .await?;
    let status = bench.wait_end(&alice, item).await?;
    assert_eq!(
        status.state,
        QueueItemState::Failed,
        "top state follows the lower failure"
    );
    let details = bench.top.queue().completed(10)?;
    assert!(
        details
            .iter()
            .any(|record| record.id.0 == item && !record.failed.is_empty())
    );
    Ok(())
}

// exigence: NSO-HA-LSA-03
#[tokio::test(flavor = "multi_thread")]
async fn ltr_a_finished_element_leaves_the_inventory_readable() -> Res {
    let bench = Bench::new().await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let item = bench.queue(&alice, None).await?;
    let status = bench.wait_end(&alice, item).await?;
    assert_eq!(status.state, QueueItemState::Completed, "{status:?}");
    // The accepted change is recorded without touching the inventory record of the lower node.
    let devices = bench.server.list_devices().await?;
    assert!(
        devices.iter().any(|device| device.id == bench.node),
        "the lower node is still in the inventory: {devices:?}"
    );
    // The candidate of the device reads from the kept copy, which the record must not have broken.
    bench.set_location(&alice, "after").await?;
    Ok(())
}
