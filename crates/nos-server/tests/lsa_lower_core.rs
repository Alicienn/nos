//! Locked acceptance tests (WP1008T): the core of a lower NOS node serves the queue and the actions
//! of the `nos-lsa` module (`commit-queued`, `queue-item-status`, `queue-item-rollback`,
//! `lsa-devices-action`), WP1001 §5 and §6, J10.
//!
//! The tests call the `Core` facade of `ServerCore` (the four methods added by WP1006T) exactly as the
//! NETCONF server of `nos-north` does. The lower devices are `nos-testkit` simulators; the queue is the
//! persistent J8 queue of the server (no parallel queue).
//!
//! # Interpretation choices (detail in `agentwork/reports/wp1008t.md`)
//!
//! - `ServerCore` exposes no handle on the queue, so the tests wait by polling `queue_item_status`
//!   until a state predicate holds (no fixed sleep decides an outcome; the number of polls is bounded
//!   only to avoid a hang).
//! - A device that refuses is a simulator that answers every `edit-config` with an `invalid-value`
//!   error (a permanent refusal, not a transient one that the queue would retry).
//! - An unreachable device (simulator stopped) is reported `unknown` by `check-sync`.
//! - Identifiers (users, labels, devices, values) are random per run.

use std::collections::hash_map::RandomState;
use std::error::Error;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_data::path::DataPath;
use nos_north::errors::{ErrorLabel, NorthError};
use nos_north::tls::{
    Core, Datastore, DeviceRequest, Identity, Listener, LsaAction, LsaDeviceStatus, LsaErrorOption,
    Method, NorthDeviceRecord, NorthboundModification, NorthboundTarget, QueueItemState,
    QueueItemStatus, QueuedCommitRequest, ReadVersion,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::cluster::{
    ClusterAlarmSignal, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport, TaskErrorCategory,
};
use nos_server::config::{Configuration, ConfigurationJ8};
use nos_store::engine::{DeviceId, Store};
use nos_store::replication::{
    ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates,
};
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{ConfigSimulator, ModuleYang, Simulator, SimulatorHandle};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::{Datastore as SimDatastore, NodeXml, TagError};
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

/// Random, unique per call and per run.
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

fn request() -> QueuedCommitRequest {
    QueuedCommitRequest::default()
}

/// How one lower simulator behaves.
#[derive(Clone, Copy)]
struct Spec {
    prefix: &'static str,
    /// Fixed latency of each answer (keeps an item executing long enough to be observed).
    latency: Duration,
    /// Every `edit-config` is answered with a permanent error.
    refuse_edit: bool,
}

impl Spec {
    fn plain(prefix: &'static str) -> Spec {
        Spec {
            prefix,
            latency: Duration::ZERO,
            refuse_edit: false,
        }
    }
}

struct LowerDevice {
    id: DeviceId,
    sim: Option<SimulatorHandle>,
}

struct Bench {
    core: Arc<ServerCore>,
    devices: Vec<LowerDevice>,
    folder: PathBuf,
    setup_user: String,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Bench {
    /// Opens a server and declares one simulated device per spec (declared, host key read, synced).
    async fn new(specs: &[Spec]) -> Result<Bench, Box<dyn Error>> {
        let folder = std::env::temp_dir().join(format!(
            "nos-wp1008t-{}-{}",
            std::process::id(),
            random_suffix()
        ));
        std::fs::create_dir_all(&folder)?;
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
        let core = Arc::new(ServerCore::new(server, schema));
        let mut bench = Bench {
            core,
            devices: Vec::new(),
            folder,
            setup_user: format!("setup-{}", random_suffix()),
        };
        let user_variable = "CARGO_PKG_NAME";
        let secret_variable = "CARGO_MANIFEST_DIR";
        let user = std::env::var(user_variable)?;
        let secret = std::env::var(secret_variable)?;
        let setup = identity(&bench.setup_user);
        for spec in specs {
            let id = DeviceId::new(&format!("{}-{}", spec.prefix, random_suffix()))?;
            let mut config: ConfigSimulator = config_sros(id.as_str(), &user, &secret);
            config.with_validate = true;
            config.capabilities_additional.push(CAP_NOKIA.to_owned());
            config.modules.push(ModuleYang {
                name: "nokia-conf".to_owned(),
                revision: "2025-10-01".to_owned(),
                namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
                text: MODULE_NOKIA_CONF_TEST.to_owned(),
            });
            config.config_initial = Some(Arc::new(NodeXml::parse(INITIAL_XML)?));
            config.behaviors.latency.fixed = spec.latency;
            if spec.refuse_edit {
                config.behaviors.outages.push(Failure {
                    trigger: Trigger::Operation("edit-config".to_owned()),
                    effect: Effect::RpcError {
                        tag: TagError::InvalidValue,
                        message: "planted refusal".to_owned(),
                    },
                    repetition: Repetition::Always,
                });
            }
            let sim = Simulator::start(config).await?;
            let port = sim.address().port();
            let record = NorthDeviceRecord {
                id: id.clone(),
                address: Some("127.0.0.1".to_owned()),
                port: Some(port),
                profile: Some("nokia-sros".to_owned()),
                identifiers: Some((user_variable.to_owned(), secret_variable.to_owned())),
            };
            for step in [
                DeviceRequest::Declare(record),
                DeviceRequest::RecoverHostKeys(id.clone()),
                DeviceRequest::SyncFrom(id.clone()),
            ] {
                let result = bench.core.manage_device(&setup, step).await?;
                assert!(result.succeeded, "device setup: {}", result.text);
            }
            bench.devices.push(LowerDevice { id, sim: Some(sim) });
        }
        Ok(bench)
    }

    fn core(&self) -> &ServerCore {
        &self.core
    }

    fn id(&self, index: usize) -> DeviceId {
        self.devices[index].id.clone()
    }

    fn sim(&self, index: usize) -> Result<&SimulatorHandle, Box<dyn Error>> {
        self.devices[index]
            .sim
            .as_ref()
            .ok_or_else(|| "simulator already stopped".into())
    }

    /// Text of the running configuration of the simulated device.
    fn running(&self, index: usize) -> Result<String, Box<dyn Error>> {
        Ok(format!(
            "{:?}",
            self.sim(index)?.config(SimDatastore::Running)
        ))
    }

    /// Writes `value` into the candidate `location` leaf of a device.
    async fn set_location(&self, who: &Identity, index: usize, value: &str) -> Res {
        let id = self.id(index);
        let target = NorthboundTarget::Device {
            id: id.clone(),
            path: DataPath::root(),
        };
        let mut tree = self
            .core()
            .read_config(who, Datastore::Candidate, &target, ReadVersion::Current)
            .await?
            .ok_or("candidate absent")?;
        tree.define_text(&DataPath::parse(LOCATION_PATH)?, value)?;
        self.core()
            .modify_candidate(
                who,
                vec![NorthboundModification {
                    device: Some(id),
                    target: ModificationTarget::Wanted(tree),
                }],
            )
            .await?;
        Ok(())
    }

    async fn status(&self, who: &Identity, item: u64) -> Result<QueueItemStatus, Box<dyn Error>> {
        Ok(self.core().queue_item_status(who, item).await?)
    }

    /// Polls the status of an item until `done` holds.
    async fn wait_for(
        &self,
        who: &Identity,
        item: u64,
        done: impl Fn(&QueueItemStatus) -> bool,
    ) -> Result<QueueItemStatus, Box<dyn Error>> {
        for _ in 0..POLLS_MAX {
            let status = self.status(who, item).await?;
            if done(&status) {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(format!("item {item} never reached the awaited state").into())
    }

    async fn wait_end(&self, who: &Identity, item: u64) -> Result<QueueItemStatus, Box<dyn Error>> {
        self.wait_for(who, item, |s| {
            matches!(s.state, QueueItemState::Completed | QueueItemState::Failed)
        })
        .await
    }

    async fn wait_completed(&self, who: &Identity, item: u64) -> Res {
        let status = self.wait_end(who, item).await?;
        assert_eq!(
            status.state,
            QueueItemState::Completed,
            "item {item}: {status:?}"
        );
        Ok(())
    }
}

// exigence: NSO-TXN-COMMITQUEUE-05
#[tokio::test(flavor = "multi_thread")]
async fn llc_commit_queued_deposits_an_element_even_when_the_queue_is_off_by_default() -> Res {
    // Guard: the queue really is off by default in this configuration.
    assert!(
        !ConfigurationJ8::default().commit_queue.activated_by_default,
        "the fixture needs a queue that is off by default"
    );
    let bench = Bench::new(&[Spec::plain("aa")]).await?;
    let user = identity(&format!("user-{}", random_suffix()));
    let value = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &value).await?;
    let item = bench.core().commit_queued(&user, request()).await?;
    assert!(item >= 1, "an element number is returned: {item}");
    // The element exists in the queue (its status can be read) and it is applied.
    bench.status(&user, item).await?;
    bench.wait_completed(&user, item).await?;
    assert!(
        bench.running(0)?.contains(&value),
        "the device configuration changed"
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[tokio::test(flavor = "multi_thread")]
async fn llc_commit_queued_with_the_same_label_returns_the_same_item() -> Res {
    let bench = Bench::new(&[Spec::plain("aa")]).await?;
    let alice = identity(&format!("alice-{}", random_suffix()));
    let bob = identity(&format!("bob-{}", random_suffix()));
    let label = format!("label-{}", random_suffix());
    let first_value = format!("loc-{}", random_suffix());
    bench.set_location(&alice, 0, &first_value).await?;
    let first = bench
        .core()
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(label.clone()),
                ..request()
            },
        )
        .await?;
    bench
        .set_location(&alice, 0, &format!("loc-{}", random_suffix()))
        .await?;
    let again = bench
        .core()
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(label.clone()),
                ..request()
            },
        )
        .await?;
    assert_eq!(again, first, "same user, same label: same item");
    bench.wait_completed(&alice, first).await?;
    assert!(
        bench.running(0)?.contains(&first_value),
        "the repeated call did not replace the deposited change"
    );
    // No hidden second element: the next new label gets the very next number.
    bench
        .set_location(&alice, 0, &format!("loc-{}", random_suffix()))
        .await?;
    let next = bench
        .core()
        .commit_queued(
            &alice,
            QueuedCommitRequest {
                label: Some(format!("other-{}", random_suffix())),
                ..request()
            },
        )
        .await?;
    assert_eq!(next, first + 1, "only one element was created by the label");
    // Another user with the same label creates a distinct element.
    bench
        .set_location(&bob, 0, &format!("loc-{}", random_suffix()))
        .await?;
    let other_user = bench
        .core()
        .commit_queued(
            &bob,
            QueuedCommitRequest {
                label: Some(label),
                ..request()
            },
        )
        .await?;
    assert!(
        other_user != first && other_user != next,
        "another user, same label: distinct element ({other_user})"
    );
    bench.wait_completed(&alice, next).await?;
    bench.wait_completed(&bob, other_user).await?;
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[tokio::test(flavor = "multi_thread")]
async fn llc_queue_item_status_follows_the_element_life() -> Res {
    let bench = Bench::new(&[Spec {
        prefix: "aa",
        latency: Duration::from_millis(120),
        refuse_edit: false,
    }])
    .await?;
    let user = identity(&format!("user-{}", random_suffix()));
    let older_value = format!("loc-{}", random_suffix());
    let newer_value = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &older_value).await?;
    let older = bench.core().commit_queued(&user, request()).await?;
    bench.set_location(&user, 0, &newer_value).await?;
    let newer = bench.core().commit_queued(&user, request()).await?;
    assert!(newer > older, "numbers increase: {older} then {newer}");
    // Same device: the newer element waits behind the older one.
    let waiting = bench.status(&user, newer).await?;
    assert_eq!(waiting.state, QueueItemState::Waiting, "{waiting:?}");
    assert_eq!(waiting.waiting_for, vec![older], "{waiting:?}");
    assert!(waiting.failed_devices.is_empty());
    // It then executes, then completes.
    let mut executing_seen = false;
    let mut last = waiting;
    for _ in 0..POLLS_MAX {
        last = bench.status(&user, newer).await?;
        executing_seen |= last.state == QueueItemState::Executing;
        if matches!(
            last.state,
            QueueItemState::Completed | QueueItemState::Failed
        ) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(executing_seen, "the element was seen executing");
    assert_eq!(last.state, QueueItemState::Completed, "{last:?}");
    assert!(last.waiting_for.is_empty() && last.failed_devices.is_empty());
    let older_status = bench.status(&user, older).await?;
    assert_eq!(older_status.state, QueueItemState::Completed);
    assert!(
        bench.running(0)?.contains(&newer_value) && !bench.running(0)?.contains(INITIAL_LOCATION),
        "the simulated device configuration changed"
    );
    // An unknown element is `data-missing`.
    let unknown = bench.core().queue_item_status(&user, newer + 1_000).await;
    assert!(
        matches!(
            unknown,
            Err(NorthError::Protocol {
                label: ErrorLabel::DataMissing,
                ..
            })
        ),
        "unknown item: {unknown:?}"
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[tokio::test(flavor = "multi_thread")]
async fn llc_failed_item_names_the_failed_device_and_the_reason() -> Res {
    // The healthy device sorts first, the refusing one last.
    let bench = Bench::new(&[
        Spec::plain("aa"),
        Spec {
            prefix: "zz",
            latency: Duration::ZERO,
            refuse_edit: true,
        },
    ])
    .await?;
    let user = identity(&format!("user-{}", random_suffix()));
    let good_name = bench.id(0).as_str().to_owned();
    let bad_name = bench.id(1).as_str().to_owned();

    // `continue`, devices independent: the healthy device keeps its change.
    let kept = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &kept).await?;
    bench.set_location(&user, 1, &kept).await?;
    let first = bench
        .core()
        .commit_queued(
            &user,
            QueuedCommitRequest {
                error_option: LsaErrorOption::Continue,
                atomic: false,
                ..request()
            },
        )
        .await?;
    let status = bench.wait_end(&user, first).await?;
    assert_eq!(status.state, QueueItemState::Failed, "{status:?}");
    assert_eq!(status.failed_devices.len(), 1, "{status:?}");
    assert_eq!(status.failed_devices[0].name, bad_name);
    assert!(
        !status.failed_devices[0].reason.is_empty(),
        "the reason is given"
    );
    assert!(
        status.failed_devices.iter().all(|f| f.name != good_name),
        "the healthy device is not listed"
    );
    assert!(
        bench.running(0)?.contains(&kept),
        "continue: the other device keeps its change"
    );
    assert!(
        bench.running(1)?.contains(INITIAL_LOCATION),
        "the refusing device did not change"
    );

    // `rollback`, atomic: the healthy device is restored.
    let lost = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &lost).await?;
    bench.set_location(&user, 1, &lost).await?;
    let second = bench
        .core()
        .commit_queued(
            &user,
            QueuedCommitRequest {
                error_option: LsaErrorOption::Rollback,
                atomic: true,
                ..request()
            },
        )
        .await?;
    let status = bench.wait_end(&user, second).await?;
    assert_eq!(status.state, QueueItemState::Failed, "{status:?}");
    assert!(
        status.failed_devices.iter().any(|f| f.name == bad_name),
        "{status:?}"
    );
    assert!(
        !bench.running(0)?.contains(&lost) && bench.running(0)?.contains(&kept),
        "rollback: the other device is back to its previous configuration"
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-24
#[tokio::test(flavor = "multi_thread")]
async fn llc_rollback_of_a_completed_item_restores_the_previous_config() -> Res {
    let bench = Bench::new(&[Spec::plain("aa")]).await?;
    let user = identity(&format!("user-{}", random_suffix()));
    let value = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &value).await?;
    let item = bench.core().commit_queued(&user, request()).await?;
    bench.wait_completed(&user, item).await?;
    assert!(bench.running(0)?.contains(&value));
    let undo = bench.core().queue_item_rollback(&user, item).await?;
    assert_ne!(undo, item, "the rollback is a new item");
    assert!(undo > item, "numbers increase");
    bench.wait_completed(&user, undo).await?;
    let running = bench.running(0)?;
    assert!(
        running.contains(INITIAL_LOCATION) && !running.contains(&value),
        "previous configuration restored: {running}"
    );
    // An unknown element is `data-missing`.
    let unknown = bench.core().queue_item_rollback(&user, undo + 1_000).await;
    assert!(
        matches!(
            unknown,
            Err(NorthError::Protocol {
                label: ErrorLabel::DataMissing,
                ..
            })
        ),
        "unknown item: {unknown:?}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test(flavor = "multi_thread")]
async fn llc_devices_action_runs_check_sync_for_the_named_devices() -> Res {
    let mut bench = Bench::new(&[
        Spec::plain("in"),
        Spec::plain("out"),
        Spec::plain("gone"),
        Spec::plain("other"),
    ])
    .await?;
    let user = identity(&format!("user-{}", random_suffix()));
    // Device 1: changed behind the back of the server.
    let changed = NodeXml::parse(&INITIAL_XML.replace(INITIAL_LOCATION, "out-of-band"))?;
    bench.sim(1)?.replace_config(SimDatastore::Running, changed);
    // Device 2: unreachable.
    if let Some(sim) = bench.devices[2].sim.take() {
        sim.stop().await;
    }
    let names: Vec<String> = (0..3).map(|i| bench.id(i).as_str().to_owned()).collect();
    let results = bench
        .core()
        .lsa_devices_action(&user, LsaAction::CheckSync, names.clone())
        .await?;
    assert_eq!(results.len(), 3, "one result per requested device");
    let status_of = |name: &str| {
        results
            .iter()
            .find(|r| r.device == name)
            .map(|r| (r.status, r.reason.clone()))
    };
    assert_eq!(
        status_of(&names[0]).map(|r| r.0),
        Some(LsaDeviceStatus::InSync)
    );
    assert_eq!(
        status_of(&names[1]).map(|r| r.0),
        Some(LsaDeviceStatus::OutOfSync)
    );
    let unknown = status_of(&names[2]);
    assert_eq!(
        unknown.as_ref().map(|r| r.0),
        Some(LsaDeviceStatus::Unknown)
    );
    assert!(
        unknown.is_some_and(|r| r.1.is_some_and(|reason| !reason.is_empty())),
        "a reason explains `unknown`"
    );
    // Only the named devices are answered.
    let subset = bench
        .core()
        .lsa_devices_action(&user, LsaAction::CheckSync, vec![names[0].clone()])
        .await?;
    assert_eq!(subset.len(), 1);
    assert_eq!(subset[0].device, names[0]);
    assert_eq!(subset[0].status, LsaDeviceStatus::InSync);
    assert!(
        results.iter().all(|r| r.device != bench.id(3).as_str()),
        "the device that was not named is not answered"
    );
    Ok(())
}

/// Leader tasks that do nothing: only the role of the node matters here.
#[derive(Default)]
struct NoTasks;

impl LeaderTasks for NoTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async { Ok(ResumptionReport::default()) })
    }

    fn start(
        &self,
        _term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

#[derive(Default)]
struct NoAlarms(Mutex<Vec<String>>);

impl ClusterAlarmSignal for NoAlarms {
    fn raise(&self, alarm_type: &'static str, _node: Option<u64>, _text: &str) {
        if let Ok(mut alarms) = self.0.lock() {
            alarms.push(alarm_type.to_owned());
        }
    }

    fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
}

/// Three-node Raft cluster on loopback, in memory.
async fn cluster() -> Result<Vec<Arc<ClusterNode>>, Box<dyn Error>> {
    let mut addresses = Vec::new();
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        addresses.push(listener.local_addr()?.to_string());
    }
    let pairs: Vec<PairConfigure> = addresses
        .iter()
        .enumerate()
        .map(|(index, address)| PairConfigure {
            id: index as u64 + 1,
            address: address.clone(),
            name: format!("node-{}-{}", index + 1, random_suffix()),
        })
        .collect();
    let key = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let pem = params.self_signed(&key)?.pem();
    let certificates = NodeCertificates::from_pem(
        pem.as_bytes(),
        pem.as_bytes(),
        key.serialize_pem().as_bytes(),
    )?;
    let alarms = Arc::new(NoAlarms::default());
    let name = format!("cluster-wp1008t-{}", random_suffix());
    let mut nodes = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let config = ConfigNode {
            cluster: ConfigCluster {
                cluster_name: name.clone(),
                node_id: index as u64 + 1,
                address: address.clone(),
                pairs: pairs.clone(),
                certificates: certificates.clone(),
                folder_raft: None,
                timeouts: RaftTimeouts {
                    heartbeat: Duration::from_millis(50),
                    election_min: Duration::from_millis(150),
                    election_max: Duration::from_millis(300),
                    write_timeout: Duration::from_secs(2),
                    network_timeout: Duration::from_secs(2),
                },
                log_bytes_cap: None,
            },
            max_protocol: 1,
            create: true,
        };
        let node = ClusterNode::start(
            config,
            Arc::new(Store::in_memory()?),
            Arc::new(NoTasks),
            alarms.clone(),
        )
        .await?;
        nodes.push(Arc::new(node));
    }
    Ok(nodes)
}

fn assert_refused_with_leader<T: std::fmt::Debug>(
    outcome: Result<T, NorthError>,
    leader: &str,
    what: &str,
) {
    match outcome {
        Err(NorthError::Protocol {
            label: ErrorLabel::OperationFailed,
            app_tag,
            info,
            ..
        }) => {
            assert_eq!(app_tag.as_deref(), Some("not-leader"), "{what}");
            assert!(
                info.iter().any(|(_, value)| value == leader),
                "{what}: the leader address {leader} is given: {info:?}"
            );
        }
        other => panic!("{what}: expected a refusal naming the leader, got {other:?}"),
    }
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test(flavor = "multi_thread")]
async fn llc_write_on_a_follower_gives_the_leader_address() -> Res {
    let nodes = cluster().await?;
    let leader_node = nodes
        .iter()
        .find(|n| n.status().role == Role::Leader)
        .ok_or("no elected leader")?;
    let leader = leader_node.status().leader.ok_or("leader unknown")?.address;
    let follower = nodes
        .iter()
        .find(|n| n.status().role != Role::Leader)
        .ok_or("no follower")?;

    let bench = Bench::new(&[Spec::plain("aa")]).await?;
    bench.core().attach_cluster(Arc::clone(follower));
    let user = identity(&format!("user-{}", random_suffix()));
    assert_refused_with_leader(
        bench.core().commit_queued(&user, request()).await,
        &leader,
        "commit-queued",
    );
    assert_refused_with_leader(
        bench.core().queue_item_rollback(&user, 1).await,
        &leader,
        "queue-item-rollback",
    );
    assert_refused_with_leader(
        bench
            .core()
            .lsa_devices_action(
                &user,
                LsaAction::SyncFrom,
                vec![bench.id(0).as_str().to_owned()],
            )
            .await,
        &leader,
        "sync-from",
    );
    // Nothing was deposited: the device configuration is untouched.
    assert!(bench.running(0)?.contains(INITIAL_LOCATION));
    Ok(())
}

// exigence: BRIEF-TRACE-1
#[tokio::test(flavor = "multi_thread")]
async fn llc_the_commit_author_is_the_calling_user() -> Res {
    let bench = Bench::new(&[Spec::plain("aa")]).await?;
    let user_name = format!("ops-{}", random_suffix());
    let user = identity(&user_name);
    let value = format!("loc-{}", random_suffix());
    bench.set_location(&user, 0, &value).await?;
    let item = bench.core().commit_queued(&user, request()).await?;
    bench.wait_completed(&user, item).await?;
    let device = bench.id(0);
    let history = bench.core().history_log(&user, 100).await?;
    let touching: Vec<_> = history
        .iter()
        .filter(|entry| entry.devices.contains(&device))
        .collect();
    assert!(
        touching.iter().any(|entry| entry.author == user_name),
        "a commit of the device has the calling user as author: {touching:?}"
    );
    assert!(
        touching
            .iter()
            .all(|entry| entry.author == user_name || entry.author == bench.setup_user),
        "no commit of the device has another author: {touching:?}"
    );
    Ok(())
}
