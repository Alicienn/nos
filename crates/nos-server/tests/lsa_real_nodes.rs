//! A real top NOS node talking to real lower NOS nodes over NETCONF/SSH (J10 end to end).
//!
//! The earlier LSA tests use stand-ins for the lower nodes (simulators or fake clients). This one
//! starts, in one process:
//!
//! - two lower servers (`ServerCore` plus a NETCONF/SSH listener each) holding the resource-facing
//!   package of the bench (`testbed/configs/lsa/packages-lower`), each with one NETCONF simulator as its
//!   device (`sim-a1`, `sim-b1`);
//! - one top server holding the customer-facing package (`testbed/configs/lsa/packages-top`) and the LSA
//!   placement map, whose devices are the two lower nodes reached over NETCONF/SSH.
//!
//! It covers what the J10 bench found: `sync-from` of an empty lower node, an ordinary commit and an
//! asynchronous commit (`commit-queued`) of a customer-facing service (create, modify, delete), and a
//! refusal of a lower node that comes back to the top caller with its real message.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{ConfigSsh, HostKey, RpcProcessing};
use nos_north::tls::{
    Authenticator, Core, DeviceRequest, Identity, InfoSession, Listener, ListenerLimits,
    ListenersContext, Method, NorthDeviceRecord,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::{Configuration, LsaConfig, LsaRole};
use nos_server::lsa_wiring::{LowerTargets, TopWiring};
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml, TagError};
use nos_txn::lsa_queue::LsaSettings;

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const LSA_NS: &str = "urn:nos:params:xml:ns:yang:nos-lsa";

const DEVICE_MODULE: &str = r#"module example-device-vlan {
  yang-version 1.1;
  namespace "urn:example:device-vlan";
  prefix dvlan;
  revision 2026-11-17;
  container vlans {
    list vlan {
      key "vlan-id";
      leaf vlan-id { type uint16 { range "1..4094"; } }
      leaf name { type string; }
      leaf port { type string; }
    }
  }
}
"#;

const SIM_PROFILE: &str = r#"name: j10-sim
brand: nos
model: nos-sim
family: nos
software_versions: ["0.1"]
support_level: simulateur
recognition:
  - "urn:example:device-vlan*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["example-device-vlan"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<vlans xmlns="urn:example:device-vlan"/>'
write_strategy:
  type: candidate-commit
"#;

const LOWER_PROFILE: &str = include_str!("../../../profils/nos-lower/profil.yaml");

fn credentials() -> (String, String) {
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
    let secret =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
    (user, secret)
}

/// One user, the one the bench credentials name.
struct OneUser;

impl Authenticator for OneUser {
    fn verify_password(
        &self,
        user: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        let (expected_user, expected_secret) = credentials();
        if user == expected_user && password == expected_secret {
            Ok(Identity::new_value(
                user,
                Method::Password,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
    }

    fn verify_public_key(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }
}

fn session_identity(session: u32) -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    )
    .with_session(session)
}

async fn start_sim(name: &str, refuse_poison: bool) -> SimulatorHandle {
    let (user, secret) = credentials();
    let mut sim = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user,
            password: secret,
        },
    );
    sim.schema = LightSchema::from_yaml(
        "lists:
  - path: /{urn:example:device-vlan}vlans/{urn:example:device-vlan}vlan
    keys: [vlan-id]
",
    )
    .unwrap_or_else(|e| panic!("light schema: {e}"));
    if refuse_poison {
        sim.behaviors.outages.push(Failure {
            trigger: Trigger::Content {
                operation: "edit-config".to_owned(),
                contains: "poison".to_owned(),
            },
            effect: Effect::RpcError {
                tag: TagError::InvalidValue,
                message: "planted refusal of the device".to_owned(),
            },
            repetition: Repetition::Always,
        });
    }
    sim.capabilities_additional
        .push("urn:example:device-vlan?module=example-device-vlan&revision=2026-11-17".to_owned());
    sim.modules.push(ModuleYang {
        name: "example-device-vlan".to_owned(),
        revision: "2026-11-17".to_owned(),
        namespace_names: "urn:example:device-vlan".to_owned(),
        text: DEVICE_MODULE.to_owned(),
    });
    sim.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"/></data>"
        ))
        .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    Simulator::start(sim)
        .await
        .unwrap_or_else(|e| panic!("simulator: {e}"))
}

fn write_profiles(folder: &Path) -> PathBuf {
    let profiles = folder.join("profils");
    for (name, text) in [("j10-sim", SIM_PROFILE), ("nos-lower", LOWER_PROFILE)] {
        std::fs::create_dir_all(profiles.join(name)).unwrap_or_else(|e| panic!("profiles: {e}"));
        std::fs::write(profiles.join(name).join("profil.yaml"), text)
            .unwrap_or_else(|e| panic!("profile: {e}"));
    }
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  j10-sim:\n    level: communautaire\n  nos-lower:\n    level: communautaire\n",
    )
    .unwrap_or_else(|e| panic!("registry: {e}"));
    profiles
}

fn write_host_key(folder: &Path) -> HostKey {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap_or_else(|e| panic!("host key: {e}"));
    let path = folder.join("host_ed25519");
    std::fs::write(&path, pair.serialize_pem()).unwrap_or_else(|e| panic!("host key file: {e}"));
    HostKey {
        algorithm: "ssh-ed25519".to_owned(),
        path,
    }
}

/// A server with its packages loaded and its served schema built.
async fn open_node(
    folder: &Path,
    profiles: PathBuf,
    packages: &str,
) -> (Arc<Server>, Arc<ServerCore>) {
    std::fs::create_dir_all(folder).unwrap_or_else(|e| panic!("node folder: {e}"));
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));
    let packages = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testbed/configs/lsa")
        .join(packages);
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&packages))
        .await
        .unwrap_or_else(|e| panic!("load packages: {e}"));
    server.attach_loader_j6(loader);
    let states = server
        .load_package_services(&packages)
        .unwrap_or_else(|e| panic!("package services: {e}"));
    assert!(
        states.iter().all(|s| s.error.is_none()),
        "package services: {:?}",
        states.iter().map(|s| &s.error).collect::<Vec<_>>()
    );
    let served = server_schema::build(None, &server.package_yang_files())
        .unwrap_or_else(|e| panic!("served schema: {e}"));
    // The text of the package models, as the server reads it at startup: a top node asks for it with
    // `get-schema` when it synchronizes a lower node.
    let mut sources = std::collections::HashMap::new();
    collect_yang(&packages, 0, &mut sources);
    let core = Arc::new(
        ServerCore::with_sources(Arc::clone(&server), Arc::new(served.schema), sources)
            .with_package_modules(served.package_modules),
    );
    (server, core)
}

type YangSources = std::collections::HashMap<(String, Option<String>), String>;

fn collect_yang(folder: &Path, depth: usize, sources: &mut YangSources) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for path in entries.filter_map(|entry| entry.ok().map(|entry| entry.path())) {
        if path.is_dir() {
            if depth < 6 {
                collect_yang(&path, depth + 1, sources);
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("yang")
            && let (Some(stem), Ok(text)) = (
                path.file_stem().and_then(|s| s.to_str()),
                std::fs::read_to_string(&path),
            )
        {
            let key = match stem.split_once('@') {
                Some((name, revision)) => (name.to_owned(), Some(revision.to_owned())),
                None => (stem.to_owned(), None),
            };
            sources.entry(key).or_insert(text);
        }
    }
}

fn context_of(core: &Arc<ServerCore>) -> Arc<ListenersContext> {
    let core_dyn: Arc<dyn Core> = core.clone();
    Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(OneUser),
        ListenerLimits::default(),
    ))
}

async fn declare_and_sync(
    core: &Arc<ServerCore>,
    id: &str,
    port: u16,
    profile: &str,
) -> Result<(), String> {
    let setup = session_identity(1);
    let device = nos_store::engine::DeviceId::new(id).map_err(|e| e.to_string())?;
    let record = NorthDeviceRecord {
        id: device.clone(),
        address: Some("127.0.0.1".to_owned()),
        port: Some(port),
        profile: Some(profile.to_owned()),
        identifiers: Some(("CARGO_PKG_NAME".to_owned(), "CARGO_MANIFEST_DIR".to_owned())),
    };
    for step in [
        DeviceRequest::Declare(record),
        DeviceRequest::RecoverHostKeys(device.clone()),
        DeviceRequest::SyncFrom(device),
    ] {
        let result = core
            .manage_device(&setup, step)
            .await
            .map_err(|e| format!("{id}: {e:?}"))?;
        if !result.succeeded {
            return Err(format!("{id}: {}", result.text));
        }
    }
    Ok(())
}

struct Lower {
    name: String,
    core: Arc<ServerCore>,
    listener: Option<nos_north::netconf_server::session::SshServer>,
    sim: SimulatorHandle,
    _server: Arc<Server>,
}

impl Lower {
    async fn start(
        folder: &Path,
        profiles: &Path,
        name: &str,
        sim_name: &str,
        refuse_poison: bool,
    ) -> Lower {
        let sim = start_sim(sim_name, refuse_poison).await;
        let (server, core) =
            open_node(&folder.join(name), profiles.to_path_buf(), "packages-lower").await;
        declare_and_sync(&core, sim_name, sim.address().port(), "j10-sim")
            .await
            .unwrap_or_else(|e| panic!("lower device: {e}"));
        core.start_lower_queue()
            .await
            .unwrap_or_else(|e| panic!("lower queue: {e}"));
        let config = ConfigSsh::new_value(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![write_host_key(&folder.join(name))],
        );
        let listener = nos_north::netconf_server::start(&config, context_of(&core))
            .await
            .unwrap_or_else(|e| panic!("lower listener: {e:?}"));
        Lower {
            name: name.to_owned(),
            core,
            listener: Some(listener),
            sim,
            _server: server,
        }
    }

    fn port(&self) -> u16 {
        self.listener
            .as_ref()
            .map_or(0, |listener| listener.local_address().port())
    }

    fn running(&self) -> String {
        format!("{:?}", self.sim.config(Datastore::Running))
    }

    /// The NETCONF operations of this node, for a session of its own.
    fn operations(&self, session: u32) -> (OperationsNetconf, InfoSession) {
        let info = InfoSession {
            id: session,
            identity: session_identity(session),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        (OperationsNetconf::new_items(context_of(&self.core)), info)
    }

    async fn stop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.stop().await;
        }
    }
}

struct Top {
    ops: OperationsNetconf,
    session: InfoSession,
    _wiring: Arc<TopWiring>,
    _server: Arc<Server>,
}

impl Top {
    async fn start(folder: &Path, profiles: &Path, lowers: &[&Lower]) -> Top {
        let (server, core) =
            open_node(&folder.join("top"), profiles.to_path_buf(), "packages-top").await;
        for lower in lowers {
            declare_and_sync(&core, &lower.name, lower.port(), "nos-lower")
                .await
                .unwrap_or_else(|e| panic!("lower node {}: {e}", lower.name));
        }
        let map = folder.join("lsa.yaml");
        let mut text = "lower_nodes:\n".to_owned();
        for (index, lower) in lowers.iter().enumerate() {
            let prefix = if index == 0 { "sim-a" } else { "sim-b" };
            text.push_str(&format!(
                "  - name: {}\n    cluster: cluster-{}\n    service_models:\n      - \"example-rfs-*\"\n    devices:\n      - prefix: \"{prefix}\"\n",
                lower.name, lower.name
            ));
        }
        std::fs::write(&map, text).unwrap_or_else(|e| panic!("map: {e}"));
        let config = LsaConfig {
            role: LsaRole::Top,
            map: Some(map),
            connect_timeout_s: 10,
            request_timeout_s: 30,
            poll_interval_ms: 50,
            deep_by_default: false,
        };
        let settings = LsaSettings {
            poll_interval: Duration::from_millis(50),
            ..LsaSettings::default()
        };
        let targets: Arc<dyn LowerTargets> = server.clone();
        let wiring = TopWiring::open(&config, targets, server.shared_store(), settings, None)
            .unwrap_or_else(|e| panic!("top wiring: {e}"));
        server.attach_lsa_top(Arc::clone(&wiring));
        wiring
            .start_queue()
            .await
            .unwrap_or_else(|e| panic!("top queue: {e}"));
        let session = InfoSession {
            id: 7,
            identity: session_identity(7),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        Top {
            ops: OperationsNetconf::new_items(context_of(&core)),
            session,
            _wiring: wiring,
            _server: server,
        }
    }

    async fn rpc(&self, content: &str) -> String {
        let message = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{content}</rpc>");
        let reply = self
            .ops
            .process_rpc(message.as_bytes(), &self.session)
            .await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    async fn edit(&self, config: &str) -> String {
        self.rpc(&format!(
            "<edit-config><target><candidate/></target><config>{config}</config></edit-config>"
        ))
        .await
    }

    async fn devices_action(&self, action: &str, device: Option<&str>) -> String {
        let device = device.map_or(String::new(), |d| {
            format!("<device xmlns=\"{LSA_NS}\">{d}</device>")
        });
        self.rpc(&format!(
            "<lsa-devices-action xmlns=\"{LSA_NS}\"><action xmlns=\"{LSA_NS}\">{action}</action>{device}</lsa-devices-action>"
        ))
        .await
    }

    /// Queues the candidate and waits for the item to finish. Returns the last status reply.
    async fn commit_queued_and_wait(&self) -> (String, String) {
        let reply = self
            .rpc(&format!("<commit-queued xmlns=\"{LSA_NS}\"/>"))
            .await;
        assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
        let item = between(&reply, "<item-id", "</item-id>")
            .unwrap_or_else(|| panic!("no item id in {reply}"));
        let mut last = String::new();
        for _ in 0..400 {
            last = self
                .rpc(&format!(
                    "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
                ))
                .await;
            if last.contains(">completed<") || last.contains(">failed<") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (item, last)
    }
}

/// The text between the end of the opening tag that starts with `open` and `close`.
fn between(text: &str, open: &str, close: &str) -> Option<String> {
    let start = text.find(open)?;
    let after = &text[start..];
    let inner = after.find('>')? + 1;
    let end = after.find(close)?;
    Some(after[inner..end].trim().to_owned())
}

fn assert_ok(reply: &str) {
    assert!(reply.contains("<ok/>"), "{reply}");
    assert!(!reply.contains("rpc-error"), "{reply}");
}

fn cfs(name: &str, vlan_id: u32, endpoints: &[(&str, &str)]) -> String {
    let mut text = format!(
        "<vlan-cfs xmlns=\"urn:example:cfs-vlan\"><name>{name}</name><vlan-id>{vlan_id}</vlan-id>"
    );
    for (device, port) in endpoints {
        text.push_str(&format!(
            "<endpoint><device>{device}</device><port>{port}</port></endpoint>"
        ));
    }
    text.push_str("</vlan-cfs>");
    text
}

fn cfs_delete(name: &str) -> String {
    format!(
        "<vlan-cfs xmlns=\"urn:example:cfs-vlan\" xmlns:nc=\"{BASE_NS}\" nc:operation=\"delete\"><name>{name}</name></vlan-cfs>"
    )
}

struct World {
    folder: PathBuf,
    low_a: Lower,
    low_b: Lower,
    top: Top,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

async fn world() -> World {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder = std::env::temp_dir().join(format!("nos-lsa-real-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let profiles = write_profiles(&folder);
    // The second lower node refuses what carries the text `poison`.
    let low_a = Lower::start(&folder, &profiles, "nos-low-1", "sim-a1", false).await;
    let low_b = Lower::start(&folder, &profiles, "nos-low-2", "sim-b1", true).await;
    // Both lower nodes are empty: no service instance yet (D7).
    let top = Top::start(&folder, &profiles, &[&low_a, &low_b]).await;
    World {
        folder,
        low_a,
        low_b,
        top,
    }
}

// exigence: NSO-HA-LSA-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_top_and_lower_nodes_end_to_end() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let mut w = world().await;
    let top = &w.top;

    // D7: `sync-from` and `check-sync` reach empty lower nodes.
    let reply = top.devices_action("sync-from", None).await;
    assert!(!reply.contains("rpc-error"), "sync-from: {reply}");
    assert!(!reply.contains(">error<"), "sync-from: {reply}");
    let reply = top.devices_action("check-sync", None).await;
    assert!(!reply.contains("rpc-error"), "check-sync: {reply}");
    assert!(!reply.contains(">error<"), "check-sync: {reply}");

    // D10: an ordinary commit of a service on the top node reaches the devices of both lower nodes.
    assert_ok(
        &top.edit(&cfs("c1", 100, &[("sim-a1", "1/1/1"), ("sim-b1", "1/1/2")]))
            .await,
    );
    let reply = top.rpc("<commit/>").await;
    assert_ok(&reply);
    let (a, b) = (w.low_a.running(), w.low_b.running());
    assert!(a.contains("1/1/1") && !a.contains("1/1/2"), "{a}");
    assert!(b.contains("1/1/2") && !b.contains("1/1/1"), "{b}");

    // Modification.
    assert_ok(
        &top.edit(&cfs("c1", 101, &[("sim-a1", "1/1/1"), ("sim-b1", "1/1/2")]))
            .await,
    );
    assert_ok(&top.rpc("<commit/>").await);
    let (a, b) = (w.low_a.running(), w.low_b.running());
    assert!(a.contains("101") && !a.contains("Some(\"100\")"), "{a}");
    assert!(b.contains("101") && !b.contains("Some(\"100\")"), "{b}");

    // Deletion.
    assert_ok(&top.edit(&cfs_delete("c1")).await);
    assert_ok(&top.rpc("<commit/>").await);
    let (a, b) = (w.low_a.running(), w.low_b.running());
    assert!(!a.contains("1/1/1"), "{a}");
    assert!(!b.contains("1/1/2"), "{b}");

    // D11: the same cycle through the two-stage queue.
    assert_ok(
        &top.edit(&cfs("q1", 200, &[("sim-a1", "2/1/1"), ("sim-b1", "2/1/2")]))
            .await,
    );
    let (_, status) = top.commit_queued_and_wait().await;
    assert!(status.contains(">completed<"), "{status}");
    let (a, b) = (w.low_a.running(), w.low_b.running());
    assert!(a.contains("2/1/1"), "{a}");
    assert!(b.contains("2/1/2"), "{b}");

    assert_ok(
        &top.edit(&cfs("q1", 201, &[("sim-a1", "2/1/1"), ("sim-b1", "2/1/2")]))
            .await,
    );
    let (_, status) = top.commit_queued_and_wait().await;
    assert!(status.contains(">completed<"), "{status}");
    assert!(w.low_a.running().contains("201"), "{}", w.low_a.running());

    assert_ok(&top.edit(&cfs_delete("q1")).await);
    let (_, status) = top.commit_queued_and_wait().await;
    assert!(status.contains(">completed<"), "{status}");
    assert!(
        !w.low_a.running().contains("2/1/1"),
        "{}",
        w.low_a.running()
    );
    assert!(
        !w.low_b.running().contains("2/1/2"),
        "{}",
        w.low_b.running()
    );

    // A refusal of a lower node comes back with its real message, without any secret.
    assert_ok(
        &top.edit(&cfs("r1", 300, &[("sim-b1", "poison-port")]))
            .await,
    );
    let reply = top.rpc("<commit/>").await;
    assert!(reply.contains("rpc-error"), "{reply}");
    assert!(
        reply.contains("planted refusal of the device"),
        "the real message of the lower node must reach the caller: {reply}"
    );
    let (_, secret) = credentials();
    assert!(!reply.contains(&secret), "{reply}");
    assert!(
        !w.low_b.running().contains("poison"),
        "{}",
        w.low_b.running()
    );
    assert_ok(&top.rpc("<discard-changes/>").await);

    // The same refusal through the queue ends `failed`.
    assert_ok(
        &top.edit(&cfs("r2", 301, &[("sim-b1", "poison-port")]))
            .await,
    );
    let (_, status) = top.commit_queued_and_wait().await;
    assert!(status.contains(">failed<"), "{status}");
    assert!(
        status.contains(">sim-b1<") && status.contains("planted refusal"),
        "the failed device is named, with the reason it gave: {status}"
    );
    assert!(
        !w.low_b.running().contains("poison"),
        "{}",
        w.low_b.running()
    );

    w.low_a.stop().await;
    w.low_b.stop().await;
}

async fn rpc_on(ops: &(OperationsNetconf, InfoSession), content: &str) -> String {
    let message = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{content}</rpc>");
    let reply = ops.0.process_rpc(message.as_bytes(), &ops.1).await;
    String::from_utf8_lossy(&reply.xml).into_owned()
}

const RFS: &str = "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>v7</name><vlan-id>7</vlan-id><member><device>sim-a1</device><port>7/1/1</port></member></vlan-rfs>";

// exigence: NSO-HA-LSA-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_service_commit_on_a_lower_node_is_undone_unless_it_is_confirmed() {
    let w = world().await;
    let ops = w.low_a.operations(21);
    let edit =
        format!("<edit-config><target><candidate/></target><config>{RFS}</config></edit-config>");

    // Not confirmed: the instance is applied, then brought back when the delay ends.
    assert_ok(&rpc_on(&ops, &edit).await);
    assert_ok(
        &rpc_on(
            &ops,
            "<commit><confirmed/><confirm-timeout>1</confirm-timeout><persist>tok-a</persist></commit>",
        )
        .await,
    );
    assert!(w.low_a.running().contains("7/1/1"), "{}", w.low_a.running());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        !w.low_a.running().contains("7/1/1"),
        "the unconfirmed commit is undone: {}",
        w.low_a.running()
    );

    // Confirmed with its token: the instance stays after the delay.
    assert_ok(&rpc_on(&ops, &edit).await);
    assert_ok(
        &rpc_on(
            &ops,
            "<commit><confirmed/><confirm-timeout>2</confirm-timeout><persist>tok-b</persist></commit>",
        )
        .await,
    );
    assert_ok(&rpc_on(&ops, "<commit><persist-id>tok-b</persist-id></commit>").await);
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert!(w.low_a.running().contains("7/1/1"), "{}", w.low_a.running());

    // Cancelled: brought back at once.
    let delete = format!(
        "<edit-config><target><candidate/></target><config><vlan-rfs xmlns=\"urn:example:rfs-vlan\" xmlns:nc=\"{BASE_NS}\" nc:operation=\"delete\"><name>v7</name></vlan-rfs></config></edit-config>"
    );
    assert_ok(&rpc_on(&ops, &delete).await);
    assert_ok(
        &rpc_on(
            &ops,
            "<commit><confirmed/><confirm-timeout>30</confirm-timeout><persist>tok-c</persist></commit>",
        )
        .await,
    );
    assert!(
        !w.low_a.running().contains("7/1/1"),
        "{}",
        w.low_a.running()
    );
    assert_ok(
        &rpc_on(
            &ops,
            "<cancel-commit><persist-id>tok-c</persist-id></cancel-commit>",
        )
        .await,
    );
    assert!(w.low_a.running().contains("7/1/1"), "{}", w.low_a.running());
}
