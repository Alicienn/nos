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
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{ConfigSsh, HostKey, RpcProcessing, TerminalParameters};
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

const LOWER_PROFILE: &str = include_str!("../../../profiles/nos-lower/profil.yaml");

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
    for (name, text) in [
        ("j10-sim", SIM_PROFILE),
        ("j10-sros-sim", SROS_PROFILE),
        ("nos-lower", LOWER_PROFILE),
    ] {
        std::fs::create_dir_all(profiles.join(name)).unwrap_or_else(|e| panic!("profiles: {e}"));
        std::fs::write(profiles.join(name).join("profil.yaml"), text)
            .unwrap_or_else(|e| panic!("profile: {e}"));
    }
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  j10-sim:\n    level: communautaire\n  j10-sros-sim:\n    level: communautaire\n  nos-lower:\n    level: communautaire\n",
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
    /// The other simulators of this node (a second device below the same lower node).
    extra_sims: Vec<SimulatorHandle>,
    _server: Arc<Server>,
}

impl Lower {
    /// A lower node with several simulators as devices; the first one is .
    async fn start_with(
        folder: &Path,
        profiles: &Path,
        name: &str,
        sims: &[(&str, bool)],
    ) -> Lower {
        let mut handles = Vec::new();
        for (sim_name, refuse_poison) in sims {
            handles.push(start_sim(sim_name, *refuse_poison).await);
        }
        let (server, core) =
            open_node(&folder.join(name), profiles.to_path_buf(), "packages-lower").await;
        for ((sim_name, _), sim) in sims.iter().zip(&handles) {
            declare_and_sync(&core, sim_name, sim.address().port(), "j10-sim")
                .await
                .unwrap_or_else(|e| panic!("lower device: {e}"));
        }
        let mut handles = handles.into_iter();
        let sim = handles
            .next()
            .unwrap_or_else(|| panic!("a lower node needs a device"));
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
            extra_sims: handles.collect(),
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

    /// The running configuration of every simulator of this node.
    fn running_all(&self) -> String {
        std::iter::once(&self.sim)
            .chain(&self.extra_sims)
            .map(|sim| format!("{:?}", sim.config(Datastore::Running)))
            .collect::<Vec<_>>()
            .join("\n")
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
    core: Arc<ServerCore>,
    ops: OperationsNetconf,
    session: InfoSession,
    _wiring: Arc<TopWiring>,
    _server: Arc<Server>,
}

impl Top {
    async fn start(folder: &Path, profiles: &Path, lowers: &[&Lower]) -> Top {
        Top::open(folder, profiles, &Top::addresses(lowers), true).await
    }

    /// Name and NETCONF port of each lower node.
    fn addresses(lowers: &[&Lower]) -> Vec<(String, u16)> {
        lowers.iter().map(|l| (l.name.clone(), l.port())).collect()
    }

    async fn open(folder: &Path, profiles: &Path, lowers: &[(String, u16)], declare: bool) -> Top {
        let (server, core) =
            open_node(&folder.join("top"), profiles.to_path_buf(), "packages-top").await;
        if declare {
            for (name, port) in lowers {
                declare_and_sync(&core, name, *port, "nos-lower")
                    .await
                    .unwrap_or_else(|e| panic!("lower node {name}: {e}"));
            }
        }
        let map = folder.join("lsa.yaml");
        let mut text = "lower_nodes:\n".to_owned();
        for (index, (name, _)) in lowers.iter().enumerate() {
            let prefix = if index == 0 { "sim-a" } else { "sim-b" };
            text.push_str(&format!(
                "  - name: {name}\n    cluster: cluster-{name}\n    service_models:\n      - \"example-rfs-*\"\n    devices:\n      - prefix: \"{prefix}\"\n"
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
            core,
            session,
            _wiring: wiring,
            _server: server,
        }
    }

    /// What is left of the process when it dies: the server no longer points at the wiring of the
    /// queue (that loop would keep the store open for as long as the test process lives).
    fn crash(self) {
        let _ = self._server.detach_lsa_top();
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

    /// A `devices device <name> ...` command of the CLI, as the interactive session sends it.
    async fn device_request(&self, request: DeviceRequest) -> nos_north::tls::DeviceResult {
        self.core
            .manage_device(&session_identity(1), request)
            .await
            .unwrap_or_else(|e| panic!("device command: {e:?}"))
    }

    /// The deep form (`check-sync deep`, `compare-config deep`) of a `devices device` command.
    async fn device_request_deep(&self, request: DeviceRequest) -> nos_north::tls::DeviceResult {
        self.core
            .manage_device_deep(&session_identity(1), request)
            .await
            .unwrap_or_else(|e| panic!("deep device command: {e:?}"))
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
    world_with(&[("sim-a1", false)], &[("sim-b1", true)]).await
}

/// Several devices below each lower node. A device marked `true` refuses what carries `poison`.
async fn world_with(a: &[(&str, bool)], b: &[(&str, bool)]) -> World {
    let (folder, profiles, low_a, low_b) = lower_nodes(a, b).await;
    // Both lower nodes are empty: no service instance yet (D7).
    let top = Top::start(&folder, &profiles, &[&low_a, &low_b]).await;
    World {
        folder,
        low_a,
        low_b,
        top,
    }
}

/// The folder, the profiles and the two lower nodes of a world, without its top node.
async fn lower_nodes(a: &[(&str, bool)], b: &[(&str, bool)]) -> (PathBuf, PathBuf, Lower, Lower) {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder = std::env::temp_dir().join(format!("nos-lsa-real-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let profiles = write_profiles(&folder);
    let low_a = Lower::start_with(&folder, &profiles, "nos-low-1", a).await;
    let low_b = Lower::start_with(&folder, &profiles, "nos-low-2", b).await;
    (folder, profiles, low_a, low_b)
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

// exigence: NSO-TXN-COMMITQUEUE-19
// D12: with `error-option rollback`, the element is not `failed` before the lower node that had
// accepted the service is back to its starting state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_with_rollback_has_brought_the_other_lower_node_back_when_the_item_ends() {
    let mut w = world().await;
    let top = &w.top;
    let reply = top.devices_action("sync-from", None).await;
    assert!(!reply.contains("rpc-error"), "sync-from: {reply}");
    let before = w.low_a.running();

    // sim-a1 (lower node 1) accepts, sim-b1 (lower node 2) refuses.
    assert_ok(
        &top.edit(&cfs(
            "rb",
            400,
            &[("sim-a1", "4/1/1"), ("sim-b1", "poison-port")],
        ))
        .await,
    );
    let reply = top
        .rpc(&format!(
            "<commit-queued xmlns=\"{LSA_NS}\"><error-option>rollback</error-option><atomic>true</atomic></commit-queued>"
        ))
        .await;
    assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
    let item = between(&reply, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no item id in {reply}"));
    let mut last = String::new();
    for _ in 0..400 {
        last = top
            .rpc(&format!(
                "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
            ))
            .await;
        if last.contains(">completed<") || last.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(last.contains(">failed<"), "{last}");
    assert!(last.contains(">sim-b1<"), "{last}");

    // No waiting: the moment the item is `failed`, lower node 1 is already back.
    let after = w.low_a.running();
    assert!(
        !after.contains("4/1/1"),
        "lower node 1 must be rolled back when the element is failed: {after}"
    );
    assert!(!after.contains("vlan-id"), "no VLAN entry is left: {after}");
    let _ = before;
    let ops = w.low_a.operations(31);
    let held = rpc_on(
        &ops,
        "<get-config><source><running/></source><filter type=\"subtree\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></filter></get-config>",
    )
    .await;
    assert!(
        !held.contains(">rb-"),
        "the service instance is gone from lower node 1: {held}"
    );

    w.low_a.stop().await;
    w.low_b.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-19
// D12 (second part): the bench scenario 04. Two devices below each lower node, the second device of
// lower node 2 refuses, `error-option rollback`, `atomic true`. The moment the element is `failed`,
// every device and the service instance of lower node 1 are as they were before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_of_the_second_device_of_a_lower_node_leaves_nothing_on_the_other_lower_node() {
    let mut w = world_with(
        &[("sim-a1", false), ("sim-a2", false)],
        &[("sim-b1", false), ("sim-b2", true)],
    )
    .await;
    let top = &w.top;
    let reply = top.devices_action("sync-from", None).await;
    assert!(!reply.contains("rpc-error"), "sync-from: {reply}");
    let ops = w.low_a.operations(32);
    let filter = "<get-config><source><running/></source><filter type=\"subtree\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></filter></get-config>";
    // A service that is accepted first: the reading of the instances works, and it must survive.
    assert_ok(
        &top.edit(&cfs(
            "keep",
            129,
            &[
                ("sim-a1", "1/1/1"),
                ("sim-a2", "1/1/2"),
                ("sim-b1", "1/1/3"),
            ],
        ))
        .await,
    );
    let (_, last) = top.commit_queued_and_wait().await;
    assert!(last.contains(">completed<"), "{last}");
    let before = w.low_a.running_all();
    let instances = rpc_on(&ops, filter).await;
    assert!(instances.contains(">keep-"), "{instances}");

    assert_ok(
        &top.edit(&cfs(
            "rb2",
            130,
            &[
                ("sim-a1", "eth1"),
                ("sim-a2", "eth2"),
                ("sim-b1", "eth3"),
                ("sim-b2", "poison-port"),
            ],
        ))
        .await,
    );
    let reply = top
        .rpc(&format!(
            "<commit-queued xmlns=\"{LSA_NS}\"><error-option>rollback</error-option><atomic>true</atomic><label>j10-rollback</label></commit-queued>"
        ))
        .await;
    assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
    let item = between(&reply, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no item id in {reply}"));
    let mut last = String::new();
    for _ in 0..400 {
        last = top
            .rpc(&format!(
                "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
            ))
            .await;
        if last.contains(">completed<") || last.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(last.contains(">failed<"), "{last}");
    assert!(last.contains(">sim-b2<"), "{last}");

    // No waiting.
    let after = w.low_a.running_all();
    assert_eq!(
        before.matches("vlan-id").count(),
        after.matches("vlan-id").count(),
        "the devices of lower node 1 are back: {after}"
    );
    assert!(
        !after.contains("poison") && !after.contains("eth1"),
        "{after}"
    );
    let instances = rpc_on(&ops, filter).await;
    assert!(
        !instances.contains(">rb2-"),
        "the service instance is gone from lower node 1: {instances}"
    );
    assert!(instances.contains(">keep-"), "{instances}");

    w.low_a.stop().await;
    w.low_b.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-19
// D19: after the refusal of the bench scenario 04, no VLAN of the refused service is left on any
// simulator of lower node 2 (the device that had accepted before the refusal is put back), the kept
// copy of every device says the same as the device (`check-sync` is honest), and the next service on
// that device goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_leaves_no_vlan_on_the_devices_that_had_accepted_and_the_next_service_passes() {
    let mut w = world_with(
        &[("sim-a1", false), ("sim-a2", false)],
        &[("sim-b1", false), ("sim-b2", true)],
    )
    .await;
    let top = &w.top;
    assert_ok_text(&top.devices_action("sync-from", None).await);
    assert_ok(
        &top.edit(&cfs(
            "rb3",
            130,
            &[
                ("sim-a1", "eth1"),
                ("sim-a2", "eth2"),
                ("sim-b1", "eth3"),
                ("sim-b2", "poison-port"),
            ],
        ))
        .await,
    );
    let reply = top
        .rpc(&format!(
            "<commit-queued xmlns=\"{LSA_NS}\"><error-option>rollback</error-option><atomic>true</atomic></commit-queued>"
        ))
        .await;
    assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
    let item = between(&reply, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no item id in {reply}"));
    let mut last = String::new();
    for _ in 0..400 {
        last = top
            .rpc(&format!(
                "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
            ))
            .await;
        if last.contains(">completed<") || last.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(last.contains(">failed<"), "{last}");

    for (lower, devices) in [
        (&w.low_a, ["sim-a1", "sim-a2"]),
        (&w.low_b, ["sim-b1", "sim-b2"]),
    ] {
        let real = lower.running_all();
        assert!(
            !real.contains("eth") && !real.contains("poison"),
            "{}: a device still holds the refused service: {real}",
            lower.name
        );
        for device in devices {
            let check = lower
                .core
                .manage_device(
                    &session_identity(1),
                    DeviceRequest::CheckSync(lower_id(device)),
                )
                .await
                .unwrap_or_else(|e| panic!("check-sync {device}: {e:?}"));
            assert!(
                check.succeeded && !check.text.contains("out-of-sync"),
                "{} {device}: {}",
                lower.name,
                check.text
            );
            let compare = lower
                .core
                .manage_device(
                    &session_identity(1),
                    DeviceRequest::CompareConfig(lower_id(device)),
                )
                .await
                .unwrap_or_else(|e| panic!("compare-config {device}: {e:?}"));
            assert!(
                !compare.text.contains("130"),
                "{} {device}: {}",
                lower.name,
                compare.text
            );
        }
    }
    let deep = top
        .device_request_deep(DeviceRequest::CheckSync(lower_id("nos-low-2")))
        .await;
    assert!(deep.succeeded, "{}", deep.text);

    // The next service, on the same devices, goes through.
    assert_ok(
        &top.edit(&cfs(
            "next",
            131,
            &[("sim-a1", "5/1/1"), ("sim-b1", "5/1/2")],
        ))
        .await,
    );
    let (_, last) = top.commit_queued_and_wait().await;
    assert!(last.contains(">completed<"), "{last}");
    assert!(
        w.low_b.running_all().contains("5/1/2"),
        "{}",
        w.low_b.running_all()
    );

    w.low_a.stop().await;
    w.low_b.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-22
// D19 (second part, bench scenario 04 after the `continue` item): the item with `error-option
// continue` fails on `sim-b2` and keeps what `sim-b1` accepted. The lower node must remember the
// service instance that `sim-b1` carries, so that deleting the service from the top node takes the
// VLAN off `sim-b1`, `check-sync` stays honest, and the next service on `sim-b1` passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_kept_by_a_continue_item_is_deleted_from_the_device_that_accepted_it() {
    let mut w = world_with(
        &[("sim-a1", false), ("sim-a2", false)],
        &[("sim-b1", false), ("sim-b2", true)],
    )
    .await;
    let top = &w.top;
    assert_ok_text(&top.devices_action("sync-from", None).await);
    assert_ok(
        &top.edit(&cfs(
            "kept",
            130,
            &[
                ("sim-a1", "eth1"),
                ("sim-b1", "eth3"),
                ("sim-b2", "poison-port"),
            ],
        ))
        .await,
    );
    let reply = top
        .rpc(&format!(
            "<commit-queued xmlns=\"{LSA_NS}\"><error-option>continue</error-option><atomic>false</atomic></commit-queued>"
        ))
        .await;
    assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
    let item = between(&reply, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no item id in {reply}"));
    let mut last = String::new();
    for _ in 0..400 {
        last = top
            .rpc(&format!(
                "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
            ))
            .await;
        if last.contains(">completed<") || last.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        last.contains(">failed<") && last.contains(">sim-b2<"),
        "{last}"
    );
    assert!(
        w.low_b.running_all().contains("eth3"),
        "continue keeps sim-b1: {}",
        w.low_b.running_all()
    );

    // The service is deleted from the top node.
    assert_ok(&top.edit(&cfs_delete("kept")).await);
    let (_, last) = top.commit_queued_and_wait().await;
    assert!(last.contains(">completed<"), "{last}");
    let real = w.low_b.running_all();
    assert!(
        !real.contains("eth3") && !real.contains("130"),
        "the VLAN of the deleted service is off sim-b1: {real}"
    );
    let check = w
        .low_b
        .core
        .manage_device(
            &session_identity(1),
            DeviceRequest::CheckSync(lower_id("sim-b1")),
        )
        .await
        .unwrap_or_else(|e| panic!("check-sync: {e:?}"));
    assert!(
        check.succeeded && !check.text.contains("out-of-sync"),
        "{}",
        check.text
    );

    // The next service on the same device goes through.
    assert_ok(&top.edit(&cfs("next", 130, &[("sim-b1", "5/1/2")])).await);
    let (_, last) = top.commit_queued_and_wait().await;
    assert!(last.contains(">completed<"), "{last}");
    assert!(w.low_b.running_all().contains("5/1/2"));

    w.low_a.stop().await;
    w.low_b.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-19
// D20: a VLAN added out of band on a device below a lower node and synchronised (`sync-from`) is not
// part of any service. A service commit on that device passes, the VLAN stays, and `check-sync` says
// `in-sync` on the lower node and on the top node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_commit_passes_on_a_device_that_carries_synchronised_out_of_band_config() {
    let mut w = world().await;
    let top = &w.top;
    assert_ok_text(&top.devices_action("sync-from", None).await);
    // A service exists on the device before the out-of-band change (bench scenario 06).
    assert_ok(&top.edit(&cfs("before", 142, &[("sim-b1", "8/1/1")])).await);
    assert_ok(&top.rpc("<commit/>").await);
    // The VLAN is added next to what the simulator holds (the service of `before` stays on it).
    let mut out_of_band = w.low_b.sim.config(Datastore::Running);
    let vlan = NodeXml::parse(
        "<vlan xmlns=\"urn:example:device-vlan\"><vlan-id>999</vlan-id><name>hors-bande</name><port>eth9</port></vlan>",
    )
    .unwrap_or_else(|e| panic!("out-of-band vlan: {e}"));
    out_of_band
        .children
        .iter_mut()
        .find(|node| node.name == "vlans")
        .unwrap_or_else(|| panic!("no vlans container"))
        .children
        .push(vlan);
    w.low_b
        .sim
        .replace_config(Datastore::Candidate, out_of_band.clone());
    w.low_b.sim.replace_config(Datastore::Running, out_of_band);
    let synced = w
        .low_b
        .core
        .manage_device(
            &session_identity(1),
            DeviceRequest::SyncFrom(lower_id("sim-b1")),
        )
        .await
        .unwrap_or_else(|e| panic!("sync-from: {e:?}"));
    assert!(synced.succeeded, "{}", synced.text);
    assert_ok_text(&top.devices_action("sync-from", None).await);

    // A service committed directly on the lower node (its own CLI or NETCONF session).
    let ops = w.low_b.operations(41);
    let direct = "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>direct</name><vlan-id>141</vlan-id><member><device>sim-b1</device><port>7/1/1</port></member></vlan-rfs>";
    assert_ok(
        &rpc_on(
            &ops,
            &format!(
                "<edit-config><target><candidate/></target><config>{direct}</config></edit-config>"
            ),
        )
        .await,
    );
    assert_ok(&rpc_on(&ops, "<commit/>").await);
    let real = w.low_b.running();
    assert!(real.contains("7/1/1") && real.contains("999"), "{real}");

    // The service that existed before is deleted, with the plain `commit` of the bench.
    assert_ok_text(&top.devices_action("sync-from", None).await);
    assert_ok(&top.edit(&cfs_delete("before")).await);
    assert_ok(&top.rpc("<commit/>").await);
    let real = w.low_b.running();
    assert!(!real.contains("8/1/1") && real.contains("999"), "{real}");

    assert_ok(&top.edit(&cfs("svc", 140, &[("sim-b1", "6/1/1")])).await);
    let (_, last) = top.commit_queued_and_wait().await;
    assert!(last.contains(">completed<"), "{last}");

    let real = w.low_b.running();
    assert!(
        real.contains("6/1/1"),
        "the service is on the device: {real}"
    );
    assert!(real.contains("999"), "the VLAN 999 is still there: {real}");
    let check = w
        .low_b
        .core
        .manage_device(
            &session_identity(1),
            DeviceRequest::CheckSync(lower_id("sim-b1")),
        )
        .await
        .unwrap_or_else(|e| panic!("check-sync: {e:?}"));
    assert!(
        check.succeeded && !check.text.contains("out-of-sync"),
        "{}",
        check.text
    );
    // The top node reads the new instances of the lower node, then both agree.
    assert_ok_text(&top.devices_action("sync-from", None).await);
    let deep = top
        .device_request_deep(DeviceRequest::CheckSync(lower_id("nos-low-2")))
        .await;
    let compare = top
        .device_request_deep(DeviceRequest::CompareConfig(lower_id("nos-low-2")))
        .await;
    assert!(deep.succeeded, "{} / {}", deep.text, compare.text);

    // The service is changed, then deleted, with the plain `commit`: the VLAN 999 is never touched.
    assert_ok(&top.edit(&cfs("svc", 140, &[("sim-b1", "6/1/9")])).await);
    assert_ok(&top.rpc("<commit/>").await);
    let real = w.low_b.running();
    assert!(real.contains("6/1/9") && real.contains("999"), "{real}");
    assert_ok_text(&top.devices_action("sync-from", None).await);
    assert_ok(&top.edit(&cfs_delete("svc")).await);
    assert_ok(&top.rpc("<commit/>").await);
    let real = w.low_b.running();
    assert!(!real.contains("6/1/9") && real.contains("999"), "{real}");

    w.low_a.stop().await;
    w.low_b.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-06
// D16: the top queue is durable. The first top node runs on a runtime of its own that is dropped in
// the middle of an element (the crash); the lower nodes go on. After the restart an element that
// had finished still answers `queue-item-status`, and the element that was in flight ends, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_top_queue_keeps_its_items_across_a_restart_of_the_top_node() {
    let (folder, profiles, mut low_a, mut low_b) =
        lower_nodes(&[("sim-a1", false)], &[("sim-b1", false)]).await;
    let lowers = Top::addresses(&[&low_a, &low_b]);

    let first_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));
    let (finished, in_flight) = {
        let folder = folder.clone();
        let profiles = profiles.clone();
        let lowers = lowers.clone();
        first_runtime
            .spawn(async move {
                let top = Top::open(&folder, &profiles, &lowers, true).await;
                let reply = top.devices_action("sync-from", None).await;
                assert!(!reply.contains("rpc-error"), "sync-from: {reply}");
                assert_ok(
                    &top.edit(&cfs(
                        "keep1",
                        201,
                        &[("sim-a1", "1/1/1"), ("sim-b1", "2/2/2")],
                    ))
                    .await,
                );
                let (finished, last) = top.commit_queued_and_wait().await;
                assert!(last.contains(">completed<"), "{last}");
                assert_ok(
                    &top.edit(&cfs(
                        "keep2",
                        202,
                        &[("sim-a1", "3/3/3"), ("sim-b1", "4/4/4")],
                    ))
                    .await,
                );
                let reply = top
                    .rpc(&format!("<commit-queued xmlns=\"{LSA_NS}\"/>"))
                    .await;
                assert!(!reply.contains("rpc-error"), "commit-queued: {reply}");
                let in_flight = between(&reply, "<item-id", "</item-id>")
                    .unwrap_or_else(|| panic!("no item id in {reply}"));
                top.crash();
                (finished, in_flight)
            })
            .await
            .unwrap_or_else(|e| panic!("first run: {e}"))
    };
    // The crash: the scheduler and everything else of the first process stop where they stand.
    tokio::task::spawn_blocking(move || first_runtime.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap_or_else(|e| panic!("runtime shutdown: {e}"));

    let top = Top::open(&folder, &profiles, &lowers, false).await;
    let status = |item: String| {
        let top = &top;
        async move {
            top.rpc(&format!(
                "<queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item}</item-id></queue-item-status>"
            ))
            .await
        }
    };
    let reply = status(finished.clone()).await;
    assert!(
        reply.contains(">completed<"),
        "the element finished before the restart is still known: {reply}"
    );
    let mut last = String::new();
    for _ in 0..600 {
        last = status(in_flight.clone()).await;
        if last.contains(">completed<") || last.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        last.contains(">completed<"),
        "the element in flight at the restart ends: {last}"
    );
    // Each service exists once on each lower node.
    for lower in [&low_a, &low_b] {
        let ops = lower.operations(41);
        let held = rpc_on(
            &ops,
            "<get-config><source><running/></source><filter type=\"subtree\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></filter></get-config>",
        )
        .await;
        for name in ["keep1", "keep2"] {
            assert_eq!(
                held.matches(&format!(">{name}-")).count(),
                1,
                "{name} on {}: {held}",
                lower.name
            );
        }
    }
    assert!(low_a.running().contains("3/3/3"), "{}", low_a.running());
    assert!(low_b.running().contains("4/4/4"), "{}", low_b.running());
    drop(top);
    low_a.stop().await;
    low_b.stop().await;
    let _ = std::fs::remove_dir_all(&folder);
}

// exigence: NSO-DEVICE-CHECKSYNC-03
// D13: a device below a lower node that changed behind its back is seen by the deep check of the top
// node (`check-sync deep`), also when the configuration does not make the deep form the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lower_device_out_of_sync_is_seen_by_the_deep_check_of_the_top() {
    let mut w = world().await;
    let top = &w.top;
    assert_ok_text(&top.devices_action("sync-from", None).await);

    // Nothing changed yet: both forms say `in-sync`.
    let deep = top
        .device_request_deep(DeviceRequest::CheckSync(lower_id("nos-low-2")))
        .await;
    assert!(deep.succeeded, "{}", deep.text);
    assert!(
        deep.text.contains("nos-low-2/sim-b1") && deep.text.contains("in-sync"),
        "{}",
        deep.text
    );

    // The simulator below lower node 2 is changed out of band.
    let changed = NodeXml::parse(&format!(
        "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"><vlan><vlan-id>999</vlan-id><port>9/9/9</port></vlan></vlans></data>"
    ))
    .unwrap_or_else(|e| panic!("out-of-band config: {e}"));
    w.low_b.sim.replace_config(Datastore::Running, changed);

    // The shallow form only looks at the lower node itself: its service tree has not changed.
    let shallow = top
        .device_request(DeviceRequest::CheckSync(lower_id("nos-low-2")))
        .await;
    assert!(
        !shallow.text.contains("out-of-sync"),
        "the shallow check does not read the devices below: {}",
        shallow.text
    );
    // The deep form reads them: the device is reported, qualified by its lower node.
    let deep = top
        .device_request_deep(DeviceRequest::CheckSync(lower_id("nos-low-2")))
        .await;
    assert!(!deep.succeeded, "{}", deep.text);
    assert!(
        deep.text.contains("nos-low-2/sim-b1") && deep.text.contains("out-of-sync"),
        "{}",
        deep.text
    );
    // The other lower node is untouched.
    let other = top
        .device_request_deep(DeviceRequest::CheckSync(lower_id("nos-low-1")))
        .await;
    assert!(other.succeeded, "{}", other.text);
    // And `compare-config deep` shows what differs.
    let compare = top
        .device_request_deep(DeviceRequest::CompareConfig(lower_id("nos-low-2")))
        .await;
    assert!(compare.text.contains("999"), "{}", compare.text);

    w.low_a.stop().await;
    w.low_b.stop().await;
}

fn lower_id(name: &str) -> nos_store::engine::DeviceId {
    nos_store::engine::DeviceId::new(name).unwrap_or_else(|e| panic!("device id: {e}"))
}

fn assert_ok_text(reply: &str) {
    assert!(!reply.contains("rpc-error"), "{reply}");
    assert!(!reply.contains(">error<"), "{reply}");
}

// exigence: NSO-TXN-COMMITQUEUE-19
// D14: `show commit list` prints the commits of the store with their number, date, author, label
// and comment (BRIEF-TRACE-1: the author of the top commit is visible on the lower node).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_commit_list_prints_number_date_author_label_and_comment() {
    let mut w = world().await;
    let ops = w.low_a.operations(41);
    let edit =
        format!("<edit-config><target><candidate/></target><config>{RFS}</config></edit-config>");
    assert_ok(&rpc_on(&ops, &edit).await);

    let info = InfoSession {
        id: 42,
        identity: Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(42),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli = SessionCli::new_value(
        context_of(&w.low_a.core),
        info,
        TerminalParameters::by_default(),
    );
    let _ = cli.opening_bytes();
    let mut run = async |line: &str| {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        String::from_utf8_lossy(&out.bytes).into_owned()
    };
    let _ = run("configure").await;
    let committed = run("commit comment add-v7 label ticket-7").await;
    assert!(committed.contains("Commit finished"), "{committed}");

    let list = run("show commit list").await;
    let lines: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let header = lines
        .iter()
        .find(|l| l.contains("Number"))
        .unwrap_or_else(|| panic!("no header in {list}"));
    for title in ["Number", "Date", "Author", "Label", "Comment"] {
        assert!(header.contains(title), "{header}");
    }
    let row = lines
        .iter()
        .find(|l| l.contains("ticket-7"))
        .unwrap_or_else(|| panic!("the commit is not listed: {list}"));
    assert!(row.contains("alice"), "author: {row}");
    assert!(row.contains("add-v7"), "comment: {row}");
    // The date is a UTC date and time of this year.
    assert!(
        row.split_whitespace()
            .any(|w| w.len() == 10 && w.starts_with("20") && w.matches('-').count() == 2),
        "date: {row}"
    );
    // The number is the first column and is a commit number.
    let number = row
        .split_whitespace()
        .next()
        .and_then(|n| n.parse::<u64>().ok());
    assert!(number.is_some_and(|n| n >= 1), "number: {row}");

    // One commit only, and the other spelling of the command.
    let one = run("show configuration commit list 1").await;
    assert_eq!(
        one.lines().filter(|l| l.contains("alice")).count(),
        1,
        "{one}"
    );
    let wrong = run("show commit list x").await;
    assert!(wrong.contains("usage"), "{wrong}");

    w.low_a.stop().await;
    w.low_b.stop().await;
}

const SROS_NS: &str = "urn:nokia.com:sros:ns:yang:sr:conf";

/// A stand-in for the SR OS node used by `example-rfs-sros`: the same namespace and the same path
/// (`/configure/system/location`), written here only for this test. The real model of the SR OS is
/// never kept in the repository: the lower node downloads it from the device.
const SROS_STAND_IN: &str = r#"module stand-in-sros-conf {
  yang-version 1.1;
  namespace "urn:nokia.com:sros:ns:yang:sr:conf";
  prefix sr;
  revision 2026-11-17;
  container configure {
    container system {
      leaf location { type string; }
    }
  }
}
"#;

const SROS_PROFILE: &str = r#"name: j10-sros-sim
brand: nos
model: nos-sim
family: nos
software_versions: ["0.1"]
support_level: simulateur
recognition:
  - "urn:nokia.com:sros:ns:yang:sr:conf*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["stand-in-sros-conf"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"/>'
write_strategy:
  type: candidate-commit
"#;

async fn start_sros_sim(name: &str) -> SimulatorHandle {
    let (user, secret) = credentials();
    let mut sim = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user,
            password: secret,
        },
    );
    sim.capabilities_additional.push(format!(
        "{SROS_NS}?module=stand-in-sros-conf&revision=2026-11-17"
    ));
    sim.modules.push(ModuleYang {
        name: "stand-in-sros-conf".to_owned(),
        revision: "2026-11-17".to_owned(),
        namespace_names: SROS_NS.to_owned(),
        text: SROS_STAND_IN.to_owned(),
    });
    sim.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><configure xmlns=\"{SROS_NS}\"/></data>"
        ))
        .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    Simulator::start(sim)
        .await
        .unwrap_or_else(|e| panic!("simulator: {e}"))
}

// exigence: NSO-HA-LSA-03
// L9: the SR OS service of the bench (`example-cfs-sros` on top, `example-rfs-sros` below) writes
// `/configure/system/location` of the device through the lower node, and removes it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sros_location_service_reaches_the_device_through_the_lower_node() {
    let mut w = world().await;
    let sros = start_sros_sim("sim-a2").await;
    declare_and_sync(
        &w.low_a.core,
        "sim-a2",
        sros.address().port(),
        "j10-sros-sim",
    )
    .await
    .unwrap_or_else(|e| panic!("sros device: {e}"));
    let top = &w.top;
    assert_ok_text(&top.devices_action("sync-from", None).await);

    let create = "<sros-location-cfs xmlns=\"urn:example:cfs-sros\"><name>s1</name><device>sim-a2</device><location>j10-nos-location</location></sros-location-cfs>";
    assert_ok(&top.edit(create).await);
    assert_ok(&top.rpc("<commit/>").await);
    let running = format!("{:?}", sros.config(Datastore::Running));
    assert!(running.contains("j10-nos-location"), "{running}");

    // Read back through the lower node.
    let ops = w.low_a.operations(51);
    let held = rpc_on(
        &ops,
        "<get-config><source><running/></source><filter type=\"subtree\"><sros-location-rfs xmlns=\"urn:example:rfs-sros\"/></filter></get-config>",
    )
    .await;
    assert!(
        held.contains(">j10-nos-location<") && held.contains(">sim-a2<"),
        "{held}"
    );

    // Deleting the service takes the node away again.
    let delete = format!(
        "<sros-location-cfs xmlns=\"urn:example:cfs-sros\" xmlns:nc=\"{BASE_NS}\" nc:operation=\"delete\"><name>s1</name></sros-location-cfs>"
    );
    assert_ok(&top.edit(&delete).await);
    assert_ok(&top.rpc("<commit/>").await);
    let running = format!("{:?}", sros.config(Datastore::Running));
    assert!(!running.contains("j10-nos-location"), "{running}");

    w.low_a.stop().await;
    w.low_b.stop().await;
    sros.stop().await;
}

// Multi-layer LSA (`top` -> `middle` -> `lower` -> `sim`): verifies recursive `commit-queued`,
// `queue-item-status`, `lsa-devices-action` (`check-sync` all & targeted device), and
// `queue-item-rollback` across three real `nos-server` layers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_layer_top_middle_lower_end_to_end() {
    use nos_devices::lsa_sync::LowerSyncClient;
    use std::time::Instant;

    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-lsa-3layer-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let profiles = write_profiles(&folder);

    // Layer 3 (leaf): lower node managing `sim-a1`.
    let mut lower = Lower::start_with(&folder, &profiles, "low-a", &[("sim-a1", false)]).await;

    // Layer 2 (intermediate): `LsaRole::Middle` node serving `nos-lsa` northbound while
    // dispatching downward to `low-a` via its own `lsa.map` and `TopWiring`.
    let (mid_server, mid_core) =
        open_node(&folder.join("mid-1"), profiles.clone(), "packages-top").await;
    declare_and_sync(&mid_core, &lower.name, lower.port(), "nos-lower")
        .await
        .unwrap_or_else(|e| panic!("middle declare lower: {e}"));
    let mid_map = folder.join("lsa-mid.yaml");
    std::fs::write(
        &mid_map,
        format!(
            "lower_nodes:\n  - name: {}\n    cluster: cluster-low-a\n    service_models:\n      - \"example-rfs-*\"\n    devices:\n      - prefix: \"sim-a\"\n",
            lower.name
        ),
    )
    .expect("mid map");
    let mid_cfg = LsaConfig {
        role: LsaRole::Middle,
        map: Some(mid_map),
        connect_timeout_s: 10,
        request_timeout_s: 30,
        poll_interval_ms: 50,
        deep_by_default: false,
    };
    let mid_settings = LsaSettings {
        poll_interval: Duration::from_millis(50),
        ..LsaSettings::default()
    };
    let mid_wiring = TopWiring::open(
        &mid_cfg,
        mid_server.clone(),
        mid_server.shared_store(),
        mid_settings,
        None,
    )
    .expect("middle wiring");
    mid_server.attach_lsa_top(Arc::clone(&mid_wiring));
    mid_wiring.start_queue().await.expect("middle queue");
    let mid_ssh = ConfigSsh::new_value(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        vec![write_host_key(&folder.join("mid-1"))],
    );
    let mid_listener = nos_north::netconf_server::start(&mid_ssh, context_of(&mid_core))
        .await
        .expect("middle netconf listener");
    let mid_port = mid_listener.local_address().port();

    // Layer 1 (top): `LsaRole::Top` node mounting `mid-1` as a `nos-lower` child node.
    // Its `nos-lower` profile imports the intermediate CFS models served by `mid-1`.
    let profiles_top = write_profiles(&folder.join("top-profiles"));
    let top_lower_profile = LOWER_PROFILE
        .replace("example-rfs-*", "example-cfs-*")
        .replace("urn:example:rfs-vlan", "urn:example:cfs-vlan")
        .replace("vlan-rfs", "vlan-cfs");
    std::fs::write(
        profiles_top.join("nos-lower").join("profil.yaml"),
        top_lower_profile,
    )
    .expect("top nos-lower profile");
    let (top_server, top_core) = open_node(&folder.join("top"), profiles_top, "packages-top").await;
    declare_and_sync(&top_core, "mid-1", mid_port, "nos-lower")
        .await
        .unwrap_or_else(|e| panic!("top declare middle: {e}"));
    let top_map = folder.join("lsa-top.yaml");
    std::fs::write(
        &top_map,
        "lower_nodes:\n  - name: mid-1\n    cluster: cluster-mid-1\n    service_models:\n      - \"example-cfs-*\"\n    devices:\n      - prefix: \"sim-a\"\n",
    )
    .expect("top map");
    let top_cfg = LsaConfig {
        role: LsaRole::Top,
        map: Some(top_map),
        connect_timeout_s: 10,
        request_timeout_s: 45,
        poll_interval_ms: 50,
        deep_by_default: false,
    };
    let top_settings = LsaSettings {
        poll_interval: Duration::from_millis(50),
        ..LsaSettings::default()
    };
    let top_wiring = TopWiring::open(
        &top_cfg,
        top_server.clone(),
        top_server.shared_store(),
        top_settings,
        None,
    )
    .expect("top wiring");
    top_server.attach_lsa_top(Arc::clone(&top_wiring));
    top_wiring.start_queue().await.expect("top queue");

    // 1. Recursive `lsa-devices-action` (`check-sync`) from `top` -> `mid-1` -> `low-a` -> `sim-a1`
    //    both for all devices (`&[]`) and for a specific leaf device (`sim-a1`) plus unplaced device.
    let mid_id = nos_devices::lsa::LowerNodeId::new("mid-1").expect("mid id");
    let all_check = top_wiring
        .client()
        .devices_action(
            &mid_id,
            nos_devices::lsa_sync::LowerDeviceActionKind::CheckSync,
            &[],
        )
        .await
        .expect("3-layer check-sync all");
    assert!(
        all_check
            .iter()
            .any(|r| r.device == "sim-a1"
                && r.status == nos_devices::lsa_sync::LowerSyncStatus::InSync),
        "expected sim-a1 in-sync through middle layer: {all_check:?}"
    );
    let one_check = top_wiring
        .client()
        .devices_action(
            &mid_id,
            nos_devices::lsa_sync::LowerDeviceActionKind::CheckSync,
            &["sim-a1".to_owned(), "unknown-dev".to_owned()],
        )
        .await
        .expect("3-layer check-sync targeted");
    assert!(
        one_check
            .iter()
            .any(|r| r.device == "sim-a1"
                && r.status == nos_devices::lsa_sync::LowerSyncStatus::InSync),
        "{one_check:?}"
    );
    assert!(
        one_check.iter().any(|r| r.device == "unknown-dev"
            && r.status == nos_devices::lsa_sync::LowerSyncStatus::Unknown),
        "{one_check:?}"
    );

    // 2. Recursive `commit-queued` + `queue-item-status` across 3 layers (`top` -> `mid-1` -> `low-a` -> `sim-a1`).
    let top_session = InfoSession {
        id: 9,
        identity: session_identity(9),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let top_ops = OperationsNetconf::new_items(context_of(&top_core));
    let cfs_payload = cfs("l3", 300, &[("sim-a1", "eth0")]);
    let cfs_edit = format!(
        "<rpc xmlns=\"{BASE_NS}\" message-id=\"1\"><edit-config><target><candidate/></target><config><devices xmlns=\"urn:nos:devices\"><device><name>mid-1</name><config>{cfs_payload}</config></device></devices></config></edit-config></rpc>"
    );
    let edit_reply = top_ops.process_rpc(cfs_edit.as_bytes(), &top_session).await;
    let edit_xml = String::from_utf8_lossy(&edit_reply.xml);
    assert!(!edit_xml.contains("rpc-error"), "top edit: {edit_xml}");

    let commit_rpc = format!(
        "<rpc xmlns=\"{BASE_NS}\" message-id=\"2\"><commit-queued xmlns=\"{LSA_NS}\"/></rpc>"
    );
    let commit_reply = top_ops
        .process_rpc(commit_rpc.as_bytes(), &top_session)
        .await;
    let commit_xml = String::from_utf8_lossy(&commit_reply.xml);
    assert!(
        !commit_xml.contains("rpc-error"),
        "top commit-queued: {commit_xml}"
    );
    let item_id = between(&commit_xml, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no item-id in {commit_xml}"));

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut final_status = String::new();
    while Instant::now() < deadline {
        let status_rpc = format!(
            "<rpc xmlns=\"{BASE_NS}\" message-id=\"3\"><queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item_id}</item-id></queue-item-status></rpc>"
        );
        let st = top_ops
            .process_rpc(status_rpc.as_bytes(), &top_session)
            .await;
        final_status = String::from_utf8_lossy(&st.xml).into_owned();
        if final_status.contains(">completed<") || final_status.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(
        final_status.contains(">completed<"),
        "3-layer commit-queued should complete: {final_status}"
    );
    let sim_running = format!("{:?}", lower.sim.config(Datastore::Running));
    assert!(
        sim_running.contains("300"),
        "config must reach leaf simulator through 3 layers: {sim_running}"
    );

    // 3. Recursive `queue-item-rollback` across all 3 layers.
    let rb_rpc = format!(
        "<rpc xmlns=\"{BASE_NS}\" message-id=\"4\"><queue-item-rollback xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{item_id}</item-id></queue-item-rollback></rpc>"
    );
    let rb_reply = top_ops.process_rpc(rb_rpc.as_bytes(), &top_session).await;
    let rb_xml = String::from_utf8_lossy(&rb_reply.xml);
    assert!(!rb_xml.contains("rpc-error"), "3-layer rollback: {rb_xml}");
    let rb_item = between(&rb_xml, "<item-id", "</item-id>")
        .unwrap_or_else(|| panic!("no rollback item-id in {rb_xml}"));
    let rb_deadline = Instant::now() + Duration::from_secs(15);
    let mut rb_status = String::new();
    while Instant::now() < rb_deadline {
        let status_rpc = format!(
            "<rpc xmlns=\"{BASE_NS}\" message-id=\"5\"><queue-item-status xmlns=\"{LSA_NS}\"><item-id xmlns=\"{LSA_NS}\">{rb_item}</item-id></queue-item-status></rpc>"
        );
        let st = top_ops
            .process_rpc(status_rpc.as_bytes(), &top_session)
            .await;
        rb_status = String::from_utf8_lossy(&st.xml).into_owned();
        if rb_status.contains(">completed<") || rb_status.contains(">failed<") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(
        rb_status.contains(">completed<"),
        "3-layer rollback should complete: {rb_status}"
    );
    let sim_after_rb = format!("{:?}", lower.sim.config(Datastore::Running));
    assert!(
        !sim_after_rb.contains("300"),
        "3-layer rollback must undo leaf simulator config: {sim_after_rb}"
    );

    let _ = top_server.detach_lsa_top();
    let _ = mid_server.detach_lsa_top();
    mid_listener.stop().await;
    lower.stop().await;
    let _ = std::fs::remove_dir_all(&folder);
}
