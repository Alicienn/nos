//! The general rollback (`rollback_candidate`, then `commit`) puts the service instances back with the
//! device configurations: the memory and data annexes written by the rolled-back commit go back in the
//! same commit (all or nothing), so the instance does not outlive the changes that were undone.
//!
//! The fixtures are those of `service_north_batch` (the invented resource-facing package of the J10
//! bench, two simulated devices `r1` and `r2`).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::loader::{ConfigLoader, Loader};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml, TagError};

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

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

const DEVICE_PROFILE: &str = r#"name: j10-sim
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
  confirmed_commit:
    timeout_s: 120
    persist: false
"#;

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

struct NoAuthentication;

impl Authenticator for NoAuthentication {
    fn verify_password(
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

struct Bench {
    core: Arc<ServerCore>,
    ops: OperationsNetconf,
    session: InfoSession,
    simulator: SimulatorHandle,
    simulator_2: SimulatorHandle,
    folder: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn identity(session: u32, listener: Listener) -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        listener,
    )
    .with_session(session)
}

async fn start_sim(name: &str, refuse_poison: bool) -> SimulatorHandle {
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
    let secret =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
    let mut sim = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user,
            password: secret,
        },
    );
    // The simulator must know that `vlan-id` is the key of the list, or it merges every `vlan` entry
    // of one `edit-config` into a single one.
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
                message: "planted refusal".to_owned(),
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

async fn bench() -> Bench {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-service-north-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let profiles = folder.join("profils");
    std::fs::create_dir_all(profiles.join("j10-sim")).unwrap_or_else(|e| panic!("profiles: {e}"));
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  j10-sim:\n    level: communautaire\n",
    )
    .unwrap_or_else(|e| panic!("registry: {e}"));
    std::fs::write(profiles.join("j10-sim/profil.yaml"), DEVICE_PROFILE)
        .unwrap_or_else(|e| panic!("profile: {e}"));

    // Two devices: the second one refuses what carries the text `poison`.
    let simulator = start_sim("sim-r1", false).await;
    let simulator_2 = start_sim("sim-r2", true).await;

    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));

    // The packages: loader (J6) and service engine, then the schema served by the gates.
    let packages =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testbed/configs/lsa/packages-lower");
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
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuthentication),
        ListenerLimits::default(),
    ));

    // The device r1, declared and synchronised through the CLI.
    let info = InfoSession {
        id: 3,
        identity: identity(3, Listener::Cli),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli =
        SessionCli::new_value(Arc::clone(&context), info, TerminalParameters::by_default());
    let _ = cli.opening_bytes();
    let out = cli.receive_bytes(b"configure\r").await;
    assert!(!String::from_utf8_lossy(&out.bytes).contains("Erreur"));
    for (device, simulator) in [("r1", &simulator), ("r2", &simulator_2)] {
        let port = simulator.address().port();
        for line in [
            format!("devices device {device} address 127.0.0.1"),
            format!("devices device {device} port {port}"),
            format!("devices device {device} profile j10-sim"),
            format!("devices device {device} credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR"),
            "commit".to_owned(),
            format!("devices device {device} ssh fetch-host-keys"),
            format!("devices device {device} sync-from"),
        ] {
            let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
            let text = String::from_utf8_lossy(&out.bytes).into_owned();
            assert!(!text.contains("Erreur"), "{line}: {text}");
        }
    }

    let session = InfoSession {
        id: 7,
        identity: identity(7, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    Bench {
        core,
        ops: OperationsNetconf::new_items(context),
        session,
        simulator,
        simulator_2,
        folder,
    }
}

impl Bench {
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

    fn running(&self) -> String {
        format!("{:?}", self.simulator.config(Datastore::Running))
    }
}

fn vlan_rfs_on(name: &str, vlan_id: u32, device: &str, port: &str) -> String {
    format!(
        "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>{name}</name><vlan-id>{vlan_id}</vlan-id>         <member><device>{device}</device><port>{port}</port></member></vlan-rfs>"
    )
}

fn assert_ok(reply: &str) {
    assert!(reply.contains("<ok/>"), "{reply}");
    assert!(!reply.contains("rpc-error"), "{reply}");
}

impl Bench {
    fn running_2(&self) -> String {
        format!("{:?}", self.simulator_2.config(Datastore::Running))
    }
}

const READ_FILTER: &str =
    "<filter type=\"subtree\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></filter>";

async fn served_instances(bench: &Bench) -> String {
    bench
        .rpc(&format!(
            "<get-config><source><running/></source>{READ_FILTER}</get-config>"
        ))
        .await
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn rollback_puts_the_service_instance_back_with_the_devices() {
    let bench = bench().await;
    let identity = bench.session.identity.clone();
    let before = Core::history_log(&*bench.core, &identity, 1)
        .await
        .unwrap_or_else(|e| panic!("history: {e}"))
        .first()
        .map(|commit| commit.number_value)
        .unwrap_or_else(|| panic!("the synchronisation left no commit"));

    assert_ok(&bench.edit(&vlan_rfs_on("v100", 100, "r1", "1/1/1")).await);
    assert_ok(&bench.rpc("<commit/>").await);
    assert!(bench.running().contains("v100"), "{}", bench.running());
    assert!(served_instances(&bench).await.contains(">v100</name>"));

    // Back to the version before the service commit, then commit the candidate.
    Core::rollback_candidate(&*bench.core, &identity, before)
        .await
        .unwrap_or_else(|e| panic!("rollback: {e}"));
    assert_ok(&bench.rpc("<commit/>").await);

    assert!(
        !bench.running().contains("v100"),
        "the device is back: {}",
        bench.running()
    );
    let served = served_instances(&bench).await;
    assert!(
        !served.contains(">v100</name>"),
        "the service instance must not outlive the device changes: {served}"
    );
    assert!(!bench.running_2().contains("v100"));
}
