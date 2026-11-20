//! A confirmed commit of service data that waits when the node goes away is not confirmed by the
//! restart (J10 follow-up to `lsa_real_nodes`).
//!
//! NSO rolls back a confirmed commit that is not confirmed in time, or whose session ends without a
//! `persist` token. The record of the waiting commit used to live in memory only, so a restart left
//! the instances on the devices and nothing to undo them: the commit had become a confirmed one.
//!
//! The first process runs on its own tokio runtime; dropping that runtime is the crash (its timer
//! tasks stop where they stand). The simulated device lives on the runtime of the test, so it keeps what
//! the dead process wrote, like an external endpoint. The second process opens the same data folder and
//! settles the waiting commits as `main` does at start (`recover_service_confirmations`).
//!
//! - without `persist`: the restart undoes the commit (its session is gone);
//! - with `persist` and time left: the commit waits again, and the token still confirms it;
//! - with `persist` and the delay over while the node was down: the restart undoes it.

use std::error::Error;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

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
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

type Res = Result<(), Box<dyn Error>>;

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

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

const RFS: &str = "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>v7</name><vlan-id>7</vlan-id><member><device>r1</device><port>7/1/1</port></member></vlan-rfs>";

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

fn identity(session: u32, listener: Listener) -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        listener,
    )
    .with_session(session)
}

async fn start_sim() -> SimulatorHandle {
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
    let secret =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
    let mut sim = ConfigSimulator::new_j2(
        "sim-r1",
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

/// One run of the node on the data folder. `declare` is the simulator to declare and synchronise as
/// device `r1` (first run only: a later run finds the device in the store).
struct Node {
    core: Arc<ServerCore>,
    ops: OperationsNetconf,
    session: InfoSession,
}

async fn open_node(folder: &Path, declare: Option<u16>) -> Result<Node, Box<dyn Error>> {
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: folder.join("profils"),
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration)?);
    let packages =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testbed/configs/lsa/packages-lower");
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    loader.do_load(std::slice::from_ref(&packages)).await?;
    server.attach_loader_j6(loader);
    let states = server.load_package_services(&packages)?;
    assert!(states.iter().all(|s| s.error.is_none()));
    let served = server_schema::build(None, &server.package_yang_files())?;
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
    if let Some(port) = declare {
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
        cli.receive_bytes(b"configure\r").await;
        for line in [
            "devices device r1 address 127.0.0.1".to_owned(),
            format!("devices device r1 port {port}"),
            "devices device r1 profile j10-sim".to_owned(),
            "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r1 ssh fetch-host-keys".to_owned(),
            "devices device r1 sync-from".to_owned(),
        ] {
            let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
            let text = String::from_utf8_lossy(&out.bytes).into_owned();
            if text.contains("Erreur") {
                return Err(format!("{line}: {text}").into());
            }
        }
    }
    let session = InfoSession {
        id: 7,
        identity: identity(7, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    Ok(Node {
        core,
        ops: OperationsNetconf::new_items(context),
        session,
    })
}

impl Node {
    async fn rpc(&self, content: &str) -> String {
        let message = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{content}</rpc>");
        let reply = self
            .ops
            .process_rpc(message.as_bytes(), &self.session)
            .await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    async fn ok(&self, content: &str) -> Res {
        let reply = self.rpc(content).await;
        if reply.contains("<ok/>") && !reply.contains("rpc-error") {
            Ok(())
        } else {
            Err(reply.into())
        }
    }

    async fn create_instance(&self) -> Res {
        self.ok(&format!(
            "<edit-config><target><candidate/></target><config>{RFS}</config></edit-config>"
        ))
        .await
    }
}

fn folder() -> Result<PathBuf, Box<dyn Error>> {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder = std::env::temp_dir().join(format!(
        "nos-svc-confirm-restart-{}-{number}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&folder);
    let profiles = folder.join("profils");
    std::fs::create_dir_all(profiles.join("j10-sim"))?;
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  j10-sim:\n    level: communautaire\n",
    )?;
    std::fs::write(profiles.join("j10-sim/profil.yaml"), DEVICE_PROFILE)?;
    Ok(folder)
}

/// The first process: creates the instance and commits it confirmed with `commit_xml`, then dies.
async fn first_process_dies(folder: &Path, port: u16, commit_xml: &'static str) -> Res {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let folder = folder.to_path_buf();
    let outcome = runtime
        .spawn(async move {
            let node = open_node(&folder, Some(port))
                .await
                .map_err(|e| e.to_string())?;
            node.create_instance().await.map_err(|e| e.to_string())?;
            node.ok(commit_xml).await.map_err(|e| e.to_string())
        })
        .await?;
    // The crash: the timer of the waiting commit dies with the runtime.
    runtime.shutdown_background();
    outcome.map_err(Into::into)
}

/// The second process: the dead one may take a moment to let go of the store.
async fn second_process(folder: &Path) -> Result<Node, Box<dyn Error>> {
    let mut last = None;
    for _ in 0..200 {
        match open_node(folder, None).await {
            Ok(node) => return Ok(node),
            Err(error) => last = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(last.unwrap_or_else(|| "the store never opened".into()))
}

fn running(sim: &SimulatorHandle) -> String {
    format!("{:?}", sim.config(Datastore::Running))
}

// exigence: NSO-TXN-CONFIRMED-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scr_a_restart_undoes_a_confirmed_service_commit_without_persist() -> Res {
    let folder = folder()?;
    let sim = start_sim().await;
    let result = async {
        first_process_dies(
            &folder,
            sim.address().port(),
            "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
        )
        .await?;
        // The device holds what the dead process wrote.
        assert!(running(&sim).contains("7/1/1"), "{}", running(&sim));
        let node = second_process(&folder).await?;
        assert_eq!(node.core.recover_service_confirmations().await?, 1);
        assert!(
            !running(&sim).contains("7/1/1"),
            "the restart must not confirm the commit: {}",
            running(&sim)
        );
        // Nothing is left to settle, and the service memory matches the device: the instance can be
        // created again as a first creation.
        assert_eq!(node.core.recover_service_confirmations().await?, 0);
        node.create_instance().await?;
        node.ok("<commit/>").await?;
        assert!(running(&sim).contains("7/1/1"), "{}", running(&sim));
        Ok(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&folder);
    result
}

// exigence: NSO-TXN-CONFIRMED-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scr_a_persistent_confirmed_commit_waits_again_after_a_restart() -> Res {
    let folder = folder()?;
    let sim = start_sim().await;
    let result = async {
        first_process_dies(
            &folder,
            sim.address().port(),
            "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>keep-1</persist></commit>",
        )
        .await?;
        let node = second_process(&folder).await?;
        assert_eq!(node.core.recover_service_confirmations().await?, 1);
        assert!(running(&sim).contains("7/1/1"), "{}", running(&sim));
        let state = node.core.confirmation_state().await?;
        assert_eq!(
            state.and_then(|state| state.persist).as_deref(),
            Some("keep-1"),
            "the commit waits for its confirmation again"
        );
        // The token still confirms it, and a confirmed commit has no record left.
        node.ok("<commit><persist-id>keep-1</persist-id></commit>")
            .await?;
        assert!(node.core.confirmation_state().await?.is_none());
        assert_eq!(node.core.recover_service_confirmations().await?, 0);
        assert!(running(&sim).contains("7/1/1"), "{}", running(&sim));
        Ok(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&folder);
    result
}

// exigence: NSO-TXN-CONFIRMED-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scr_a_persistent_commit_whose_delay_ended_while_the_node_was_down_is_undone() -> Res {
    let folder = folder()?;
    let sim = start_sim().await;
    let result = async {
        first_process_dies(
            &folder,
            sim.address().port(),
            "<commit><confirmed/><confirm-timeout>1</confirm-timeout><persist>late-1</persist></commit>",
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let node = second_process(&folder).await?;
        assert_eq!(node.core.recover_service_confirmations().await?, 1);
        assert!(
            !running(&sim).contains("7/1/1"),
            "{}",
            running(&sim)
        );
        Ok(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&folder);
    result
}
