//! A model violation that already exists in the synchronized configuration does not block a
//! commit that leaves it alone; a violation introduced by the commit is still refused.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_store::engine::Timestamp;
use nos_testkit::sim_netconf::{ConfigSimulator, ModuleYang, Simulator, SimulatorHandle};
use nos_testkit::sim_sros::config_sros;
use nos_testkit::sim_store::{Datastore, NodeXml};
use nos_yang::context::{ContextBuilder, FormatSource};

/// `policy` has `min-elements 1` and the initial configuration holds a router without any
/// policy: the violation exists before any commit, as on a real router that accepts such a
/// configuration. The text stays on one line (it is served through `get-schema`).
const MODULE_MIN_ELEMENTS: &str = concat!(
    "module nokia-conf { yang-version 1.1; namespace urn:nokia.com:sros:ns:yang:sr:conf; prefix nc; revision 2025-10-01; ",
    "container configure { ",
    "container system { leaf name { type string; } leaf location { type string; } } ",
    "list router { key router-name; leaf router-name { type string; } leaf description { type string; } ",
    "container bgp { container vrf-export { list policy { key policy-name; min-elements 1; leaf policy-name { type string; } } } } } } }"
);
const INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system><router><router-name>Base</router-name></router></configure></data>";
static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct RefuseAuthentication;

impl Authenticator for RefuseAuthentication {
    fn verify_password(
        &self,
        _name: &str,
        _password: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _name: &str,
        _openssh_key: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }
}

struct BancViolation {
    session: SessionCli,
    simulator: SimulatorHandle,
    folder: PathBuf,
}

impl BancViolation {
    async fn new() -> BancViolation {
        let number_value = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let folder = std::env::temp_dir().join(format!(
            "nos-violation-existante-{}-{number_value}",
            std::process::id()
        ));
        std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("test directory: {error}"));

        let user = "CARGO_PKG_NAME";
        let password = "CARGO_MANIFEST_DIR";
        let mut sim_config: ConfigSimulator = config_sros("violation-existante", user, password);
        sim_config.with_validate = true;
        sim_config.modules.clear();
        sim_config.modules.push(ModuleYang {
            name: "nokia-conf".to_owned(),
            revision: "2025-10-01".to_owned(),
            namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
            text: MODULE_MIN_ELEMENTS.to_owned(),
        });
        sim_config.config_initial = Some(Arc::new(
            NodeXml::parse(INITIAL_XML).unwrap_or_else(|error| panic!("initial config: {error}")),
        ));
        let simulator = Simulator::start(sim_config)
            .await
            .unwrap_or_else(|error| panic!("simulator startup: {error}"));

        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let server = Arc::new(
            Server::open(&configuration).unwrap_or_else(|error| panic!("server: {error}")),
        );
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(MODULE_MIN_ELEMENTS, FormatSource::Yang)
                .unwrap_or_else(|error| panic!("schema source: {error}"))
                .compile()
                .unwrap_or_else(|error| panic!("schema compile: {error}")),
        );
        let core: Arc<dyn Core> = Arc::new(ServerCore::new(server, schema));
        let context = Arc::new(ListenersContext::new(
            core,
            Arc::new(RefuseAuthentication),
            ListenerLimits::default(),
        ));
        let session_number = number_value as u32 + 1;
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(session_number);
        let info = InfoSession {
            id: session_number,
            identity,
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut session = SessionCli::new_value(context, info, TerminalParameters::by_default());
        let _ = session.opening_bytes();
        let mut bench = BancViolation {
            session,
            simulator,
            folder,
        };
        bench.command("configure").await;
        bench
            .command("devices device sros1 address 127.0.0.1")
            .await;
        bench
            .command(&format!(
                "devices device sros1 port {}",
                bench.simulator.address().port()
            ))
            .await;
        bench
            .command("devices device sros1 profile nokia-sros")
            .await;
        bench
            .command("devices device sros1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR")
            .await;
        bench.command("commit").await;
        bench
            .command("devices device sros1 ssh fetch-host-keys")
            .await;
        bench.command("devices device sros1 sync-from").await;
        bench
    }

    async fn command(&mut self, command: &str) -> String {
        let result = self
            .session
            .receive_bytes(format!("{command}\r").as_bytes())
            .await;
        String::from_utf8_lossy(&result.bytes).into_owned()
    }
}

impl Drop for BancViolation {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn running(sim: &SimulatorHandle) -> String {
    format!("{:?}", sim.config(Datastore::Running))
}

#[tokio::test]
async fn violation_existante_non_touchee_ne_bloque_pas_le_commit() {
    let mut bench = BancViolation::new().await;
    bench
        .command("devices device sros1 config configure system location revised")
        .await;
    let output = bench.command("commit").await;
    assert!(output.contains("Commit finished"), "commit: {output:?}");
    assert!(running(&bench.simulator).contains("revised"));
}

#[tokio::test]
async fn violation_introduite_par_le_commit_reste_refusee() {
    let mut bench = BancViolation::new().await;
    bench
        .command("devices device sros1 config configure router Other description added")
        .await;
    let before = bench.simulator.log();
    let output = bench.command("commit").await;
    assert!(
        output.contains("minimum 1") && output.contains("Other"),
        "commit: {output:?}"
    );
    assert!(!output.contains("Commit finished"), "commit: {output:?}");
    assert_eq!(bench.simulator.log(), before, "nothing sent to the device");
    assert!(!running(&bench.simulator).contains("Other"));
}
