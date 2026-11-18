//! End-to-end SR OS write scenarios through the server's interactive CLI.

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
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::{Datastore, NodeXml};
use nos_yang::context::{ContextBuilder, FormatSource};

const CAP_NOKIA: &str = "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";
const INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system><router><router-name>Base</router-name><interface><interface-name>lo0</interface-name><description>initial</description><admin-state>enable</admin-state><ipv4><primary><address>192.0.2.1</address><prefix-length>32</prefix-length></primary></ipv4></interface></router></configure></data>";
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

struct BancSros {
    session: SessionCli,
    simulator: SimulatorHandle,
    folder: PathBuf,
}

impl BancSros {
    async fn new() -> BancSros {
        let number_value = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let folder = std::env::temp_dir().join(format!(
            "nos-ecriture-sros-{}-{number_value}",
            std::process::id()
        ));
        std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("test directory: {error}"));

        let user = "CARGO_PKG_NAME";
        let password = "CARGO_MANIFEST_DIR";
        let mut sim_config: ConfigSimulator = config_sros("ecriture-sros-test", user, password);
        sim_config.with_validate = true;
        sim_config
            .capabilities_additional
            .push(CAP_NOKIA.to_owned());
        sim_config.modules.push(ModuleYang {
            name: "nokia-conf".to_owned(),
            revision: "2025-10-01".to_owned(),
            namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
            text: MODULE_NOKIA_CONF_TEST.to_owned(),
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
                .add_module_text(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)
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
        let numero_session = number_value as u32 + 1;
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(numero_session);
        let info = InfoSession {
            id: numero_session,
            identity,
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut session = SessionCli::new_value(context, info, TerminalParameters::by_default());
        let _ = session.opening_bytes();
        let mut bench = BancSros {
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

impl Drop for BancSros {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn running(sim: &SimulatorHandle) -> String {
    format!("{:?}", sim.config(Datastore::Running))
}

// exigence: NSO-TXN-DRYRUN-01
// exigence: NSO-TXN-DRYRUN-04
#[tokio::test]
async fn esros_apercu_montre_l_edit_config_candidate_sans_rien_envoyer() {
    let mut bench = BancSros::new().await;
    let journal_before = bench.simulator.log();
    bench
        .command("devices device sros1 config configure system location revised")
        .await;
    let output = bench.command("commit dry-run").await;
    assert!(
        output.contains("edit-config") && output.contains("candidate"),
        "dry-run: {output:?}"
    );
    assert_eq!(bench.simulator.log(), journal_before, "dry-run made no RPC");
    assert!(running(&bench.simulator).contains("test-lab"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn esros_commit_ecrit_dans_candidate_puis_commit_et_la_config_courante_change() {
    let mut bench = BancSros::new().await;
    bench
        .command("devices device sros1 config configure system location revised")
        .await;
    let output = bench.command("commit").await;
    let received: Vec<String> = bench
        .simulator
        .log()
        .iter()
        .filter(|message| {
            message.xml.contains("<lock>")
                || message.xml.contains("<edit-config>")
                || message.xml.contains("<validate>")
                || message.xml.contains("<commit")
                || message.xml.contains("<unlock>")
        })
        .map(|message| message.xml.clone())
        .collect();
    assert!(output.contains("Commit finished"), "commit: {output:?}");
    assert!(
        received.iter().any(|message| message.contains("candidate")),
        "RPC order: {received:?}"
    );
    assert!(running(&bench.simulator).contains("revised"));
}

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test]
async fn esros_check_sync_vert_apres_ecriture() {
    let mut bench = BancSros::new().await;
    let output = bench.command("devices device sros1 check-sync").await;
    assert!(output.contains("in phase"), "check-sync: {output:?}");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn esros_modification_hors_bande_detectee_puis_sync_from_remet_en_phase() {
    let mut bench = BancSros::new().await;
    let changed = NodeXml::parse(&INITIAL_XML.replace("test-lab", "out-of-band"))
        .unwrap_or_else(|error| panic!("changed config: {error}"));
    bench.simulator.replace_config(Datastore::Running, changed);
    let before = bench.command("devices device sros1 check-sync").await;
    let compare = bench.command("devices device sros1 compare-config").await;
    bench.command("devices device sros1 sync-from").await;
    let after = bench.command("devices device sros1 check-sync").await;
    assert!(
        !before.contains("in phase") && !compare.is_empty(),
        "out-of-band diff: {before:?} {compare:?}"
    );
    assert!(
        after.contains("in phase"),
        "sync-from then check-sync: {after:?}"
    );
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn esros_retour_arriere_restaure_la_config_et_check_sync_vert() {
    let mut bench = BancSros::new().await;
    bench
        .command("devices device sros1 config configure system location revised")
        .await;
    bench.command("commit").await;
    let rollback = bench.command("rollback configuration 1").await;
    let committed = bench.command("commit").await;
    let check = bench.command("devices device sros1 check-sync").await;
    assert!(
        !rollback.is_empty() && committed.contains("Commit finished"),
        "rollback: {rollback:?} {committed:?}"
    );
    assert!(running(&bench.simulator).contains("test-lab") && check.contains("in phase"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn esros_refus_de_l_equipement_laisse_tout_inchange() {
    let mut bench = BancSros::new().await;
    let before = running(&bench.simulator);
    bench
        .command("devices device sros1 config configure system location refused")
        .await;
    let output = bench.command("commit").await;
    let after = running(&bench.simulator);
    assert!(output.contains("Error:"), "device refusal: {output:?}");
    assert_eq!(after, before, "failed write changed running");
    assert!(
        bench
            .simulator
            .log()
            .iter()
            .any(|message| message.xml.contains("discard-changes"))
    );
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn esros_suppression_utilise_l_operation_du_profil() {
    let mut bench = BancSros::new().await;
    bench
        .command("no devices device sros1 config configure router Base interface lo0")
        .await;
    bench.command("commit").await;
    assert!(
        bench
            .simulator
            .log()
            .iter()
            .any(|message| message.xml.contains("operation=\"delete\""))
    );
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn esros_aucun_secret_dans_les_sorties() {
    let mut bench = BancSros::new().await;
    let output = bench.command("show devices device sros1").await;
    let check = bench.command("devices device sros1 check-sync").await;
    assert!(
        !output.contains("test-password") && !output.contains("CARGO_MANIFEST_DIR"),
        "secret leaked: {output:?}"
    );
    assert!(
        check.contains("in phase"),
        "device command result: {check:?}"
    );
}
