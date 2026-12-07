//! Integration tests for WP-F3-3: `nos-resource-manager` YANG schema, `Server` & `ServerCore`
//! wiring, 1-pass dry-run vs atomic commit, `ShrinkPolicy::{Reject, Drain}`, non-empty pool
//! deletion refusal, administrative RPCs + NACM, `rollback_candidate`, and SSH CLI
//! `show resource-pools`.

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
    NorthCommitOptions,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::nacm_equipements::NacmEquipements;
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

static NEXT_BENCH: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const RM_NS: &str = "urn:nos:resource-manager";
const SVC_NS: &str = "urn:example:rm-l3vpn";
const DEV_NS: &str = "urn:example:pe-router";

const DEVICE_YANG: &str = r#"module example-pe-router {
  yang-version 1.1;
  namespace "urn:example:pe-router";
  prefix pe;
  revision 2026-12-07;

  container interfaces {
    list subinterface {
      key "name";
      leaf name { type string; }
      leaf vlan-id { type uint32; }
      leaf ipv4-address { type string; }
      leaf description { type string; }
    }
  }
}
"#;

const DEVICE_PROFILE: &str = r#"name: rm-pe-sim
brand: nos
model: nos-pe-sim
family: nos
software_versions: ["1.0"]
support_level: simulateur
recognition:
  - "urn:example:pe-router*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["example-pe-router"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<interfaces xmlns="urn:example:pe-router"/>'
write_strategy:
  type: candidate-commit
  confirmed_commit:
    timeout_s: 120
    persist: false
"#;

const SERVICE_YANG: &str = r#"module rm-l3vpn {
  yang-version 1.1;
  namespace "urn:example:rm-l3vpn";
  prefix rml3;

  import tailf-ncs {
    prefix ncs;
  }

  list vpn {
    key "name";
    ncs:servicepoint "rm-l3vpn-sp";
    leaf name { type string; }
    list site {
      key "site-id";
      leaf site-id { type string; }
      leaf device { type string; mandatory true; }
    }
  }
}
"#;

const SERVICE_PACKAGE_META: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>rm-l3vpn-pkg</name>
  <package-version>1.0</package-version>
  <description>XML template L3VPN service using F3 XPath resource manager</description>
  <ncs-min-version>6.1</ncs-min-version>
</ncs-package>
"#;

const SERVICE_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="rm-l3vpn-sp">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {site}?>
    <device>
      <name>{device}</name>
      <config>
        <interfaces xmlns="urn:example:pe-router">
          <subinterface>
            <name>{../name}-{site-id}</name>
            <vlan-id>{rm-id('vlans', concat(../name, '-', site-id, '-vlan'))}</vlan-id>
            <ipv4-address>{rm-ip-host(rm-ip('p2p-v4', concat(../name, '-', site-id, '-p2p'), 30), 1)}</ipv4-address>
            <description>{rm-ip('p2p-v4', concat(../name, '-', site-id, '-p2p'), 30)}</description>
          </subinterface>
        </interfaces>
      </config>
    </device>
    <?end?>
  </devices>
</config-template>
"#;

struct NoAuth;

impl Authenticator for NoAuth {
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

fn make_identity(user: &str, session: u32, listener: Listener) -> Identity {
    Identity::new_value(
        user,
        Method::PublicKey,
        IpAddr::from([127, 0, 0, 1]),
        listener,
    )
    .with_session(session)
}

struct RmBench {
    server: Arc<Server>,
    core: Arc<ServerCore>,
    context: Arc<ListenersContext>,
    ops: OperationsNetconf,
    session: InfoSession,
    sim_r1: SimulatorHandle,
    folder: PathBuf,
}

impl Drop for RmBench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

async fn start_pe_sim() -> SimulatorHandle {
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user var: {e}"));
    let secret = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret var: {e}"));
    let mut cfg = ConfigSimulator::new_j2(
        "pe-r1",
        Authentication::Password {
            user,
            password: secret,
        },
    );
    cfg.schema = LightSchema::from_yaml(
        "lists:\n  - path: /{urn:example:pe-router}interfaces/{urn:example:pe-router}subinterface\n    keys: [name]\n",
    )
    .unwrap_or_else(|e| panic!("light schema: {e}"));
    cfg.capabilities_additional
        .push("urn:example:pe-router?module=example-pe-router&revision=2026-12-07".to_owned());
    cfg.modules.push(ModuleYang {
        name: "example-pe-router".to_owned(),
        revision: "2026-12-07".to_owned(),
        namespace_names: DEV_NS.to_owned(),
        text: DEVICE_YANG.to_owned(),
    });
    cfg.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><interfaces xmlns=\"{DEV_NS}\"/></data>"
        ))
        .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    Simulator::start(cfg)
        .await
        .unwrap_or_else(|e| panic!("simulator: {e}"))
}

async fn setup_bench(nacm: Option<NacmEquipements>) -> RmBench {
    let idx = NEXT_BENCH.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-rm-server-test-{}-{idx}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);

    let profiles = folder.join("profils");
    std::fs::create_dir_all(profiles.join("rm-pe-sim")).unwrap_or_else(|e| panic!("profiles: {e}"));
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  rm-pe-sim:\n    level: communautaire\n",
    )
    .unwrap_or_else(|e| panic!("registre: {e}"));
    std::fs::write(profiles.join("rm-pe-sim/profil.yaml"), DEVICE_PROFILE)
        .unwrap_or_else(|e| panic!("profil: {e}"));

    let packages = folder.join("packages");
    let pkg_dir = packages.join("rm-l3vpn-pkg");
    std::fs::create_dir_all(pkg_dir.join("src/yang")).unwrap_or_else(|e| panic!("yang dir: {e}"));
    std::fs::create_dir_all(pkg_dir.join("templates")).unwrap_or_else(|e| panic!("tpl dir: {e}"));
    std::fs::write(pkg_dir.join("package-meta-data.xml"), SERVICE_PACKAGE_META)
        .unwrap_or_else(|e| panic!("meta: {e}"));
    std::fs::write(pkg_dir.join("src/yang/rm-l3vpn.yang"), SERVICE_YANG)
        .unwrap_or_else(|e| panic!("service yang: {e}"));
    std::fs::write(
        pkg_dir.join("templates/rm-l3vpn-tpl.xml"),
        SERVICE_TEMPLATE_XML,
    )
    .unwrap_or_else(|e| panic!("service tpl: {e}"));

    let sim_r1 = start_pe_sim().await;

    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&packages))
        .await
        .unwrap_or_else(|e| panic!("loader: {e}"));
    server.attach_loader_j6(loader);
    let states = server
        .load_package_services(&packages)
        .unwrap_or_else(|e| panic!("package services: {e}"));
    assert!(
        states.iter().all(|s| s.error.is_none()),
        "package services: {:?}",
        states.iter().map(|s| &s.error).collect::<Vec<_>>()
    );

    let served = server_schema::build(
        Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
        &server.package_yang_files(),
    )
    .unwrap_or_else(|e| panic!("schema: {e}"));
    assert!(
        !server.package_yang_files().is_empty(),
        "expected package YANG files to be loaded"
    );
    assert!(
        served.refused.is_empty(),
        "served refused: {:?} (package_yang_files: {:?})",
        served.refused,
        server.package_yang_files()
    );
    let mut core_val = ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
        .with_package_modules(served.package_modules);
    if let Some(policy) = nacm {
        core_val = core_val.avec_nacm_equipements(policy);
    }
    let core = Arc::new(core_val);
    let core_dyn: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));

    let cli_info = InfoSession {
        id: 1,
        identity: make_identity("admin", 1, Listener::Cli),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli = SessionCli::new_value(
        Arc::clone(&context),
        cli_info,
        TerminalParameters::by_default(),
    );
    let _ = cli.opening_bytes();
    let _ = cli.receive_bytes(b"configure\r").await;
    let port = sim_r1.address().port();
    for cmd in [
        "devices device r1 address 127.0.0.1".to_owned(),
        format!("devices device r1 port {port}"),
        "devices device r1 profile rm-pe-sim".to_owned(),
        "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
        "commit".to_owned(),
        "devices device r1 ssh fetch-host-keys".to_owned(),
        "devices device r1 sync-from".to_owned(),
    ] {
        let out = cli.receive_bytes(format!("{cmd}\r").as_bytes()).await;
        let text = String::from_utf8_lossy(&out.bytes);
        assert!(!text.contains("Error:"), "{cmd}: {text}");
    }

    let session = InfoSession {
        id: 2,
        identity: make_identity("admin", 2, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    RmBench {
        server,
        core,
        context: Arc::clone(&context),
        ops: OperationsNetconf::new_items(context),
        session,
        sim_r1,
        folder,
    }
}

impl RmBench {
    async fn rpc_as(&self, session: &InfoSession, body: &str) -> String {
        let msg = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{body}</rpc>");
        let reply = self.ops.process_rpc(msg.as_bytes(), session).await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    async fn rpc(&self, body: &str) -> String {
        self.rpc_as(&self.session, body).await
    }

    async fn edit_candidate(&self, config_xml: &str) -> String {
        self.rpc(&format!(
            "<edit-config><target><candidate/></target><config>{config_xml}</config></edit-config>"
        ))
        .await
    }

    async fn get_state(&self) -> String {
        self.rpc(&format!(
            "<get><filter type=\"subtree\"><resource-pools-state xmlns=\"{RM_NS}\"/></filter></get>"
        ))
        .await
    }

    fn device_running(&self) -> String {
        format!("{:?}", self.sim_r1.config(Datastore::Running))
    }
}

fn assert_ok(reply: &str) {
    assert!(reply.contains("<ok/>"), "expected <ok/>, got: {reply}");
    assert!(
        !reply.contains("rpc-error"),
        "unexpected rpc-error: {reply}"
    );
}

#[tokio::test]
async fn dry_run_commit_modify_delete_and_cli_show_resource_pools() {
    let bench = setup_bench(None).await;

    // 1. Configure `vlans` ID pool (100..105) and `p2p-v4` IP pool (10.100.0.0/24).
    let pools_xml = format!(
        r#"<resource-pools xmlns="{RM_NS}">
          <id-pool>
            <name>vlans</name>
            <strategy>first-fit</strategy>
            <shrink-policy>reject</shrink-policy>
            <range><start>100</start><end>105</end></range>
          </id-pool>
          <ip-pool>
            <name>p2p-v4</name>
            <family>ipv4</family>
            <shrink-policy>reject</shrink-policy>
            <subnet>10.100.0.0/24</subnet>
          </ip-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&pools_xml).await);
    assert_ok(&bench.rpc("<commit/>").await);

    // 2. Stage a 2-site L3VPN service in candidate and run a dry-run preview.
    let vpn_two_sites = format!(
        r#"<vpn xmlns="{SVC_NS}">
          <name>acme</name>
          <site><site-id>paris</site-id><device>r1</device></site>
          <site><site-id>lyon</site-id><device>r1</device></site>
        </vpn>"#
    );
    assert_ok(&bench.edit_candidate(&vpn_two_sites).await);

    let plan = Core::prepare_candidate_plan(&*bench.core, &bench.session.identity)
        .await
        .unwrap_or_else(|e| panic!("prepare_candidate_plan: {e}"));
    let mut dry_opts = NorthCommitOptions::new_items("dry-run");
    dry_opts.without_effect = true;
    let dry_run = Core::apply_plan(&*bench.core, &bench.session.identity, &plan, &dry_opts)
        .await
        .unwrap_or_else(|e| panic!("dry-run: {e}"));
    let preview_text = dry_run.plan_text.unwrap_or_default();
    assert!(
        preview_text.contains("100"),
        "preview missing VLAN 100: {preview_text}"
    );
    assert!(
        preview_text.contains("101"),
        "preview missing VLAN 101: {preview_text}"
    );
    assert!(
        preview_text.contains("10.100.0.1"),
        "preview missing first /30 host 10.100.0.1: {preview_text}"
    );
    assert!(
        preview_text.contains("10.100.0.5"),
        "preview missing second /30 host 10.100.0.5: {preview_text}"
    );

    // Zero bytes written to `store.redb` during dry-run!
    let store = bench.server.shared_store();
    assert!(
        store
            .annex_keys("rm_id_pool/")
            .unwrap_or_else(|e| panic!("annex_keys: {e}"))
            .is_empty(),
        "dry-run must never persist rm_id_pool/* annexes"
    );
    assert!(
        store
            .annex_keys("rm_ip_pool/")
            .unwrap_or_else(|e| panic!("annex_keys: {e}"))
            .is_empty(),
        "dry-run must never persist rm_ip_pool/* annexes"
    );

    // 3. Commit atomically and verify device config + operational state + SSH CLI `show resource-pools`.
    assert_ok(&bench.rpc("<commit/>").await);
    let dev_cfg = bench.device_running();
    assert!(dev_cfg.contains("acme-paris"), "{dev_cfg}");
    assert!(dev_cfg.contains("acme-lyon"), "{dev_cfg}");
    assert!(dev_cfg.contains("10.100.0.1"), "{dev_cfg}");
    assert!(dev_cfg.contains("10.100.0.5"), "{dev_cfg}");

    let state_xml = bench.get_state().await;
    assert!(state_xml.contains(">2</allocated-count>"), "{state_xml}");
    assert!(
        state_xml.contains(">/rm-l3vpn:vpn[name=&apos;acme&apos;]</owner-service>"),
        "{state_xml}"
    );

    // Verify SSH CLI `show resource-pools` and `show resource-pools id vlans allocations`.
    let cli_info = InfoSession {
        id: 10,
        identity: make_identity("admin", 10, Listener::Cli),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli = SessionCli::new_value(
        Arc::clone(&bench.context),
        cli_info,
        TerminalParameters::by_default(),
    );
    let _ = cli.opening_bytes();
    let summary_out = cli.receive_bytes(b"show resource-pools\r").await;
    let summary_txt = String::from_utf8_lossy(&summary_out.bytes);
    assert!(summary_txt.contains("TYPE"), "{summary_txt}");
    assert!(summary_txt.contains("vlans"), "{summary_txt}");
    assert!(summary_txt.contains("p2p-v4"), "{summary_txt}");

    let detail_out = cli
        .receive_bytes(b"show resource-pools id vlans allocations\r")
        .await;
    let detail_txt = String::from_utf8_lossy(&detail_out.bytes);
    assert!(detail_txt.contains("acme-paris-vlan"), "{detail_txt}");
    assert!(detail_txt.contains("acme-lyon-vlan"), "{detail_txt}");
    assert!(
        detail_txt.contains("Free (id:vlans): 102..105"),
        "{detail_txt}"
    );

    // 4. Modify service to drop `lyon`: FASTMAP sweep releases `acme-lyon-vlan` and `acme-lyon-p2p`.
    let drop_lyon = format!(
        r#"<vpn xmlns="{SVC_NS}">
          <name>acme</name>
          <site xmlns:nc="{BASE_NS}" nc:operation="delete"><site-id>lyon</site-id></site>
        </vpn>"#
    );
    assert_ok(&bench.edit_candidate(&drop_lyon).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let state_after_mod = bench.get_state().await;
    assert!(
        state_after_mod.contains(">1</allocated-count>"),
        "{state_after_mod}"
    );
    assert!(
        !state_after_mod.contains("acme-lyon-vlan"),
        "lyon VLAN should have been swept: {state_after_mod}"
    );

    // 5. Delete the service completely: all allocations are released and `10.100.0.0/24` coalesces!
    let delete_vpn = format!(
        r#"<vpn xmlns="{SVC_NS}" xmlns:nc="{BASE_NS}" nc:operation="delete"><name>acme</name></vpn>"#
    );
    assert_ok(&bench.edit_candidate(&delete_vpn).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let state_after_del = bench.get_state().await;
    assert!(
        state_after_del.contains(">0</allocated-count>"),
        "{state_after_del}"
    );
    assert!(
        state_after_del.contains(">10.100.0.0/24</free-block>"),
        "buddy allocator must coalesce back to 10.100.0.0/24: {state_after_del}"
    );
}

#[tokio::test]
async fn shrink_reject_vs_drain_non_empty_delete_and_rollback_restore() {
    let bench = setup_bench(None).await;

    let pools_xml = format!(
        r#"<resource-pools xmlns="{RM_NS}">
          <id-pool>
            <name>vlans</name>
            <strategy>first-fit</strategy>
            <shrink-policy>reject</shrink-policy>
            <range><start>100</start><end>105</end></range>
          </id-pool>
          <ip-pool>
            <name>p2p-v4</name>
            <family>ipv4</family>
            <shrink-policy>reject</shrink-policy>
            <subnet>10.100.0.0/24</subnet>
          </ip-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&pools_xml).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let commit_before_service = Core::history_log(&*bench.core, &bench.session.identity, 1)
        .await
        .unwrap_or_else(|e| panic!("history: {e}"))
        .first()
        .map(|c| c.number_value)
        .unwrap_or_else(|| panic!("missing commit"));

    // Deploy service holding VLAN 100 and 10.100.0.0/30.
    let vpn_xml = format!(
        r#"<vpn xmlns="{SVC_NS}">
          <name>acme</name>
          <site><site-id>hq</site-id><device>r1</device></site>
        </vpn>"#
    );
    assert_ok(&bench.edit_candidate(&vpn_xml).await);
    assert_ok(&bench.rpc("<commit/>").await);

    // 1. Attempt to delete non-empty pool `vlans`: MUST fail naming owning service.
    let delete_pool = format!(
        r#"<resource-pools xmlns="{RM_NS}">
          <id-pool xmlns:nc="{BASE_NS}" nc:operation="delete"><name>vlans</name></id-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&delete_pool).await);
    let del_reply = bench.rpc("<commit/>").await;
    assert!(
        del_reply.contains("rpc-error"),
        "expected delete failure: {del_reply}"
    );
    assert!(
        del_reply.contains("/rm-l3vpn:vpn[name='acme']") || del_reply.contains("active allocation"),
        "{del_reply}"
    );
    assert_ok(&bench.rpc("<discard-changes/>").await);

    // 2. Attempt to shrink `vlans` to `101..105` under `reject`: MUST fail.
    let shrink_reject = format!(
        r#"<resource-pools xmlns="{RM_NS}" xmlns:nc="{BASE_NS}">
          <id-pool nc:operation="replace">
            <name>vlans</name>
            <strategy>first-fit</strategy>
            <shrink-policy>reject</shrink-policy>
            <range><start>101</start><end>105</end></range>
          </id-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&shrink_reject).await);
    let shrink_reply = bench.rpc("<commit/>").await;
    assert!(
        shrink_reply.contains("rpc-error"),
        "expected shrink reject failure: {shrink_reply}"
    );
    assert_ok(&bench.rpc("<discard-changes/>").await);

    // 3. Shrink `vlans` to `101..105` under `drain`: MUST succeed and mark VLAN 100 `draining`!
    let shrink_drain = format!(
        r#"<resource-pools xmlns="{RM_NS}" xmlns:nc="{BASE_NS}">
          <id-pool nc:operation="replace">
            <name>vlans</name>
            <strategy>first-fit</strategy>
            <shrink-policy>drain</shrink-policy>
            <range><start>101</start><end>105</end></range>
          </id-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&shrink_drain).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let draining_state = bench.get_state().await;
    assert!(
        draining_state.contains(">1</draining-count>"),
        "{draining_state}"
    );
    assert!(
        draining_state.contains(">draining</status>"),
        "{draining_state}"
    );

    // 4. Roll back to `commit_before_service`: restores device, service, pool config AND pool annexes!
    Core::rollback_candidate(&*bench.core, &bench.session.identity, commit_before_service)
        .await
        .unwrap_or_else(|e| panic!("rollback_candidate: {e}"));
    assert_ok(&bench.rpc("<commit/>").await);

    let restored_state = bench.get_state().await;
    assert!(
        restored_state.contains(">0</allocated-count>"),
        "{restored_state}"
    );
    assert!(
        restored_state.contains(">0</draining-count>"),
        "{restored_state}"
    );
    assert!(
        restored_state.contains(">100..105</free-range>"),
        "{restored_state}"
    );
    assert!(
        !bench.device_running().contains("acme-hq"),
        "{}",
        bench.device_running()
    );
}

#[tokio::test]
async fn manual_rpcs_refuse_service_owned_release_and_enforce_nacm() {
    let nacm_yaml: yaml_serde::Value = yaml_serde::from_str(
        r#"enable_nacm: true
data_read_default: permit
data_write_default: deny
data_exec_default: deny
groups:
  admins: [admin]
  readonly: [viewer]
"#,
    )
    .unwrap_or_else(|e| panic!("nacm yaml: {e}"));
    let nacm = NacmEquipements::from_yaml(&nacm_yaml).unwrap_or_else(|e| panic!("nacm: {e}"));
    let bench = setup_bench(Some(nacm)).await;

    let pools_xml = format!(
        r#"<resource-pools xmlns="{RM_NS}">
          <id-pool>
            <name>vlans</name>
            <range><start>200</start><end>210</end></range>
          </id-pool>
          <ip-pool>
            <name>p2p-v4</name>
            <family>ipv4</family>
            <subnet>10.200.0.0/28</subnet>
          </ip-pool>
        </resource-pools>"#
    );
    assert_ok(&bench.edit_candidate(&pools_xml).await);
    assert_ok(&bench.rpc("<commit/>").await);

    // 1. Unprivileged `viewer` is denied `allocate-id` by NACM `exec-default = deny`.
    let viewer_session = InfoSession {
        id: 99,
        identity: make_identity("viewer", 99, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let denied = bench
        .rpc_as(
            &viewer_session,
            &format!(
                "<allocate-id xmlns=\"{RM_NS}\"><pool>vlans</pool><allocation-id>manual-1</allocation-id></allocate-id>"
            ),
        )
        .await;
    assert!(
        denied.contains("access-denied"),
        "expected NACM denial: {denied}"
    );

    // 2. Admin allocates an ID and an IP prefix manually, then releases them.
    let alloc_id_reply = bench
        .rpc(&format!(
            "<allocate-id xmlns=\"{RM_NS}\"><pool>vlans</pool><allocation-id>manual-1</allocation-id><requested-id>205</requested-id></allocate-id>"
        ))
        .await;
    assert!(alloc_id_reply.contains(">205</value>"), "{alloc_id_reply}");

    let alloc_ip_reply = bench
        .rpc(&format!(
            "<allocate-ip xmlns=\"{RM_NS}\"><pool>p2p-v4</pool><allocation-id>manual-ip</allocation-id><prefix-length>30</prefix-length></allocate-ip>"
        ))
        .await;
    assert!(
        alloc_ip_reply.contains(">10.200.0.0/30</prefix>"),
        "{alloc_ip_reply}"
    );

    let rel_reply = bench
        .rpc(&format!(
            "<release-allocation xmlns=\"{RM_NS}\"><pool-type>id</pool-type><pool>vlans</pool><allocation-id>manual-1</allocation-id></release-allocation>"
        ))
        .await;
    assert!(rel_reply.contains(">true</released>"), "{rel_reply}");

    // 3. Deploy a FASTMAP service and verify `release-allocation` REFUSES to release its owned VLAN.
    let vpn_xml = format!(
        r#"<vpn xmlns="{SVC_NS}">
          <name>corp</name>
          <site><site-id>s1</site-id><device>r1</device></site>
        </vpn>"#
    );
    assert_ok(&bench.edit_candidate(&vpn_xml).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let forbidden_rel = bench
        .rpc(&format!(
            "<release-allocation xmlns=\"{RM_NS}\"><pool-type>id</pool-type><pool>vlans</pool><allocation-id>corp-s1-vlan</allocation-id></release-allocation>"
        ))
        .await;
    assert!(
        forbidden_rel.contains("rpc-error") && forbidden_rel.contains("owned by service"),
        "expected refusal on service-owned allocation: {forbidden_rel}"
    );
}
