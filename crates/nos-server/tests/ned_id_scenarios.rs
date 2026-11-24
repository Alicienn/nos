//! Complete `nos-testkit` end-to-end scenarios for NETCONF NED identities:
//!
//! 1. Two fake NETCONF driver versions (`x-nc-1.0`, `x-nc-2.0`) with diverging XML namespaces,
//!    two simulated devices, one multi-driver service package using `if-ned-id`:
//!    service creation, `commit dry-run`, `commit`, `sync-from`, `check-sync` on both devices.
//! 2. Implicit NETCONF profile (`nos-ned-id-default`, driver without an explicit NOS profile)
//!    with `confirmed-commit`: compares a simulator advertising `:confirmed-commit:1.1` against
//!    one that does not advertise `:confirmed-commit`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_compat::ncs_models::NcsModelSource;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::commands::{Engine, TransactionsEngine};
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
    NorthCommitOptions,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema;
use nos_store::engine::{DeviceId, Timestamp};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ConfirmedCommitVersion, Direction, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, NodeXml};
use nos_txn::plan::ModificationTarget;

static NEXT_SCENARIO: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NED_NS_V1: &str = "http://tail-f.com/ns/ned-id/x-nc-1.0";
const NED_NS_V2: &str = "http://tail-f.com/ns/ned-id/x-nc-2.0";
const SROS_NED_NS: &str = "http://tail-f.com/ns/ned-id/sros-nc-1.0";

const SROS_VENDOR_CONF_YANG: &str = r#"module vendor-conf {
  yang-version 1.1;
  namespace "urn:vendor:conf";
  prefix vc;
  revision 2023-04-14;
  container configure {
    leaf system-name { type string; }
  }
}
"#;

const SROS_VENDOR_STATE_YANG: &str = r#"module vendor-state {
  yang-version 1.1;
  namespace "urn:vendor:state";
  prefix vs;
  revision 2023-04-14;
  container state {
    config false;
    leaf platform { type string; }
  }
}
"#;

const SROS_IETF_INTERFACES_YANG: &str = r#"module ietf-interfaces {
  yang-version 1.1;
  namespace "urn:ietf:params:xml:ns:yang:ietf-interfaces";
  prefix if;
  revision 2018-02-20;
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
    }
  }
  container interfaces-state {
    config false;
    list interface {
      key name;
      leaf name { type string; }
    }
  }
}
"#;

const SROS_MONITORING_YANG: &str = r#"module ietf-netconf-monitoring {
  yang-version 1.1;
  namespace "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
  prefix ncm;
  revision 2010-10-04;
  container netconf-state {
    config false;
    container schemas {
      list schema {
        key identifier;
        leaf identifier { type string; }
        leaf version { type string; }
        leaf format { type string; }
      }
    }
  }
}
"#;

const SROS_YANG_LIBRARY_YANG: &str = r#"module ietf-yang-library {
  yang-version 1.1;
  namespace "urn:ietf:params:xml:ns:yang:ietf-yang-library";
  prefix yanglib;
  revision 2016-06-21;
  container modules-state {
    config false;
    leaf module-set-id { type string; }
  }
}
"#;

const SROS_INTERFACES_DEVIATIONS_YANG: &str = r#"module vendor-ietf-interfaces-deviations {
  yang-version 1.1;
  namespace "urn:vendor:interfaces-deviations";
  prefix vd;
  import ietf-interfaces { prefix if; }
  revision 2023-04-14;
  deviation "/if:interfaces" { deviate not-supported; }
  deviation "/if:interfaces-state" { deviate not-supported; }
}
"#;

const SROS_MONITORING_DEVIATIONS_YANG: &str = r#"module vendor-ietf-monitoring-deviations {
  yang-version 1.1;
  namespace "urn:vendor:monitoring-deviations";
  prefix vd;
  import ietf-netconf-monitoring { prefix ncm; }
  revision 2023-04-14;
  deviation "/ncm:netconf-state/ncm:schemas/ncm:schema/ncm:identifier" {
    deviate add { must ". != ''"; }
    deviate replace { type string { length "1..128"; } }
  }
}
"#;

const ROUTER_V1_YANG: &str = r#"module x-router {
  yang-version 1.1;
  namespace "urn:example:x-router:1.0";
  prefix xr;
  revision 2025-01-01;
  container router {
    leaf hostname { type string; }
    list iface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
    }
  }
}
"#;

const ROUTER_V2_YANG: &str = r#"module x-router {
  yang-version 1.1;
  namespace "urn:example:x-router:2.0";
  prefix xr;
  revision 2026-01-01;
  container system {
    leaf host-name { type string; }
    list port {
      key id;
      leaf id { type string; }
      leaf descr { type string; }
    }
  }
}
"#;

const SERVICE_YANG: &str = r#"module link-service {
  yang-version 1.1;
  namespace "urn:example:link-service";
  prefix ls;
  import tailf-ncs { prefix ncs; }

  augment /ncs:services {
    list link {
      key name;
      ncs:servicepoint "link-sp";
      uses ncs:service-data;
      leaf name { type string; }
      leaf-list device { type string; }
      leaf iface-name { type string; }
      leaf description { type string; }
    }
  }
}
"#;

const SERVICE_TEMPLATE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 xmlns:x1="http://tail-f.com/ns/ned-id/x-nc-1.0"
                 xmlns:x2="http://tail-f.com/ns/ned-id/x-nc-2.0"
                 servicepoint="link-sp">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {/device}?>
    <device>
      <name>{.}</name>
      <config>
        <?if-ned-id x1:x-nc-1.0?>
        <router xmlns="urn:example:x-router:1.0">
          <iface>
            <name>{/iface-name}</name>
            <description>{/description}</description>
          </iface>
        </router>
        <?elif-ned-id x2:x-nc-2.0?>
        <system xmlns="urn:example:x-router:2.0">
          <port>
            <id>{/iface-name}</id>
            <descr>{/description}</descr>
          </port>
        </system>
        <?end?>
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

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{context}: {error:?}"),
    }
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        let seq = NEXT_SCENARIO.fetch_add(1, Ordering::SeqCst);
        let dir = base
            .join("test-ned-id-scenarios")
            .join(format!("{label}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ok(
            std::fs::create_dir_all(&dir),
            "create scenario workspace dir",
        );
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_ned_package(
    packages_dir: &Path,
    pkg_name: &str,
    ned_name: &str,
    ns: &str,
    yang_text: &str,
) {
    let pkg = packages_dir.join(pkg_name);
    ok(
        std::fs::create_dir_all(pkg.join("src/yang")),
        "create ned yang dir",
    );
    let meta = format!(
        r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>{pkg_name}</name>
  <package-version>1.0</package-version>
  <component>
    <name>driver</name>
    <ned>
      <netconf>
        <ned-id xmlns:n="{ns}">n:{ned_name}</ned-id>
      </netconf>
      <device><vendor>Example</vendor></device>
    </ned>
  </component>
</ncs-package>
"#
    );
    ok(
        std::fs::write(pkg.join("package-meta-data.xml"), meta),
        "write ned meta",
    );
    ok(
        std::fs::write(pkg.join("src/yang/x-router.yang"), yang_text),
        "write ned yang",
    );
    ok(
        std::fs::write(
            pkg.join("src/yang/x-state.yang"),
            r#"module x-state {
  yang-version 1.1;
  namespace "urn:example:x-state";
  prefix xs;
  container state { config false; leaf status { type string; } }
}
"#,
        ),
        "write state-only ned yang",
    );
    ok(
        std::fs::write(
            pkg.join("src/yang/x-extra.yang"),
            r#"module x-extra {
  yang-version 1.1;
  namespace "urn:example:x-extra";
  prefix xe;
  container extra { leaf value { type string; } }
}
"#,
        ),
        "write unannounced ned yang",
    );
    ok(
        std::fs::write(
            pkg.join("src/yang/x-types.yang"),
            r#"module x-types {
  yang-version 1.1;
  namespace "urn:example:x-types";
  prefix xt;
  typedef marker { type string; }
}
"#,
        ),
        "write data-free ned yang",
    );
}

fn write_service_package(packages_dir: &Path) {
    let pkg = packages_dir.join("link-service");
    ok(
        std::fs::create_dir_all(pkg.join("src/yang")),
        "create service yang dir",
    );
    ok(
        std::fs::create_dir_all(pkg.join("templates")),
        "create service templates dir",
    );
    let meta = format!(
        r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages"
             xmlns:x1="{NED_NS_V1}"
             xmlns:x2="{NED_NS_V2}">
  <name>link-service</name>
  <package-version>1.0</package-version>
  <template-loading-mode>strict</template-loading-mode>
  <supported-ned-id>x1:x-nc-1.0</supported-ned-id>
  <supported-ned-id>x2:x-nc-2.0</supported-ned-id>
</ncs-package>
"#
    );
    ok(
        std::fs::write(pkg.join("package-meta-data.xml"), meta),
        "write service meta",
    );
    ok(
        std::fs::write(pkg.join("src/yang/link-service.yang"), SERVICE_YANG),
        "write service yang",
    );
    ok(
        std::fs::write(pkg.join("templates/link-template.xml"), SERVICE_TEMPLATE),
        "write service template",
    );
}

fn test_credentials() -> (String, String) {
    let user = ok(
        std::env::var("CARGO_PKG_NAME"),
        "CARGO_PKG_NAME set by cargo",
    );
    let password = ok(
        std::env::var("CARGO_MANIFEST_DIR"),
        "CARGO_MANIFEST_DIR set by cargo",
    );
    (user, password)
}

async fn start_router_simulator(
    name: &str,
    capability: &str,
    initial_xml: &str,
    confirmed_commit: bool,
) -> SimulatorHandle {
    let (user, password) = test_credentials();
    let mut cfg = ConfigSimulator::new_j2(name, Authentication::Password { user, password });
    cfg.capabilities_additional.push(capability.to_owned());
    cfg.reject_unknown_get_config_filter = true;
    if !confirmed_commit {
        cfg.with_confirmed_commit = false;
        cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
    }
    cfg.config_initial = Some(Arc::new(ok(
        NodeXml::parse(initial_xml),
        "valid initial simulator XML",
    )));
    ok(Simulator::start(cfg).await, "start NETCONF simulator")
}

async fn run_cli_lines(context: &Arc<ListenersContext>, lines: &[String]) -> String {
    let info = InfoSession {
        id: 10,
        identity: Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(10),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli =
        SessionCli::new_value(Arc::clone(context), info, TerminalParameters::by_default());
    let _ = cli.opening_bytes();
    let mut transcript = String::new();
    for line in lines {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        let text = String::from_utf8_lossy(&out.bytes).into_owned();
        transcript.push_str(&text);
        assert!(
            !text.contains("Error:") && !text.contains("Erreur") && !text.contains("refused"),
            "CLI command `{line}` failed: {text}"
        );
    }
    transcript
}

async fn send_netconf_rpc(ops: &OperationsNetconf, session: &InfoSession, body: &str) -> String {
    let rpc = format!(r#"<rpc xmlns="{BASE_NS}" message-id="1">{body}</rpc>"#);
    let reply = ops.process_rpc(rpc.as_bytes(), session).await;
    ok(String::from_utf8(reply.xml), "UTF-8 NETCONF reply")
}

#[tokio::test]
async fn multi_ned_service_end_to_end_dry_run_commit_sync_from_and_check_sync() {
    let work = TempWorkDir::new("multi-ned-service");
    let profiles_dir = work.path().join("profiles");
    std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
    std::fs::write(
        profiles_dir.join("registre.yaml"),
        "version_format: 1\nprofiles: {}\n",
    )
    .expect("empty profile registry");

    // Two diverging NETCONF NED versions (same module name, diverging XML namespaces)
    // and one multi-driver service package using `if-ned-id` / `elif-ned-id`.
    let ned_packages = work.path().join("ned-packages");
    write_ned_package(
        &ned_packages,
        "ned-v1",
        "x-nc-1.0",
        NED_NS_V1,
        ROUTER_V1_YANG,
    );
    write_ned_package(
        &ned_packages,
        "ned-v2",
        "x-nc-2.0",
        NED_NS_V2,
        ROUTER_V2_YANG,
    );
    let svc_packages = work.path().join("svc-packages");
    write_service_package(&svc_packages);

    // Neither simulator serves `x-router` via get-schema: the NED packages supply both schemas.
    let sim_v1 = start_router_simulator(
        "sim-r1-v1",
        "urn:example:x-router:1.0?module=x-router&revision=2025-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><router xmlns="urn:example:x-router:1.0"><hostname>r1-init</hostname></router></data>"#
        ),
        true,
    )
    .await;
    let sim_v2 = start_router_simulator(
        "sim-r2-v2",
        "urn:example:x-router:2.0?module=x-router&revision=2026-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><system xmlns="urn:example:x-router:2.0"><host-name>r2-init</host-name></system></data>"#
        ),
        true,
    )
    .await;

    let configuration = Configuration {
        data: work.path().join("data"),
        cache_schemas: work.path().join("cache-schemas"),
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).expect("open server"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: work.path().join("loader-state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(&[ned_packages.clone(), svc_packages.clone()])
        .await
        .expect("load NED and service packages");
    server.attach_loader_j6(loader);

    let states = server
        .load_package_services(&svc_packages)
        .expect("load service package");
    assert_eq!(states.len(), 1);
    assert_eq!(
        states[0].error, None,
        "service package error: {:?}",
        states[0]
    );

    let ncs = NcsModelSource::embedded();
    let served = server_schema::build_with_ned_identities(
        Some(&ncs),
        &server.package_yang_files(),
        &server.ned_identities(),
    )
    .expect("build server schema");
    assert!(served.refused.is_empty(), "refused: {:?}", served.refused);

    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));

    // Register r1 (x-nc-1.0) and r2 (x-nc-2.0) with no explicit NOS profile (implicit NETCONF profile).
    let port_v1 = sim_v1.address().port();
    let port_v2 = sim_v2.address().port();
    let cli_out = run_cli_lines(
        &context,
        &[
            "configure".to_owned(),
            "devices device r1 address 127.0.0.1".to_owned(),
            format!("devices device r1 port {port_v1}"),
            "devices device r1 device-type netconf ned-id x-nc-1.0:x-nc-1.0".to_owned(),
            "devices device r1 device-type netconf ned-id x-nc-1.0".to_owned(),
            "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "devices device r2 address 127.0.0.1".to_owned(),
            format!("devices device r2 port {port_v2}"),
            "devices device r2 device-type netconf ned-id x-nc-2.0:x-nc-2.0".to_owned(),
            "devices device r2 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r1 ssh fetch-host-keys".to_owned(),
            "devices device r2 ssh fetch-host-keys".to_owned(),
            "devices device r1 sync-from".to_owned(),
            "devices device r2 sync-from".to_owned(),
            "devices device r1 check-sync".to_owned(),
            "devices device r2 check-sync".to_owned(),
        ],
    )
    .await;
    assert!(
        cli_out.contains("r1: in sync") && cli_out.contains("r2: in sync"),
        "initial check-sync: {cli_out}"
    );
    for exchange in sim_v1.log().into_iter().chain(sim_v2.log()) {
        if exchange.direction == Direction::Received && exchange.xml.contains("<get-config") {
            assert!(
                exchange.xml.contains("<router") || exchange.xml.contains("<system"),
                "configuration root missing: {}",
                exchange.xml
            );
            assert!(
                !exchange.xml.contains("<state"),
                "config-false root requested: {}",
                exchange.xml
            );
            assert!(
                !exchange.xml.contains("<extra"),
                "unannounced module requested: {}",
                exchange.xml
            );
        }
    }

    // Stage service creation targeting BOTH r1 and r2 in candidate via NETCONF edit-config.
    let ops = OperationsNetconf::new_items(Arc::clone(&context));
    let session = InfoSession {
        id: 20,
        identity: Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(20),
        opened_at: Timestamp(1),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let create_service = r#"<edit-config><target><candidate/></target><config>
        <services xmlns="http://tail-f.com/ns/ncs">
          <link xmlns="urn:example:link-service">
            <name>backbone-1</name>
            <device>r1</device>
            <device>r2</device>
            <iface-name>eth0</iface-name>
            <description>dual-driver-link</description>
          </link>
        </services>
      </config></edit-config>"#;
    let edit_reply = send_netconf_rpc(&ops, &session, create_service).await;
    assert!(
        edit_reply.contains("<ok"),
        "service edit-config: {edit_reply}"
    );

    // 1. commit dry-run: previews BOTH diverging branches and leaves both simulators untouched.
    let dry_plan = core
        .prepare_candidate_plan(&session.identity)
        .await
        .expect("prepare dry-run plan");
    let mut dry_opts = NorthCommitOptions::new_items("dry-run multi-ned");
    dry_opts.without_effect = true;
    let dry_result = core
        .apply_plan(&session.identity, &dry_plan, &dry_opts)
        .await
        .expect("apply dry-run");
    let preview = dry_result.plan_text.unwrap_or_default();
    assert!(preview.contains("r1"), "dry-run must cover r1: {preview}");
    assert!(preview.contains("r2"), "dry-run must cover r2: {preview}");
    assert!(
        preview.contains("eth0") && preview.contains("dual-driver-link"),
        "dry-run must show service payload: {preview}"
    );
    let r1_before = sim_v1.config(Datastore::Running).serialize();
    let r2_before = sim_v2.config(Datastore::Running).serialize();
    assert!(
        !r1_before.contains("dual-driver-link"),
        "dry-run must not modify r1: {r1_before}"
    );
    assert!(
        !r2_before.contains("dual-driver-link"),
        "dry-run must not modify r2: {r2_before}"
    );

    // 2. commit: pushes v1 config to r1 and v2 config to r2.
    let commit_reply = send_netconf_rpc(&ops, &session, "<commit/>").await;
    assert!(
        commit_reply.contains("<ok"),
        "service commit: {commit_reply}"
    );

    let r1_after = sim_v1.config(Datastore::Running).serialize();
    let r2_after = sim_v2.config(Datastore::Running).serialize();
    assert!(
        r1_after.contains("urn:example:x-router:1.0")
            && r1_after.contains("<iface>")
            && r1_after.contains("<name>eth0</name>")
            && r1_after.contains("<description>dual-driver-link</description>"),
        "r1 must receive v1 namespace and iface structure: {r1_after}"
    );
    assert!(
        r2_after.contains("urn:example:x-router:2.0")
            && r2_after.contains("<port>")
            && r2_after.contains("<id>eth0</id>")
            && r2_after.contains("<descr>dual-driver-link</descr>"),
        "r2 must receive v2 namespace and port structure: {r2_after}"
    );

    // 3. check-sync, sync-from, check-sync on BOTH devices.
    let r1_id = DeviceId::new("r1").expect("r1");
    let r2_id = DeviceId::new("r2").expect("r2");
    let drift_r1 = server.verify_drifts(&r1_id).await.expect("check-sync r1");
    let drift_r2 = server.verify_drifts(&r2_id).await.expect("check-sync r2");
    assert!(
        drift_r1.in_phase(),
        "r1 out of sync after commit: {}",
        drift_r1.text()
    );
    assert!(
        drift_r2.in_phase(),
        "r2 out of sync after commit: {}",
        drift_r2.text()
    );

    server
        .sync_from(&r1_id, "alice")
        .await
        .expect("sync-from r1");
    server
        .sync_from(&r2_id, "alice")
        .await
        .expect("sync-from r2");

    let drift_r1_post = server
        .verify_drifts(&r1_id)
        .await
        .expect("post check-sync r1");
    let drift_r2_post = server
        .verify_drifts(&r2_id)
        .await
        .expect("post check-sync r2");
    assert!(drift_r1_post.in_phase(), "r1 out of sync after sync-from");
    assert!(drift_r2_post.in_phase(), "r2 out of sync after sync-from");

    // Migrate the stored v1 copy against the already loaded v2 package without contacting the
    // simulator. A dry-run reports the removed v1 root and leaves the inventory identity alone.
    let missing_id = DeviceId::new("missing-device").expect("device id");
    let missing_error = server
        .migrate_device(&missing_id, "x-nc-2.0", true, true, false, "tester")
        .await
        .expect_err("migration refuses a device absent from the inventory");
    assert!(matches!(missing_error, NorthError::Device(_)));

    let unknown_ned_error = server
        .migrate_device(&r1_id, "unknown-model", true, true, false, "tester")
        .await
        .expect_err("migration refuses an unloaded target identity");
    assert!(matches!(
        unknown_ned_error,
        NorthError::Protocol {
            label: nos_north::errors::ErrorLabel::InvalidValue,
            ..
        }
    ));

    let dry_run = server
        .migrate_device(&r1_id, "x-nc-2.0", true, true, false, "alice")
        .await
        .expect("migration dry-run");
    assert!(dry_run.dry_run);
    assert!(
        dry_run
            .modified_paths
            .iter()
            .any(|modified| modified.path.to_string().contains("router"))
    );
    assert!(
        !dry_run.affected_services.is_empty(),
        "the service writing the changed v1 subtree must be reported"
    );
    let migrated = server
        .migrate_device(&r1_id, "x-nc-2.0", false, true, false, "alice")
        .await
        .expect("offline migration");
    assert_eq!(
        migrated.info.as_deref(),
        Some("affected services should be re-deployed")
    );

    sim_v1.stop().await;
    sim_v2.stop().await;
}

#[tokio::test]
async fn first_use_actions_and_service_commit_connect_without_prior_session() {
    let work = TempWorkDir::new("first-use-connection");
    let profiles_dir = work.path().join("profiles");
    std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
    std::fs::write(
        profiles_dir.join("registre.yaml"),
        "version_format: 1\nprofiles: {}\n",
    )
    .expect("empty profile registry");

    let ned_packages = work.path().join("ned-packages");
    write_ned_package(
        &ned_packages,
        "ned-v1",
        "x-nc-1.0",
        NED_NS_V1,
        ROUTER_V1_YANG,
    );
    write_ned_package(
        &ned_packages,
        "ned-v2",
        "x-nc-2.0",
        NED_NS_V2,
        ROUTER_V2_YANG,
    );
    let svc_packages = work.path().join("svc-packages");
    write_service_package(&svc_packages);

    let mut simulators = Vec::new();
    for name in ["check", "compare", "commit", "v2"] {
        let (capability, initial_config) = if name == "v2" {
            (
                "urn:example:x-router:2.0?module=x-router&revision=2026-01-01",
                format!(
                    r#"<data xmlns="{BASE_NS}"><system xmlns="urn:example:x-router:2.0"><host-name>{name}-init</host-name></system></data>"#
                ),
            )
        } else {
            (
                "urn:example:x-router:1.0?module=x-router&revision=2025-01-01",
                format!(
                    r#"<data xmlns="{BASE_NS}"><router xmlns="urn:example:x-router:1.0"><hostname>{name}-init</hostname></router></data>"#
                ),
            )
        };
        simulators.push((
            name,
            start_router_simulator(
                &format!("sim-first-use-{name}"),
                capability,
                &initial_config,
                true,
            )
            .await,
        ));
    }

    let configuration = Configuration {
        data: work.path().join("data"),
        cache_schemas: work.path().join("cache-schemas"),
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).expect("open server"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: work.path().join("loader-state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(&[ned_packages.clone(), svc_packages.clone()])
        .await
        .expect("load packages");
    server.attach_loader_j6(loader);
    let states = server
        .load_package_services(&svc_packages)
        .expect("load service package");
    assert_eq!(states.len(), 1);
    assert_eq!(
        states[0].error, None,
        "service package error: {:?}",
        states[0]
    );

    let ncs = NcsModelSource::embedded();
    let served = server_schema::build_with_ned_identities(
        Some(&ncs),
        &server.package_yang_files(),
        &server.ned_identities(),
    )
    .expect("build server schema");
    assert!(served.refused.is_empty(), "refused: {:?}", served.refused);
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));

    let mut commands = vec!["configure".to_owned()];
    for (name, simulator) in &simulators {
        commands.push(format!("devices device {name} address 127.0.0.1"));
        commands.push(format!(
            "devices device {name} port {}",
            simulator.address().port()
        ));
        let ned_id = if *name == "v2" {
            "x-nc-2.0:x-nc-2.0"
        } else {
            "x-nc-1.0:x-nc-1.0"
        };
        commands.push(format!(
            "devices device {name} device-type netconf ned-id {ned_id}"
        ));
        commands.push(format!(
            "devices device {name} credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR"
        ));
    }
    commands.push("commit".to_owned());
    for name in ["check", "compare", "commit", "v2"] {
        commands.push(format!("devices device {name} ssh fetch-host-keys"));
    }
    let cli_out = run_cli_lines(&context, &commands).await;
    assert!(cli_out.contains("commit"), "device setup: {cli_out}");
    assert!(simulators.iter().all(|(_, sim)| sim.log().is_empty()));

    let action_out = run_cli_lines(
        &context,
        &[
            "devices device check check-sync".to_owned(),
            "devices device compare compare-config".to_owned(),
            "devices device v2 check-sync".to_owned(),
        ],
    )
    .await;
    assert!(
        action_out.contains("check") && action_out.contains("compare"),
        "first-use actions: {action_out}"
    );
    for name in ["check", "compare", "v2"] {
        let simulator = &simulators
            .iter()
            .find(|(device, _)| *device == name)
            .unwrap()
            .1;
        assert!(
            simulator.log().iter().any(|message| {
                message.direction == Direction::Received && message.xml.contains("<hello")
            }),
            "{name} action did not open a session and receive the hello"
        );
    }

    let session = InfoSession {
        id: 21,
        identity: Identity::new_value(
            "operator",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(21),
        opened_at: Timestamp(1),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let ops = OperationsNetconf::new_items(Arc::clone(&context));
    let edit = r#"<edit-config><target><candidate/></target><config>
        <services xmlns="http://tail-f.com/ns/ncs">
          <link xmlns="urn:example:link-service">
            <name>first-use-service</name><device>commit</device>
            <iface-name>eth9</iface-name><description>first-use</description>
          </link>
        </services>
      </config></edit-config>"#;
    let edit_reply = send_netconf_rpc(&ops, &session, edit).await;
    assert!(
        edit_reply.contains("<ok"),
        "service edit-config: {edit_reply}"
    );
    let plan = core
        .prepare_candidate_plan(&session.identity)
        .await
        .expect("prepare first-use service commit");
    let result = core
        .apply_plan(
            &session.identity,
            &plan,
            &NorthCommitOptions::new_items("first-use"),
        )
        .await
        .expect("commit service to never-connected device");
    assert!(result.plan_text.is_none());

    let simulator = &simulators
        .iter()
        .find(|(device, _)| *device == "commit")
        .unwrap()
        .1;
    let log = simulator.log();
    assert!(
        log.iter().any(|message| {
            message.direction == Direction::Received && message.xml.contains("<hello")
        }),
        "commit did not open a session and receive the hello: {log:?}"
    );
    assert!(
        log.iter().any(|message| {
            message.direction == Direction::Received && message.xml.contains("<commit")
        }),
        "commit RPC was not sent after the first hello: {log:?}"
    );
    let running = simulator.config(Datastore::Running).serialize();
    assert!(
        running.contains("<name>eth9</name>")
            && running.contains("<description>first-use</description>"),
        "service configuration was not committed: {running}"
    );
}

#[tokio::test]
async fn implicit_netconf_profile_adapts_confirmed_commit_to_device_capabilities() {
    let work = TempWorkDir::new("implicit-profile-confirmed-commit");
    let profiles_dir = work.path().join("profiles");
    std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
    std::fs::write(
        profiles_dir.join("registre.yaml"),
        "version_format: 1\nprofiles: {}\n",
    )
    .expect("empty profile registry");

    let ned_packages = work.path().join("ned-packages");
    write_ned_package(
        &ned_packages,
        "ned-v1",
        "x-nc-1.0",
        NED_NS_V1,
        ROUTER_V1_YANG,
    );

    // Simulator WITH :confirmed-commit:1.1 vs Simulator WITHOUT :confirmed-commit.
    let sim_with_cc = start_router_simulator(
        "sim-with-cc",
        "urn:example:x-router:1.0?module=x-router&revision=2025-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><router xmlns="urn:example:x-router:1.0"><hostname>cc-init</hostname></router></data>"#
        ),
        true,
    )
    .await;
    let sim_without_cc = start_router_simulator(
        "sim-without-cc",
        "urn:example:x-router:1.0?module=x-router&revision=2025-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><router xmlns="urn:example:x-router:1.0"><hostname>nocc-init</hostname></router></data>"#
        ),
        false,
    )
    .await;

    assert!(
        sim_with_cc
            .capabilities()
            .iter()
            .any(|c| c.contains("confirmed-commit:1.1")),
        "sim_with_cc must advertise confirmed-commit:1.1"
    );
    assert!(
        !sim_without_cc
            .capabilities()
            .iter()
            .any(|c| c.contains("confirmed-commit")),
        "sim_without_cc must NOT advertise confirmed-commit"
    );

    let configuration = Configuration {
        data: work.path().join("data"),
        cache_schemas: work.path().join("cache-schemas"),
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).expect("open server"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: work.path().join("loader-state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&ned_packages))
        .await
        .expect("load NED package");
    server.attach_loader_j6(loader);

    let ncs = NcsModelSource::embedded();
    let served = server_schema::build_with_ned_identities(
        Some(&ncs),
        &server.package_yang_files(),
        &server.ned_identities(),
    )
    .expect("build server schema");
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core;
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));

    // Add both devices with only ned-id (implicit NETCONF profile `nos-ned-id-default`).
    let port_cc = sim_with_cc.address().port();
    let port_nocc = sim_without_cc.address().port();
    let _ = run_cli_lines(
        &context,
        &[
            "configure".to_owned(),
            "devices device r-cc address 127.0.0.1".to_owned(),
            format!("devices device r-cc port {port_cc}"),
            "devices device r-cc device-type netconf ned-id x-nc-1.0:x-nc-1.0".to_owned(),
            "devices device r-cc credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "devices device r-nocc address 127.0.0.1".to_owned(),
            format!("devices device r-nocc port {port_nocc}"),
            "devices device r-nocc device-type netconf ned-id x-nc-1.0:x-nc-1.0".to_owned(),
            "devices device r-nocc credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r-cc ssh fetch-host-keys".to_owned(),
            "devices device r-nocc ssh fetch-host-keys".to_owned(),
            "devices device r-cc sync-from".to_owned(),
            "devices device r-nocc sync-from".to_owned(),
        ],
    )
    .await;

    let r_cc = DeviceId::new("r-cc").expect("r-cc");
    let r_nocc = DeviceId::new("r-nocc").expect("r-nocc");
    let schema_cc = server.models(&r_cc).await.expect("schema r-cc");
    let schema_nocc = server.models(&r_nocc).await.expect("schema r-nocc");

    let build_wanted = |schema: &Arc<nos_yang::context::YangContext>, host: &str| {
        let mut tree = nos_data::tree::DataTree::new(Arc::clone(schema));
        let path = nos_data::path::DataPath::parse("/x-router:router/hostname").expect("path");
        tree.define_text(&path, host).expect("set hostname");
        ModificationTarget::Wanted(tree)
    };

    // 1. Standard transaction on r-cc uses confirmed-commit automatically (provisional + confirm).
    sim_with_cc.clear_log();
    let txn_cc = server
        .schedule_transaction(
            vec![(r_cc.clone(), build_wanted(&schema_cc, "cc-updated"))],
            None,
            None,
        )
        .await
        .expect("schedule r-cc");
    assert_eq!(
        txn_cc.devices[0].sequence.mode,
        nos_txn::transaction::ModeProtection::ConfirmedCandidate { with_persist: true }
    );
    server
        .apply_transaction(&txn_cc, Some(txn_cc.fingerprint), "update r-cc", "alice")
        .await
        .expect("apply r-cc");
    let cc_rpcs: Vec<String> = sim_with_cc
        .log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| m.xml)
        .collect();
    assert!(
        cc_rpcs
            .iter()
            .any(|xml| xml.contains("<commit") && xml.contains("<confirmed")),
        "r-cc must use confirmed-commit when advertised: {cc_rpcs:?}"
    );
    assert!(
        cc_rpcs
            .iter()
            .any(|xml| xml.contains("<commit") && xml.contains("<persist-id>")),
        "r-cc must confirm the confirmed-commit: {cc_rpcs:?}"
    );
    assert!(
        sim_with_cc
            .config(Datastore::Running)
            .serialize()
            .contains("<hostname>cc-updated</hostname>")
    );

    // 2. Standard transaction on r-nocc falls back cleanly to plain candidate commit.
    sim_without_cc.clear_log();
    let txn_nocc = server
        .schedule_transaction(
            vec![(r_nocc.clone(), build_wanted(&schema_nocc, "nocc-updated"))],
            None,
            None,
        )
        .await
        .expect("schedule r-nocc");
    assert_eq!(
        txn_nocc.devices[0].sequence.mode,
        nos_txn::transaction::ModeProtection::CandidateSimple
    );
    server
        .apply_transaction(
            &txn_nocc,
            Some(txn_nocc.fingerprint),
            "update r-nocc",
            "alice",
        )
        .await
        .expect("apply r-nocc");
    let nocc_rpcs: Vec<String> = sim_without_cc
        .log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| m.xml)
        .collect();
    assert!(
        nocc_rpcs.iter().any(|xml| xml.contains("<commit")),
        "r-nocc must send commit: {nocc_rpcs:?}"
    );
    assert!(
        !nocc_rpcs.iter().any(|xml| xml.contains("<confirmed")),
        "r-nocc must NOT send <confirmed/> when capability is absent: {nocc_rpcs:?}"
    );
    assert!(
        sim_without_cc
            .config(Datastore::Running)
            .serialize()
            .contains("<hostname>nocc-updated</hostname>")
    );

    // 3. Explicit confirmed-commit transaction succeeds on r-cc (and confirms cleanly),
    //    while it is explicitly refused on r-nocc with UnsupportedConfirmation.
    let txn_cc_explicit = server
        .schedule_transaction(
            vec![(r_cc.clone(), build_wanted(&schema_cc, "cc-confirmed"))],
            Some(Duration::from_secs(60)),
            Some("tok-ned-cc".to_owned()),
        )
        .await
        .expect("explicit confirmed-commit scheduled on r-cc");
    let report = server
        .apply_transaction(
            &txn_cc_explicit,
            Some(txn_cc_explicit.fingerprint),
            "explicit confirmed r-cc",
            "alice",
        )
        .await
        .expect("apply explicit confirmed on r-cc");
    assert!(
        matches!(
            report.outcome,
            nos_txn::transaction::TransactionResult::Waiting { .. }
        ),
        "expected Waiting outcome: {:?}",
        report.outcome
    );
    server
        .confirm_transaction(None, Some("tok-ned-cc"), Some("confirm r-cc"), "alice")
        .await
        .expect("confirm r-cc");
    assert!(
        sim_with_cc
            .config(Datastore::Running)
            .serialize()
            .contains("<hostname>cc-confirmed</hostname>")
    );

    let err_nocc = server
        .schedule_transaction(
            vec![(
                r_nocc.clone(),
                build_wanted(&schema_nocc, "nocc-should-fail"),
            )],
            Some(Duration::from_secs(60)),
            Some("tok-ned-nocc".to_owned()),
        )
        .await;
    assert!(
        matches!(
            err_nocc,
            Err(NorthError::Transaction(ref e))
                if matches!(e.as_ref(), nos_txn::errors::TxnError::UnsupportedConfirmation { .. })
        ),
        "expected UnsupportedConfirmation on r-nocc, got: {err_nocc:?}"
    );
    assert!(
        sim_without_cc
            .config(Datastore::Running)
            .serialize()
            .contains("<hostname>nocc-updated</hostname>"),
        "r-nocc config must remain unchanged after refused confirmed commit"
    );

    sim_with_cc.stop().await;
    sim_without_cc.stop().await;
}

#[tokio::test]
async fn sros_ned_sync_from_filters_config_roots_after_realistic_capability_hello() {
    let work = TempWorkDir::new("sros-real-filter");
    let profiles_dir = work.path().join("profiles");
    std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
    std::fs::write(
        profiles_dir.join("registre.yaml"),
        "version_format: 1\nprofiles: {}\n",
    )
    .expect("write empty profile registry");

    let ned_packages = work.path().join("ned-packages");
    let package = ned_packages.join("sros-nc");
    let yang_dir = package.join("src/yang");
    std::fs::create_dir_all(&yang_dir).expect("NED YANG dir");
    let metadata = format!(
        r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>sros-nc</name>
  <package-version>1.0</package-version>
  <supported-ned-id xmlns:n="{SROS_NED_NS}">n:sros-nc-1.0</supported-ned-id>
  <component><name>driver</name><ned><netconf>
    <ned-id xmlns:n="{SROS_NED_NS}">n:sros-nc-1.0</ned-id>
  </netconf><device><vendor>Nokia</vendor></device></ned></component>
</ncs-package>"#
    );
    std::fs::write(package.join("package-meta-data.xml"), metadata).expect("NED metadata");
    for (name, text) in [
        ("vendor-conf.yang", SROS_VENDOR_CONF_YANG),
        ("vendor-state.yang", SROS_VENDOR_STATE_YANG),
        ("ietf-interfaces.yang", SROS_IETF_INTERFACES_YANG),
        ("ietf-netconf-monitoring.yang", SROS_MONITORING_YANG),
        ("ietf-yang-library.yang", SROS_YANG_LIBRARY_YANG),
        (
            "vendor-ietf-interfaces-deviations.yang",
            SROS_INTERFACES_DEVIATIONS_YANG,
        ),
        (
            "vendor-ietf-monitoring-deviations.yang",
            SROS_MONITORING_DEVIATIONS_YANG,
        ),
    ] {
        std::fs::write(yang_dir.join(name), text).expect("write YANG module");
    }

    let capabilities = [
        "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all",
        "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring",
        "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=Oxs6hBhxQyzk2",
        "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2018-02-20&deviations=vendor-ietf-interfaces-deviations",
        "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring?module=ietf-netconf-monitoring&revision=2010-10-04&deviations=vendor-ietf-netconf-monitoring-deviations",
        "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults?module=ietf-netconf-with-defaults&revision=2011-06-01",
        "urn:ietf:params:xml:ns:yang:ietf-yang-library?module=ietf-yang-library&revision=2016-06-21",
        "urn:vendor:conf?module=vendor-conf&revision=2025-12-17",
        "urn:vendor:state?module=vendor-state&revision=2025-12-17",
        "urn:vendor:interfaces-deviations?module=vendor-ietf-interfaces-deviations&revision=2025-12-17",
        "urn:vendor:monitoring-deviations?module=vendor-ietf-monitoring-deviations&revision=2025-12-17",
        "urn:openconfig:system?module=openconfig-system&revision=2025-12-17",
    ];
    let (user, password) = test_credentials();
    let mut sim_config = ConfigSimulator::new_j2(
        "sros-real-filter",
        Authentication::Password { user, password },
    );
    sim_config
        .capabilities_additional
        .extend(capabilities.map(str::to_owned));
    sim_config.reject_unknown_get_config_filter = true;
    sim_config.get_config_unknown_namespace_roots.push((
        "interfaces".to_owned(),
        "urn:ietf:params:xml:ns:yang:ietf-interfaces".to_owned(),
    ));
    sim_config.config_initial = Some(Arc::new(ok(
        NodeXml::parse(
            r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:vendor:conf"><system-name>edge-1</system-name></configure></data>"#,
        ),
        "SROS running config",
    )));
    let simulator = ok(Simulator::start(sim_config).await, "start SROS simulator");

    let configuration = Configuration {
        data: work.path().join("data"),
        cache_schemas: work.path().join("cache-schemas"),
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).expect("open server"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: work.path().join("loader-state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&ned_packages))
        .await
        .expect("load SROS NED package");
    assert!(
        loader
            .state()
            .iter()
            .any(|state| state.name == "sros-nc" && state.error.is_none()),
        "SROS package state: {:?}",
        loader.state()
    );
    server.attach_loader_j6(loader);
    assert!(
        !server.ned_identities().is_empty(),
        "SROS NED identities: {:?}",
        server.ned_identities()
    );
    let served = server_schema::build_with_ned_identities(
        Some(&NcsModelSource::embedded()),
        &server.package_yang_files(),
        &server.ned_identities(),
    )
    .expect("build server schema");
    assert!(served.refused.is_empty(), "refused: {:?}", served.refused);
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let context = Arc::new(ListenersContext::new(
        core,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));

    let port = simulator.address().port();
    let cli = run_cli_lines(
        &context,
        &[
            "configure".to_owned(),
            "devices device sros1 address 127.0.0.1".to_owned(),
            format!("devices device sros1 port {port}"),
            "devices device sros1 device-type netconf ned-id sros-nc-1.0".to_owned(),
            "devices device sros1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device sros1 ssh fetch-host-keys".to_owned(),
            "devices device sros1 sync-from".to_owned(),
        ],
    )
    .await;
    assert!(cli.contains("sync-from"), "sync-from output: {cli}");

    let get_config: Vec<_> = simulator
        .log()
        .into_iter()
        .filter(|message| {
            message.direction == Direction::Received && message.xml.contains("<get-config")
        })
        .collect();
    assert_eq!(get_config.len(), 1, "one config read: {get_config:?}");
    assert!(
        get_config[0]
            .xml
            .contains("<configure xmlns=\"urn:vendor:conf\"/>")
            || get_config[0]
                .xml
                .contains("<configure xmlns=\"urn:vendor:conf\"></configure>"),
        "filter selects configure: {}",
        get_config[0].xml
    );
    for forbidden in [
        "<state xmlns=\"urn:vendor:state\"",
        "<netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"",
        "<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"",
        "<interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"",
        "<interfaces-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"",
    ] {
        assert!(
            !get_config[0].xml.contains(forbidden),
            "filter must not contain {forbidden}: {}",
            get_config[0].xml
        );
    }
}
