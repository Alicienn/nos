//! End-to-end 3-site L3VPN integration test for F3 (`WP-F3-5`): real Python VM service package
//! using `ncs.resource_manager` (both 1-line native API and NSO-compatible `id_allocator` /
//! `ipaddress_allocator` facades) across 3 simulated NETCONF PE routers (`pe-paris`, `pe-lyon`,
//! `pe-marseille`).

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::loader::{ConfigLoader, Loader, PackageStatus};
use nos_compat::python_bridge::{ConfigBridge, PythonBridge, VmStatus};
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
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

static NEXT_E2E: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const RM_NS: &str = "urn:nos:resource-manager";
const SVC_NS: &str = "urn:example:py-l3vpn";
const DEV_NS: &str = "urn:example:pe-l3vpn";

const PE_DEVICE_YANG: &str = r#"module example-pe-l3vpn {
  yang-version 1.1;
  namespace "urn:example:pe-l3vpn";
  prefix pel3;
  revision 2026-12-07;

  container network-instances {
    list vrf {
      key "name";
      leaf name { type string; }
      leaf route-distinguisher { type string; }
      list attachment {
        key "site-id";
        leaf site-id { type string; }
        leaf vlan-id { type uint32; }
        leaf subnet { type string; }
        leaf pe-ip { type string; }
        leaf ce-ip { type string; }
      }
    }
  }
}
"#;

const PE_DEVICE_PROFILE: &str = r#"name: pe-l3vpn-sim
brand: nos
model: nos-pe-l3vpn
family: nos
software_versions: ["1.0"]
support_level: simulateur
recognition:
  - "urn:example:pe-l3vpn*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["example-pe-l3vpn"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<network-instances xmlns="urn:example:pe-l3vpn"/>'
write_strategy:
  type: candidate-commit
  confirmed_commit:
    timeout_s: 120
    persist: false
"#;

const L3VPN_PACKAGE_META: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>py-l3vpn-pkg</name>
  <package-version>1.0</package-version>
  <description>3-site L3VPN Python FASTMAP service using ncs.resource_manager</description>
  <ncs-min-version>6.1</ncs-min-version>
  <component>
    <name>main</name>
    <application>
      <python-class-name>py_l3vpn.main.Main</python-class-name>
    </application>
  </component>
</ncs-package>
"#;

const L3VPN_SERVICE_YANG: &str = r#"module py-l3vpn {
  yang-version 1.1;
  namespace "urn:example:py-l3vpn";
  prefix pyl3;

  import tailf-ncs {
    prefix ncs;
  }

  list l3vpn {
    key "name";
    ncs:servicepoint "py-l3vpn-sp";
    leaf name { type string; }
    leaf asn { type uint32; default 65000; }
    list site {
      key "site-name";
      leaf site-name { type string; }
      leaf pe-device { type string; mandatory true; }
      leaf use-compat-api { type boolean; default false; }
    }
  }
}
"#;

const L3VPN_SITE_TEMPLATE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$PE_DEVICE}</name>
      <config>
        <network-instances xmlns="urn:example:pe-l3vpn">
          <vrf>
            <name>{$VPN_NAME}</name>
            <route-distinguisher>{$RD}</route-distinguisher>
            <attachment>
              <site-id>{$SITE_ID}</site-id>
              <vlan-id>{$VLAN_ID}</vlan-id>
              <subnet>{$SUBNET}</subnet>
              <pe-ip>{$PE_IP}</pe-ip>
              <ce-ip>{$CE_IP}</ce-ip>
            </attachment>
          </vrf>
        </network-instances>
      </config>
    </device>
  </devices>
</config-template>
"#;

const L3VPN_PYTHON_MAIN: &str = r#"import ipaddress
import ncs
from ncs.application import Application, Service
from ncs import resource_manager as rm


class L3VpnCallbacks(Service):
    @Service.create
    def cb_create(self, tctx, root, service, proplist):
        vpn_name = str(service.name)
        asn = int(service.asn)

        # 1-pass synchronous RD allocation + immediate read-back verification.
        rd_num = rm.id_request(service, pool="rd-pool", allocation_id=f"rd-{vpn_name}")
        assert rm.id_read(service, "rd-pool", f"rd-{vpn_name}") == rd_num
        rd_str = f"{asn}:{rd_num}"

        for site in service.site:
            site_name = str(site.site_name)
            pe_dev = str(site.pe_device)
            vlan_key = f"{vpn_name}-{site_name}-vlan"
            p2p_key = f"{vpn_name}-{site_name}-p2p"

            if bool(site.use_compat_api):
                svc_xpath = f"/py-l3vpn:l3vpn[name='{vpn_name}']"
                vlan_id = rm.id_allocator.id_request(
                    service, svc_xpath, "admin", "vlans", vlan_key, False
                )
                assert rm.id_allocator.id_read("admin", root, "vlans", vlan_key) == vlan_id
                subnet = rm.ipaddress_allocator.net_request(
                    service, svc_xpath, "admin", "pe-ce-v4", p2p_key, 30
                )
                assert rm.ipaddress_allocator.net_read("admin", root, "pe-ce-v4", p2p_key) == subnet
            else:
                vlan_id = rm.id_request(service, pool="vlans", allocation_id=vlan_key)
                assert rm.id_read(tctx, "vlans", vlan_key) == vlan_id
                subnet = rm.ip_request(
                    service, pool="pe-ce-v4", allocation_id=p2p_key, prefix_len=30
                )
                assert rm.ip_read(tctx, "pe-ce-v4", p2p_key) == subnet

            net = ipaddress.ip_network(subnet)
            hosts = list(net.hosts())
            pe_ip = str(hosts[0])
            ce_ip = str(hosts[1])

            tvars = ncs.template.Variables()
            tvars.add("PE_DEVICE", pe_dev)
            tvars.add("VPN_NAME", vpn_name)
            tvars.add("RD", rd_str)
            tvars.add("SITE_ID", site_name)
            tvars.add("VLAN_ID", vlan_id)
            tvars.add("SUBNET", subnet)
            tvars.add("PE_IP", pe_ip)
            tvars.add("CE_IP", ce_ip)
            tpl = ncs.template.Template(service)
            tpl.apply("py-l3vpn-site", tvars)


class Main(Application):
    def setup(self):
        self.register_service("py-l3vpn-sp", L3VpnCallbacks)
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

struct EnvPython {
    program: String,
    paths: Vec<PathBuf>,
}

fn env_python() -> &'static EnvPython {
    static E: OnceLock<EnvPython> = OnceLock::new();
    E.get_or_init(|| {
        let code = "import sys, os, site, grpc, google.protobuf\n\
                    print(sys.executable)\n\
                    print(os.path.dirname(os.path.dirname(os.path.abspath(grpc.__file__))))\n\
                    print(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(google.protobuf.__file__)))))\n\
                    print(site.getusersitepackages())\n";
        let output = std::process::Command::new("python3")
            .args(["-c", code])
            .output()
            .unwrap_or_else(|e| panic!("python3 required: {e}"));
        assert!(
            output.status.success(),
            "python3 must import grpc & protobuf: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let ncs_lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nos-compat/python");
        let mut paths = vec![
            fs::canonicalize(&ncs_lib).unwrap_or(ncs_lib),
        ];
        for l in &lines[1..] {
            let p = PathBuf::from(l);
            if p.is_absolute() && p.is_dir() && !l.contains(':') && !paths.contains(&p) {
                paths.push(p);
            }
        }
        EnvPython {
            program: lines[0].to_owned(),
            paths,
        }
    })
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

async fn start_pe_router(name: &str) -> SimulatorHandle {
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user: {e}"));
    let secret = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret: {e}"));
    let mut cfg = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user,
            password: secret,
        },
    );
    cfg.schema = LightSchema::from_yaml(
        "lists:\n  - path: /{urn:example:pe-l3vpn}network-instances/{urn:example:pe-l3vpn}vrf\n    keys: [name]\n  - path: /{urn:example:pe-l3vpn}network-instances/{urn:example:pe-l3vpn}vrf/{urn:example:pe-l3vpn}attachment\n    keys: [site-id]\n",
    )
    .unwrap_or_else(|e| panic!("light schema: {e}"));
    cfg.capabilities_additional
        .push("urn:example:pe-l3vpn?module=example-pe-l3vpn&revision=2026-12-07".to_owned());
    cfg.modules.push(ModuleYang {
        name: "example-pe-l3vpn".to_owned(),
        revision: "2026-12-07".to_owned(),
        namespace_names: DEV_NS.to_owned(),
        text: PE_DEVICE_YANG.to_owned(),
    });
    cfg.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><network-instances xmlns=\"{DEV_NS}\"/></data>"
        ))
        .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    Simulator::start(cfg)
        .await
        .unwrap_or_else(|e| panic!("simulator {name}: {e}"))
}

struct L3VpnBench {
    server: Arc<Server>,
    core: Arc<ServerCore>,
    bridge: Arc<PythonBridge>,
    ops: OperationsNetconf,
    session: InfoSession,
    pe_paris: SimulatorHandle,
    pe_lyon: SimulatorHandle,
    pe_marseille: SimulatorHandle,
    folder: PathBuf,
}

impl L3VpnBench {
    async fn rpc(&self, body: &str) -> String {
        let msg = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{body}</rpc>");
        let reply = self.ops.process_rpc(msg.as_bytes(), &self.session).await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    async fn edit_candidate(&self, config_xml: &str) -> String {
        self.rpc(&format!(
            "<edit-config><target><candidate/></target><config>{config_xml}</config></edit-config>"
        ))
        .await
    }

    async fn get_rm_state(&self) -> String {
        self.rpc(&format!(
            "<get><filter type=\"subtree\"><resource-pools-state xmlns=\"{RM_NS}\"/></filter></get>"
        ))
        .await
    }
}

fn assert_ok(reply: &str) {
    assert!(reply.contains("<ok/>"), "expected <ok/>, got: {reply}");
    assert!(
        !reply.contains("rpc-error"),
        "unexpected rpc-error: {reply}"
    );
}

async fn setup_l3vpn_bench() -> L3VpnBench {
    let idx = NEXT_E2E.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-e2e-l3vpn-f3-{}-{idx}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);

    let profiles = folder.join("profils");
    fs::create_dir_all(profiles.join("pe-l3vpn-sim")).unwrap_or_else(|e| panic!("profiles: {e}"));
    fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  pe-l3vpn-sim:\n    level: communautaire\n",
    )
    .unwrap_or_else(|e| panic!("registre: {e}"));
    fs::write(profiles.join("pe-l3vpn-sim/profil.yaml"), PE_DEVICE_PROFILE)
        .unwrap_or_else(|e| panic!("profil: {e}"));

    let packages = folder.join("packages");
    let pkg = packages.join("py-l3vpn-pkg");
    fs::create_dir_all(pkg.join("src/yang")).unwrap_or_else(|e| panic!("yang dir: {e}"));
    fs::create_dir_all(pkg.join("templates")).unwrap_or_else(|e| panic!("tpl dir: {e}"));
    fs::create_dir_all(pkg.join("python/py_l3vpn")).unwrap_or_else(|e| panic!("py dir: {e}"));
    fs::write(pkg.join("package-meta-data.xml"), L3VPN_PACKAGE_META)
        .unwrap_or_else(|e| panic!("meta: {e}"));
    fs::write(pkg.join("src/yang/py-l3vpn.yang"), L3VPN_SERVICE_YANG)
        .unwrap_or_else(|e| panic!("yang: {e}"));
    fs::write(pkg.join("templates/py-l3vpn-site.xml"), L3VPN_SITE_TEMPLATE)
        .unwrap_or_else(|e| panic!("tpl: {e}"));
    fs::write(pkg.join("python/py_l3vpn/__init__.py"), "")
        .unwrap_or_else(|e| panic!("init.py: {e}"));
    fs::write(pkg.join("python/py_l3vpn/main.py"), L3VPN_PYTHON_MAIN)
        .unwrap_or_else(|e| panic!("main.py: {e}"));

    let pe_paris = start_pe_router("pe-paris").await;
    let pe_lyon = start_pe_router("pe-lyon").await;
    let pe_marseille = start_pe_router("pe-marseille").await;

    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));

    let state_dir = folder.join("j6-state");
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("j6 state: {e}"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: state_dir.clone(),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&packages))
        .await
        .unwrap_or_else(|e| panic!("loader: {e}"));
    for st in loader.state() {
        assert_eq!(
            st.status,
            PackageStatus::Active,
            "package {} failed: {:?}",
            st.name,
            st.error
        );
    }

    let states = server
        .load_package_services(&packages)
        .unwrap_or_else(|e| panic!("load_package_services: {e}"));
    assert!(
        states.iter().all(|s| s.error.is_none()),
        "service package errors: {:?}",
        states
    );

    let py = env_python();
    let bridge_cfg = ConfigBridge {
        state_directory: state_dir,
        program_python: py.program.clone(),
        emulated_ncs_version: "6.1.21".to_owned(),
        connection_timeout: Duration::from_secs(15),
        new_session_timeout: Duration::from_secs(15),
        request_timeout: Duration::from_secs(20),
        action_timeout: Duration::from_secs(20),
        stop_timeout: Duration::from_secs(2),
        flow_open_timeout: Duration::from_secs(15),
        period_monitoring_parent: Duration::from_secs(1),
        waiting_relaunch_initial: Duration::from_millis(50),
        waiting_relaunch_max: Duration::from_millis(400),
        failures_before_failed: 3,
        max_memory_mib: None,
        python_bridge_paths: py.paths.clone(),
        max_simultaneous_callbacks: 4,
        max_message_size: 4 << 20,
        max_log_line_size: 1024,
        max_log_throughput: 200,
    };
    let bridge = Arc::new(
        PythonBridge::start(bridge_cfg)
            .await
            .unwrap_or_else(|e| panic!("PythonBridge::start: {e}")),
    );
    let defs = loader.definitions_vm();
    assert_eq!(defs.len(), 1, "expected 1 Python VM definition");
    for def in defs {
        bridge
            .launch_vm(def)
            .await
            .unwrap_or_else(|e| panic!("launch_vm: {e}"));
    }

    let wait_start = Instant::now();
    loop {
        let vms = bridge.vms_state();
        let points = bridge.points_recorded();
        if vms.iter().all(|v| v.status == VmStatus::Ready)
            && points.iter().any(|p| p.point == "py-l3vpn-sp")
        {
            break;
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(20),
            "VM / servicepoint not ready: vms={vms:?} points={points:?}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    for pt in bridge.points_recorded() {
        server
            .record_external_callback(&pt.point, bridge.callback_for(&pt.point))
            .unwrap_or_else(|e| panic!("record_external_callback: {e}"));
    }
    server.attach_j6(loader, Arc::clone(&bridge));

    let served = server_schema::build(
        Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
        &server.package_yang_files(),
    )
    .unwrap_or_else(|e| panic!("schema: {e}"));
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

    for (dev_name, sim) in [
        ("pe-paris", &pe_paris),
        ("pe-lyon", &pe_lyon),
        ("pe-marseille", &pe_marseille),
    ] {
        let port = sim.address().port();
        for cmd in [
            format!("devices device {dev_name} address 127.0.0.1"),
            format!("devices device {dev_name} port {port}"),
            format!("devices device {dev_name} profile pe-l3vpn-sim"),
            format!("devices device {dev_name} credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR"),
            "commit".to_owned(),
            format!("devices device {dev_name} ssh fetch-host-keys"),
            format!("devices device {dev_name} sync-from"),
        ] {
            let out = cli.receive_bytes(format!("{cmd}\r").as_bytes()).await;
            let text = String::from_utf8_lossy(&out.bytes);
            assert!(!text.contains("Error:"), "{cmd}: {text}");
        }
    }

    let session = InfoSession {
        id: 2,
        identity: make_identity("admin", 2, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    L3VpnBench {
        server,
        core,
        bridge,
        ops: OperationsNetconf::new_items(context),
        session,
        pe_paris,
        pe_lyon,
        pe_marseille,
        folder,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn python_l3vpn_three_sites_one_pass_dry_run_commit_modify_and_coalesce() {
    let bench = setup_l3vpn_bench().await;

    // 1. Configure `rd-pool` (`round-robin` 1..50), `vlans` (`first-fit` 1000..1010),
    //    and `pe-ce-v4` (`10.100.0.0/24`) PLUS stage a 3-site L3VPN `acme-corp` in ONE candidate!
    //    Notice: pool creation + 3-site Python FASTMAP service creation in the SAME transaction!
    let mixed_candidate = format!(
        r#"<resource-pools xmlns="{RM_NS}">
          <id-pool>
            <name>rd-pool</name>
            <strategy>round-robin</strategy>
            <range><start>1</start><end>50</end></range>
          </id-pool>
          <id-pool>
            <name>vlans</name>
            <strategy>first-fit</strategy>
            <range><start>1000</start><end>1010</end></range>
          </id-pool>
          <ip-pool>
            <name>pe-ce-v4</name>
            <family>ipv4</family>
            <subnet>10.100.0.0/24</subnet>
          </ip-pool>
        </resource-pools>
        <l3vpn xmlns="{SVC_NS}">
          <name>acme-corp</name>
          <asn>65000</asn>
          <site><site-name>paris</site-name><pe-device>pe-paris</pe-device><use-compat-api>false</use-compat-api></site>
          <site><site-name>lyon</site-name><pe-device>pe-lyon</pe-device><use-compat-api>false</use-compat-api></site>
          <site><site-name>marseille</site-name><pe-device>pe-marseille</pe-device><use-compat-api>true</use-compat-api></site>
        </l3vpn>"#
    );
    assert_ok(&bench.edit_candidate(&mixed_candidate).await);

    // 2. Dry-run preview: computes exact RD, VLANs, and /30 PE/CE addresses across all 3 routers
    //    in 1 pass with ZERO writes to `store.redb` or the 3 NETCONF simulators!
    let plan = Core::prepare_candidate_plan(&*bench.core, &bench.session.identity)
        .await
        .unwrap_or_else(|e| panic!("prepare_candidate_plan: {e}"));
    let mut dry_opts = NorthCommitOptions::new_items("dry-run");
    dry_opts.without_effect = true;
    let dry_res = Core::apply_plan(&*bench.core, &bench.session.identity, &plan, &dry_opts)
        .await
        .unwrap_or_else(|e| panic!("dry-run apply_plan: {e}"));
    let preview = dry_res.plan_text.unwrap_or_default();
    assert!(
        preview.contains("65000:1"),
        "preview missing RD 65000:1: {preview}"
    );
    assert!(
        preview.contains("10.100.0.1"),
        "preview missing 1st /30 PE IP: {preview}"
    );
    assert!(
        preview.contains("10.100.0.5"),
        "preview missing 2nd /30 PE IP: {preview}"
    );
    assert!(
        preview.contains("10.100.0.9"),
        "preview missing 3rd /30 PE IP: {preview}"
    );

    let store = bench.server.shared_store();
    assert!(
        store
            .annex_keys("rm_id_pool/")
            .unwrap_or_else(|e| panic!("annex_keys: {e}"))
            .is_empty(),
        "dry-run must write zero rm_id_pool/* annexes"
    );
    assert!(
        store
            .annex_keys("rm_ip_pool/")
            .unwrap_or_else(|e| panic!("annex_keys: {e}"))
            .is_empty(),
        "dry-run must write zero rm_ip_pool/* annexes"
    );
    assert!(
        !format!("{:?}", bench.pe_paris.config(Datastore::Running)).contains("acme-corp"),
        "dry-run must not push to pe-paris"
    );

    // 3. Atomic 1-pass commit: converges all 3 PE routers + pool annexes + server config together!
    assert_ok(&bench.rpc("<commit/>").await);

    let paris_cfg = format!("{:?}", bench.pe_paris.config(Datastore::Running));
    let lyon_cfg = format!("{:?}", bench.pe_lyon.config(Datastore::Running));
    let marseille_cfg = format!("{:?}", bench.pe_marseille.config(Datastore::Running));
    assert!(
        paris_cfg.contains("65000:1") && paris_cfg.contains("paris"),
        "{paris_cfg}"
    );
    assert!(
        lyon_cfg.contains("65000:1") && lyon_cfg.contains("lyon"),
        "{lyon_cfg}"
    );
    assert!(
        marseille_cfg.contains("65000:1") && marseille_cfg.contains("marseille"),
        "{marseille_cfg}"
    );

    let state_3sites = bench.get_rm_state().await;
    assert!(
        state_3sites.contains(">3</allocated-count>"),
        "{state_3sites}"
    );
    assert!(
        state_3sites.contains(">/py-l3vpn:l3vpn[name=&apos;acme-corp&apos;]</owner-service>"),
        "{state_3sites}"
    );

    // 4. Modify `acme-corp` to remove `marseille`: FASTMAP sweeps Marseille's VLAN & `/30` while
    //    Paris and Lyon preserve their exact allocations untouched!
    let paris_before = paris_cfg.clone();
    let lyon_before = lyon_cfg.clone();
    let remove_marseille = format!(
        r#"<l3vpn xmlns="{SVC_NS}">
          <name>acme-corp</name>
          <site xmlns:nc="{BASE_NS}" nc:operation="delete"><site-name>marseille</site-name></site>
        </l3vpn>"#
    );
    assert_ok(&bench.edit_candidate(&remove_marseille).await);
    assert_ok(&bench.rpc("<commit/>").await);

    assert_eq!(
        format!("{:?}", bench.pe_paris.config(Datastore::Running)),
        paris_before,
        "pe-paris config must stay identical after removing marseille"
    );
    assert_eq!(
        format!("{:?}", bench.pe_lyon.config(Datastore::Running)),
        lyon_before,
        "pe-lyon config must stay identical after removing marseille"
    );
    assert!(
        !format!("{:?}", bench.pe_marseille.config(Datastore::Running)).contains("marseille"),
        "pe-marseille attachment must be removed"
    );

    let state_2sites = bench.get_rm_state().await;
    assert!(
        !state_2sites.contains("acme-corp-marseille-vlan"),
        "marseille VLAN must be swept: {state_2sites}"
    );
    assert!(
        !state_2sites.contains("acme-corp-marseille-p2p"),
        "marseille /30 must be swept: {state_2sites}"
    );

    // 5. Delete `acme-corp`, then create `beta-corp`: `rd-pool` (`round-robin`) advances to `2`
    //    (proving persistent cursor across commits) and freed `10.100.0.0/24` coalesces on delete!
    let delete_acme = format!(
        r#"<l3vpn xmlns="{SVC_NS}" xmlns:nc="{BASE_NS}" nc:operation="delete"><name>acme-corp</name></l3vpn>"#
    );
    assert_ok(&bench.edit_candidate(&delete_acme).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let state_coalesced = bench.get_rm_state().await;
    assert!(
        state_coalesced.contains(">10.100.0.0/24</free-block>"),
        "pe-ce-v4 must coalesce back to 10.100.0.0/24: {state_coalesced}"
    );

    let create_beta = format!(
        r#"<l3vpn xmlns="{SVC_NS}">
          <name>beta-corp</name>
          <asn>65000</asn>
          <site><site-name>paris</site-name><pe-device>pe-paris</pe-device></site>
        </l3vpn>"#
    );
    assert_ok(&bench.edit_candidate(&create_beta).await);
    assert_ok(&bench.rpc("<commit/>").await);
    let beta_paris = format!("{:?}", bench.pe_paris.config(Datastore::Running));
    assert!(
        beta_paris.contains("65000:2"),
        "round-robin cursor must advance to RD 65000:2: {beta_paris}"
    );

    // Cleanup `beta-corp` and verify full coalescing again.
    let delete_beta = format!(
        r#"<l3vpn xmlns="{SVC_NS}" xmlns:nc="{BASE_NS}" nc:operation="delete"><name>beta-corp</name></l3vpn>"#
    );
    assert_ok(&bench.edit_candidate(&delete_beta).await);
    assert_ok(&bench.rpc("<commit/>").await);
    let final_state = bench.get_rm_state().await;
    assert!(
        final_state.contains(">10.100.0.0/24</free-block>"),
        "{final_state}"
    );

    bench.bridge.stop().await;
    let _ = fs::remove_dir_all(&bench.folder);
}
