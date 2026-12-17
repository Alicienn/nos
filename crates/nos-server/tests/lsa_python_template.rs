//! End-to-end tests for Python `ncs.template.Template.apply` on an LSA top node.
//!
//! Covers:
//! - A home-made NSO-style CFS Python package (`augment /ncs:services`, `ncs:servicepoint`,
//!   `@Service.create` calling `Template(service).apply('mon-template', vars)`) whose templates
//!   have no `servicepoint` attribute and write under `/devices/device[name=<lower>]/config/<rfs>`.
//! - NSO template naming rules: relative path under `templates/` without `.xml` (`mon-template`,
//!   `sub/nested-template`), package-qualified `pkg:name` (`cfs-py-vlan:mon-template`,
//!   `cfs-py-vlan:sub/nested-template`), multi-package collision disambiguation (`pkg-a:shared`,
//!   `pkg-b:shared`, while unqualified `shared` is rejected as unknown/ambiguous), and rejection of
//!   wrong package prefixes (`cfs-py-extra:mon-template`).
//! - Clear error message for unknown templates (`unknown template '<name>'` instead of
//!   `unknown service point`), listing known templates when the list is short.
//! - Both `commit dry-run` (read-only preview) and `commit` (RFS config written to the lower node),
//!   plus delete cleanup.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
    NorthCommitOptions, QueuedCommitRequest,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::{CommitQueueJ8, Configuration, LsaConfig, LsaRole};
use nos_server::lsa_wiring::{LowerTargets, TopWiring, lsa_settings};
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NCS_NS: &str = "http://tail-f.com/ns/ncs";
const CFS_NS: &str = "urn:example:cfs-py-vlan";

const LOWER_MODULE: &str = r#"module example-rfs-vlan {
  yang-version 1.1;
  namespace "urn:example:rfs-vlan";
  prefix rfs;
  revision 2026-11-17;
  list vlan-rfs {
    key "name";
    leaf name { type string; }
    leaf vlan-id { type uint16 { range "1..4094"; } }
    leaf tag { type string; mandatory true; }
  }
}
"#;

const LOWER_STATE_MODULE: &str = r#"module example-rfs-state {
  yang-version 1.1;
  namespace "urn:example:rfs-state";
  prefix state;
  revision 2026-11-17;
  container state {
    config false;
    leaf default-value { type string; default "state-default"; }
    leaf deviated-default { type string; }
  }
}
"#;

const LOWER_STATE_DEVIATION: &str = r#"module example-rfs-state-deviation {
  yang-version 1.1;
  namespace "urn:example:rfs-state-deviation";
  prefix deviation;
  import example-rfs-state { prefix state; }
  revision 2026-11-17;
  deviation "/state:state/state:deviated-default" {
    deviate add { default "added-state-default"; }
  }
}
"#;

const LOWER_MAP: &str = r#"lower_nodes:
  - name: nos-low-1
    cluster: cluster-a
    service_models:
      - "example-rfs-*"
    devices:
      - prefix: "pe-"
"#;

const CFS_META_XML: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>cfs-py-vlan</name>
  <package-version>1.0</package-version>
  <description>Test CFS Python package applying templates by name</description>
  <ncs-min-version>6.0</ncs-min-version>
  <component>
    <name>main</name>
    <application>
      <python-class-name>cfs_py_vlan.main.Main</python-class-name>
    </application>
  </component>
</ncs-package>
"#;

const CFS_YANG: &str = r#"module cfs-py-vlan {
  yang-version 1.1;
  namespace "urn:example:cfs-py-vlan";
  prefix cpv;
  import tailf-ncs { prefix ncs; }
  revision 2026-11-17;

  augment "/ncs:services" {
    list py-vlan-cfs {
      key "name";
      ncs:servicepoint "py-vlan-cfs-sp";
      leaf name { type string; }
      leaf lower-node { type string; }
      leaf device { type string; }
      leaf vlan-id { type uint16 { range "1..4094"; } }
      leaf template-name { type string; }
    }
  }
}
"#;

const CFS_PYTHON: &str = r#"import ncs
from ncs.application import Service


class ServiceCallbacks(Service):
    @Service.create
    def cb_create(self, tctx, root, service, proplist):
        vars = ncs.template.Variables()
        vars.add("LOWER_NODE", str(service.lower_node))
        vars.add("RFS_NAME", "rfs-" + str(service.name))
        vars.add("VLAN_ID", str(service.vlan_id))
        template_name = str(service.template_name) if service.template_name else "mon-template"
        template = ncs.template.Template(service)
        template.apply(template_name, vars)
        return proplist


class Main(ncs.application.Application):
    def setup(self):
        self.register_service("py-vlan-cfs-sp", ServiceCallbacks)

    def teardown(self):
        pass
"#;

const MON_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$LOWER_NODE}</name>
      <config>
        <vlan-rfs xmlns="urn:example:rfs-vlan">
          <name>{$RFS_NAME}</name>
          <vlan-id>{$VLAN_ID}</vlan-id>
          <tag>from-mon-template</tag>
        </vlan-rfs>
      </config>
    </device>
  </devices>
</config-template>
"#;

const INVALID_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$LOWER_NODE}</name>
      <config>
        <vlan-rfs xmlns="urn:example:rfs-vlan">
          <name>{$RFS_NAME}</name>
          <vlan-id>310</vlan-id>
        </vlan-rfs>
      </config>
    </device>
  </devices>
</config-template>
"#;

const NESTED_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$LOWER_NODE}</name>
      <config>
        <vlan-rfs xmlns="urn:example:rfs-vlan">
          <name>{$RFS_NAME}</name>
          <vlan-id>{vlan-id}</vlan-id>
          <tag>from-nested-template</tag>
        </vlan-rfs>
      </config>
    </device>
  </devices>
</config-template>
"#;

const SHARED_A_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$LOWER_NODE}</name>
      <config>
        <vlan-rfs xmlns="urn:example:rfs-vlan">
          <name>{$RFS_NAME}</name>
          <vlan-id>{$VLAN_ID}</vlan-id>
          <tag>from-cfs-py-vlan-shared</tag>
        </vlan-rfs>
      </config>
    </device>
  </devices>
</config-template>
"#;

const EXTRA_META_XML: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>cfs-py-extra</name>
  <package-version>1.0</package-version>
  <description>Second package with a colliding template name</description>
  <ncs-min-version>6.0</ncs-min-version>
</ncs-package>
"#;

const SHARED_B_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$LOWER_NODE}</name>
      <config>
        <vlan-rfs xmlns="urn:example:rfs-vlan">
          <name>{$RFS_NAME}</name>
          <vlan-id>{$VLAN_ID}</vlan-id>
          <tag>from-cfs-py-extra-shared</tag>
        </vlan-rfs>
      </config>
    </device>
  </devices>
</config-template>
"#;

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

struct EnvPython {
    program: String,
    paths: Vec<PathBuf>,
}

fn env_python() -> &'static EnvPython {
    static ENV: OnceLock<EnvPython> = OnceLock::new();
    ENV.get_or_init(|| {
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
            "python3 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let mut paths = vec![
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../nos-compat/python")
                .canonicalize()
                .unwrap_or_else(|e| panic!("nos-compat python dir: {e}")),
        ];
        for line in &lines[1..] {
            let path = PathBuf::from(line);
            if path.is_absolute() && path.is_dir() && !line.contains(':') && !paths.contains(&path)
            {
                paths.push(path);
            }
        }
        EnvPython {
            program: lines[0].to_owned(),
            paths,
        }
    })
}

fn work_folder(tag: &str) -> PathBuf {
    let n = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join("lsa-py-tpl");
    let dir = base.join(format!("{}-{n}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    dir
}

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

fn write_test_packages(packages_dir: &Path) {
    let pkg = packages_dir.join("cfs-py-vlan");
    fs::create_dir_all(pkg.join("src/yang")).unwrap_or_else(|e| panic!("yang dir: {e}"));
    fs::create_dir_all(pkg.join("templates/sub")).unwrap_or_else(|e| panic!("templates dir: {e}"));
    fs::create_dir_all(pkg.join("python/cfs_py_vlan"))
        .unwrap_or_else(|e| panic!("python dir: {e}"));
    fs::write(pkg.join("package-meta-data.xml"), CFS_META_XML)
        .unwrap_or_else(|e| panic!("meta: {e}"));
    fs::write(pkg.join("src/yang/cfs-py-vlan.yang"), CFS_YANG)
        .unwrap_or_else(|e| panic!("yang: {e}"));
    fs::write(pkg.join("templates/mon-template.xml"), MON_TEMPLATE_XML)
        .unwrap_or_else(|e| panic!("mon-template: {e}"));
    fs::write(
        pkg.join("templates/invalid-template.xml"),
        INVALID_TEMPLATE_XML,
    )
    .unwrap_or_else(|e| panic!("invalid-template: {e}"));
    fs::write(
        pkg.join("templates/sub/nested-template.xml"),
        NESTED_TEMPLATE_XML,
    )
    .unwrap_or_else(|e| panic!("nested-template: {e}"));
    fs::write(pkg.join("templates/shared.xml"), SHARED_A_TEMPLATE_XML)
        .unwrap_or_else(|e| panic!("shared a: {e}"));
    fs::write(pkg.join("python/cfs_py_vlan/__init__.py"), "")
        .unwrap_or_else(|e| panic!("init py: {e}"));
    fs::write(pkg.join("python/cfs_py_vlan/main.py"), CFS_PYTHON)
        .unwrap_or_else(|e| panic!("main py: {e}"));

    let extra = packages_dir.join("cfs-py-extra");
    fs::create_dir_all(extra.join("templates")).unwrap_or_else(|e| panic!("extra dir: {e}"));
    fs::write(extra.join("package-meta-data.xml"), EXTRA_META_XML)
        .unwrap_or_else(|e| panic!("extra meta: {e}"));
    fs::write(extra.join("templates/shared.xml"), SHARED_B_TEMPLATE_XML)
        .unwrap_or_else(|e| panic!("shared b: {e}"));
}

struct Bench {
    core: Arc<ServerCore>,
    cli: SessionCli,
    ops: OperationsNetconf,
    session: InfoSession,
    simulator: Option<SimulatorHandle>,
    bridge: Arc<PythonBridge>,
    server: Arc<Server>,
    folder: PathBuf,
}

impl Bench {
    async fn start(tag: &str) -> Self {
        let folder = work_folder(tag);
        let packages_dir = folder.join("packages");
        write_test_packages(&packages_dir);

        let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
        let secret =
            std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
        let mut sim = ConfigSimulator::new_j2(
            "sim-lower",
            Authentication::Password {
                user,
                password: secret,
            },
        );
        sim.schema = LightSchema::from_yaml(
            "lists:\n  - path: /{urn:example:rfs-vlan}vlan-rfs\n    keys: [name]\n",
        )
        .unwrap_or_else(|e| panic!("light schema: {e}"));
        sim.capabilities_additional.extend([
            "urn:nos:params:xml:ns:yang:nos-lsa?module=nos-lsa&revision=2026-11-16".to_owned(),
            "urn:example:rfs-vlan?module=example-rfs-vlan&revision=2026-11-17".to_owned(),
            "urn:example:rfs-state?module=example-rfs-state&revision=2026-11-17".to_owned(),
            "urn:example:rfs-state-deviation?module=example-rfs-state-deviation&revision=2026-11-17".to_owned(),
        ]);
        sim.modules.push(ModuleYang {
            name: "example-rfs-vlan".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:example:rfs-vlan".to_owned(),
            text: LOWER_MODULE.to_owned(),
        });
        sim.modules.push(ModuleYang {
            name: "example-rfs-state".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:example:rfs-state".to_owned(),
            text: LOWER_STATE_MODULE.to_owned(),
        });
        sim.modules.push(ModuleYang {
            name: "example-rfs-state-deviation".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:example:rfs-state-deviation".to_owned(),
            text: LOWER_STATE_DEVIATION.to_owned(),
        });
        sim.config_initial = Some(Arc::new(
            NodeXml::parse(&format!("<data xmlns=\"{BASE_NS}\"/>"))
                .unwrap_or_else(|e| panic!("initial config: {e}")),
        ));
        let simulator = Simulator::start(sim)
            .await
            .unwrap_or_else(|e| panic!("simulator: {e}"));

        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server =
            Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));

        let states = server
            .load_package_services(&packages_dir)
            .unwrap_or_else(|e| panic!("load_package_services: {e}"));
        assert!(
            states.iter().all(|s| s.error.is_none()),
            "package service loading errors: {:?}",
            states
                .iter()
                .map(|s| (&s.name, &s.error))
                .collect::<Vec<_>>()
        );

        let state_dir = folder.join("j6-state");
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("state dir: {e}"));
        let loader = Arc::new(Loader::new(ConfigLoader {
            state_directory: state_dir.clone(),
            ..ConfigLoader::default()
        }));
        loader
            .do_load(std::slice::from_ref(&packages_dir))
            .await
            .unwrap_or_else(|e| panic!("loader do_load: {e}"));

        let py = env_python();
        let bridge_config = ConfigBridge {
            state_directory: state_dir,
            program_python: py.program.clone(),
            emulated_ncs_version: "6.1.21".to_owned(),
            connection_timeout: Duration::from_secs(10),
            new_session_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(15),
            action_timeout: Duration::from_secs(15),
            stop_timeout: Duration::from_secs(3),
            flow_open_timeout: Duration::from_secs(15),
            period_monitoring_parent: Duration::from_secs(1),
            waiting_relaunch_initial: Duration::from_millis(50),
            waiting_relaunch_max: Duration::from_millis(200),
            failures_before_failed: 3,
            max_memory_mib: None,
            python_bridge_paths: py.paths.clone(),
            max_simultaneous_callbacks: 8,
            max_message_size: 4 << 20,
            max_log_line_size: 1024,
            max_log_throughput: 200,
        };
        let bridge = Arc::new(
            PythonBridge::start(bridge_config)
                .await
                .unwrap_or_else(|e| panic!("start python bridge: {e}")),
        );
        for definition in loader.definitions_vm() {
            bridge
                .launch_vm(definition)
                .await
                .unwrap_or_else(|e| panic!("launch python vm: {e}"));
        }
        for point in bridge.points_recorded() {
            let callback = bridge.callback_for(&point.point);
            server
                .record_external_callback(&point.point, callback)
                .unwrap_or_else(|e| panic!("record_external_callback {}: {e}", point.point));
        }
        server.attach_j6(loader, Arc::clone(&bridge));

        let ncs_models = nos_compat::ncs_models::NcsModelSource::embedded();
        let package_yang = server.package_yang_files();
        let served = server_schema::build(Some(&ncs_models), &package_yang)
            .unwrap_or_else(|e| panic!("served schema: {e}"));
        assert!(
            served.schema.module_ref("cfs-py-vlan").is_some(),
            "cfs-py-vlan module refused: {:?}",
            served.refused
        );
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
        let port = simulator.address().port();
        for line in [
            "configure".to_owned(),
            "devices device nos-low-1 address 127.0.0.1".to_owned(),
            format!("devices device nos-low-1 port {port}"),
            "devices device nos-low-1 profile nos-lower".to_owned(),
            "devices device nos-low-1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device nos-low-1 ssh fetch-host-keys".to_owned(),
            "devices device nos-low-1 sync-from".to_owned(),
        ] {
            let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
            let text = String::from_utf8_lossy(&out.bytes).into_owned();
            assert!(
                !text.contains("Error") && !text.contains("Erreur"),
                "{line}: {text}"
            );
        }

        let map = folder.join("lsa.yaml");
        fs::write(&map, LOWER_MAP).unwrap_or_else(|e| panic!("lsa map: {e}"));
        let lsa = LsaConfig {
            role: LsaRole::Top,
            map: Some(map),
            connect_timeout_s: 10,
            request_timeout_s: 60,
            poll_interval_ms: 500,
            deep_by_default: false,
        };
        let settings = lsa_settings(&lsa, &CommitQueueJ8::default())
            .unwrap_or_else(|e| panic!("lsa settings: {e}"));
        let targets: Arc<dyn LowerTargets> = server.clone();
        let top = TopWiring::open(&lsa, targets, server.shared_store(), settings, None)
            .unwrap_or_else(|e| panic!("top wiring: {e}"));
        server.attach_lsa_top(top);

        let session = InfoSession {
            id: 7,
            identity: identity(7, Listener::Netconf),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        Self {
            core,
            cli,
            ops: OperationsNetconf::new_items(context),
            session,
            simulator: Some(simulator),
            bridge,
            server,
            folder,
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

    async fn discard(&self) {
        let _ = self.rpc("<discard-changes/>").await;
    }

    async fn dry_run(&self) -> Result<String, NorthError> {
        let id = identity(7, Listener::Netconf);
        let plan = self.core.prepare_candidate_plan(&id).await?;
        let mut options = NorthCommitOptions::new_items("lsa python template dry-run");
        options.without_effect = true;
        let result = self.core.apply_plan(&id, &plan, &options).await?;
        Ok(result.plan_text.unwrap_or_default())
    }

    fn running(&self) -> String {
        self.simulator
            .as_ref()
            .map(|sim| format!("{:?}", sim.config(Datastore::Running)))
            .unwrap_or_default()
    }

    async fn stop(mut self) {
        self.server.detach_lsa_top();
        let _ = self.bridge.stop().await;
        if let Some(simulator) = self.simulator.take() {
            simulator.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsa_top_service_validation_refusal_identifies_lower_device_and_instance() {
    let mut bench = Bench::start("validation").await;
    let create = bench
        .edit(&cfs_xml("invalid-output", 310, "invalid-template"))
        .await;
    assert!(create.contains("<ok/>"), "create failed: {create}");
    let validate_reply = bench.cli.receive_bytes(b"validate\r").await;
    let validate_text = String::from_utf8_lossy(&validate_reply.bytes);
    assert!(
        validate_text.contains("mandatory leaf 'tag' missing")
            && validate_text.contains("devices device nos-low-1")
            && validate_text.contains("py-vlan-cfs-sp instance invalid-output"),
        "validate error: {validate_text}"
    );
    let cli_reply = bench.cli.receive_bytes(b"commit dry-run\r").await;
    let cli_text = String::from_utf8_lossy(&cli_reply.bytes);
    assert!(
        cli_text.contains("device nos-low-1"),
        "CLI error: {cli_text}"
    );
    assert!(
        cli_text.contains("rfs:vlan-rfs rfs-invalid-output"),
        "CLI error: {cli_text}"
    );
    assert!(cli_text.contains("mandatory"), "CLI error: {cli_text}");
    assert!(
        cli_text.contains("py-vlan-cfs-sp instance invalid-output"),
        "CLI service context: {cli_text}"
    );
    let commit_reply = bench.cli.receive_bytes(b"commit\r").await;
    let commit_text = String::from_utf8_lossy(&commit_reply.bytes);
    assert!(
        commit_text.contains("mandatory leaf 'tag' missing")
            && commit_text.contains("devices device nos-low-1"),
        "CLI commit error: {commit_text}"
    );

    let rpc_reply = bench.rpc("<commit/>").await;
    assert!(
        rpc_reply.contains("<rpc-error>"),
        "NETCONF error expected: {rpc_reply}"
    );
    assert!(
        rpc_reply.contains("<error-path>"),
        "NETCONF path absent: {rpc_reply}"
    );
    assert!(
        rpc_reply.contains("<error-message>"),
        "NETCONF message absent: {rpc_reply}"
    );
    assert!(rpc_reply.contains("vlan-rfs"), "NETCONF error: {rpc_reply}");
    assert!(
        rpc_reply.contains("mandatory"),
        "NETCONF error: {rpc_reply}"
    );
    bench.stop().await;
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

fn cfs_xml(name: &str, vlan_id: u16, template_name: &str) -> String {
    format!(
        "<ncs:services xmlns:ncs=\"{NCS_NS}\" xmlns:cpv=\"{CFS_NS}\">\
           <cpv:py-vlan-cfs>\
             <cpv:name>{name}</cpv:name>\
             <cpv:lower-node>nos-low-1</cpv:lower-node>\
             <cpv:device>pe-1</cpv:device>\
             <cpv:vlan-id>{vlan_id}</cpv:vlan-id>\
             <cpv:template-name>{template_name}</cpv:template-name>\
           </cpv:py-vlan-cfs>\
         </ncs:services>"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsa_top_service_commit_ignores_defaults_under_config_false_roots() {
    let mut bench = Bench::start("config-false-defaults").await;
    let edit_reply = bench
        .edit(&cfs_xml("state-defaults", 315, "mon-template"))
        .await;
    assert!(edit_reply.contains("<ok/>"), "edit failed: {edit_reply}");

    let commit_reply = bench.rpc("<commit/>").await;
    assert!(
        commit_reply.contains("<ok/>"),
        "commit with state defaults failed: {commit_reply}"
    );
    assert!(
        bench.running().contains("rfs-state-defaults"),
        "service did not write its RFS payload: {}",
        bench.running()
    );

    let config = bench
        .cli
        .receive_bytes(b"show running-config devices device nos-low-1 config\r")
        .await;
    let config = String::from_utf8_lossy(&config.bytes);
    assert!(
        !config.contains("direct-default") && !config.contains("deviated-default"),
        "config contains an implicit config-false node: {config}"
    );
    bench.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsa_top_python_template_apply_dry_run_commit_and_naming() {
    let bench = Bench::start("e2e").await;

    // 1. Simple name (`mon-template` -> `templates/mon-template.xml`, no `servicepoint` attribute):
    //    `commit dry-run` previews the RFS write without mutating the lower node, then `commit`
    //    pushes the RFS service instance to the lower node.
    let edit_reply = bench.edit(&cfs_xml("svc1", 310, "mon-template")).await;
    assert!(edit_reply.contains("<ok/>"), "edit failed: {edit_reply}");

    let before = bench.running();
    let preview = bench
        .dry_run()
        .await
        .unwrap_or_else(|e| panic!("dry-run for mon-template failed: {e}"));
    assert!(
        preview.contains("rfs-svc1")
            && preview.contains("310")
            && preview.contains("from-mon-template"),
        "dry-run preview missing RFS payload:\n{preview}"
    );
    assert_eq!(
        bench.running(),
        before,
        "commit dry-run must not write to the lower node"
    );

    let commit_reply = bench.rpc("<commit/>").await;
    assert!(
        commit_reply.contains("<ok/>"),
        "commit failed: {commit_reply}"
    );
    let lower = bench.running();
    assert!(
        lower.contains("rfs-svc1") && lower.contains("310") && lower.contains("from-mon-template"),
        "lower node did not receive RFS write: {lower}"
    );

    // 2. Relative subfolder name (`sub/nested-template`) and package-qualified name
    //    (`cfs-py-vlan:mon-template`, `cfs-py-vlan:sub/nested-template`).
    for (svc, vlan, tpl, expected_tag) in [
        (
            "svc-sub",
            311,
            "sub/nested-template",
            "from-nested-template",
        ),
        (
            "svc-qual",
            312,
            "cfs-py-vlan:mon-template",
            "from-mon-template",
        ),
        (
            "svc-qual-sub",
            313,
            "cfs-py-vlan:sub/nested-template",
            "from-nested-template",
        ),
        (
            "svc-shared-a",
            314,
            "cfs-py-vlan:shared",
            "from-cfs-py-vlan-shared",
        ),
        (
            "svc-shared-b",
            315,
            "cfs-py-extra:shared",
            "from-cfs-py-extra-shared",
        ),
    ] {
        let reply = bench.edit(&cfs_xml(svc, vlan, tpl)).await;
        assert!(reply.contains("<ok/>"), "edit {tpl}: {reply}");
        let dry = bench
            .dry_run()
            .await
            .unwrap_or_else(|e| panic!("dry-run for {tpl} failed: {e}"));
        assert!(
            dry.contains(expected_tag) && dry.contains(&vlan.to_string()),
            "dry-run {tpl}: {dry}"
        );
        let commit = bench.rpc("<commit/>").await;
        assert!(commit.contains("<ok/>"), "commit {tpl}: {commit}");
        let lower_now = bench.running();
        assert!(
            lower_now.contains(expected_tag) && lower_now.contains(&vlan.to_string()),
            "lower node missing {tpl}: {lower_now}"
        );
    }

    // 3. Unknown template reports `unknown template '<name>'` (never `unknown service point`)
    //    and lists known templates when the list is short.
    let edit_missing = bench
        .edit(&cfs_xml("svc-missing", 320, "no-such-template"))
        .await;
    assert!(
        edit_missing.contains("<ok/>"),
        "edit missing: {edit_missing}"
    );
    let err = bench
        .dry_run()
        .await
        .expect_err("unknown template must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown template 'no-such-template'"),
        "expected 'unknown template', got: {msg}"
    );
    assert!(
        !msg.contains("unknown service point"),
        "error must not mention service point: {msg}"
    );
    assert!(
        msg.contains("mon-template") && msg.contains("sub/nested-template"),
        "error should list known templates when short: {msg}"
    );
    bench.discard().await;

    // 4. Ambiguous unqualified template (`shared` exists in both packages) is refused and lists
    //    the qualified names.
    let edit_ambig = bench.edit(&cfs_xml("svc-ambig", 321, "shared")).await;
    assert!(edit_ambig.contains("<ok/>"), "edit ambig: {edit_ambig}");
    let err_ambig = bench
        .dry_run()
        .await
        .expect_err("ambiguous unqualified template must fail");
    let msg_ambig = err_ambig.to_string();
    assert!(
        msg_ambig.contains("unknown template 'shared'"),
        "expected unknown template for ambiguous name, got: {msg_ambig}"
    );
    assert!(
        msg_ambig.contains("cfs-py-vlan:shared") && msg_ambig.contains("cfs-py-extra:shared"),
        "ambiguous template error should show qualified names: {msg_ambig}"
    );
    bench.discard().await;

    // 5. Wrong package prefix (`cfs-py-extra:mon-template`) must not fall back to another package.
    let edit_wrong_pkg = bench
        .edit(&cfs_xml("svc-wrong-pkg", 322, "cfs-py-extra:mon-template"))
        .await;
    assert!(
        edit_wrong_pkg.contains("<ok/>"),
        "edit wrong pkg: {edit_wrong_pkg}"
    );
    let err_wrong_pkg = bench
        .dry_run()
        .await
        .expect_err("wrong package prefix must fail");
    let msg_wrong_pkg = err_wrong_pkg.to_string();
    assert!(
        msg_wrong_pkg.contains("unknown template 'cfs-py-extra:mon-template'"),
        "wrong package prefix error: {msg_wrong_pkg}"
    );
    assert!(
        msg_wrong_pkg.contains("cfs-py-extra:shared"),
        "wrong package prefix error should list known templates of that package: {msg_wrong_pkg}"
    );
    bench.discard().await;

    // 6. Deleting `svc1` removes `rfs-svc1` from the lower node while leaving sibling instances intact.
    let del_xml = format!(
        "<ncs:services xmlns:ncs=\"{NCS_NS}\" xmlns:cpv=\"{CFS_NS}\" xmlns:nc=\"{BASE_NS}\">\
           <cpv:py-vlan-cfs nc:operation=\"delete\">\
             <cpv:name>svc1</cpv:name>\
           </cpv:py-vlan-cfs>\
         </ncs:services>"
    );
    let del_edit = bench.edit(&del_xml).await;
    assert!(del_edit.contains("<ok/>"), "delete edit: {del_edit}");
    let del_dry = bench
        .dry_run()
        .await
        .unwrap_or_else(|e| panic!("delete dry-run failed: {e}"));
    assert!(
        del_dry.contains("rfs-svc1"),
        "delete dry-run should show removal of rfs-svc1:\n{del_dry}"
    );
    let del_commit = bench.rpc("<commit/>").await;
    assert!(del_commit.contains("<ok/>"), "delete commit: {del_commit}");
    let lower_after_del = bench.running();
    assert!(
        !lower_after_del.contains("rfs-svc1"),
        "lower node still holds deleted rfs-svc1: {lower_after_del}"
    );
    assert!(
        lower_after_del.contains("rfs-svc-sub"),
        "sibling RFS instance should remain on lower node: {lower_after_del}"
    );

    bench.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lsa_queued_service_keeps_its_reference_until_completion() {
    let bench = Bench::start("queue-service-reference").await;
    let edit = bench
        .edit(&cfs_xml("queued-service", 319, "mon-template"))
        .await;
    assert!(edit.contains("<ok/>"), "service edit failed: {edit}");
    let item_id = tokio::time::timeout(
        Duration::from_secs(20),
        bench
            .core
            .commit_queued(&bench.session.identity, QueuedCommitRequest::default()),
    )
    .await
    .unwrap_or_else(|_| panic!("queued service commit timed out"))
    .unwrap_or_else(|error| panic!("queued service commit failed: {error}"));
    let top = bench
        .server
        .lsa_top()
        .unwrap_or_else(|| panic!("top wiring absent"));
    let item = top
        .queue()
        .detail(nos_txn::commit_queue::IdElement(item_id))
        .unwrap_or_else(|error| panic!("queue item read failed: {error}"))
        .unwrap_or_else(|| panic!("queued service item absent"));
    let service_ref = item
        .services
        .first()
        .expect("active queue element keeps its service reference");
    let listed = <ServerCore as Core>::commit_queue_operation(
        &bench.core,
        &bench.session.identity,
        nos_north::tls::CommitQueueOperation::List,
    )
    .await
    .unwrap_or_else(|error| panic!("top queue list failed: {error}"));
    assert!(
        listed.contains(service_ref),
        "top queue list lost the service reference: {listed}"
    );
    bench.stop().await;
}
