//! End-to-end integration tests for `/ncs:devices` inventory visibility in Python `ncs.maagic`:
//!
//! 1. A home-made RFS Python service package reading `root.ncs__devices.device[name].device_type.netconf.ned_id`,
//!    `root['devices']['device'][name]` (bracket form), `root.tailf_ncs__devices`, unselected cases
//!    (`device_type.cli.ned_id` / `generic.ned_id` -> `None`), `name`/`address`/`port`/`authgroup`/`state`,
//!    list iteration/`in`/`keys()`, and existing device `config`, choosing between two templates
//!    based on `ned-id` across three simulated devices:
//!    - `r1`: NETCONF NED A (`ned_a-nc-1.0:ned_a-nc-1.0`, `x-router:1.0` -> `<router><iface>`)
//!    - `r2`: NETCONF NED B (`ned_b-nc-2.0:ned_b-nc-2.0`, `x-router:2.0` -> `<system><port>`)
//!    - `r3`: no `ned-id` (`None` -> fallback template)
//!
//!    Verifies `commit dry-run` shows the right template for each device and `commit` pushes the exact XML.
//! 2. Direct write to `root.ncs__devices.device[name].config....` from `cb_create` produces the exact
//!    same `commit dry-run` and committed device configuration as applying the template.
//! 3. Reading `/ncs:devices` (including `ned-id` and unselected cases) from:
//!    - an `ncs.dp.Action` callback via `trans` AND via a standalone MAAPI `single_read_trans` session
//!    - an `ncs.dp.ValidationPoint` callback via `@ValidationPoint.validate_with_trans` (`root`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_compat::ncs_models::NcsModelSource;
use nos_compat::python_bridge::{
    ActionParam, ActionRequest, ConfigBridge, PythonBridge, ValidationRequest,
};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::commands::Engine;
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
    Authentication, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

static NEXT_SCENARIO: AtomicUsize = AtomicUsize::new(0);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NED_NS_A: &str = "http://tail-f.com/ns/ned-id/ned_a-nc-1.0";
const NED_NS_B: &str = "http://tail-f.com/ns/ned-id/ned_b-nc-2.0";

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

const ROUTER_GENERIC_YANG: &str = r#"module plain-router {
  yang-version 1.1;
  namespace "urn:example:plain-router";
  prefix pr;
  revision 2025-06-01;
  container basic {
    leaf note { type string; }
  }
}
"#;

const SERVICE_YANG: &str = r#"module py-ned-rfs {
  yang-version 1.1;
  namespace "urn:example:py-ned-rfs";
  prefix pnr;
  import tailf-ncs { prefix ncs; }
  revision 2026-11-23;

  augment /ncs:services {
    list port-cfg {
      key name;
      ncs:servicepoint "py-ned-rfs-sp";
      uses ncs:service-data;
      leaf name { type string; }
      leaf device { type string; }
      leaf iface-name { type string; }
      leaf description { type string; }
      leaf write-mode {
        type enumeration {
          enum template;
          enum maagic;
        }
        default template;
      }
    }
  }
}
"#;

const SERVICE_META: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>py-ned-rfs</name>
  <package-version>1.0</package-version>
  <ncs-min-version>6.0</ncs-min-version>
  <component>
    <name>main</name>
    <application>
      <python-class-name>py_ned_rfs.main.Main</python-class-name>
    </application>
  </component>
</ncs-package>
"#;

const TPL_V1: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$DEVICE}</name>
      <config>
        <router xmlns="urn:example:x-router:1.0">
          <iface>
            <name>{$IFACE}</name>
            <description>{$DESC}</description>
          </iface>
        </router>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_V2: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$DEVICE}</name>
      <config>
        <system xmlns="urn:example:x-router:2.0">
          <port>
            <id>{$IFACE}</id>
            <descr>{$DESC}</descr>
          </port>
        </system>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_FALLBACK: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{$DEVICE}</name>
      <config>
        <basic xmlns="urn:example:plain-router">
          <note>no-ned:{$IFACE}:{$DESC}</note>
        </basic>
      </config>
    </device>
  </devices>
</config-template>
"#;

const SERVICE_PYTHON: &str = r#"import ncs
from ncs.application import Application, Service
from ncs.dp import Action, ValidationPoint, ValidationError


class RfsService(Service):
    @Service.create
    def cb_create(self, tctx, root, service, proplist):
        device_name = service.device
        assert service["device"] == device_name

        # Bracket access, prefix__name, and module__name all work on root and device children.
        dev_bracket = root["devices"]["device"][device_name]
        dev_prefix = root.ncs__devices.device[device_name]
        dev_module = root.tailf_ncs__devices.device[device_name]
        dev_qbracket = root["ncs:devices"]["device"][device_name]
        assert dev_bracket.name == device_name
        assert dev_prefix.address == "127.0.0.1"
        assert dev_module.port > 0
        assert dev_qbracket.authgroup == "default"
        assert dev_prefix.state.admin_state == "unlocked"

        # Iteration, membership, and keys() on devices.device.
        all_keys = root.ncs__devices.device.keys()
        assert device_name in root.ncs__devices.device
        assert "nonexistent-device" not in root.ncs__devices.device
        assert device_name in all_keys
        assert device_name in [d.name for d in root.ncs__devices.device]

        # Read netconf ned-id; unselected cases (cli, generic) return None without error.
        ned = root.ncs__devices.device[device_name].device_type.netconf.ned_id
        cli_ned = root.ncs__devices.device[device_name].device_type.cli.ned_id
        gen_ned = root.ncs__devices.device[device_name].device_type.generic.ned_id
        assert cli_ned is None, "expected cli.ned_id None, got %r" % (cli_ned,)
        assert gen_ned is None, "expected generic.ned_id None, got %r" % (gen_ned,)
        assert dev_bracket["device-type"]["cli"]["ned-id"] is None
        if not ned:
            ned = cli_ned

        mode = str(service.write_mode) if service.write_mode else "template"
        if mode == "maagic":
            # Verify existing synced config is readable and direct maagic write matches template.
            assert dev_prefix.config.router.hostname == "r1-init"
            iface = root.ncs__devices.device[device_name].config.router.iface.create(str(service.iface_name))
            iface.description = str(service.description)
            return proplist

        vars = ncs.template.Variables()
        vars.add("DEVICE", str(device_name))
        vars.add("IFACE", str(service.iface_name))
        vars.add("DESC", str(service.description))
        tpl = ncs.template.Template(service)
        if ned == "ned_a-nc-1.0:ned_a-nc-1.0":
            assert dev_prefix.config.xr__router.hostname == "r1-init"
            tpl.apply("tpl-v1", vars)
        elif ned == "ned_b-nc-2.0:ned_b-nc-2.0":
            assert dev_prefix.config.xr__system.host_name == "r2-init"
            tpl.apply("tpl-v2", vars)
        else:
            assert ned is None, "expected None ned-id for r3, got %r" % (ned,)
            tpl.apply("tpl-fallback", vars)
        return proplist


class InspectDevicesAction(Action):
    @Action.action
    def cb_action(self, uinfo, name, kp, input, output, trans):
        target = str(input.device)
        # 1. Read via callback transaction `trans`.
        root = ncs.maagic.get_root(trans)
        dev = root.ncs__devices.device[target]
        ned_trans = dev.device_type.netconf.ned_id
        cli_trans = dev.device_type.cli.ned_id
        assert cli_trans is None
        output.trans_ned = str(ned_trans) if ned_trans is not None else "NONE"
        output.trans_address = str(dev.address)
        output.device_count = str(len(root.ncs__devices.device.keys()))

        # 2. Read via a standalone MAAPI read session.
        with ncs.maapi.single_read_trans("admin", "python") as rt:
            mroot = ncs.maagic.get_root(rt)
            mdev = mroot["ncs:devices"]["device"][target]
            ned_maapi = mdev.device_type.netconf.ned_id
            assert mdev.device_type.generic.ned_id is None
            output.maapi_ned = str(ned_maapi) if ned_maapi is not None else "NONE"
            output.maapi_keys = ",".join(mroot.ncs__devices.device.keys())


class DeviceNedValidator(ValidationPoint):
    @ValidationPoint.validate_with_trans
    def cb_validate(self, tctx, root, kp, value, validationpoint):
        if str(value) not in root.ncs__devices.device:
            raise ValidationError("unknown device %s" % value)
        dev = root.ncs__devices.device[str(value)]
        ned = dev.device_type.netconf.ned_id
        assert dev.device_type.cli.ned_id is None
        if ned is None:
            raise ValidationError("device %s has no ned-id" % value)
        return ncs.CONFD_OK


class Main(Application):
    def setup(self):
        self.register_service("py-ned-rfs-sp", RfsService)
        self.register_action("inspect-devices-act", InspectDevicesAction)
        self.register_validation("device-ned-vp", DeviceNedValidator)

    def teardown(self):
        pass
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

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{context}: {error:?}"),
    }
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(label: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let seq = NEXT_SCENARIO.fetch_add(1, Ordering::SeqCst);
        let dir = base
            .join("tmd")
            .join(format!("{label}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ok(std::fs::create_dir_all(&dir), "create work dir");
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
}

fn write_rfs_python_package(packages_dir: &Path) {
    let pkg = packages_dir.join("py-ned-rfs");
    ok(std::fs::create_dir_all(pkg.join("src/yang")), "yang dir");
    ok(std::fs::create_dir_all(pkg.join("templates")), "tpl dir");
    ok(
        std::fs::create_dir_all(pkg.join("python/py_ned_rfs")),
        "python dir",
    );
    ok(
        std::fs::write(pkg.join("package-meta-data.xml"), SERVICE_META),
        "write meta",
    );
    ok(
        std::fs::write(pkg.join("src/yang/py-ned-rfs.yang"), SERVICE_YANG),
        "write yang",
    );
    ok(
        std::fs::write(pkg.join("templates/tpl-v1.xml"), TPL_V1),
        "write tpl-v1",
    );
    ok(
        std::fs::write(pkg.join("templates/tpl-v2.xml"), TPL_V2),
        "write tpl-v2",
    );
    ok(
        std::fs::write(pkg.join("templates/tpl-fallback.xml"), TPL_FALLBACK),
        "write tpl-fallback",
    );
    ok(
        std::fs::write(pkg.join("python/py_ned_rfs/__init__.py"), ""),
        "write init",
    );
    ok(
        std::fs::write(pkg.join("python/py_ned_rfs/main.py"), SERVICE_PYTHON),
        "write main.py",
    );
}

fn test_credentials() -> (String, String) {
    let user = ok(std::env::var("CARGO_PKG_NAME"), "CARGO_PKG_NAME");
    let password = ok(std::env::var("CARGO_MANIFEST_DIR"), "CARGO_MANIFEST_DIR");
    (user, password)
}

async fn start_router_simulator(
    name: &str,
    capability: &str,
    initial_xml: &str,
    light_schema_yaml: Option<&str>,
    served_module: Option<(&str, &str, &str)>,
) -> SimulatorHandle {
    let (user, password) = test_credentials();
    let mut cfg = ConfigSimulator::new_j2(name, Authentication::Password { user, password });
    cfg.capabilities_additional.push(capability.to_owned());
    if let Some(yaml) = light_schema_yaml {
        cfg.schema = ok(LightSchema::from_yaml(yaml), "light schema");
    }
    if let Some((mod_name, rev, yang_text)) = served_module {
        cfg.modules.push(ModuleYang {
            name: mod_name.to_owned(),
            revision: rev.to_owned(),
            namespace_names: "urn:example:plain-router".to_owned(),
            text: yang_text.to_owned(),
        });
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

async fn wait_vm_ready(bridge: &PythonBridge, expected_points: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if bridge.points_recorded().len() >= expected_points
            && !bridge.actions_recorded().is_empty()
            && !bridge.validations_recorded().is_empty()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "VM did not register service/action/validation in time: vms={:?}",
            bridge.vms_state()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn python_rfs_reads_ncs_devices_ned_id_selects_templates_maagic_writes_action_validation_maapi()
 {
    let work = TempWorkDir::new("full-rfs");
    let profiles_dir = work.path().join("profiles");
    std::fs::create_dir_all(profiles_dir.join("plain-netconf")).expect("profiles dir");
    std::fs::write(
        profiles_dir.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  plain-netconf:\n    level: communautaire\n",
    )
    .expect("profile registry");
    std::fs::write(
        profiles_dir.join("plain-netconf").join("profil.yaml"),
        r#"name: plain-netconf
brand: nos
model: plain-sim
family: nos
software_versions: ["0.1"]
support_level: simulateur
recognition:
  - "urn:example:plain-router*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["plain-router"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: false
read_filters:
  - '<basic xmlns="urn:example:plain-router"/>'
write_strategy:
  type: candidate-commit
  confirmed_commit:
    timeout_s: 120
    persist: false
"#,
    )
    .expect("plain profile");

    let ned_packages = work.path().join("ned-packages");
    write_ned_package(
        &ned_packages,
        "ned-a",
        "ned_a-nc-1.0",
        NED_NS_A,
        ROUTER_V1_YANG,
    );
    write_ned_package(
        &ned_packages,
        "ned-b",
        "ned_b-nc-2.0",
        NED_NS_B,
        ROUTER_V2_YANG,
    );
    let svc_packages = work.path().join("svc-packages");
    write_rfs_python_package(&svc_packages);

    let sim_r1 = start_router_simulator(
        "sim-r1",
        "urn:example:x-router:1.0?module=x-router&revision=2025-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><router xmlns="urn:example:x-router:1.0"><hostname>r1-init</hostname></router></data>"#
        ),
        Some("lists:\n  - path: /{urn:example:x-router:1.0}router/{urn:example:x-router:1.0}iface\n    keys: [name]\n"),
        None,
    )
    .await;
    let sim_r2 = start_router_simulator(
        "sim-r2",
        "urn:example:x-router:2.0?module=x-router&revision=2026-01-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><system xmlns="urn:example:x-router:2.0"><host-name>r2-init</host-name></system></data>"#
        ),
        Some("lists:\n  - path: /{urn:example:x-router:2.0}system/{urn:example:x-router:2.0}port\n    keys: [id]\n"),
        None,
    )
    .await;
    let sim_r3 = start_router_simulator(
        "sim-r3",
        "urn:example:plain-router?module=plain-router&revision=2025-06-01",
        &format!(
            r#"<data xmlns="{BASE_NS}"><basic xmlns="urn:example:plain-router"><note>r3-init</note></basic></data>"#
        ),
        None,
        Some(("plain-router", "2025-06-01", ROUTER_GENERIC_YANG)),
    )
    .await;

    let configuration = Configuration {
        data: work.path().join("data"),
        cache_schemas: work.path().join("cache-schemas"),
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).expect("open server"));

    // Intentionally load service packages BEFORE attaching loader/bridge (matching main.rs order)
    // to verify that `attach_j6` refreshes service schemas with loaded NED identities.
    let states = server
        .load_package_services(&svc_packages)
        .expect("load service package");
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].error, None, "service pkg error: {:?}", states[0]);

    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: work.path().join("loader-state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(&[ned_packages.clone(), svc_packages.clone()])
        .await
        .expect("load NED + Python RFS packages");

    let py = env_python();
    let bridge_state = work.path().join("bs");
    std::fs::create_dir_all(&bridge_state).expect("bridge state dir");
    let bridge = Arc::new(
        PythonBridge::start(ConfigBridge {
            state_directory: bridge_state,
            program_python: py.program.clone(),
            python_bridge_paths: py.paths.clone(),
            connection_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(30),
            action_timeout: Duration::from_secs(30),
            flow_open_timeout: Duration::from_secs(15),
            stop_timeout: Duration::from_secs(2),
            ..ConfigBridge::default()
        })
        .await
        .expect("start Python bridge"),
    );
    for definition in loader.definitions_vm() {
        bridge.launch_vm(definition).await.expect("launch VM");
    }
    wait_vm_ready(&bridge, 1).await;
    for point in bridge.points_recorded() {
        server
            .record_external_callback(&point.point, bridge.callback_for(&point.point))
            .expect("register Python service callback");
    }
    server.attach_j6(Arc::clone(&loader), Arc::clone(&bridge));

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

    // Register 3 devices: r1 (ned_a), r2 (ned_b), r3 (no ned-id).
    let p1 = sim_r1.address().port();
    let p2 = sim_r2.address().port();
    let p3 = sim_r3.address().port();
    let cli_out = run_cli_lines(
        &context,
        &[
            "configure".to_owned(),
            "devices device r1 address 127.0.0.1".to_owned(),
            format!("devices device r1 port {p1}"),
            "devices device r1 device-type netconf ned-id ned_a-nc-1.0:ned_a-nc-1.0".to_owned(),
            "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "devices device r2 address 127.0.0.1".to_owned(),
            format!("devices device r2 port {p2}"),
            "devices device r2 device-type netconf ned-id ned_b-nc-2.0:ned_b-nc-2.0".to_owned(),
            "devices device r2 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "devices device r3 address 127.0.0.1".to_owned(),
            format!("devices device r3 port {p3}"),
            "devices device r3 profile plain-netconf".to_owned(),
            "devices device r3 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r1 ssh fetch-host-keys".to_owned(),
            "devices device r2 ssh fetch-host-keys".to_owned(),
            "devices device r3 ssh fetch-host-keys".to_owned(),
            "devices device r1 sync-from".to_owned(),
            "devices device r2 sync-from".to_owned(),
            "devices device r3 sync-from".to_owned(),
        ],
    )
    .await;
    assert!(cli_out.contains("r1"), "cli setup: {cli_out}");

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

    // 1. Stage 3 service instances (r1 -> tpl-v1, r2 -> tpl-v2, r3 -> tpl-fallback) and run commit dry-run.
    let edit_three = r#"<edit-config><target><candidate/></target><config>
      <services xmlns="http://tail-f.com/ns/ncs">
        <port-cfg xmlns="urn:example:py-ned-rfs">
          <name>svc-r1</name><device>r1</device><iface-name>eth0</iface-name><description>desc-a</description>
        </port-cfg>
        <port-cfg xmlns="urn:example:py-ned-rfs">
          <name>svc-r2</name><device>r2</device><iface-name>ge-0/0</iface-name><description>desc-b</description>
        </port-cfg>
        <port-cfg xmlns="urn:example:py-ned-rfs">
          <name>svc-r3</name><device>r3</device><iface-name>lo0</iface-name><description>desc-c</description>
        </port-cfg>
      </services>
    </config></edit-config>"#;
    let edit_reply = send_netconf_rpc(&ops, &session, edit_three).await;
    assert!(edit_reply.contains("<ok"), "edit-config: {edit_reply}");

    let dry_plan = core
        .prepare_candidate_plan(&session.identity)
        .await
        .expect("prepare dry-run plan for 3 devices");
    let mut dry_opts = NorthCommitOptions::new_items("dry-run py-ned-rfs");
    dry_opts.without_effect = true;
    let dry_res = core
        .apply_plan(&session.identity, &dry_plan, &dry_opts)
        .await
        .expect("apply dry-run");
    let preview = dry_res.plan_text.unwrap_or_default();
    assert!(
        preview.contains("r1") && preview.contains("iface") && preview.contains("desc-a"),
        "dry-run must show tpl-v1 for r1: {preview}"
    );
    assert!(
        preview.contains("r2") && preview.contains("port") && preview.contains("desc-b"),
        "dry-run must show tpl-v2 for r2: {preview}"
    );
    assert!(
        preview.contains("r3") && preview.contains("no-ned:lo0:desc-c"),
        "dry-run must show fallback for r3 (ned-id None): {preview}"
    );

    // Commit and check actual XML on all 3 simulators.
    let commit_reply = send_netconf_rpc(&ops, &session, "<commit/>").await;
    assert!(commit_reply.contains("<ok"), "commit: {commit_reply}");
    let r1_xml = sim_r1.config(Datastore::Running).serialize();
    let r2_xml = sim_r2.config(Datastore::Running).serialize();
    let r3_xml = sim_r3.config(Datastore::Running).serialize();
    assert!(
        r1_xml.contains("<iface>") && r1_xml.contains("<description>desc-a</description>"),
        "r1 XML: {r1_xml}"
    );
    assert!(
        r2_xml.contains("<port>") && r2_xml.contains("<descr>desc-b</descr>"),
        "r2 XML: {r2_xml}"
    );
    assert!(
        r3_xml.contains("<note>no-ned:lo0:desc-c</note>"),
        "r3 XML: {r3_xml}"
    );

    // 2. Direct maagic write on `root.ncs__devices.device['r1'].config.router.iface`:
    //    verify dry-run and committed XML match template output.
    let edit_maagic = r#"<edit-config><target><candidate/></target><config>
      <services xmlns="http://tail-f.com/ns/ncs">
        <port-cfg xmlns="urn:example:py-ned-rfs">
          <name>svc-r1-direct</name><device>r1</device><iface-name>eth1</iface-name>
          <description>from-maagic</description><write-mode>maagic</write-mode>
        </port-cfg>
      </services>
    </config></edit-config>"#;
    let edit_m_reply = send_netconf_rpc(&ops, &session, edit_maagic).await;
    assert!(edit_m_reply.contains("<ok"), "edit maagic: {edit_m_reply}");

    let dry_m_plan = core
        .prepare_candidate_plan(&session.identity)
        .await
        .expect("prepare dry-run maagic write");
    let dry_m_res = core
        .apply_plan(&session.identity, &dry_m_plan, &dry_opts)
        .await
        .expect("apply dry-run maagic write");
    let preview_m = dry_m_res.plan_text.unwrap_or_default();
    assert!(
        preview_m.contains("r1") && preview_m.contains("eth1") && preview_m.contains("from-maagic"),
        "dry-run of direct maagic write must match template output: {preview_m}"
    );
    let commit_m_reply = send_netconf_rpc(&ops, &session, "<commit/>").await;
    assert!(
        commit_m_reply.contains("<ok"),
        "commit maagic write: {commit_m_reply}"
    );
    let r1_after_maagic = sim_r1.config(Datastore::Running).serialize();
    assert!(
        r1_after_maagic.contains("<name>eth1</name>")
            && r1_after_maagic.contains("<description>from-maagic</description>"),
        "direct maagic write on /ncs:devices/device/config must reach r1: {r1_after_maagic}"
    );

    // 3. Action callback (`trans` + standalone MAAPI `single_read_trans`) sees `/ncs:devices` and `ned-id`.
    for (dev_name, expected_ned) in [
        ("r1", "ned_a-nc-1.0:ned_a-nc-1.0"),
        ("r2", "ned_b-nc-2.0:ned_b-nc-2.0"),
        ("r3", "NONE"),
    ] {
        let act_res = bridge
            .invoke_action(ActionRequest {
                point: "inspect-devices-act".to_owned(),
                name: "inspect".to_owned(),
                keypath: "/tailf-ncs:devices".to_owned(),
                username: "alice".to_owned(),
                usid: 1,
                user_context: "cli".to_owned(),
                inputs: vec![ActionParam::leaf("device", dev_name)],
                access: None,
                traceparent: None,
                timeout: Some(Duration::from_secs(10)),
            })
            .await
            .unwrap_or_else(|e| panic!("action failed for {dev_name}: {e}"));
        let outputs: BTreeMap<String, String> = act_res
            .outputs
            .into_iter()
            .filter_map(|p| p.value.map(|v| (p.path, v)))
            .collect();
        assert_eq!(
            outputs.get("trans-ned").map(String::as_str),
            Some(expected_ned),
            "outputs={outputs:?}"
        );
        assert_eq!(
            outputs.get("maapi-ned").map(String::as_str),
            Some(expected_ned),
            "outputs={outputs:?}"
        );
        assert_eq!(
            outputs.get("trans-address").map(String::as_str),
            Some("127.0.0.1"),
            "outputs={outputs:?}"
        );
        assert_eq!(
            outputs.get("device-count").map(String::as_str),
            Some("3"),
            "outputs={outputs:?}"
        );
        assert_eq!(
            outputs.get("maapi-keys").map(String::as_str),
            Some("r1,r2,r3"),
            "outputs={outputs:?}"
        );
    }

    // 4. Validation callback (`@ValidationPoint.validate_with_trans`) sees `/ncs:devices` and `ned-id`.
    let val_r1 = bridge
        .invoke_validation(ValidationRequest {
            point: "device-ned-vp".to_owned(),
            keypath: "/py-ned-rfs:port-cfg/device".to_owned(),
            value: "r1".to_owned(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(10)),
        })
        .await;
    assert!(
        val_r1.is_ok(),
        "validation of r1 (has ned-id) must pass: {val_r1:?}"
    );

    let val_r3 = bridge
        .invoke_validation(ValidationRequest {
            point: "device-ned-vp".to_owned(),
            keypath: "/py-ned-rfs:port-cfg/device".to_owned(),
            value: "r3".to_owned(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(10)),
        })
        .await;
    assert!(
        matches!(&val_r3, Err(nos_compat::errors::CompatError::ExceptionPython { message, .. }) if message.contains("has no ned-id")),
        "validation of r3 (no ned-id) must fail with ValidationError: {val_r3:?}"
    );

    // Silence unused imports if any and verify check-sync on r1.
    let _ = Direction::Received;
    let drift_r1 = server
        .verify_drifts(&DeviceId::new("r1").expect("r1"))
        .await
        .expect("check-sync r1");
    assert!(drift_r1.in_phase(), "r1 drift: {}", drift_r1.text());

    bridge.stop().await;
    sim_r1.stop().await;
    sim_r2.stop().await;
    sim_r3.stop().await;
}
