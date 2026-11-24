//! Full-stack nano-service package end-to-end test:
//! Compatible package layout (YANG + per-state template + real Python VM via PythonBridge):
//! - Two components (`ncs:self` + `vn:vm`), three states (`ncs:init`, `vn:vm-requested`, `ncs:ready`)
//! - Pre-condition waiting on an external transaction (allocator)
//! - Synchronous post-action (`ncs:sync`), `side-effect-queue`
//! - Scenarios:
//!   1. Create -> stops before `vm-requested`, kicker installed
//!   2. Dry-run -> shows per-state preview without running or enqueuing post-actions
//!   3. External transaction writes allocator value -> reactive re-deploy -> reaches `vm-requested`,
//!      waits on sync post-action -> post-action executes -> reactive re-deploy -> `ready` (Python `cb_nano_create` runs!)
//!   4. Delete -> reverse-order back-tracking (`cb_nano_delete` runs!), per-state FASTMAP memory emptied
//!   5. Delete blocked by lock -> zombie -> `force-back-track` clears zombie & memory
//!   6. Reactive loop cut cleanly -> plan `failed` + alarm

use std::fmt::Display;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use nos_compat::loader::Package;
use nos_compat::meta_package::CallbackModel;
use nos_compat::ncs_models::NcsModelSource;
use nos_compat::python_bridge::{
    ConfigBridge, DefinitionVm, PythonBridge, PythonComponent, VmComponentStatus,
};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_services::memory::{DevicesState, IdInstance};
use nos_services::nano::engine::{NanoCallbackRegistry, NanoEngine};
use nos_services::nano::model::{
    INIT_STATE, READY_STATE, SELF_COMPONENT_NAME, SELF_COMPONENT_TYPE, extract_nano_models,
};
use nos_services::nano::plan::{PlanStatus, PostActionStatus, ZombieAction};
use nos_services::nano::side_effect::{PostActionExecutor, SideEffectItem};
use nos_services::template::Template;
use nos_services::template::evaluation::SchemasProvider;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const DEVICE_YANG: &str = r#"
module dev-hv {
  yang-version 1.1;
  namespace "urn:test:dev-hv";
  prefix dh;

  container hypervisor {
    list vm {
      key name;
      leaf name { type string; }
      leaf ip { type string; }
      leaf ready-by { type string; }
    }
  }
}
"#;

const PACKAGE_META_XML: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>vm-nano-pkg</name>
  <package-version>1.0</package-version>
  <ncs-min-version>6.0</ncs-min-version>
  <component>
    <name>vm-nano-main</name>
    <application>
      <python-class-name>vm_nano.main.Main</python-class-name>
    </application>
  </component>
</ncs-package>
"#;

const PACKAGE_YANG: &str = r#"
module vm-nano {
  yang-version 1.1;
  namespace "urn:test:vm-nano-pkg";
  prefix vn;
  import tailf-ncs { prefix ncs; }

  identity vm { base ncs:plan-component-type; }
  identity vm-requested { base ncs:plan-state; }

  ncs:plan-outline vm-plan {
    ncs:component-type "ncs:self" {
      ncs:state "ncs:init";
      ncs:state "ncs:ready";
    }
    ncs:component-type "vn:vm" {
      ncs:state "ncs:init";
      ncs:state "vn:vm-requested" {
        ncs:create {
          ncs:nano-callback;
          ncs:pre-condition {
            ncs:monitor "/vn:allocations/vn:entry[vn:name=$SERVICE/name]" {
              ncs:trigger-expr "ip != ''";
            }
          }
          ncs:post-action-node "/vn:provisioner" {
            ncs:action-name "boot-vm";
            ncs:sync;
          }
        }
        ncs:delete {
          ncs:pre-condition {
            ncs:monitor "/vn:locks/vn:lock[vn:name=$SERVICE/name]" {
              ncs:trigger-on-delete;
            }
          }
        }
      }
      ncs:state "ncs:ready" {
        ncs:create {
          ncs:nano-callback;
        }
        ncs:delete {
          ncs:nano-callback;
        }
      }
    }
  }

  ncs:service-behavior-tree vm-nano-sp {
    ncs:plan-outline-ref "vm-plan";
    ncs:selector {
      ncs:create-component "'vm1'" {
        ncs:component-type-ref "vn:vm";
      }
    }
  }

  container allocations {
    list entry {
      key name;
      leaf name { type string; }
      leaf ip { type string; }
    }
  }

  container locks {
    list lock {
      key name;
      leaf name { type string; }
    }
  }

  container provisioner {
    action boot-vm;
  }

  augment /ncs:services {
    list vm-svc {
      key name;
      ncs:servicepoint "vm-nano-sp";
      uses ncs:service-data;
      uses ncs:nano-plan-data;
      leaf name { type string; }
      leaf device { type string; }
    }
  }
}
"#;

const STATE_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 xmlns:vn="urn:test:vm-nano-pkg"
                 servicepoint="vm-nano-sp"
                 componenttype="vn:vm"
                 state="vn:vm-requested">
  <?set SVC_NAME = {/name}?>
  <?set-root-node {/}?>
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{device}</name>
      <config>
        <hypervisor xmlns="urn:test:dev-hv">
          <vm>
            <name>{$SVC_NAME}-{$COMPONENT}</name>
            <ip>{/vn:allocations/vn:entry[vn:name=$SVC_NAME]/vn:ip}</ip>
          </vm>
        </hypervisor>
      </config>
    </device>
  </devices>
</config-template>
"#;

const READY_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{/device}</name>
      <config>
        <hypervisor xmlns="urn:test:dev-hv">
          <vm>
            <name>{$VM_KEY}</name>
            <ready-by>{$READY_BY}</ready-by>
          </vm>
        </hypervisor>
      </config>
    </device>
  </devices>
</config-template>
"#;

fn ok<T, E: Display>(r: Result<T, E>, ctx: &str) -> T {
    r.unwrap_or_else(|e| panic!("{ctx}: {e}"))
}

fn some<T>(o: Option<T>, ctx: &str) -> T {
    o.unwrap_or_else(|| panic!("expected Some for {ctx}"))
}

fn dp(text: &str) -> DataPath {
    ok(DataPath::parse(text), text)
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
        let output = ok(
            std::process::Command::new("python3")
                .args(["-c", code])
                .output(),
            "python3 required",
        );
        assert!(
            output.status.success(),
            "python3 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let mut paths = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("python")];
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

struct DiskWorkDir(PathBuf);

impl DiskWorkDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        // Short base: the Python VM Unix socket lives here and its path is length-limited
        // (cargo-mutants copies the tree under a long temporary path).
        let dir = std::env::temp_dir().join(format!("npe-{tag}-{}-{n}", std::process::id()));
        ok(fs::create_dir_all(&dir), "create test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for DiskWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HvSchemas {
    dev: Arc<YangContext>,
}

impl SchemasProvider for HvSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        (device == "hv0").then(|| Arc::clone(&self.dev))
    }
    fn profile(&self, _device: &str) -> Option<String> {
        Some("test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        vec!["hv0".to_owned()]
    }
}

struct BootExecutor {
    runs: Arc<Mutex<Vec<String>>>,
}

impl PostActionExecutor for BootExecutor {
    fn execute(&self, item: &SideEffectItem) -> Result<Option<String>, String> {
        self.runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{}:{}", item.component_name, item.action_name));
        Ok(Some("ok".to_owned()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_nano_package_yang_template_python_end_to_end() {
    let work = DiskWorkDir::new("e2e");
    let pkg_dir = work.path().join("vm-nano-pkg");
    let yang_dir = pkg_dir.join("src/yang");
    let tmpl_dir = pkg_dir.join("templates");
    let py_dir = pkg_dir.join("python/vm_nano");
    let state_dir = work.path().join("state");
    let log_file = work.path().join("py_events.log");

    ok(fs::create_dir_all(&yang_dir), "mkdir yang");
    ok(fs::create_dir_all(&tmpl_dir), "mkdir templates");
    ok(fs::create_dir_all(&py_dir), "mkdir py");
    ok(fs::create_dir_all(&state_dir), "mkdir state");

    ok(
        fs::write(pkg_dir.join("package-meta-data.xml"), PACKAGE_META_XML),
        "write meta",
    );
    ok(
        fs::write(yang_dir.join("vm-nano.yang"), PACKAGE_YANG),
        "write yang",
    );
    ok(
        fs::write(tmpl_dir.join("vm-requested.xml"), STATE_TEMPLATE_XML),
        "write template",
    );
    ok(
        fs::write(tmpl_dir.join("vm-ready.xml"), READY_TEMPLATE_XML),
        "write ready template",
    );
    ok(fs::write(py_dir.join("__init__.py"), ""), "write init");

    let py_main = format!(
        r#"from pathlib import Path
import ncs
from ncs.application import Application, NanoService, PlanComponent

LOG_FILE = Path({log_path:?})

def _record(line):
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")

class VmReadyNano(NanoService):
    @NanoService.create
    def cb_nano_create(self, tctx, root, service, plan, component, state, proplist, component_proplist):
        pc = PlanComponent(service, component, "vn:vm")
        pc.append_state(state)
        pc.set_reached(state)
        svc_name = str(service.name)
        vm_key = svc_name + "-" + component
        tvars = ncs.template.Variables()
        tvars.add("VM_KEY", vm_key)
        tvars.add("READY_BY", "python-nano")
        tmpl = ncs.template.Template(service)
        tmpl.apply("vm-ready", tvars)
        _record("py_create:" + svc_name + ":" + component + ":" + state)
        return proplist + [("ready_seen", vm_key)]

    @NanoService.delete
    def cb_nano_delete(self, tctx, root, service, plan, component, state, proplist, component_proplist):
        _record("py_delete:" + component + ":" + state)
        return proplist

class Main(Application):
    def setup(self):
        self.register_nano_service("vm-nano-sp", "vn:vm", "ncs:ready", VmReadyNano)
"#,
        log_path = log_file.to_string_lossy()
    );
    ok(fs::write(py_dir.join("main.py"), py_main), "write main.py");

    // 1. Load the package with the real Package loader!
    let package = ok(Package::do_load(&pkg_dir), "load package");
    assert_eq!(package.name(), "vm-nano-pkg");
    assert_eq!(package.yang_models().len(), 1);
    assert_eq!(package.templates().len(), 2);

    // 2. Compile YANG schema (embedded tailf-ncs + package YANG) and device schema.
    let builder = ok(
        NcsModelSource::embedded().add_to_builder(ContextBuilder::new()),
        "ncs models",
    );
    let builder = ok(builder.add_file(&package.yang_models()[0]), "pkg yang");
    let svc_schema = Arc::new(ok(builder.compile(), "compile svc schema"));
    let dev_schema = Arc::new(ok(
        ok(
            ContextBuilder::new().add_module_text(DEVICE_YANG, FormatSource::Yang),
            "dev yang",
        )
        .compile(),
        "compile dev schema",
    ));

    // 3. Start real PythonBridge VM for the package.
    let py = env_python();
    let cfg = ConfigBridge {
        state_directory: state_dir,
        program_python: py.program.clone(),
        python_bridge_paths: py.paths.clone(),
        request_timeout: Duration::from_secs(10),
        ..ConfigBridge::default()
    };
    let bridge = ok(PythonBridge::start(cfg).await, "start python bridge");
    let vm_def = DefinitionVm {
        name: "vm-nano-test".to_owned(),
        packages: vec!["vm-nano-pkg".to_owned()],
        python_path: vec![pkg_dir.join("python")],
        components: vec![PythonComponent {
            package: "vm-nano-pkg".to_owned(),
            component: "vm-nano-main".to_owned(),
            class_name: "vm_nano.main.Main".to_owned(),
            startup_phase: None,
        }],
        command: None,
        callback_model: CallbackModel::Threading,
    };
    let vm_id = ok(bridge.launch_vm(vm_def).await, "launch vm");

    // Wait for the Python VM to finish `setup()` and register the nano-service callback.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if !bridge.nano_services_recorded().is_empty()
            && bridge.vms_state().iter().any(|s| {
                s.id == vm_id
                    && !s.components.is_empty()
                    && s.components
                        .iter()
                        .all(|c| c.status == VmComponentStatus::Starts)
            })
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Python VM nano registration"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. Wire templates + Python external nano callbacks into NanoEngine.
    let models = ok(extract_nano_models(&svc_schema), "extract models");
    let callbacks = Arc::new(NanoCallbackRegistry::new());
    for pt in package.templates() {
        let xml = ok(fs::read_to_string(pt.file()), "read template");
        let parsed = Arc::new(ok(Template::parse(pt.name(), &xml), "parse template"));
        if parsed.componenttype().is_some() {
            ok(
                callbacks.register_template(parsed),
                "register nano template",
            );
        } else {
            callbacks.register_named_template(parsed);
        }
    }
    for rec in bridge.nano_services_recorded() {
        let cb = bridge.nano_callback_for(&rec.point, &rec.componenttype, &rec.state);
        callbacks.register_external(&rec.point, &rec.componenttype, &rec.state, cb);
    }

    let schemas: Arc<dyn SchemasProvider> = Arc::new(HvSchemas {
        dev: Arc::clone(&dev_schema),
    });
    let mut engine = NanoEngine::new(models, callbacks, schemas).with_max_reactive_chain(2);

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <devices xmlns="http://tail-f.com/ns/ncs">
                <device><name>hv0</name></device>
              </devices>
              <services xmlns="http://tail-f.com/ns/ncs">
                <vm-svc xmlns="urn:test:vm-nano-pkg">
                  <name>web01</name>
                  <device>hv0</device>
                </vm-svc>
              </services>
            </data>"#,
            &DecodingOptions::default(),
        ),
        "decode service data",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));

    let inst = IdInstance::from_path(&dp("/tailf-ncs:services/vm-nano:vm-svc[name='web01']"));

    // Scenario A: create -> stops before `vm-requested`, kicker installed.
    let out = ok(
        engine.create_or_update(&inst, "vm-nano-sp", &data, &mut configs, false),
        "create",
    );
    assert_eq!(
        some(
            some(out.plan.component("vm-nano:vm", "vm1"), "vm1").state(INIT_STATE),
            "init"
        )
        .status,
        PlanStatus::Reached
    );
    assert_eq!(
        some(
            some(out.plan.component("vm-nano:vm", "vm1"), "vm1").state("vm-nano:vm-requested"),
            "vm-requested"
        )
        .status,
        PlanStatus::NotReached
    );
    assert_eq!(engine.kickers().for_instance(&inst).len(), 1);

    // Scenario B: external transaction writes allocation -> dry-run first (no post-action!).
    let before_alloc = data.clone();
    ok(
        data.define_text(
            &dp("/vm-nano:allocations/entry[name='web01']/ip"),
            "192.0.2.10",
        ),
        "allocate ip",
    );
    let dry = ok(
        engine.create_or_update(&inst, "vm-nano-sp", &data, &mut configs, true),
        "dry-run",
    );
    assert!(dry.enqueued_side_effects.is_empty());
    assert!(engine.side_effect_queue().items().is_empty());
    assert!(dry.render_dry_run().contains("skipped (dry-run)"));

    // Scenario C: reactive re-deploy -> template runs for `vm-requested`, sync post-action queued ->
    // post-action executes -> reactive re-deploy -> Python `cb_nano_create` runs -> `self` `ready`!
    let alloc_diff = ok(diff(&before_alloc, &data), "diff");
    let react = ok(
        engine.on_data_commit(&data, &alloc_diff, &mut configs),
        "reactive commit",
    );
    assert_eq!(react.evaluations.len(), 1);
    assert_eq!(
        some(
            some(
                some(engine.plan(&inst), "plan").component("vm-nano:vm", "vm1"),
                "vm1"
            )
            .state("vm-nano:vm-requested"),
            "vm-requested"
        )
        .post_action_status,
        PostActionStatus::CreateInit
    );

    let pa_runs = Arc::new(Mutex::new(Vec::new()));
    let exec = BootExecutor {
        runs: Arc::clone(&pa_runs),
    };
    let (pa_out, pa_react) = ok(
        engine.process_side_effects(&exec, &data, &mut configs),
        "process side effects",
    );
    assert_eq!(pa_out.len(), 1);
    assert!(pa_out[0].succeeded);
    assert_eq!(pa_react.evaluations.len(), 1);
    let ready_plan = some(engine.plan(&inst), "plan");
    assert_eq!(
        some(
            some(
                ready_plan.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "ready"
        )
        .status,
        PlanStatus::Reached,
        "plan failed: {:?}",
        ready_plan.error_message
    );
    // Both template (`ip`) AND Python callback (`ready-by`) wrote to device `hv0`!
    assert_eq!(
        configs["hv0"]
            .obtain(&dp("/dev-hv:hypervisor/vm[name='web01-vm1']/ip"))
            .and_then(|v| v.value())
            .map(|v| v.canonical_form())
            .as_deref(),
        Some("192.0.2.10")
    );
    assert_eq!(
        configs["hv0"]
            .obtain(&dp("/dev-hv:hypervisor/vm[name='web01-vm1']/ready-by"))
            .and_then(|v| v.value())
            .map(|v| v.canonical_form())
            .as_deref(),
        Some("python-nano")
    );

    // Scenario D: delete with lock -> `ready` unwinds (Python `cb_nano_delete` runs!), becomes zombie ->
    // `force-back-track` clears zombie & empties per-state FASTMAP memory!
    ok(
        data.create(&dp("/vm-nano:locks/lock[name='web01']")),
        "add lock",
    );
    let del = ok(engine.delete(&inst, &data, &mut configs, false), "delete");
    assert!(del.is_zombie);
    assert!(engine.zombies().contains_key(&inst));
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-hv:hypervisor/vm[name='web01-vm1']/ready-by"))
            .is_none()
    );
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-hv:hypervisor/vm[name='web01-vm1']/ip"))
            .is_some()
    );

    let forced = ok(
        engine.zombie_action(
            &inst,
            ZombieAction::ForceBackTrack { goal: None },
            &data,
            &mut configs,
        ),
        "force-back-track",
    );
    assert!(forced.fully_deleted);
    assert!(engine.zombies().is_empty());
    assert!(engine.memory().instances().is_empty());
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-hv:hypervisor/vm[name='web01-vm1']"))
            .is_none()
    );

    let py_log = ok(fs::read_to_string(&log_file), "read py log");
    assert!(py_log.contains("py_create:web01:vm1:"), "{py_log}");
    assert!(py_log.contains("py_delete:vm1:"), "{py_log}");

    bridge.stop().await;
}
