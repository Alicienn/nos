//! End-to-end compatibility target Python API conformance tests against the project Rust `PythonBridge`
//! and real `nos-yang` / `nos-data` / `nos-services` (`ServicePointRegistry` + `SandboxAccess`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_compat::errors::CompatError;
use nos_compat::meta_package::CallbackModel;
use nos_compat::python_bridge::{
    ActionParam, ActionRequest, ConfigBridge, DefinitionVm, PythonBridge, PythonComponent,
    ValidationRequest,
};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::path::DataPath;
use nos_services::memory::IdInstance;
use nos_services::servicepoint::{
    ChangeContext, Implementation, OperationModification, ServicePointRegistry,
};
use nos_services::template::evaluation::{SchemasProvider, TemplateContext};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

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

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target-pc"))
            .join("pc");
        let dir = base.join(format!("{}-{n}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("e"))
            .unwrap_or_else(|e| panic!("create workdir {}: {e}", dir.display()));
        Self(dir)
    }

    fn state(&self) -> PathBuf {
        self.0.join("e")
    }

    fn write_package(&self, pkg: &str, code: &str) -> PathBuf {
        let py_root = self.0.join("py");
        let mod_dir = py_root.join(pkg);
        fs::create_dir_all(&mod_dir).unwrap_or_else(|e| panic!("create pkg dir: {e}"));
        fs::write(mod_dir.join("__init__.py"), "").unwrap_or_else(|e| panic!("write init: {e}"));
        fs::write(mod_dir.join("main.py"), code).unwrap_or_else(|e| panic!("write main: {e}"));
        py_root
    }

    fn config(&self) -> ConfigBridge {
        let py = env_python();
        ConfigBridge {
            state_directory: self.state(),
            program_python: py.program.clone(),
            emulated_ncs_version: "6.1.21".to_owned(),
            connection_timeout: Duration::from_secs(10),
            new_session_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(15),
            action_timeout: Duration::from_secs(15),
            stop_timeout: Duration::from_secs(2),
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
        }
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vm_def(name: &str, pkg: &str, py_root: PathBuf, class_name: &str) -> DefinitionVm {
    DefinitionVm {
        name: name.to_owned(),
        packages: vec![pkg.to_owned()],
        python_path: vec![py_root],
        callback_model: CallbackModel::Threading,
        components: vec![PythonComponent {
            package: pkg.to_owned(),
            component: "main".to_owned(),
            class_name: class_name.to_owned(),
            startup_phase: None,
        }],
        command: None,
    }
}

async fn wait_components_started(bridge: &PythonBridge, vm_name: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if bridge.vms_state().iter().any(|v| {
            v.id.name() == vm_name
                && !v.components.is_empty()
                && v.components
                    .iter()
                    .all(|c| c.status == nos_compat::python_bridge::VmComponentStatus::Starts)
        }) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "VM {vm_name} did not finish setup: {:?}",
            bridge.vms_state()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_stop_and_stop_vm_both_invoke_teardown() {
    let dir = WorkDir::new("td");
    let marker_stop = dir.0.join("td-stop.txt");
    let marker_reload = dir.0.join("td-reload.txt");
    let code = format!(
        r#"
from pathlib import Path
from ncs.application import Application

class AppStop(Application):
    def teardown(self):
        Path({stop:?}).write_text("stopped", encoding="utf-8")

class AppReload(Application):
    def teardown(self):
        Path({reload:?}).write_text("reloaded", encoding="utf-8")
"#,
        stop = marker_stop.to_string_lossy(),
        reload = marker_reload.to_string_lossy()
    );
    let py_root = dir.write_package("tdpkg", &code);
    let bridge = PythonBridge::start(dir.config())
        .await
        .unwrap_or_else(|e| panic!("start bridge: {e}"));

    let id_stop = bridge
        .launch_vm(vm_def("v1", "tdpkg", py_root.clone(), "tdpkg.main.AppStop"))
        .await
        .unwrap_or_else(|e| panic!("launch v1: {e}"));
    let id_reload = bridge
        .launch_vm(vm_def("v2", "tdpkg", py_root, "tdpkg.main.AppReload"))
        .await
        .unwrap_or_else(|e| panic!("launch v2: {e}"));
    wait_components_started(&bridge, id_stop.name()).await;
    wait_components_started(&bridge, id_reload.name()).await;

    // Package reload path (`stop_vm`) runs teardown.
    bridge
        .stop_vm(&id_reload)
        .await
        .unwrap_or_else(|e| panic!("stop_vm: {e}"));
    assert_eq!(
        fs::read_to_string(&marker_reload).ok().as_deref(),
        Some("reloaded")
    );

    // Server shutdown path (`stop`) also runs teardown.
    bridge.stop().await;
    assert_eq!(
        fs::read_to_string(&marker_stop).ok().as_deref(),
        Some("stopped")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_action_validation_and_nano_end_to_end() {
    let dir = WorkDir::new("av");
    let abort_marker = dir.0.join("aborted.txt");
    let code = format!(
        r#"
import threading
from pathlib import Path
import ncs
from ncs.application import Application, NanoService
from ncs.dp import Action, ValidationPoint, ValidationError

class SixAction(Action):
    @Action.action
    def cb_action(self, uinfo, name, kp, input, output, trans):
        output.echo = uinfo.username + ":" + str(input.msg)
        output.items = ["one", "two"]

class FiveAction(Action):
    @Action.action
    def cb_action(self, uinfo, name, kp, input, output):
        output.legacy = "5arg:" + str(name)

class AbortAction(Action):
    def init(self, init_args):
        self._ev = threading.Event()

    @Action.action
    def cb_action(self, uinfo, name, kp, input, output, trans):
        self._ev.wait(60.0)

    def cb_abort(self, uinfo):
        Path({abort:?}).write_text(uinfo.username, encoding="utf-8")
        self._ev.set()

class PortVal(ValidationPoint):
    @ValidationPoint.validate
    def cb_validate(self, tctx, keypath, value, validationpoint):
        if int(value) > 65535 or int(value) < 1:
            raise ValidationError("port out of range")
        return ncs.CONFD_OK

class DummyNano(NanoService):
    @NanoService.create
    def cb_nano_create(self, *args):
        pass

class Main(Application):
    def setup(self):
        self.register_action("a-six", SixAction)
        self.register_action("a-five", FiveAction)
        self.register_action("a-abort", AbortAction, init_args=True)
        self.register_validation("v-port", PortVal)
        self.register_nano_service("nano-s", "ncs:self", "ncs:ready", DummyNano)
"#,
        abort = abort_marker.to_string_lossy()
    );
    let py_root = dir.write_package("avpkg", &code);
    let bridge = PythonBridge::start(dir.config())
        .await
        .unwrap_or_else(|e| panic!("start bridge: {e}"));
    let id = bridge
        .launch_vm(vm_def("vav", "avpkg", py_root, "avpkg.main.Main"))
        .await
        .unwrap_or_else(|e| panic!("launch: {e}"));
    wait_components_started(&bridge, id.name()).await;

    assert_eq!(bridge.actions_recorded().len(), 3);
    assert_eq!(bridge.validations_recorded().len(), 1);
    assert_eq!(bridge.nano_services_recorded().len(), 1);
    assert_eq!(bridge.nano_services_recorded()[0].point, "nano-s");

    let r6 = bridge
        .invoke_action(ActionRequest {
            point: "a-six".into(),
            name: "ping".into(),
            keypath: "/ex:top".into(),
            username: "admin".into(),
            usid: 10,
            user_context: "cli".into(),
            inputs: vec![ActionParam::leaf("msg", "hi")],
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(5)),
        })
        .await
        .unwrap_or_else(|e| panic!("invoke a-six: {e}"));
    let map6: BTreeMap<String, ActionParam> = r6
        .outputs
        .into_iter()
        .map(|p| (p.path.clone(), p))
        .collect();
    assert_eq!(map6["echo"].value.as_deref(), Some("admin:hi"));
    assert!(map6["items"].is_leaf_list);
    assert_eq!(map6["items"].values, vec!["one", "two"]);

    let r5 = bridge
        .invoke_action(ActionRequest {
            point: "a-five".into(),
            name: "legacy-op".into(),
            keypath: "/ex:top".into(),
            username: "admin".into(),
            usid: 11,
            user_context: "cli".into(),
            inputs: Vec::new(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(5)),
        })
        .await
        .unwrap_or_else(|e| panic!("invoke a-five: {e}"));
    assert_eq!(r5.outputs.len(), 1);
    assert_eq!(r5.outputs[0].value.as_deref(), Some("5arg:legacy-op"));

    // Timeout triggers cb_abort(uinfo).
    let timed = bridge
        .invoke_action(ActionRequest {
            point: "a-abort".into(),
            name: "slow".into(),
            keypath: "/ex:top".into(),
            username: "aborted-user".into(),
            usid: 12,
            user_context: "cli".into(),
            inputs: Vec::new(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(1)),
        })
        .await;
    assert!(
        matches!(timed, Err(CompatError::TimeoutExceeded { .. })),
        "expected action timeout and cb_abort, got {timed:?}"
    );
    assert_eq!(
        fs::read_to_string(&abort_marker).ok().as_deref(),
        Some("aborted-user")
    );

    // Validation OK and ValidationError.
    let ok = bridge
        .invoke_validation(ValidationRequest {
            point: "v-port".into(),
            keypath: "/ex:top/port".into(),
            value: "443".into(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(5)),
        })
        .await;
    assert!(ok.is_ok(), "expected validation OK: {ok:?}");

    let bad = bridge
        .invoke_validation(ValidationRequest {
            point: "v-port".into(),
            keypath: "/ex:top/port".into(),
            value: "0".into(),
            access: None,
            traceparent: None,
            timeout: Some(Duration::from_secs(5)),
        })
        .await;
    assert!(
        matches!(&bad, Err(CompatError::ExceptionPython { message, .. }) if message.contains("port out of range")),
        "expected ValidationError: {bad:?}"
    );

    bridge.stop().await;
}

const YANG_TYPES: &str = r#"module pyconf {
  yang-version 1.1;
  namespace "urn:nos-test:pyconf";
  prefix pc;

  identity kind-base;
  identity kind-eth { base kind-base; }
  identity kind-lo { base kind-base; }

  list svc {
    key "name";
    leaf name { type string; }
    container global-conf {
      leaf X { type string; }
    }
    leaf mode {
      type enumeration {
        enum alpha { value 10; }
        enum beta { value 20; }
      }
    }
    leaf flags {
      type bits {
        bit fast { position 0; }
        bit jumbo { position 70; }
      }
    }
    leaf blob { type binary; }
    leaf iface-kind { type identityref { base kind-base; } }
    leaf ref-path { type instance-identifier { require-instance false; } }
    leaf enabled { type empty; }
    container opt-box {
      presence "enabled";
      leaf note { type string; }
    }
    leaf-list tags { type string; }
  }
}"#;

struct DummySchemas(Arc<YangContext>);

impl SchemasProvider for DummySchemas {
    fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
        Some(Arc::clone(&self.0))
    }
    fn profile(&self, _device: &str) -> Option<String> {
        Some("test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        Vec::new()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_maagic_real_yang_types_and_pre_post_modification() {
    let dir = WorkDir::new("my");
    let log_file = dir.0.join("trace.txt");
    let code = format!(
        r#"
from pathlib import Path
import ncs
from ncs.application import Application, Service

class MySvc(Service):
    @Service.pre_modification
    def cb_pre_modification(self, tctx, op, kp, root, proplist):
        with open({trace:?}, "a", encoding="utf-8") as f:
            f.write("pre:%d:%s\n" % (op, kp))
        return proplist

    @Service.create
    def cb_create(self, tctx, root, service, proplist):
        assert service.mode.string == "beta", ("mode.string", service.mode)
        assert service.mode.value == 20, ("mode.value", service.mode)
        service.mode = 10
        assert service.mode.string == "alpha", ("mode after 10", service.mode)
        assert service.blob == b"\x01\x02\x03", ("blob", repr(service.blob))
        service.blob = b"hello"
        assert service.blob == b"hello", ("blob2", repr(service.blob))
        assert service.flags.is_bit_set(70) is True, ("flags", repr(service.flags))
        assert service.iface_kind == "pyconf:kind-eth", ("iface_kind", repr(service.iface_kind))
        assert service.ref_path == "/pyconf:svc[name='s1']", ("ref_path", repr(service.ref_path))
        assert bool(service.enabled) is False, ("enabled0", bool(service.enabled))
        service.enabled.create()
        assert bool(service.enabled) is True, ("enabled1", bool(service.enabled))
        assert bool(service.opt_box) is False, ("opt_box0", bool(service.opt_box))
        service.opt_box.create()
        assert bool(service.opt_box) is True, ("opt_box1", bool(service.opt_box))
        assert list(service.tags) == ["t1", "t2"], ("tags0", list(service.tags))
        service.tags = ["t3"]
        assert list(service.tags) == ["t3"], ("tags1", list(service.tags))
        service["global-conf"]["X"] = "via-bracket"
        assert service["global-conf"]["X"] == "via-bracket", ("bracket", repr(service["global-conf"]["X"]))
        with open({trace:?}, "a", encoding="utf-8") as f:
            f.write("create:%s:%s\n" % (service._path, dict(proplist).get("done", "")))
        return proplist + [("done", "1")]

    @Service.post_modification
    def cb_post_modification(self, tctx, op, kp, root, proplist):
        with open({trace:?}, "a", encoding="utf-8") as f:
            f.write("post:%d:%s\n" % (op, kp))
        return proplist

class Main(Application):
    def setup(self):
        self.register_service("pc-sp", MySvc)
"#,
        trace = log_file.to_string_lossy()
    );
    let py_root = dir.write_package("mypkg", &code);
    let bridge = PythonBridge::start(dir.config())
        .await
        .unwrap_or_else(|e| panic!("start bridge: {e}"));
    let id = bridge
        .launch_vm(vm_def("vmy", "mypkg", py_root, "mypkg.main.Main"))
        .await
        .unwrap_or_else(|e| panic!("launch: {e}"));
    wait_components_started(&bridge, id.name()).await;

    let schema = Arc::new(
        ContextBuilder::new()
            .add_module_text(YANG_TYPES, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("add module: {e}"))
            .compile()
            .unwrap_or_else(|e| panic!("compile: {e}")),
    );
    let xml = r#"<svc xmlns="urn:nos-test:pyconf" xmlns:pc="urn:nos-test:pyconf">
        <name>s1</name>
        <mode>beta</mode>
        <flags>jumbo</flags>
        <blob>AQID</blob>
        <iface-kind>kind-eth</iface-kind>
        <ref-path>/pc:svc[pc:name='s1']</ref-path>
        <tags>t1</tags>
        <tags>t2</tags>
    </svc>"#;
    let data = decoder_xml(&schema, xml.as_bytes(), &DecodingOptions::default())
        .unwrap_or_else(|e| panic!("decode xml: {e}"));
    let instance =
        DataPath::parse("/pyconf:svc[name='s1']").unwrap_or_else(|e| panic!("parse path: {e}"));
    let provider: Arc<dyn SchemasProvider> = Arc::new(DummySchemas(Arc::clone(&schema)));

    let registry = ServicePointRegistry::new();
    registry
        .record_external_callback("pc-sp", bridge.callback_for("pc-sp"))
        .unwrap_or_else(|e| panic!("record_external_callback: {e}"));

    let id_instance = IdInstance::from_path(&instance);
    let ctx = TemplateContext::new(&data, instance, provider);
    let impl_cb = registry
        .obtain("pc-sp")
        .unwrap_or_else(|e| panic!("obtain: {e}"));
    let _effects = match &impl_cb {
        Implementation::Callback(cb) => cb
            .create(&ctx)
            .unwrap_or_else(|e| panic!("service create failed: {e}")),
        Implementation::OnlyTemplate(_) => panic!("expected external callback"),
    };
    // Commit staged proplist and run a second create to verify proplist persistence & UPDATE op.
    registry.notify_committed(Some("pc-sp"), &id_instance, false);
    let _effects2 = match &impl_cb {
        Implementation::Callback(cb) => cb
            .create(&ctx)
            .unwrap_or_else(|e| panic!("second service create failed: {e}")),
        Implementation::OnlyTemplate(_) => panic!("expected external callback"),
    };

    let trace = fs::read_to_string(&log_file).unwrap_or_else(|e| panic!("read trace: {e}"));
    let lines: Vec<&str> = trace.lines().collect();
    assert_eq!(lines.len(), 6, "expected 2x (pre, create, post): {lines:?}");
    assert!(lines[0].starts_with("pre:0:"), "{lines:?}");
    assert!(
        lines[1].ends_with(":"),
        "first create has empty proplist: {lines:?}"
    );
    assert!(lines[2].starts_with("post:0:"), "{lines:?}");
    assert!(
        lines[3].starts_with("pre:1:"),
        "second pre has NCS_SERVICE_UPDATE (1): {lines:?}"
    );
    assert!(
        lines[4].ends_with(":1"),
        "second create receives persisted proplist: {lines:?}"
    );
    assert!(lines[5].starts_with("post:1:"), "{lines:?}");

    // Also verify direct pre_modification with OperationModification::Deletion crosses the bridge.
    let _unused = ChangeContext {
        point: "pc-sp".into(),
        operation: OperationModification::Deletion,
        service_path: "/pyconf:svc{s1}".into(),
        properties: Vec::new(),
        access: Arc::new(
            // Use the callback directly via a minimal no-op only to check Deletion op code on next call.
            NoopAccess,
        ),
        traceparent: None,
        timeout: Some(Duration::from_secs(5)),
    };
    bridge
        .callback_for("pc-sp")
        .pre_modification(_unused)
        .await
        .unwrap_or_else(|e| panic!("pre_modification Deletion: {e}"));
    let trace2 = fs::read_to_string(&log_file).unwrap_or_else(|e| panic!("read trace2: {e}"));
    assert!(
        trace2.contains("pre:2:/pyconf:svc{s1}"),
        "expected NCS_SERVICE_DELETE (2): {trace2}"
    );

    bridge.stop().await;
}

struct NoopAccess;

impl nos_services::servicepoint::ServiceTransactionAccess for NoopAccess {
    fn read<'a>(
        &'a self,
        _path: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<Option<String>, nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(None) })
    }
    fn write<'a>(
        &'a self,
        _path: &'a str,
        _value: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<(), nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn create<'a>(
        &'a self,
        _path: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<(), nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(
        &'a self,
        _path: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<(), nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn exists<'a>(
        &'a self,
        _path: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<bool, nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(false) })
    }
    fn list_keys<'a>(
        &'a self,
        _path: &'a str,
        _since: Option<&'a [String]>,
        _batch_size: u32,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<nos_services::servicepoint::KeyBatch, nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(nos_services::servicepoint::KeyBatch::default()) })
    }
    fn schema<'a>(
        &'a self,
        _path: &'a str,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<nos_services::servicepoint::NodeDescription, nos_services::errors::ServiceError>,
    > {
        Box::pin(async {
            Ok(nos_services::servicepoint::NodeDescription {
                name: String::new(),
                namespace: String::new(),
                kind: nos_services::servicepoint::NodeKind::Other,
                type_yang: None,
                keys: Vec::new(),
                children: Vec::new(),
                presence: false,
                config: true,
            })
        })
    }
    fn apply_template<'a>(
        &'a self,
        _parameters: &'a nos_services::servicepoint::TemplateParameters,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<(), nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn validate<'a>(
        &'a self,
    ) -> nos_services::servicepoint::FutureCallback<
        'a,
        Result<Vec<String>, nos_services::errors::ServiceError>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }
}
