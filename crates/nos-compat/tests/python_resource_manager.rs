//! Integration tests for WP-F3-4: gRPC Resource Manager RPCs (`AllocateId`, `ReadIdAllocation`,
//! `AllocateIp`, `ReadIpAllocation`) and `CODE_ERREUR_RESOURCE_EXHAUSTED` over `PythonBridge`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::meta_package::CallbackModel;
use nos_compat::python_bridge::{
    ConfigBridge, DefinitionVm, PythonBridge, VERSION_PROTOCOL, VmState, VmStatus,
};
use nos_data::path::DataPath;
use nos_services::errors::ServiceError;
use nos_services::memory::IdInstance;
use nos_services::resource_manager::id_pool::{IdPoolConfig, IdRange};
use nos_services::resource_manager::ip_pool::{IpFamily, IpPoolConfig};
use nos_services::resource_manager::overlay::AllocationOverlay;
use nos_services::resource_manager::{AllocationStrategy, ResourceManagerState, ShrinkPolicy};
use nos_services::servicepoint::{
    CallbackContext, FutureCallback, KeyBatch, NodeDescription, NodeKind, ServiceTransactionAccess,
    TemplateParameters,
};

const LIMIT: Duration = Duration::from_secs(30);

const VM_SCRIPT: &str = r#"import os
import sys
import threading
import time
import grpc
from ncs._proto import pont_python_pb2 as pb
from ncs._proto import pont_python_pb2_grpc as pbg

ADRESSE = os.environ["NOS_PONT_ADRESSE"]
CIBLE = ADRESSE if ADRESSE.startswith("unix:") else "unix:" + ADRESSE
JETON = os.environ["NOS_PONT_JETON"]
VM = os.environ["NOS_VM_NOM"]
META = (("nos-jeton", JETON),)

_PARENT = os.getppid()
def _watch():
    while True:
        time.sleep(0.5)
        if os.getppid() != _PARENT:
            os._exit(0)
threading.Thread(target=_watch, daemon=True).start()

canal = grpc.insecure_channel(
    CIBLE,
    options=[("grpc.default_authority", "localhost")],
)
stub = pbg.ServerStub(canal)

def ctx(tx=0):
    return pb.Context(vm=VM, transaction=tx)

hello = stub.Hello(
    pb.BonjourDemande(version_protocole=1, vm=VM, packages=["pkg-rm"]),
    metadata=META,
    timeout=15,
)
assert hello.error.code == 0, f"Hello error: {hello.error}"

stub.RecordPoint(
    pb.EnregistrerPointDemande(context=ctx(0), point="rm-sp", class_name="pkg.RmSvc"),
    metadata=META,
    timeout=15,
)

import queue
outgoing = queue.Queue()
outgoing.put(pb.MessageVm(opening=pb.OuvertureFlux(vm=VM)))

def out_iter():
    while True:
        item = outgoing.get()
        if item is None:
            return
        yield item

stream = stub.Callbacks(out_iter(), metadata=META)

for msg in stream:
    which = msg.WhichOneof("body")
    if which == "stop":
        outgoing.put(None)
        os._exit(0)
    if which == "create":
        tx = msg.create.context.transaction
        props = []

        # 1. Unallocated reads return present=False.
        r0 = stub.ReadIdAllocation(
            pb.ReadIdAllocationDemande(context=ctx(tx), pool="vlans", allocation_id="v-1"),
            metadata=META,
            timeout=10,
        )
        assert r0.error.code == 0 and not r0.present

        ip0 = stub.ReadIpAllocation(
            pb.ReadIpAllocationDemande(context=ctx(tx), pool="p2p-v4", allocation_id="net-1"),
            metadata=META,
            timeout=10,
        )
        assert ip0.error.code == 0 and not ip0.present

        # 2. AllocateId auto + idempotent + requested_id.
        a1 = stub.AllocateId(
            pb.AllocateIdDemande(context=ctx(tx), pool="vlans", allocation_id="v-1"),
            metadata=META,
            timeout=10,
        )
        assert a1.error.code == 0
        props.append(("v1", str(a1.value)))

        a1_idem = stub.AllocateId(
            pb.AllocateIdDemande(context=ctx(tx), pool="vlans", allocation_id="v-1"),
            metadata=META,
            timeout=10,
        )
        assert a1_idem.error.code == 0 and a1_idem.value == a1.value

        a2 = stub.AllocateId(
            pb.AllocateIdDemande(
                context=ctx(tx),
                pool="vlans",
                allocation_id="v-req",
                has_requested_id=True,
                requested_id=101,
            ),
            metadata=META,
            timeout=10,
        )
        assert a2.error.code == 0 and a2.value == 101
        props.append(("v_req", str(a2.value)))

        r1 = stub.ReadIdAllocation(
            pb.ReadIdAllocationDemande(context=ctx(tx), pool="vlans", allocation_id="v-1"),
            metadata=META,
            timeout=10,
        )
        assert r1.error.code == 0 and r1.present and r1.value == a1.value

        # 3. PoolExhausted -> CODE_ERREUR_RESOURCE_EXHAUSTED (9) + PoolExhaustedError.
        ex = stub.AllocateId(
            pb.AllocateIdDemande(context=ctx(tx), pool="vlans", allocation_id="v-3"),
            metadata=META,
            timeout=10,
        )
        assert ex.error.code == pb.CODE_ERREUR_RESOURCE_EXHAUSTED, f"got {ex.error}"
        assert ex.error.class_name == "PoolExhaustedError"
        props.append(("exhausted_cls", ex.error.class_name))

        # 4. PoolNotFound -> CODE_ERREUR_DATA (1) + PoolNotFoundError.
        nf = stub.AllocateId(
            pb.AllocateIdDemande(context=ctx(tx), pool="no-such-pool", allocation_id="x"),
            metadata=META,
            timeout=10,
        )
        assert nf.error.code == pb.CODE_ERREUR_DATA
        assert nf.error.class_name == "PoolNotFoundError"
        props.append(("notfound_cls", nf.error.class_name))

        # 5. RequestedAlreadyAllocated / OwnerMismatch -> CODE_ERREUR_CONFLICT (2) + AllocationConflictError.
        cf = stub.AllocateId(
            pb.AllocateIdDemande(
                context=ctx(tx),
                pool="vlans",
                allocation_id="v-conflict",
                has_requested_id=True,
                requested_id=101,
            ),
            metadata=META,
            timeout=10,
        )
        assert cf.error.code == pb.CODE_ERREUR_CONFLICT
        assert cf.error.class_name == "AllocationConflictError"
        props.append(("conflict_cls", cf.error.class_name))

        # 6. AllocateIp IPv4 + requested_prefix + IPv6 + ReadIpAllocation.
        ip1 = stub.AllocateIp(
            pb.AllocateIpDemande(
                context=ctx(tx),
                pool="p2p-v4",
                allocation_id="net-1",
                prefix_len=30,
            ),
            metadata=META,
            timeout=10,
        )
        assert ip1.error.code == 0
        props.append(("ip1", ip1.prefix))

        ip_req = stub.AllocateIp(
            pb.AllocateIpDemande(
                context=ctx(tx),
                pool="p2p-v4",
                allocation_id="net-req",
                prefix_len=30,
                requested_prefix="10.10.0.12/30",
            ),
            metadata=META,
            timeout=10,
        )
        assert ip_req.error.code == 0 and ip_req.prefix == "10.10.0.12/30"
        props.append(("ip_req", ip_req.prefix))

        ip6 = stub.AllocateIp(
            pb.AllocateIpDemande(
                context=ctx(tx),
                pool="wan-v6",
                allocation_id="v6-1",
                prefix_len=64,
            ),
            metadata=META,
            timeout=10,
        )
        assert ip6.error.code == 0 and ip6.prefix == "2001:db8:100::/64"
        props.append(("ip6", ip6.prefix))

        ip_read = stub.ReadIpAllocation(
            pb.ReadIpAllocationDemande(context=ctx(tx), pool="p2p-v4", allocation_id="net-req"),
            metadata=META,
            timeout=10,
        )
        assert ip_read.error.code == 0 and ip_read.present and ip_read.prefix == "10.10.0.12/30"

        # 7. Invalid prefix_len (> 255) -> ResourceError.
        bad_len = stub.AllocateIp(
            pb.AllocateIpDemande(
                context=ctx(tx),
                pool="p2p-v4",
                allocation_id="bad-len",
                prefix_len=300,
            ),
            metadata=META,
            timeout=10,
        )
        assert bad_len.error.code == pb.CODE_ERREUR_DATA
        assert bad_len.error.class_name == "ResourceError"

        # 8. Protocol bounds: oversized pool (> 256) -> gRPC RESOURCE_EXHAUSTED;
        #    unknown transaction -> gRPC FAILED_PRECONDITION.
        try:
            stub.AllocateId(
                pb.AllocateIdDemande(context=ctx(tx), pool="p" * 300, allocation_id="x"),
                metadata=META,
                timeout=10,
            )
            raise AssertionError("expected RESOURCE_EXHAUSTED")
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.RESOURCE_EXHAUSTED

        try:
            stub.AllocateId(
                pb.AllocateIdDemande(context=ctx(999999), pool="vlans", allocation_id="x"),
                metadata=META,
                timeout=10,
            )
            raise AssertionError("expected FAILED_PRECONDITION")
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.FAILED_PRECONDITION

        success = pb.SuccesRappel()
        for k, v in props:
            success.properties.add(name=k, value=v)
        outgoing.put(pb.MessageVm(response=pb.ReponseRappel(id_demande=msg.id_demande, success=success)))
"#;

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
            "python3 must import grpc & google.protobuf: {}",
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

struct OverlayAccess {
    overlay: Arc<Mutex<AllocationOverlay>>,
    owner: IdInstance,
}

impl ServiceTransactionAccess for OverlayAccess {
    fn read<'a>(&'a self, _: &'a str) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async { Ok(None) })
    }
    fn write<'a>(&'a self, _: &'a str, _: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn create<'a>(&'a self, _: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(&'a self, _: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn exists<'a>(&'a self, _: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>> {
        Box::pin(async { Ok(false) })
    }
    fn list_keys<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a [String]>,
        _: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>> {
        Box::pin(async { Ok(KeyBatch::default()) })
    }
    fn schema<'a>(
        &'a self,
        _: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>> {
        Box::pin(async {
            Ok(NodeDescription {
                name: "root".to_owned(),
                namespace: "urn:test".to_owned(),
                kind: NodeKind::Container,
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
        _: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn allocate_id<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
        requested: Option<u64>,
    ) -> FutureCallback<'a, Result<u64, ServiceError>> {
        Box::pin(async move {
            let mut guard = self
                .overlay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .allocate_id(Some(&self.owner), pool, key, requested)
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn read_id_allocation<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
    ) -> FutureCallback<'a, Result<Option<u64>, ServiceError>> {
        Box::pin(async move {
            let mut guard = self
                .overlay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .read_id(pool, key)
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn allocate_ip<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
        prefix_len: u8,
        requested: Option<&'a str>,
    ) -> FutureCallback<'a, Result<String, ServiceError>> {
        Box::pin(async move {
            let mut guard = self
                .overlay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .allocate_ip(Some(&self.owner), pool, key, prefix_len, requested)
                .map(|p| p.to_string())
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn read_ip_allocation<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async move {
            let mut guard = self
                .overlay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .read_ip(pool, key)
                .map(|opt| opt.map(|p| p.to_string()))
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
}

async fn wait_ready(bridge: &PythonBridge, vm: &str) -> VmState {
    let start = Instant::now();
    loop {
        if let Some(st) = bridge.vms_state().into_iter().find(|s| s.id.name() == vm)
            && st.status == VmStatus::Ready
        {
            return st;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "VM {vm} not ready: {:?}",
            bridge.vms_state()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test]
async fn grpc_resource_manager_rpcs_and_error_codes_work_end_to_end() {
    assert_eq!(
        VERSION_PROTOCOL, 1,
        "additive extension must preserve VERSION_PROTOCOL = 1"
    );

    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("nos-f3-grpc-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etat")).unwrap_or_else(|e| panic!("temp dir: {e}"));
    let script = root.join("vm_rm.py");
    fs::write(&script, VM_SCRIPT).unwrap_or_else(|e| panic!("script: {e}"));

    let py = env_python();
    let cfg = ConfigBridge {
        state_directory: root.join("etat"),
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
        waiting_relaunch_max: Duration::from_millis(400),
        failures_before_failed: 3,
        max_memory_mib: None,
        python_bridge_paths: py.paths.clone(),
        max_simultaneous_callbacks: 4,
        max_message_size: 4 << 20,
        max_log_line_size: 1024,
        max_log_throughput: 200,
    };

    let bridge = tokio::time::timeout(LIMIT, PythonBridge::start(cfg))
        .await
        .unwrap_or_else(|_| panic!("start timeout"))
        .unwrap_or_else(|e| panic!("start error: {e}"));

    let def = DefinitionVm {
        name: "vm-rm".to_owned(),
        packages: vec!["pkg-rm".to_owned()],
        python_path: Vec::new(),
        callback_model: CallbackModel::Threading,
        components: Vec::new(),
        command: Some(vec![
            py.program.clone(),
            "-B".to_owned(),
            script.display().to_string(),
        ]),
    };
    tokio::time::timeout(LIMIT, bridge.launch_vm(def))
        .await
        .unwrap_or_else(|_| panic!("launch timeout"))
        .unwrap_or_else(|e| panic!("launch error: {e}"));
    let _ = wait_ready(&bridge, "vm-rm").await;

    // Wait briefly until `RecordPoint("rm-sp")` is registered.
    let callback = bridge.callback_for("rm-sp");

    // Build an `AllocationOverlay` with a 2-ID pool (`100..=101`), an IPv4 `/28`, and an IPv6 `/56`.
    let id_cfg = IdPoolConfig {
        name: "vlans".to_owned(),
        ranges: vec![IdRange::new(100, 101).unwrap_or_else(|| panic!("range"))],
        exclusions: Vec::new(),
        strategy: AllocationStrategy::FirstFit,
        shrink_policy: ShrinkPolicy::Reject,
    };
    let ip4_cfg = IpPoolConfig::from_cidr_strings(
        "p2p-v4",
        IpFamily::V4,
        &["10.10.0.0/28".to_owned()],
        &[],
        ShrinkPolicy::Reject,
    )
    .unwrap_or_else(|e| panic!("ip4_cfg: {e}"));
    let ip6_cfg = IpPoolConfig::from_cidr_strings(
        "wan-v6",
        IpFamily::V6,
        &["2001:db8:100::/56".to_owned()],
        &[],
        ShrinkPolicy::Reject,
    )
    .unwrap_or_else(|e| panic!("ip6_cfg: {e}"));
    let state = ResourceManagerState::from_configs_and_persisted(
        vec![id_cfg],
        vec![ip4_cfg, ip6_cfg],
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap_or_else(|e| panic!("rm state: {e}"));

    let owner = IdInstance::from_path(
        &DataPath::parse("/example:vpn[name='acme']").unwrap_or_else(|e| panic!("path: {e}")),
    );
    let mut ov = AllocationOverlay::new(state);
    ov.begin_instance_pass(&owner);
    let overlay = Arc::new(Mutex::new(ov));
    let access = Arc::new(OverlayAccess {
        overlay: Arc::clone(&overlay),
        owner: owner.clone(),
    });

    let start = Instant::now();
    let result = loop {
        let ctx = CallbackContext {
            point: "rm-sp".to_owned(),
            service_path: "/example:vpn[name='acme']".to_owned(),
            properties: Vec::new(),
            access: access.clone(),
            traceparent: None,
            timeout: None,
        };
        match callback.create(ctx).await {
            Ok(res) => break res,
            Err(nos_services::servicepoint::ExternalCallbackError::Absent)
                if start.elapsed() < Duration::from_secs(5) =>
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Err(err) => panic!("callback.create failed: {err:?}"),
        }
    };

    let props: BTreeMap<String, String> = result.properties.into_iter().collect();
    assert_eq!(props.get("v1").map(String::as_str), Some("100"));
    assert_eq!(props.get("v_req").map(String::as_str), Some("101"));
    assert_eq!(
        props.get("exhausted_cls").map(String::as_str),
        Some("PoolExhaustedError")
    );
    assert_eq!(
        props.get("notfound_cls").map(String::as_str),
        Some("PoolNotFoundError")
    );
    assert_eq!(
        props.get("conflict_cls").map(String::as_str),
        Some("AllocationConflictError")
    );
    assert_eq!(props.get("ip1").map(String::as_str), Some("10.10.0.0/30"));
    assert_eq!(
        props.get("ip_req").map(String::as_str),
        Some("10.10.0.12/30")
    );
    assert_eq!(
        props.get("ip6").map(String::as_str),
        Some("2001:db8:100::/64")
    );

    let _ = tokio::time::timeout(LIMIT, bridge.stop()).await;
    let _ = fs::remove_dir_all(&root);
}
