"""compatibility target conformance tests for the `ncs` Python API.

Covers every point of the specification: Application lifecycle and registrations,
Service callbacks and op constants, Action (6-arg, 5-arg, outputs, cb_abort),
ValidationPoint (CONFD_OK, ValidationError), maagic (bracket access, enums,
binary, bits, identityref, instance-identifier, presence, empty, choice case
containers, full LeafList operations, _path/_parent), MAAPI (OPERATIONAL db,
apply_params forms, copy_tree, all shared_* variants, ncs.error.Error and
confd_errno), Templates (relative paths and pkg:name), and Divers
(get_ned_id, PlanComponent, ncs.experimental, ncs.cdb)."""

import base64
import json
import os
import re
import site
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import google.protobuf
import grpc
import pytest

import ncs
import ncs.application
import ncs.cdb
import ncs.dp
import ncs.error
import ncs.experimental
import ncs.log
import ncs.maagic
import ncs.maapi
import ncs.template
from ncs._proto import pont_python_pb2 as problem

SUFFIX = "non pris en charge par NOS"
PYTHON_ROOT = str(Path(__file__).resolve().parent.parent)
TIMEOUT = 5

_STEP = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')


def _canonical(path):
    path = str(path)
    if path in ("", "/"):
        return "/"
    out = []
    module = None
    for m in _STEP.finditer(path):
        name = m.group(1)
        if ":" in name:
            module, name = name.split(":", 1)
        out.append("/%s:%s%s" % (module, name, m.group(2) or ""))
    return "".join(out)


class _Data(dict):
    def __contains__(self, path):
        return dict.__contains__(self, _canonical(path))

    def __getitem__(self, path):
        return dict.__getitem__(self, _canonical(path))

    def __setitem__(self, path, value):
        dict.__setitem__(self, _canonical(path), value)

    def __delitem__(self, path):
        dict.__delitem__(self, _canonical(path))

    def get(self, path, default=None):
        return dict.get(self, _canonical(path), default)

    def pop(self, path, *default):
        return dict.pop(self, _canonical(path), *default)


class _Model(dict):
    def get(self, path, default=None):
        return dict.get(self, _canonical(path), default)


_NS = {"ex": "urn:nos-test:ex", "ox": "urn:nos-test:ox", "ncs": "urn:nos-test:ncs", "sv": "urn:nos-test:sv"}


def _rich_model():
    m = {}

    def n(path, kind, type_yang="", children=(), keys=(), presence=False, config=True, enums=(), bits=()):
        canon = _canonical(path)
        module, name = canon.rsplit("/", 1)[-1].split(":", 1)
        m[canon] = {
            "name": name,
            "namespace": _NS[module],
            "kind": kind,
            "type_yang": type_yang,
            "keys": list(keys),
            "children": list(children),
            "presence": presence,
            "config": config,
            "enums": list(enums),
            "bits": list(bits),
        }

    m["/"] = {
        "name": "",
        "namespace": "",
        "kind": "autre",
        "type_yang": "",
        "keys": [],
        "children": ["ex:top", "sv:svc", "ncs:devices"],
        "presence": False,
        "config": True,
    }
    n("/ex:top", "conteneur", children=[
        "port", "enabled", "keep_alive", "state", "perms", "payload", "kind", "target-ref",
        "flag", "pres", "tags", "nums", "global-conf", "transport", "tcp", "udp",
        "lst", "link", "copy-src", "copy-dst",
    ])
    n("/ex:top/port", "feuille", "uint16")
    n("/ex:top/enabled", "feuille", "boolean")
    n("/ex:top/keep_alive", "feuille", "string")
    n("/ex:top/state", "feuille", "enumeration", enums=[("up", 1), ("down", 2), ("testing", 5)])
    n("/ex:top/perms", "feuille", "bits", bits=[("read", 0), ("write", 1), ("admin", 65)])
    n("/ex:top/payload", "feuille", "binary")
    n("/ex:top/kind", "feuille", "identityref")
    n("/ex:top/target-ref", "feuille", "instance-identifier")
    n("/ex:top/flag", "feuille", "empty")
    n("/ex:top/pres", "conteneur", children=["note"], presence=True)
    n("/ex:top/pres/note", "feuille", "string")
    n("/ex:top/tags", "liste_de_feuilles", "string")
    n("/ex:top/nums", "liste_de_feuilles", "uint16")
    n("/ex:top/global-conf", "conteneur", children=["X", "max-rate"])
    n("/ex:top/global-conf/X", "feuille", "string")
    n("/ex:top/global-conf/max-rate", "feuille", "uint32")
    n("/ex:top/transport", "autre", "choice", children=["tcp-case", "udp-case"])
    n("/ex:top/transport/tcp-case", "autre", "case", children=["tcp"])
    n("/ex:top/transport/udp-case", "autre", "case", children=["udp"])
    for base in ("/ex:top/tcp", "/ex:top/transport/tcp-case/tcp"):
        n(base, "conteneur", children=["port"])
        n(base + "/port", "feuille", "uint16")
    for base in ("/ex:top/udp", "/ex:top/transport/udp-case/udp"):
        n(base, "conteneur", children=["port"])
        n(base + "/port", "feuille", "uint16")
    n("/ex:top/lst", "liste", keys=["name"], children=["name", "port"])
    n("/ex:top/lst/name", "feuille", "string")
    n("/ex:top/lst/port", "feuille", "uint16")
    n("/ex:top/link", "liste", keys=["a", "b"], children=["a", "b", "cost"])
    n("/ex:top/link/a", "feuille", "string")
    n("/ex:top/link/b", "feuille", "string")
    n("/ex:top/link/cost", "feuille", "uint16")
    for side in ("copy-src", "copy-dst"):
        n("/ex:top/" + side, "conteneur", children=["leaf-a", "sub-p", "items", "tags"])
        n("/ex:top/" + side + "/leaf-a", "feuille", "string")
        n("/ex:top/" + side + "/sub-p", "conteneur", children=["v"], presence=True)
        n("/ex:top/" + side + "/sub-p/v", "feuille", "uint16")
        n("/ex:top/" + side + "/items", "liste", keys=["k"], children=["k", "val"])
        n("/ex:top/" + side + "/items/k", "feuille", "string")
        n("/ex:top/" + side + "/items/val", "feuille", "string")
        n("/ex:top/" + side + "/tags", "liste_de_feuilles", "string")

    n("/sv:svc", "liste", keys=["name"], children=["name", "global-conf", "vlan"])
    n("/sv:svc/name", "feuille", "string")
    n("/sv:svc/vlan", "feuille", "uint16")
    n("/sv:svc/global-conf", "conteneur", children=["X"])
    n("/sv:svc/global-conf/X", "feuille", "string")

    n("/ncs:devices", "conteneur", children=["device"])
    d = "/ncs:devices/device"
    n(d, "liste", keys=["name"], children=["name", "device-type", "config"])
    n(d + "/name", "feuille", "string")
    n(d + "/device-type", "conteneur", children=["cli", "netconf"])
    n(d + "/device-type/cli", "conteneur", children=["ned-id"])
    n(d + "/device-type/cli/ned-id", "feuille", "identityref")
    n(d + "/device-type/netconf", "conteneur", children=["ned-id"])
    n(d + "/device-type/netconf/ned-id", "feuille", "identityref")
    n(d + "/config", "conteneur", children=["ex:top"])
    return m


def _keys_of(faux, path):
    base = _canonical(path) + "{"
    end_re = re.compile(r'((?:"[^"]*"|[^}])*)\}')
    seen = []
    for k in list(faux.data):
        if k.startswith(base):
            m = end_re.match(k, len(base))
            values = [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', m.group(1))]
            if values not in seen:
                seen.append(values)
    return seen


def _prepare(faux, data=None):
    faux.load_model(_rich_model())
    faux._model = _Model(faux._model)
    faux.data = _Data()
    faux.transactions_service = set()

    def exists(path):
        c = _canonical(path)
        return c in faux.data or any(k.startswith(c + "/") or k.startswith(c + "{") for k in list(faux.data))

    faux._exists = exists

    def delete(request, context):
        response = problem.SupprimerReponse()
        c = _canonical(request.path)
        if not exists(c):
            return faux._error(response, "DONNEES", "l'element n'existe pas")
        for k in [k for k in list(faux.data) if k == c or k.startswith(c + "/") or k.startswith(c + "{")]:
            del faux.data[k]
        return response

    faux._rpc_Delete = delete

    def list_entries(request, context):
        all_keys = _keys_of(faux, request.path)
        start = 0
        if request.HasField("since"):
            since = list(request.since.values)
            start = all_keys.index(since) + 1 if since in all_keys else len(all_keys)
        batch = min(request.batch_size or 1000, 1000)
        chunk = all_keys[start:start + batch]
        response = problem.ListerClesReponse(sequence=start + batch < len(all_keys))
        for vals in chunk:
            response.keys.add().values.extend(vals)
        if response.sequence:
            response.resumption.values.extend(chunk[-1])
        return response

    faux._rpc_ListKeys = list_entries

    def schema_rpc(request, context):
        response = problem.SchemaReponse()
        without_keys = re.sub(r'\{(?:"[^"]*"|[^}])*\}', "", request.path)
        desc = faux._model.get(without_keys)
        if desc is None:
            return faux._error(response, "DONNEES", "noeud inconnu")
        kinds = {
            "autre": problem.NODE_KIND_OTHER,
            "conteneur": problem.NODE_KIND_CONTAINER,
            "liste": problem.NODE_KIND_LIST,
            "feuille": problem.NODE_KIND_LEAF,
            "liste_de_feuilles": problem.NODE_KIND_LEAF_LIST,
        }
        node = response.node
        node.name = desc.get("name", without_keys.rsplit("/", 1)[-1])
        node.namespace = desc.get("namespace", "")
        node.kind = kinds[desc.get("kind", "autre")]
        node.type_yang = desc.get("type_yang", "")
        node.keys.extend(desc.get("keys", []))
        node.children.extend(desc.get("children", []))
        node.presence = bool(desc.get("presence", False))
        node.config = bool(desc.get("config", True))
        for ename, eval_int in desc.get("enums", ()):
            node.enums.add(name=ename, value=eval_int)
        for bname, bpos in desc.get("bits", ()):
            node.bits.add(name=bname, position=bpos)
        return response

    faux._rpc_Schema = schema_rpc

    exclusives = {_canonical("/ex:top/tcp"): _canonical("/ex:top/udp"), _canonical("/ex:top/udp"): _canonical("/ex:top/tcp")}
    orig_create = faux._rpc_Create

    def create_with_excl(request, context):
        c = _canonical(request.path)
        for prefix, other in exclusives.items():
            if c == prefix or c.startswith(prefix + "/"):
                for k in [k for k in list(faux.data) if k == other or k.startswith(other + "/")]:
                    del faux.data[k]
        return orig_create(request, context)

    faux._rpc_Create = create_with_excl

    for path, val in (data or {}).items():
        faux.data[path] = val


def _bridge_paths():
    paths = []
    for mod, top in ((grpc, "grpc"), (google.protobuf, "google")):
        p = Path(mod.__file__).resolve()
        while p.name != top:
            p = p.parent
        paths.append(str(p.parent))
    paths.append(site.getusersitepackages())
    return paths


def _wait(cond, timeout=TIMEOUT, msg="condition"):
    deadline = time.monotonic() + timeout
    while True:
        val = cond()
        if val:
            return val
        if time.monotonic() > deadline:
            raise AssertionError("timeout waiting for %s" % msg)
        time.sleep(0.02)


def _wait_response(faux, req_id, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    with faux._cond:
        while True:
            for r in faux.callback_responses:
                if int(r.get("id_demande", 0)) == req_id:
                    return r
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("no response for request %s" % req_id)
            faux._cond.wait(rem)


_VM_HEADER = """\
import json as _json
import os as _os
import threading as _threading
import time as _time
import ncs
from ncs.application import Application, Service, NanoService
from ncs.dp import Action, ValidationPoint, ValidationError

_LOCK = _threading.Lock()

def note(kind, **fields):
    fields["kind"] = kind
    with _LOCK:
        with open(_os.environ["NOS_TEST_OUT"], "a", encoding="utf-8") as f:
            f.write(_json.dumps(fields, default=repr) + "\\n")
"""


class _TestVm:
    def __init__(self, faux, folder, code, components):
        self.faux = faux
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.out = self.folder / "events.jsonl"
        self.out.write_text("", encoding="utf-8")
        self.err = self.folder / "stderr.txt"
        pkg = self.folder / "pkg" / "python" / "confpkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "main.py").write_text(_VM_HEADER + textwrap.dedent(code), encoding="utf-8")

        def hello(request, context):
            rep = problem.BonjourReponse(
                version_protocole=1,
                emulated_ncs_version="6.1.21",
                delai_nouvelle_session_ms=30000,
                delai_requete_ms=30000,
                delai_action_ms=30000,
                delai_arret_ms=1000,
                max_simultaneous_callbacks=8,
                max_message_size=16 * 1024 * 1024,
                max_log_line_size=8192,
                delai_ouverture_flux_ms=10000,
                periode_surveillance_parent_ms=0,
            )
            for p, c, cls in components:
                rep.components.add(package=p, component=c, class_name=cls)
            return rep

        faux._rpc_Hello = hello
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([PYTHON_ROOT] + _bridge_paths() + [str(self.folder / "pkg" / "python")])
        env["NOS_TEST_OUT"] = str(self.out)
        env["PYTHONUNBUFFERED"] = "1"
        self._errf = open(self.err, "wb")
        self.proc = subprocess.Popen(
            [sys.executable, "-s", "-B", "-c", "import ncs.application as a; a._start_vm()"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self._errf,
            stderr=self._errf,
            cwd=str(self.folder),
        )

    def stderr(self):
        try:
            return self.err.read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError:
            return ""

    def events(self, kind=None):
        lines = [json.loads(l) for l in self.out.read_text(encoding="utf-8").splitlines() if l.strip()]
        return [e for e in lines if kind is None or e["kind"] == kind]

    def ready(self, count=1):
        _wait(lambda: "Callbacks" in self.faux.names(), msg="Callbacks")
        _wait(lambda: self.faux.count_items("ComponentState") >= count, msg="ComponentState")

    def stop_and_wait(self):
        self.faux.send_callback("stop", timeout_ms=1000)
        return self.proc.wait(TIMEOUT)

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(5)
        self._errf.close()


@pytest.fixture
def run_vm(bridge_environment, tmp_path):
    faux = bridge_environment
    _prepare(faux)
    vms = []

    def launch(code, components=(("confpkg", "main", "confpkg.main.Main"),)):
        vm = _TestVm(faux, tmp_path / ("vm%d" % len(vms)), code, components)
        vms.append(vm)
        return vm

    yield launch
    for vm in vms:
        vm.kill()


# =============================================================================================
# 1. Application, logging, registrations, nano-service, teardown
# =============================================================================================


def test_application_log_multi_args_and_teardown(fake_server, run_vm):
    vm = run_vm("""
        class Main(Application):
            def setup(self):
                self.log.info("hello ", "world ", 42)
                self.info("app-", "multi-", 7)
                try:
                    raise RuntimeError("boom-exc")
                except RuntimeError:
                    self.log.exception("caught: ", "err")
                note("setup")

            def teardown(self):
                note("teardown")
    """)
    vm.ready()
    _wait(lambda: any("caught: err" in j["message"] for j in fake_server.fields("Log")), msg="log")
    msgs = [j["message"] for j in fake_server.fields("Log")]
    assert any(m == "hello world 42" for m in msgs), msgs
    assert any(m == "app-multi-7" for m in msgs), msgs
    exc_msgs = [m for m in msgs if "caught: err" in m]
    assert len(exc_msgs) == 1
    assert exc_msgs[0].count("boom-exc") == 1
    assert vm.stop_and_wait() == 0
    assert len(vm.events("teardown")) == 1


def test_register_nano_service_create_delete_and_plan_component(fake_server, run_vm):
    vm = run_vm("""
        from ncs.application import PlanComponent

        class MyNano(NanoService):
            def init(self, init_args):
                self._tag = init_args

            @NanoService.create
            def cb_nano_create(self, tctx, root, service, plan, component, state, proplist, component_proplist):
                pc = PlanComponent(service, component, self.componenttype)
                pc.append_state(state)
                pc.set_reached(state)
                component_proplist.append(("comp_tag", self._tag))
                note("nano-create", component=component, state=state, status=pc.get_status(state), th=tctx.th)
                return proplist + [("created_by", component)]

            @NanoService.delete
            def cb_nano_delete(self, tctx, root, service, plan, component, state, proplist, component_proplist):
                note("nano-delete", component=component, state=state, th=tctx.th)
                return proplist + [("deleted_by", component)]

        class Main(Application):
            def setup(self):
                self.register_nano_service("nano-pt", "vn:vm", "vn:vm-requested", MyNano, init_args="v1")
                note("registered-nano")
    """)
    vm.ready()
    assert len(vm.events("registered-nano")) == 1
    assert fake_server.fields("ComponentState")[0]["status"] == "COMPONENT_STATUS_STARTS"
    recs = fake_server.fields("RecordNanoService")
    assert len(recs) == 1
    assert recs[0]["point"] == "nano-pt"
    assert recs[0]["componenttype"] == "vn:vm"
    assert recs[0]["state"] == "vn:vm-requested"
    assert recs[0]["has_create"] is True
    assert recs[0]["has_delete"] is True

    # Seed service instance in fake_server and invoke cb_nano_create over the bridge stream.
    _prepare(fake_server, {"/sv:svc{n1}/name": "n1"})
    fake_server._transactions[88001] = {"session": 0, "mode": problem.MODE_ECRITURE, "base": None}
    req_id = fake_server.send_callback(
        "nano",
        context={"vm": fake_server.vm, "transaction": 88001, "traceparent": ""},
        point="nano-pt",
        componenttype="vn:vm",
        component="vm1",
        state="vn:vm-requested",
        service_path="/sv:svc{n1}",
        is_delete=False,
        properties=[{"name": "k", "value": "v"}],
        component_properties=[],
        timeout_ms=5000,
    )
    rep = _wait_response(fake_server, req_id)
    assert "success" in rep, rep
    props = [(p["name"], p["value"]) for p in rep["success"]["properties"]]
    cprops = [(p["name"], p["value"]) for p in rep["success"]["component_properties"]]
    assert ("created_by", "vm1") in props
    assert ("comp_tag", "v1") in cprops

    # Invoke cb_nano_delete over the bridge stream.
    req_id_del = fake_server.send_callback(
        "nano",
        context={"vm": fake_server.vm, "transaction": 88001, "traceparent": ""},
        point="nano-pt",
        componenttype="vn:vm",
        component="vm1",
        state="vn:vm-requested",
        service_path="/sv:svc{n1}",
        is_delete=True,
        properties=[],
        component_properties=[],
        timeout_ms=5000,
    )
    rep_del = _wait_response(fake_server, req_id_del)
    assert "success" in rep_del, rep_del
    assert ("deleted_by", "vm1") in [(p["name"], p["value"]) for p in rep_del["success"]["properties"]]
    assert len(vm.events("nano-create")) == 1
    assert len(vm.events("nano-delete")) == 1


# =============================================================================================
# 2. Service: op constants, pre/post modification, proplist
# =============================================================================================


def test_service_op_constants_and_callbacks(fake_server, run_vm):
    assert ncs.dp.NCS_SERVICE_CREATE == 0
    assert ncs.dp.NCS_SERVICE_UPDATE == 1
    assert ncs.dp.NCS_SERVICE_DELETE == 2

    vm = run_vm("""
        class Svc(Service):
            @Service.pre_modification
            def cb_pre_modification(self, tctx, op, kp, root, proplist):
                note("pre", op=op, kp=str(kp), th=tctx.th)
                return proplist + [("pre_op", str(op))]

            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                service["global-conf"]["X"] = "set-in-create"
                root.top.port = 10022
                note("create", th=tctx.th, path=service._path)
                return proplist + [("created", "yes")]

            @Service.post_modification
            def cb_post_modification(self, tctx, op, kp, root, proplist):
                note("post", op=op, kp=str(kp), th=tctx.th)
                return proplist + [("post_op", str(op))]

        class Main(Application):
            def setup(self):
                self.register_service("svc-pt", Svc)
    """)
    vm.ready()
    fake_server.data["/sv:svc{s1}/name"] = "s1"
    fake_server._transactions[88010] = {"session": 0, "mode": problem.MODE_ECRITURE, "base": None}

    r_pre = _wait_response(fake_server, fake_server.send_callback(
        "modification",
        context={"vm": fake_server.vm, "transaction": 88010, "traceparent": ""},
        phase="PHASE_PRE_MODIFICATION",
        operation="OPERATION_CREATION",
        point="svc-pt",
        service_path="/sv:svc{s1}",
        properties=[{"name": "k", "value": "v"}],
        timeout_ms=5000,
    ))
    assert "success" in r_pre
    assert [(p["name"], p["value"]) for p in r_pre["success"]["properties"]] == [("k", "v"), ("pre_op", "0")]

    r_cr = _wait_response(fake_server, fake_server.send_callback(
        "create",
        context={"vm": fake_server.vm, "transaction": 88010, "traceparent": ""},
        point="svc-pt",
        service_path="/sv:svc{s1}",
        properties=[{"name": "k", "value": "v"}],
        timeout_ms=5000,
    ))
    assert "success" in r_cr
    assert [(p["name"], p["value"]) for p in r_cr["success"]["properties"]] == [("k", "v"), ("created", "yes")]
    assert fake_server.data["/sv:svc{s1}/global-conf/X"] == "set-in-create"
    assert fake_server.data["/ex:top/port"] == "10022"

    r_post = _wait_response(fake_server, fake_server.send_callback(
        "modification",
        context={"vm": fake_server.vm, "transaction": 88010, "traceparent": ""},
        phase="PHASE_POST_MODIFICATION",
        operation="OPERATION_DELETION",
        point="svc-pt",
        service_path="/sv:svc{s1}",
        properties=[],
        timeout_ms=5000,
    ))
    assert "success" in r_post
    assert vm.events("post")[-1]["op"] == ncs.dp.NCS_SERVICE_DELETE


# =============================================================================================
# 3. Action: 6-arg, 5-arg legacy, output assignment, leaf-list, cb_abort
# =============================================================================================


def test_action_6_arg_5_arg_outputs_and_abort(fake_server, run_vm):
    vm = run_vm("""
        class SixArgAction(Action):
            @Action.action
            def cb_action(self, uinfo, name, kp, input, output, trans):
                note("six", user=uinfo.username, name=name, kp=kp,
                     arg=input.target, has_trans=trans is not None)
                output.result = "ok:" + str(input.target)
                output.tags = ["alpha", "beta"]

        class FiveArgAction(Action):
            @Action.action
            def cb_action(self, uinfo, name, kp, input, output):
                note("five", user=uinfo.username, name=name, kp=kp)
                output["status-msg"] = "legacy-ok"

        class SlowAbortAction(Action):
            def init(self, init_args):
                self._stop_ev = _threading.Event()

            @Action.action
            def cb_action(self, uinfo, name, kp, input, output, trans):
                self._stop_ev.wait(5.0)
                output.result = "aborted"

            def cb_abort(self, uinfo):
                note("aborted", user=uinfo.username, usid=uinfo.usid)
                self._stop_ev.set()

        class Main(Application):
            def setup(self):
                self.register_action("act-6", SixArgAction)
                self.register_action("act-5", FiveArgAction)
                self.register_action("act-slow", SlowAbortAction, init_args="init")
    """)
    vm.ready()
    recorded = [c["point"] for c in fake_server.fields("RecordAction")]
    assert sorted(recorded) == ["act-5", "act-6", "act-slow"]

    fake_server._transactions[88020] = {"session": 0, "mode": problem.MODE_LECTURE, "base": None}
    r6 = _wait_response(fake_server, fake_server.send_callback(
        "action",
        context={"vm": fake_server.vm, "transaction": 88020, "traceparent": ""},
        point="act-6",
        name="ping",
        keypath="/ncs:devices/device{ce0}",
        username="alice",
        usid=77,
        user_context="cli",
        inputs=[{"path": "target", "value": "192.0.2.1", "is_leaf_list": False}],
        timeout_ms=5000,
    ))
    assert "success" in r6, r6
    outs = {p["path"]: p for p in r6["success"]["outputs"]}
    assert outs["result"]["value"] == "ok:192.0.2.1"
    assert outs["tags"]["is_leaf_list"] is True
    assert outs["tags"]["values"] == ["alpha", "beta"]
    assert vm.events("six")[0]["has_trans"] is True

    r5 = _wait_response(fake_server, fake_server.send_callback(
        "action",
        context={"vm": fake_server.vm, "transaction": 0, "traceparent": ""},
        point="act-5",
        name="check",
        keypath="/ex:top",
        username="bob",
        usid=78,
        user_context="netconf",
        inputs=[],
        timeout_ms=5000,
    ))
    assert "success" in r5, r5
    outs5 = {p["path"]: p for p in r5["success"]["outputs"]}
    assert outs5["status-msg"]["value"] == "legacy-ok"

    # Trigger cb_abort on timeout.
    req_slow = fake_server.send_callback(
        "action",
        context={"vm": fake_server.vm, "transaction": 0, "traceparent": ""},
        point="act-slow",
        name="long-op",
        keypath="/ex:top",
        username="carol",
        usid=79,
        user_context="cli",
        inputs=[],
        timeout_ms=150,
    )
    _wait(lambda: len(vm.events("aborted")) == 1, msg="cb_abort")
    ab = vm.events("aborted")[0]
    assert ab["user"] == "carol" and ab["usid"] == 79
    r_slow = _wait_response(fake_server, req_slow)
    assert "success" in r_slow


# =============================================================================================
# 4. Validation: ValidationPoint, @ValidationPoint.validate, ValidationError, CONFD_OK
# =============================================================================================


def test_validation_point_ok_and_error(fake_server, run_vm):
    assert ncs.CONFD_OK == 0
    vm = run_vm("""
        class PortValidator(ValidationPoint):
            @ValidationPoint.validate
            def cb_validate(self, tctx, keypath, value, validationpoint):
                note("val", kp=keypath, value=value, vp=validationpoint, th=tctx.th)
                if int(value) < 1024:
                    raise ValidationError("port must be >= 1024")
                return ncs.CONFD_OK

        class Main(Application):
            def setup(self):
                self.register_validation("vp-port", PortValidator)
    """)
    vm.ready()
    assert [c["point"] for c in fake_server.fields("RecordValidation")] == ["vp-port"]

    fake_server._transactions[88030] = {"session": 0, "mode": problem.MODE_LECTURE, "base": None}
    r_ok = _wait_response(fake_server, fake_server.send_callback(
        "validation",
        context={"vm": fake_server.vm, "transaction": 88030, "traceparent": ""},
        point="vp-port",
        keypath="/ex:top/port",
        value="8080",
        timeout_ms=5000,
    ))
    assert "success" in r_ok and r_ok["success"]["validation_code"] == ncs.CONFD_OK

    r_err = _wait_response(fake_server, fake_server.send_callback(
        "validation",
        context={"vm": fake_server.vm, "transaction": 88030, "traceparent": ""},
        point="vp-port",
        keypath="/ex:top/port",
        value="80",
        timeout_ms=5000,
    ))
    assert "error" in r_err
    assert "ValidationError" in r_err["error"]["class_name"]
    assert "port must be >= 1024" in r_err["error"]["message"]


# =============================================================================================
# 5. maagic: bracket access, enums, binary, bits, identityref, instance-identifier,
#    presence, empty, choice container create, LeafList full ops, _path/_parent
# =============================================================================================


def test_maagic_bracket_access_and_underscore_write(fake_server, bridge_environment):
    _prepare(fake_server, {"/sv:svc{s1}/name": "s1", "/ex:top/keep_alive": "old"})
    with ncs.maapi.single_write_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        svc = root.svc["s1"]
        svc["global-conf"]["X"] = "hello-bracket"
        assert svc["global-conf"]["X"] == "hello-bracket"
        assert "global-conf" in svc
        assert "nonexistent" not in svc
        with pytest.raises(KeyError):
            _ = svc["nonexistent"]
        root["ex:top"]["global-conf"]["max-rate"] = 500
        assert root.top.global_conf.max_rate == 500
        del svc["global-conf"]["X"]
        assert svc["global-conf"]["X"] is None
        # YANG leaf containing an underscore can be written and deleted.
        root.top.keep_alive = "updated"
        assert root.top.keep_alive == "updated"
        del root.top.keep_alive
        assert root.top.keep_alive is None


def test_maagic_enum_binary_bits_identityref_instance_id(fake_server, bridge_environment):
    raw_bytes = b"\x00\x01\xfe\xffhello"
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    _prepare(fake_server, {
        "/ex:top/state": "testing",
        "/ex:top/perms": "read admin",
        "/ex:top/payload": b64,
        "/ex:top/kind": "ex:ethernet",
        "/ex:top/target-ref": "/ex:top/lst[name='k1']",
    })
    with ncs.maapi.single_write_trans("admin", "python") as t:
        top = ncs.maagic.get_root(t).top
        # Enum: .string, .value, str(), assign by name or integer, invalid raises ncs.error.Error.
        st = top.state
        assert isinstance(st, ncs.maagic.Enum)
        assert st.string == "testing"
        assert st.value == 5
        assert str(st) == "testing"
        top.state = 2
        assert fake_server.data["/ex:top/state"] == "down"
        assert top.state.string == "down" and top.state.value == 2
        top.state = "up"
        assert top.state.value == 1
        with pytest.raises(ncs.error.Error) as err_info:
            top.state = 999
        assert err_info.value.confd_errno == ncs.ERR_BADTYPE

        # Binary: bytes round-trip.
        assert top.payload == raw_bytes
        assert isinstance(top.payload, bytes)
        top.payload = b"\xde\xad\xbe\xef"
        assert top.payload == b"\xde\xad\xbe\xef"

        # Bits: high bit position (> 63) and bit operations.
        perms = top.perms
        assert isinstance(perms, ncs.maagic.Bits)
        assert perms.is_bit_set(0) is True
        assert perms.is_bit_set(1) is False
        assert perms.is_bit_set(65) is True
        perms.set_bit(1)
        top.perms = perms
        assert top.perms.is_bit_set(1) is True

        # Identityref and instance-identifier.
        assert top.kind == "ex:ethernet"
        assert top.target_ref == "/ex:top/lst[name='k1']"
        top.target_ref = "/ex:top/lst[name='k2']"
        assert fake_server.data["/ex:top/target-ref"] == "/ex:top/lst[name='k2']"


def test_maagic_presence_empty_bool_and_choice_container_create(fake_server, bridge_environment):
    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        top = ncs.maagic.get_root(t).top
        # Empty leaf: bool(), exists(), create(), del.
        assert top.flag.exists() is False
        assert bool(top.flag) is False
        top.flag.create()
        assert top.flag.exists() is True
        assert bool(top.flag) is True
        del top.flag
        assert bool(top.flag) is False

        # Presence container: bool(), exists(), create(), del.
        assert bool(top.pres) is False
        top.pres.create()
        assert bool(top.pres) is True
        assert top.pres.exists() is True
        del top.pres
        assert bool(top.pres) is False

        # Choice: reading returns case name (or None); .create() on case container selects it.
        assert top.transport is None
        top.tcp.create()
        assert top.transport == "tcp-case"
        top.udp.create()
        assert top.transport == "udp-case"


def test_maagic_leaf_list_full_operations_and_path_parent(fake_server, bridge_environment):
    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        top = root.top
        assert top._path == "/ex:top"
        assert top._parent is root

        # Empty LeafList is still a LeafList object.
        tags = top.tags
        assert isinstance(tags, ncs.maagic.LeafList)
        assert tags.exists() is False
        assert len(tags) == 0
        assert list(tags) == []
        assert tags.as_list() == []
        assert "a" not in tags

        # Assigning a Python list directly to an empty leaf-list works.
        top.tags = ["a", "b", "c"]
        assert tags.exists() is True
        assert len(tags) == 3
        assert "b" in tags
        assert list(tags) == ["a", "b", "c"]
        assert tags.as_list() == ["a", "b", "c"]

        # create, del ll[v], remove(v), delete().
        tags.create("d")
        assert len(tags) == 4
        del tags["b"]
        assert "b" not in tags
        tags.remove("c")
        assert tags.as_list() == ["a", "d"]
        tags.delete()
        assert tags.exists() is False
        assert len(tags) == 0

        # Typed leaf-list (uint16).
        top.nums = [10, 20]
        assert list(top.nums) == [10, 20]


# =============================================================================================
# 6. MAAPI: OPERATIONAL db, apply_params(params), copy_tree, all shared_* variants, errors
# =============================================================================================


def test_maapi_operational_db_and_apply_params_single_arg(fake_server, bridge_environment):
    _prepare(fake_server)
    with ncs.maapi.Maapi() as m:
        with ncs.maapi.Session(m, "admin", "python"):
            with m.start_read_trans(db=ncs.OPERATIONAL) as t_op:
                assert t_op.th == fake_server.ids_transactions[-1]
            assert fake_server.fields("OpenTransaction")[-1]["base"] == "BASE_OPERATIONAL"

            with m.start_write_trans(db=ncs.RUNNING) as t:
                t.set_elem("1", "/ex:top/port")
                params = t.get_params().dry_run_native().no_networking().label("lbl").comment("cmt")
                res = t.apply_params(params)
                assert isinstance(res, dict) and "dry-run" in res
                t.apply_params()
    applies = fake_server.fields("Apply")
    assert applies[0]["parameters"]["dry_run"] is True
    assert applies[0]["parameters"]["no_networking"] is True
    assert applies[0]["parameters"]["label"] == "lbl"
    assert applies[0]["parameters"]["comment"] == "cmt"
    assert applies[1]["parameters"]["dry_run"] is False


def test_maapi_copy_tree_and_all_shared_variants(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/ex:top/copy-src/leaf-a": "hello",
        "/ex:top/copy-src/sub-p/v": "42",
        "/ex:top/copy-src/items{k1}/val": "v1",
        "/ex:top/copy-src/tags{t1}": "",
    })
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.copy_tree("/ex:top/copy-src", "/ex:top/copy-dst")
        assert fake_server.data["/ex:top/copy-dst/leaf-a"] == "hello"
        assert fake_server.data["/ex:top/copy-dst/sub-p/v"] == "42"
        assert fake_server.data["/ex:top/copy-dst/items{k1}/val"] == "v1"
        assert "/ex:top/copy-dst/tags{t1}" in fake_server.data

        # All 7 shared_* variants on Transaction and Maapi.
        t.shared_create("/ex:top/lst{s1}")
        t.shared_set_elem(8080, "/ex:top/lst{s1}/port")
        t.shared_set_elem2("8081", "/ex:top/lst{s1}/port")
        t.shared_set_values([("name", "s1"), ("port", 8082)], "/ex:top/lst{s1}")
        t.shared_insert("/ex:top/lst{s2}")
        t.shared_insert("/ex:top/lst{s2}")  # idempotent
        t.shared_copy_tree("/ex:top/lst{s1}", "/ex:top/lst{s3}")
        t.shared_apply_template("tpl-shared", "/ex:top/lst{s1}")

        assert fake_server.data["/ex:top/lst{s1}/port"] == "8082"
        assert "/ex:top/lst{s2}" in fake_server.data
        assert fake_server.data["/ex:top/lst{s3}/port"] == "8082"
        assert fake_server.fields("ApplyTemplate")[-1]["name"] == "tpl-shared"


def test_ncs_error_and_confd_errno(fake_server, bridge_environment):
    assert ncs.ERR_NOEXISTS == 1
    assert ncs.ERR_EXTERNAL == 19
    assert ncs.ERR_TRANSACTION_CONFLICT == 70
    assert issubclass(ncs.maagic.Error, ncs.error.Error)
    assert issubclass(ncs.maapi.ConflictError, ncs.error.Error)

    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        with pytest.raises(ncs.error.Error) as e_noexists:
            t.get_elem("/ex:top/port")
        assert e_noexists.value.confd_errno == ncs.ERR_NOEXISTS

        fake_server.inject_error("Apply", "CONFLIT", "conflict!")
        with pytest.raises(ncs.error.Error) as e_conflict:
            t.apply()
        assert isinstance(e_conflict.value, ncs.maapi.ConflictError)
        assert e_conflict.value.confd_errno == ncs.ERR_TRANSACTION_CONFLICT

        fake_server.inject_error("Write", "EXCEPTION", "external fail")
        with pytest.raises(ncs.error.Error) as e_ext:
            t.set_elem("1", "/ex:top/port")
        assert e_ext.value.confd_errno == ncs.ERR_EXTERNAL


# =============================================================================================
# 7. Templates: relative path and package:name
# =============================================================================================


def test_template_relative_subpath_and_package_qualified(fake_server, bridge_environment):
    _prepare(fake_server, {"/sv:svc{s1}/name": "s1"})
    with ncs.maapi.single_write_trans("admin", "python") as t:
        svc = ncs.maagic.get_node(t, "/sv:svc{s1}")
        v = ncs.template.Variables()
        v.add("HOST", "r1")
        tpl = ncs.template.Template(svc)
        tpl.apply("sub/device-cfg", v)
        tpl.apply("my-pkg:sub/device-cfg", v)
        with pytest.raises(ValueError):
            tpl.apply("bad.xml", v)
    applied = fake_server.fields("ApplyTemplate")
    assert [a["name"] for a in applied] == ["sub/device-cfg", "my-pkg:sub/device-cfg"]


# =============================================================================================
# 8. Divers: get_ned_id, PlanComponent, ncs.experimental, ncs.cdb
# =============================================================================================


def test_divers_experimental_cdb_plan_component_and_ned_id(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/ncs:devices/device{ce0}/name": "ce0",
        "/ncs:devices/device{ce0}/device-type/netconf/ned-id": "cisco-iosxr-nc-7.0:cisco-iosxr-nc-7.0",
    })
    with ncs.maapi.single_read_trans("admin", "python") as t:
        dev = ncs.maagic.get_node(t, "/ncs:devices/device{ce0}")
        assert ncs.application.get_ned_id(dev) == "cisco-iosxr-nc-7.0:cisco-iosxr-nc-7.0"

    pc = ncs.application.PlanComponent("/sv:svc{s1}", "vm1", "vn:vm")
    pc.append_state("ncs:init")
    assert pc.get_status("ncs:init") == "not-reached"
    pc.set_status("ncs:init", "reached")
    assert pc.get_status("ncs:init") == "reached"
    pc.set_failed("ncs:ready")
    assert pc.get_status("ncs:ready") == "failed"

    subscriber = ncs.cdb.Subscriber()
    assert isinstance(subscriber, ncs.cdb.Subscriber)
    assert isinstance(ncs.experimental.Subscriber(), ncs.cdb.Subscriber)

    for fn, label in (
        (lambda: ncs.experimental.DataCallbacks(), "DataCallbacks"),
        (lambda: ncs.experimental.Query(), "Query"),
        (lambda: ncs.cdb.connect(), "connect"),
    ):
        with pytest.raises(NotImplementedError) as info:
            fn()
        assert label in str(info.value)
        assert str(info.value).endswith(SUFFIX)
