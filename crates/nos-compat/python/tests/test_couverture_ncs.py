# -*- coding: utf-8 -*-
"""In-process unit and integration tests for `ncs.application`, `ncs.cdb`, `ncs.maagic` and `ncs.maapi`.

Complements `test_application.py` (which spawns `_start_vm()` in a child process) with direct
in-process execution so that branch coverage (`coverage.py`) and Python mutation testing (`mutmut`)
exercise the full compatibility layer directly.
"""

import base64
import decimal
import sys
import threading
import time
import types

import pytest

import ncs
import ncs._pont as _pont
import ncs.application as app_mod
import ncs.cdb as cdb_mod
import ncs.dp as dp_mod
import ncs.error as err_mod
import ncs.maagic as maagic_mod
import ncs.maapi as maapi_mod
import ncs.template as template_mod
from ncs._proto import pont_python_pb2 as pb


# ---------------------------------------------------------------------------
# Helpers & schema fixture for in-process VM / MAAPI / Maagic tests
# ---------------------------------------------------------------------------

_STEP_BRACE = maagic_mod._SEGMENT


def _canon(path):
    raw = str(path).strip()
    if raw in ("", "/"):
        return "/"
    out = []
    mod = None
    for seg in maagic_mod._split_path_segments(raw):
        m = _STEP_BRACE.match(seg)
        if not m:
            out.append("/" + seg)
            continue
        name, key_text = m.groups()
        if ":" in name:
            p, local = name.split(":", 1)
            if p == "tailf-ncs":
                p = "ncs"
            mod = p
        else:
            local = name
        norm_key = ""
        if key_text:
            if key_text.startswith("{"):
                norm_key = key_text
            else:
                vals = []
                for pm in maagic_mod._PREDICATE.finditer(key_text):
                    vals.append(
                        pm.group(2)
                        if pm.group(2) is not None
                        else maagic_mod._unescape_double_quoted(pm.group(3) or "")
                    )
                norm_key = str(maapi_mod.Key(vals[0] if len(vals) == 1 else tuple(vals)))
        out.append("/%s:%s%s" % (mod, local, norm_key))
    return "".join(out)


class _CanonDict(dict):
    def __contains__(self, path):
        return dict.__contains__(self, _canon(path))

    def __getitem__(self, path):
        return dict.__getitem__(self, _canon(path))

    def __setitem__(self, path, value):
        dict.__setitem__(self, _canon(path), value)

    def __delitem__(self, path):
        dict.__delitem__(self, _canon(path))

    def get(self, path, default=None):
        return dict.get(self, _canon(path), default)


class _CanonModel(dict):
    def get(self, path, default=None):
        return dict.get(self, _canon(path), default)


def _setup_rich_server(fake):
    ns = {"ncs": "urn:nos-test:ncs", "sv": "urn:nos-test:sv", "ex": "urn:nos-test:ex"}
    model = {
        "/": {
            "name": "",
            "namespace": "",
            "kind": "autre",
            "type_yang": "",
            "keys": [],
            "children": ["ncs:devices", "sv:svc", "sv:box", "sv: dest"],
            "presence": False,
            "config": True,
        }
    }
    model["/"]["children"] = ["ncs:devices", "sv:svc", "sv:box", "sv:dest"]

    def add(path, kind, type_yang="", children=(), keys=(), presence=False):
        c = _canon(path)
        mod, local = c.rsplit("/", 1)[-1].split(":", 1)
        model[c] = {
            "name": local,
            "namespace": ns[mod],
            "kind": kind,
            "type_yang": type_yang,
            "keys": list(keys),
            "children": list(children),
            "presence": presence,
            "config": True,
        }

    add("/ncs:devices", "conteneur", children=["device"])
    d = "/ncs:devices/device"
    add(d, "liste", keys=["name"], children=["name", "device-type", "config"])
    add(d + "/name", "feuille", "string")
    kinds = ["cli", "netconf", "generic", "snmp"]
    add(d + "/device-type", "conteneur", children=["ne-type"] + kinds)
    add(d + "/device-type/ne-type", "autre", "choice", children=kinds)
    for g in kinds:
        add(d + "/device-type/ne-type/" + g, "autre", "case", children=[g])
        for b in (d + "/device-type/" + g, d + "/device-type/ne-type/" + g + "/" + g):
            add(b, "conteneur", children=["ned-id"])
            add(b + "/ned-id", "feuille", "identityref")
    add(d + "/config", "conteneur", children=["ex:hostname"])
    add(d + "/config/ex:hostname", "feuille", "string")

    add("/sv:svc", "liste", keys=["name"], children=["name", "vlan", "plan"])
    add("/sv:svc/name", "feuille", "string")
    add("/sv:svc/vlan", "feuille", "uint16")
    add("/sv:svc/plan", "conteneur", children=["component"])
    add("/sv:svc/plan/component", "liste", keys=["type", "name"], children=["type", "name", "state"])
    add("/sv:svc/plan/component/type", "feuille", "string")
    add("/sv:svc/plan/component/name", "feuille", "string")
    add("/sv:svc/plan/component/state", "liste", keys=["name"], children=["name", "status", "when"])
    add("/sv:svc/plan/component/state/name", "feuille", "string")
    add("/sv:svc/plan/component/state/status", "feuille", "string")
    add("/sv:svc/plan/component/state/when", "feuille", "string")

    add("/sv:box", "conteneur", presence=True, children=["flag", "tags", "mode", "items", "ch"])
    add("/sv:box/flag", "feuille", "empty")
    add("/sv:box/tags", "liste_de_feuilles", "string")
    add("/sv:box/mode", "feuille", "enumeration:fast=1,slow=2")
    add("/sv:box/items", "liste", keys=["k"], children=["k", "val"])
    add("/sv:box/items/k", "feuille", "string")
    add("/sv:box/items/val", "feuille", "string")
    add("/sv:box/ch", "autre", "choice", children=["c1"])
    add("/sv:box/ch/c1", "autre", "case", children=["opt-leaf"])
    add("/sv:box/ch/c1/opt-leaf", "feuille", "string")

    add("/sv:dest", "conteneur", presence=True, children=["flag", "tags", "mode", "items", "ch"])
    add("/sv:dest/flag", "feuille", "empty")
    add("/sv:dest/tags", "liste_de_feuilles", "string")
    add("/sv:dest/mode", "feuille", "enumeration:fast=1,slow=2")
    add("/sv:dest/items", "liste", keys=["k"], children=["k", "val"])
    add("/sv:dest/items/k", "feuille", "string")
    add("/sv:dest/items/val", "feuille", "string")
    add("/sv:dest/ch", "autre", "choice", children=["c1"])
    add("/sv:dest/ch/c1", "autre", "case", children=["opt-leaf"])
    add("/sv:dest/ch/c1/opt-leaf", "feuille", "string")

    fake.load_model(model)
    fake._model = _CanonModel(fake._model)
    fake.data = _CanonDict()
    fake.data["/ncs:devices/device{r1}/name"] = "r1"
    fake.data["/ncs:devices/device{r1}/device-type/netconf/ned-id"] = "nc:ned-1"
    fake.data["/ncs:devices/device{r2}/name"] = "r2"
    fake.data["/ncs:devices/device{r2}/device-type/generic/ned-id"] = "gen:ned-1"
    fake.data["/ncs:devices/device{r3}/name"] = "r3"
    fake.data["/ncs:devices/device{r3}/device-type/snmp/ned-id"] = "snmp:ned-1"
    fake.data["/ncs:devices/device{r4}/name"] = "r4"
    fake.data["/sv:svc{s1}/name"] = "s1"
    fake.data["/sv:svc{s1}/vlan"] = "100"

    def exists(path):
        c = _canon(path)
        return c in fake.data or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in list(fake.data)
        )

    fake._exists = exists
    fake.service_tx = set()
    orig_open = fake._rpc_OpenTransaction
    orig_close = fake._rpc_CloseTransaction

    def open_tx(req, ctx):
        if req.WhichOneof("target") == "rattachee_a":
            th = req.rattachee_a
            fake._transactions.setdefault(th, {"session": 0, "mode": pb.MODE_ECRITURE, "base": None})
            fake.service_tx.add(th)
            return pb.OuvrirTransactionReponse(transaction=th)
        return orig_open(req, ctx)

    def close_tx(req, ctx):
        if req.context.transaction in fake.service_tx:
            return pb.FermerTransactionReponse()
        return orig_close(req, ctx)

    def list_keys(req, ctx):
        c = _canon(req.path)
        prefix = c + "{"
        found = []
        seen = set()
        for k in sorted(fake.data):
            if k.startswith(prefix):
                rest = k[len(prefix) :]
                end = rest.find("}")
                if end != -1:
                    vals = maagic_mod._parse_brace_keys(rest[:end])
                    if vals not in seen:
                        seen.add(vals)
                        found.append(vals)
        resp = pb.ListerClesReponse()
        start = 0
        if req.HasField("since") and req.since.values:
            prev = tuple(req.since.values)
            for idx, item in enumerate(found):
                if item == prev:
                    start = idx + 1
                    break
        if len(found) - start > 1 and start == 0:
            batch = found[:1]
            resp.sequence = True
            resp.resumption.values.extend(batch[-1])
        else:
            batch = found[start:]
            resp.sequence = False
        for vals in batch:
            entry = resp.keys.add()
            entry.values.extend(vals)
        return resp

    fake._rpc_OpenTransaction = open_tx
    fake._rpc_CloseTransaction = close_tx
    fake._rpc_ListKeys = list_keys


# ---------------------------------------------------------------------------
# 1. Complete tests for `ncs.cdb`
# ---------------------------------------------------------------------------


def test_cdb_unsupported_entrypoints():
    for fn in (cdb_mod.connect, cdb_mod.start_session, cdb_mod.end_session):
        with pytest.raises(NotImplementedError) as exc:
            fn("arg", k=1)
        assert "non pris en charge par NOS" in str(exc.value)


def test_cdb_path_parsing_and_matching():
    assert cdb_mod._normalize_cdb_prefix(None) is None
    assert cdb_mod._normalize_cdb_prefix("") is None
    assert cdb_mod._normalize_cdb_prefix("ncs") == "ncs"
    assert cdb_mod._normalize_cdb_prefix("tailf-ncs") == "ncs"
    assert cdb_mod._normalize_cdb_prefix("ex") == "ex"

    assert cdb_mod._parse_cdb_steps("") == []
    assert cdb_mod._parse_cdb_steps("/") == []
    # Bracket predicates with single quotes, escaped double quotes and backslashes
    steps = cdb_mod._parse_cdb_steps('/tailf-ncs:devices/device[name="r\\"1\\\\x"]/config/ex:a[k=\'v\']')
    assert steps[0] == ("ncs", "devices", None)
    assert steps[1] == (None, "device", ('r"1\\x',))
    assert steps[3] == ("ex", "a", ("v",))
    # Brace keys
    brace_steps = cdb_mod._parse_cdb_steps('/ncs:devices/device{"r\\"1\\\\x"}/config')
    assert brace_steps[1] == (None, "device", ('r"1\\x',))

    assert cdb_mod._path_matches("/", "/ex:sys/hostname") is True
    assert cdb_mod._path_matches("/", "relative") is False
    assert cdb_mod._path_matches("/ex:a/b/c", "/ex:a/b") is False
    assert cdb_mod._path_matches("/ex:a", "/ex:b") is False
    assert cdb_mod._path_matches("/ex:a", "/other:a") is False
    assert cdb_mod._path_matches("/ncs:devices/device{r1}", "/tailf-ncs:devices/device[name='r1']/config") is True
    assert cdb_mod._path_matches("/ncs:devices/device{r1}", "/tailf-ncs:devices/device[name='r2']/config") is False
    assert cdb_mod._path_matches("/devices/device", "/ncs:devices/device[name='r1']") is True


def test_cdb_subscriber_lifecycle_priorities_and_errors():
    errors = []

    class BadLogger(object):
        def error(self, msg):
            errors.append(msg)
            if "explode-logger" in msg:
                raise RuntimeError("logger broken")

    sub = cdb_mod.Subscriber(log=BadLogger(), name="sub-custom")
    assert sub.name == "sub-custom"
    assert sub.subtype == 1

    with pytest.raises(ValueError):
        sub.register("relative/path")
    with pytest.raises(ValueError):
        sub.register(123)
    with pytest.raises(TypeError):
        sub.register("/ex:sys", iter_obj=object())

    events = []

    class SkipHandler(object):
        def should_iterate(self):
            return False

        def iterate(self, kp, op, oldv, newv, state):
            events.append(("unexpected", kp))
            return ncs.ITER_RECURSE

    class PreFailHandler(object):
        def pre_iterate(self):
            raise RuntimeError("pre boom")

        def iterate(self, kp, op, oldv, newv, state):
            return ncs.ITER_RECURSE

    class MainHandler(object):
        def __init__(self):
            self.post_called = 0

        def should_iterate(self):
            return True

        def pre_iterate(self):
            return {"seen": []}

        def iterate(self, kp, op, oldv, newv, state):
            state["seen"].append((kp, op, oldv, newv))
            if kp == "/ex:sys/subtree":
                return ncs.ITER_CONTINUE
            if kp == "/ex:sys/stop":
                return ncs.ITER_STOP
            return ncs.ITER_RECURSE

        def should_post_iterate(self, state):
            return bool(state["seen"])

        def post_iterate(self, state):
            self.post_called += 1
            events.append(("post", list(state["seen"])))

    class IterFailHandler(object):
        def __init__(self):
            self.post_called = False

        def iterate(self, kp, op, oldv, newv, state):
            raise RuntimeError("iter boom")

        def post_iterate(self, state):
            self.post_called = True

    class PostFailHandler(object):
        def iterate(self, kp, op, oldv, newv, state):
            return ncs.ITER_RECURSE

        def should_post_iterate(self, state):
            return True

        def post_iterate(self, state):
            raise RuntimeError("explode-logger")

    class NoPostHandler(object):
        def __init__(self):
            self.post_called = False

        def iterate(self, kp, op, oldv, newv, state):
            return ncs.ITER_RECURSE

        def should_post_iterate(self, state):
            return False

        def post_iterate(self, state):
            self.post_called = True

    main_h = MainHandler()
    iter_fail = IterFailHandler()
    no_post = NoPostHandler()
    assert sub.register("/ex:sys", iter_obj=SkipHandler(), priority=1) == 1
    assert sub.register("/ex:sys", iter_obj=PreFailHandler(), priority=2) == 2
    assert sub.register("/ex:sys", iter_obj=main_h, priority=5) == 3
    assert sub.register("/ex:other", iter_obj=main_h, priority=10) == 4
    assert sub.register("/ex:fail", iter_obj=iter_fail, priority=6) == 5
    assert sub.register("/ex:postfail", iter_obj=PostFailHandler(), priority=7) == 6
    assert sub.register("/ex:nopost", iter_obj=no_post, priority=8) == 7

    sub.start()
    sub._dispatch(
        [
            ("/unmatched/path", ncs.MOP_CREATED, None, None),
            ("/ex:sys/subtree", ncs.MOP_CREATED, None, None),
            ("/ex:sys/subtree/child", ncs.MOP_VALUE_SET, "1", "2"),
            ("/ex:sys/stop", ncs.MOP_MODIFIED, None, None),
            ("/ex:sys/after-stop", ncs.MOP_DELETED, None, None),
            ("/ex:other/never", ncs.MOP_CREATED, None, None),
            ("/ex:fail/node", ncs.MOP_CREATED, None, None),
            ("/ex:postfail/node", ncs.MOP_CREATED, None, None),
            ("/ex:nopost/node", ncs.MOP_CREATED, None, None),
        ],
        transaction=42,
    )
    sub.stop()
    sub.join(2)

    assert main_h.post_called == 1
    assert iter_fail.post_called is False
    assert no_post.post_called is False
    seen_paths = [item[0] for item in events[0][1]]
    assert seen_paths == ["/ex:sys/subtree", "/ex:sys/stop"]
    assert any("pre_iterate failed" in e for e in errors)
    assert any("iterate failed" in e for e in errors)
    # Dispatch after stop is a safe no-op
    sub._dispatch([("/ex:sys/x", ncs.MOP_CREATED, None, None)])

    # Init failure & dispatch timeout
    init_errors = []

    class InitFailSub(cdb_mod.OperSubscriber):
        def init(self):
            raise RuntimeError("init failed")

        def iterate(self, *args):
            return ncs.ITER_RECURSE

    class LoggerCapture(object):
        def error(self, msg):
            init_errors.append(msg)

    bad_sub = InitFailSub(log=LoggerCapture())
    assert bad_sub.subtype == 4
    bad_sub.start()
    bad_sub.join(2)
    assert any("init failed" in m for m in init_errors)

    # Timeout when subscriber thread never consumes queue
    unstarted = cdb_mod.TwoPhaseSubscriber(name="two-phase", log=LoggerCapture())
    assert unstarted.name == "two-phase"
    unstarted._dispatch([("/a", 1, None, None)], timeout=0.01)
    assert any("timed out" in m for m in init_errors)


# ---------------------------------------------------------------------------
# 2. Complete in-process tests for `ncs.application`
# ---------------------------------------------------------------------------


def test_application_helpers_and_validations(bridge_environment):
    fake = bridge_environment
    _setup_rich_server(fake)

    with pytest.raises(ValueError):
        app_mod._safe_class_name(123)
    with pytest.raises(ValueError):
        app_mod._safe_class_name("x" * 600)
    with pytest.raises(ValueError):
        app_mod._safe_class_name("SingleToken")
    with pytest.raises(ValueError):
        app_mod._safe_class_name("pkg.bad-ident")
    assert app_mod._safe_class_name("pkg.sub.MyApp") == ["pkg", "sub", "MyApp"]

    app = app_mod.Application()
    app.debug("ignored debug")
    app.info("hello info")
    app.warning("hello warn")
    app.error("hello err")
    app.critical("hello crit")
    try:
        raise ValueError("boom-exc")
    except ValueError:
        app.exception("caught:")
    app.exception("no-active-exc")

    log_msgs = [f["message"] for f in fake.fields("Log")]
    assert "ignored debug" not in log_msgs
    assert "hello info" in log_msgs
    assert "caught: boom-exc" in log_msgs
    assert "no-active-exc" in log_msgs

    # Skeleton methods raise NotImplementedError
    for call in (
        lambda: app.register_trans_cb(object),
        lambda: app.register_fun(None, None),
        lambda: app.set_log_level(1),
        lambda: app.set_self_assign_warning(True),
        lambda: app.create_daemon("d"),
        lambda: app.add_running_thread("t"),
        lambda: app.del_running_thread("t"),
        lambda: app.reg_finish(lambda: None),
        lambda: app.unreg_finish(lambda: None),
    ):
        with pytest.raises(NotImplementedError):
            call()

    # Registration validations
    with pytest.raises(ValueError):
        app.register_service("", app_mod.Service)
    with pytest.raises(TypeError):
        app.register_service("sp", object)

    with pytest.raises(TypeError):
        app.register_subscriber(object())
    other_app = app_mod.Application()
    sub = cdb_mod.Subscriber(app=other_app)
    with pytest.raises(ValueError):
        app.register_subscriber(sub)

    with pytest.raises(ValueError):
        app.register_nano_service("", "ct", "st", app_mod.NanoService)
    with pytest.raises(ValueError):
        app.register_nano_service("sp", "", "st", app_mod.NanoService)
    with pytest.raises(ValueError):
        app.register_nano_service("sp", "ct", "", app_mod.NanoService)
    with pytest.raises(TypeError):
        app.register_nano_service("sp", "ct", "st", object)

    with pytest.raises(ValueError):
        app.register_action("", dp_mod.Action)
    with pytest.raises(TypeError):
        app.register_action("ap", object)

    with pytest.raises(ValueError):
        app.register_validation("", dp_mod.ValidationPoint)
    with pytest.raises(TypeError):
        app.register_validation("vp", object)


def test_plan_component_and_device_helpers(bridge_environment):
    fake = bridge_environment
    _setup_rich_server(fake)

    with pytest.raises(ValueError):
        app_mod.PlanComponent(None, "", "ncs:self")
    with pytest.raises(ValueError):
        app_mod.PlanComponent(None, "self", "")

    # String path binding (without backend)
    pc_str = app_mod.PlanComponent("/sv:svc{s1}", "self", "ncs:self")
    assert pc_str.get_status("ncs:init") is None
    with pytest.raises(ValueError):
        pc_str.append_state("")
    with pytest.raises(ValueError):
        pc_str.set_status("ncs:init", "invalid-status")
    pc_str.append_state("ncs:init")
    assert pc_str.get_status("ncs:init") == "not-reached"
    pc_str.set_reached("ncs:init")
    assert pc_str.get_status("ncs:init") == "reached"
    pc_str.set_failed("ncs:ready")
    assert pc_str.get_status("ncs:ready") == "failed"

    # Bound to writable transaction via Maagic node & _NanoPlanView
    with maapi_mod.Maapi() as m:
        m.start_user_session("admin", "system")
        with m.start_write_trans() as t:
            svc_node = maagic_mod.get_node(t, "/sv:svc{s1}")
            pc_node = app_mod.PlanComponent(svc_node, "self", "ncs:self")
            pc_node.append_state("ncs:init")
            pc_node.set_reached("ncs:init")
            assert fake.data["/sv:svc{s1}/plan/component{ncs:self self}/state{ncs:init}/status"] == "reached"

            plan_view = app_mod._NanoPlanView(t, "/sv:svc{s1}")
            pc_view = app_mod.PlanComponent(plan_view, "c1", "sv:comp")
            assert plan_view.get_component("sv:comp", "c1") is pc_view
            pc_view.set_status("sv:st", 1)
            assert pc_view.get_status("sv:st") == "reached"

            # Read-only transaction swallows backend sync error cleanly
            with m.start_read_trans() as rt:
                ro_view = app_mod._NanoPlanView(rt, "/sv:svc{s1}")
                pc_ro = app_mod.PlanComponent(ro_view, "c2", "sv:comp")
                pc_ro.append_state("sv:st")

            # get_device & get_ned_id
            dev_r1 = app_mod.get_device(svc_node, "r1")
            assert app_mod.get_ned_id(dev_r1) == "nc:ned-1"
            dev_r2 = app_mod.get_device(t, "r2")
            assert app_mod.get_ned_id(dev_r2) == "gen:ned-1"
            dev_r3 = app_mod.get_device(t, "r3")
            assert app_mod.get_ned_id(dev_r3) == "snmp:ned-1"
            dev_r4 = app_mod.get_device(t, "r4")
            assert app_mod.get_ned_id(dev_r4) is None

            with pytest.raises(TypeError):
                app_mod.get_device("not-a-node", "r1")
            with pytest.raises(TypeError):
                app_mod.get_ned_id("not-a-node")

    # Service & NanoService property setters + _find_nano_service
    s_inst = app_mod.Service(None, "sp")
    s_inst.log = "custom-log"
    assert s_inst.log == "custom-log"
    assert s_inst.maapi is None
    n_inst = app_mod.NanoService(None, "sp", "ct", "st")
    n_inst.log = "custom-nano-log"
    assert n_inst.log == "custom-nano-log"
    assert n_inst.maapi is None
    assert app_mod._find_nano_service({("sp1", "ct", "st"): n_inst}, "sp1") == ("sp1", "ct", "st")
    assert app_mod._find_nano_service({}, "sp1") is None


def test_start_vm_inprocess_full_dispatch(bridge_environment, monkeypatch):
    fake = bridge_environment
    _setup_rich_server(fake)
    fake._transactions[77] = {"session": 0, "mode": pb.MODE_ECRITURE, "base": None}
    fake.service_tx.add(77)

    abort_events = []
    cdb_events = []
    teardown_called = []
    slow_started = threading.Event()
    slow_release = threading.Event()

    class DemoService(app_mod.Service):
        def init(self, init_args):
            self.tag = init_args["tag"]

        @app_mod.Service.create
        def cb_create(self, tctx, root, service, proplist):
            assert self.maapi is not None
            self.log.info("creating ", service.name)
            return proplist + [("created_by", self.tag)]

        @app_mod.Service.pre_modification
        def cb_pre(self, tctx, op, kp, root, proplist):
            return proplist + [("pre_op", str(op))]

        @app_mod.Service.post_modification
        def cb_post(self, tctx, op, kp, root, proplist):
            return proplist + [("post_op", str(op))]

    class NoCreateService(app_mod.Service):
        pass

    class UnsupportedService(app_mod.Service):
        @app_mod.Service.create
        def cb_create(self, tctx, root, service, proplist):
            raise _pont.unsupported("demo.unsupported")

    class DemoNano(app_mod.NanoService):
        def init(self, init_args):
            self.init_val = init_args

        @app_mod.NanoService.create
        def cb_nano_create(self, tctx, root, service, plan, component, state, proplist, comp_proplist):
            assert self.maapi is not None
            self.log.info("nano-create")
            comp_proplist.append(("cp", "1"))
            return proplist + [("nano", "ok")]

        @app_mod.NanoService.delete
        def cb_nano_delete(self, tctx, root, service, plan, component, state, proplist, comp_proplist):
            return proplist + [("deleted", "yes" if service is None else "present")]

    class NoCreateNano(app_mod.NanoService):
        pass

    class DemoAction(dp_mod.Action):
        def init(self, init_args):
            self.extra = init_args

        @dp_mod.Action.action
        def cb_action(self, uinfo, name, kp, inp, out, trans):
            if inp.mode == "slow":
                slow_started.set()
                slow_release.wait(2)
            out.result = "done-" + str(inp.mode)

        def cb_abort(self, uinfo):
            abort_events.append(uinfo.username)

    class DemoValidator(dp_mod.ValidationPoint):
        def init(self, init_args):
            self.limit = init_args

        @dp_mod.ValidationPoint.validate_with_trans
        def cb_validate(self, tctx, root, kp, value, vp):
            if value == "bad":
                return dp_mod.CONFD_ERR
            return dp_mod.CONFD_OK

    class DemoSub(cdb_mod.Subscriber):
        def iterate(self, kp, op, oldv, newv, state):
            cdb_events.append((kp, op, oldv, newv))
            return ncs.ITER_RECURSE

    class HealthyComp(app_mod.Application):
        def setup(self):
            self.register_service("sp-main", DemoService, init_args={"tag": "v1"})
            self.register_service("sp-nocreate", NoCreateService)
            self.register_service("sp-unsup", UnsupportedService)
            self.register_nano_service("sp-nano", "sv:comp", "sv:ready", DemoNano, init_args="n1")
            self.register_nano_service("sp-nano-empty", "sv:comp", "sv:init", NoCreateNano)
            self.register_action("ap-main", DemoAction, init_args="a1")
            self.register_validation("vp-main", DemoValidator, init_args=10)
            sub = DemoSub(app=self)
            sub.register("/sv:svc", priority=1)
            self.register_subscriber(sub)

        def teardown(self):
            teardown_called.append("healthy")

    class FailingSetupComp(app_mod.Application):
        def setup(self):
            raise RuntimeError("setup failed")

        def teardown(self):
            teardown_called.append("failing-teardown")

    class NotAnApp(object):
        pass

    pkg_mod = types.ModuleType("_inproc_test_pkg")
    pkg_mod.HealthyComp = HealthyComp
    pkg_mod.FailingSetupComp = FailingSetupComp
    pkg_mod.NotAnApp = NotAnApp
    monkeypatch.setitem(sys.modules, "_inproc_test_pkg", pkg_mod)

    def custom_hello(req, ctx):
        resp = pb.BonjourReponse(
            version_protocole=1,
            emulated_ncs_version="6.1.21",
            modele_rappel_demande=pb.CALLBACK_MODEL_MULTIPROCESSING,
            periode_surveillance_parent_ms=200,
            delai_ouverture_flux_ms=2000,
            delai_arret_ms=2000,
            max_simultaneous_callbacks=4,
        )
        for comp_name, cls_name in (
            ("c-bad-name", "SingleName"),
            ("c-not-app", "_inproc_test_pkg.NotAnApp"),
            ("c-fail-setup", "_inproc_test_pkg.FailingSetupComp"),
            ("c-ok", "_inproc_test_pkg.HealthyComp"),
        ):
            c = resp.components.add()
            c.package = "pkg"
            c.component = comp_name
            c.class_name = cls_name
        return resp

    fake._rpc_Hello = custom_hello

    vm_thread = threading.Thread(target=app_mod._start_vm, daemon=True)
    vm_thread.start()
    fake.wait_call("Callbacks", timeout=5)

    def wait_responses(expected_count):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with fake._cond:
                if len(fake.callback_responses) >= expected_count:
                    return list(fake.callback_responses)
            time.sleep(0.02)
        raise AssertionError("timed out waiting for %d responses" % expected_count)

    # 1. Service callbacks: create, pre/post modification, missing pre, unregistered, missing create, unsupported
    fake.send_callback(
        "create",
        context={"vm": fake.vm, "transaction": 77, "traceparent": ""},
        point="sp-main",
        service_path="/sv:svc{s1}",
        properties=[{"name": "p0", "value": "v0"}],
    )
    fake.send_callback(
        "modification",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-main",
        service_path="/sv:svc{s1}",
        phase="PHASE_PRE_MODIFICATION",
        operation="OPERATION_MODIFICATION",
    )
    fake.send_callback(
        "modification",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-main",
        service_path="/sv:svc{s1}",
        phase="PHASE_POST_MODIFICATION",
        operation="OPERATION_DELETION",
    )
    fake.send_callback(
        "modification",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nocreate",
        service_path="/sv:svc{s1}",
        phase="PHASE_PRE_MODIFICATION",
        operation="OPERATION_CREATION",
    )
    fake.send_callback(
        "create",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nocreate",
        service_path="/sv:svc{s1}",
    )
    fake.send_callback(
        "create",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-unsup",
        service_path="/sv:svc{s1}",
    )
    fake.send_callback(
        "create",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-unknown",
        service_path="/sv:svc{s1}",
    )
    wait_responses(7)

    # 2. Nano callbacks: create (by local identity match), delete on missing instance, missing create, missing delete, unknown
    fake.send_callback(
        "nano",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nano",
        componenttype="other-prefix:comp",
        state="other-prefix:ready",
        service_path="/sv:svc{s1}",
        component="c1",
        is_delete=False,
        properties=[{"name": "k", "value": "v"}],
        component_properties=[{"name": "ck", "value": "cv"}],
    )
    fake.send_callback(
        "nano",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nano",
        componenttype="sv:comp",
        state="sv:ready",
        service_path="/sv:svc{absent}",
        component="c1",
        is_delete=True,
    )
    fake.send_callback(
        "nano",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nano-empty",
        componenttype="sv:comp",
        state="sv:init",
        service_path="/sv:svc{s1}",
        component="c1",
        is_delete=True,
    )
    fake.send_callback(
        "nano",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nano-empty",
        componenttype="sv:comp",
        state="sv:init",
        service_path="/sv:svc{s1}",
        component="c1",
        is_delete=False,
    )
    fake.send_callback(
        "nano",
        context={"vm": fake.vm, "transaction": 77},
        point="sp-nano-missing",
        componenttype="sv:comp",
        state="sv:init",
        service_path="/sv:svc{s1}",
        component="c1",
        is_delete=False,
    )
    wait_responses(12)

    # 3. Validation callbacks: OK with tx, failure without tx, unknown validator
    fake.send_callback(
        "validation",
        context={"vm": fake.vm, "transaction": 77},
        point="vp-main",
        keypath="/sv:svc{s1}/vlan",
        value="100",
    )
    fake.send_callback(
        "validation",
        context={"vm": fake.vm, "transaction": 0},
        point="vp-main",
        keypath="/sv:svc{s1}/vlan",
        value="bad",
    )
    fake.send_callback(
        "validation",
        context={"vm": fake.vm, "transaction": 0},
        point="vp-unknown",
        keypath="/sv:svc{s1}/vlan",
        value="100",
    )
    wait_responses(15)

    # 4. Action callbacks: fast, slow with timeout + explicit abort_action, fallback abort, unknown
    fake.send_callback(
        "action",
        context={"vm": fake.vm, "transaction": 77},
        point="ap-main",
        name="run",
        keypath="/sv:svc{s1}",
        username="oper",
        usid=11,
        inputs=[{"path": "mode", "value": "fast", "is_leaf_list": False}],
    )
    wait_responses(16)

    slow_id = fake.send_callback(
        "action",
        context={"vm": fake.vm, "transaction": 0},
        point="ap-main",
        name="run",
        keypath="/sv:svc{s1}",
        username="oper-timeout",
        usid=12,
        timeout_ms=30,
        inputs=[{"path": "mode", "value": "slow", "is_leaf_list": False}],
    )
    assert slow_started.wait(2)
    time.sleep(0.06)
    # Explicit abort while active (already aborted idempotent) and fallback abort when idle
    fake.send_callback(
        "abort_action",
        target_id_demande=slow_id,
        point="ap-main",
        username="oper-abort",
        usid=12,
    )
    slow_release.set()
    wait_responses(17)

    fake.send_callback(
        "abort_action",
        target_id_demande=99999,
        point="ap-main",
        username="oper-fallback",
        usid=13,
    )
    fake.send_callback(
        "action",
        context={"vm": fake.vm, "transaction": 0},
        point="ap-unknown",
        name="run",
        keypath="/sv:svc{s1}",
    )
    wait_responses(18)

    # 5. CDB changes (config + operational + unknown op)
    fake.send_callback(
        "cdb_changes",
        context={"vm": fake.vm, "transaction": 77},
        operational=False,
        changes=[
            {"keypath": "/sv:svc[name='s1']/vlan", "operation": 4, "old_value": "10", "new_value": "20", "has_old_value": True, "has_new_value": True},
            {"keypath": "/sv:svc[name='s1']", "operation": 99},
        ],
    )
    fake.send_callback(
        "cdb_changes",
        context={"vm": fake.vm, "transaction": 77},
        operational=True,
        changes=[{"keypath": "/sv:svc[name='s1']/vlan", "operation": 1}],
    )
    wait_responses(20)

    # 6. Clean stop
    fake.send_callback("stop")
    vm_thread.join(5)
    assert not vm_thread.is_alive()

    assert "oper-timeout" in abort_events
    assert "oper-fallback" in abort_events
    assert len(cdb_events) == 1 and cdb_events[0][0] == "/sv:svc[name='s1']/vlan"
    assert "failing-teardown" in teardown_called
    assert "healthy" in teardown_called

    # Verify NOT_SUPPORTED code on UnsupportedService
    codes = [r.get("error", {}).get("code") for r in fake.callback_responses if "error" in r]
    assert "CODE_ERREUR_NOT_SUPPORTED" in codes


def test_start_vm_too_many_components(bridge_environment):
    fake = bridge_environment

    def overload_hello(req, ctx):
        resp = pb.BonjourReponse(version_protocole=1, emulated_ncs_version="6.1.21")
        for i in range(app_mod._MAX_COMPONENTS + 1):
            c = resp.components.add()
            c.package = "p"
            c.component = "c%d" % i
            c.class_name = "pkg.Cls"
        return resp

    fake._rpc_Hello = overload_hello
    with pytest.raises(ValueError):
        app_mod._start_vm()


# ---------------------------------------------------------------------------
# 3. Targeted coverage & mutation tests for `ncs.maagic` & `ncs.maapi`
# ---------------------------------------------------------------------------


def test_maagic_types_bits_enums_prefixes_and_paths(bridge_environment):
    fake = bridge_environment
    _setup_rich_server(fake)

    # Empty & Enum
    e1, e2 = maagic_mod.Empty(), maagic_mod.Empty()
    assert e1 == e2 and not (e1 == "x")
    assert hash(e1) == hash(e2)
    assert repr(e1) == "Empty()" and str(e1) == ""

    en_a = maagic_mod.Enum("up", 1)
    en_b = maagic_mod.Enum("down", 2)
    assert en_a == "up" and en_a == 1 and en_a == maagic_mod.Enum("other", 1)
    assert en_a != "down" and en_a != True  # noqa: E712
    assert en_a < en_b and en_a <= 1 and en_b > en_a and en_b >= 2
    assert en_a.__lt__("up") is NotImplemented
    assert en_a.__le__("up") is NotImplemented
    assert en_a.__gt__("up") is NotImplemented
    assert en_a.__ge__("up") is NotImplemented
    assert int(en_a) == 1 and str(en_a) == "up" and repr(en_a) == "Enum('up', 1)"
    assert hash(en_a) == hash(("up", 1))

    # Bits & Enum spec parsers
    class BitItem(object):
        def __init__(self, name, position):
            self.name = name
            self.position = position

    class EnumItem(object):
        def __init__(self, name, value):
            self.name = name
            self.value = value

    cs_bits = types.SimpleNamespace(bits=["b0", ("b2", 2), BitItem("b4", 4)])
    assert maagic_mod._parse_bits_spec(None) == {}
    assert maagic_mod._parse_bits_spec(cs_bits) == {"b0": 0, "b2": 2, "b4": 4}
    cs_bits_str = types.SimpleNamespace(bits=(), type_yang="bits:read=0,write=3,bad=xyz")
    assert maagic_mod._parse_bits_spec(cs_bits_str) == {"read": 0, "write": 3}

    cs_enums = types.SimpleNamespace(enums=["zero", ("two", 2), EnumItem("five", 5)])
    assert maagic_mod._parse_enums_spec(None) == ({}, {})
    n2v, v2n = maagic_mod._parse_enums_spec(cs_enums)
    assert n2v == {"zero": 0, "two": 2, "five": 5} and v2n[5] == "five"
    cs_enums_str = types.SimpleNamespace(enums=(), type_yang="enumeration:a=1,b=bad")
    assert maagic_mod._parse_enums_spec(cs_enums_str) == ({"a": 1}, {1: "a"})

    b_from_str = maagic_mod.Bits("read write extra 5", cs_bits_str)
    assert b_from_str.is_bit_set(0) and b_from_str.is_bit_set(3) and b_from_str.is_bit_set(5)
    b_copy = maagic_mod.Bits(b_from_str)
    assert b_copy == b_from_str and not (b_copy != b_from_str)
    assert b_copy == str(b_from_str) and b_copy == b_from_str._value
    assert b_copy.__eq__(3.14) is NotImplemented and b_copy.__ne__(3.14) is NotImplemented
    b_bytes = maagic_mod.Bits(b"\x05")
    assert str(b_bytes) == "5" and repr(b_bytes) == "Bits('5')"
    assert b_bytes.bytearray() == b"\x05"
    b_bytes.set_bit(1)
    assert b_bytes.is_bit_set(1)
    b_bytes.clr_bit(0)
    assert not b_bytes.is_bit_set(0)

    # _encode_leaf_value & _convert_value
    assert maagic_mod._encode_leaf_value(maagic_mod.Enum("", 1), cs_enums_str) == "a"
    assert maagic_mod._encode_leaf_value(maagic_mod.Enum("", 99), cs_enums_str) == "99"
    assert maagic_mod._encode_leaf_value(b_bytes, None) == "6"
    assert maagic_mod._encode_leaf_value(b"hi", None) == base64.b64encode(b"hi").decode("ascii")
    assert maagic_mod._encode_leaf_value(True, None) == "true"
    assert maagic_mod._encode_leaf_value(1, cs_enums_str) == "a"
    with pytest.raises(maagic_mod.Error):
        maagic_mod._encode_leaf_value(99, cs_enums_str, path="/sv:box/mode")

    assert maagic_mod._convert_value("12.34", "decimal64") == decimal.Decimal("12.34")
    assert maagic_mod._convert_value(base64.b64encode(b"ok").decode("ascii"), "binary") == b"ok"
    assert maagic_mod._convert_value("", "empty") == maagic_mod.Empty()
    assert maagic_mod._convert_value("a", cs_enums_str) == maagic_mod.Enum("a", 1)
    assert isinstance(maagic_mod._convert_value("read", cs_bits_str), maagic_mod.Bits)

    # Prefixes, unescaping, brace keys, navigation
    pref_item = types.SimpleNamespace(name="p2", value="mod-two")
    cs_pref = types.SimpleNamespace(prefixes=[("p1", "mod-one"), pref_item])
    assert maagic_mod._extract_prefixes(cs_pref) == {"p1": "mod-one", "p2": "mod-two"}
    assert maagic_mod._extract_prefixes(types.SimpleNamespace(prefixes={"k": "v"})) == {"k": "v"}
    assert maagic_mod._module_matches("p1", "mod-one", {"p1": "mod-one"}) is True
    assert maagic_mod._module_matches("mod_one", "mod-one", {"p1": "mod-one"}) is True
    assert maagic_mod._module_matches("other", "mod-one", {"p1": "mod-one"}) is False
    assert maagic_mod._unescape_double_quoted(r"a\nb\tc\rd\"e\\f") == 'a\nb\tc\rd"e\\f'
    assert maagic_mod._parse_brace_keys(""" "a\\"b" 'c d' bare """) == ('a"b', "c d", "bare")
    assert maagic_mod._schema_cache_key("/ncs:devices/device{r1}", "config") == "/ncs:devices/device{r1}/config"

    with maapi_mod.Maapi(load_schemas=maapi_mod.LOAD_SCHEMAS_RELOAD) as m:
        m.start_user_session("admin", "system")
        with m.start_write_trans() as t:
            root = maagic_mod.get_root(t)
            n = maagic_mod.get_node(t, "/sv:svc[name='s1']/./../../sv:svc[name=\"s1\"]/vlan")
            assert n.get_value() == 100
            assert maagic_mod.cd(n, "./../vlan").get_value() == 100
            box = maagic_mod.cd(root, "sv:box")
            assert maagic_mod.cd(box, "/sv:svc{s1}").name == "s1"
            with pytest.raises(TypeError):
                maagic_mod.cd("not-node", "a")
            with pytest.raises(maagic_mod.Error):
                maagic_mod.get_node(t, "relative/path")
            with pytest.raises(maagic_mod.Error):
                maagic_mod._navigate_segment(root, "sv:box{notalist}")


def test_maapi_transactions_copy_tree_shared_and_stubs(bridge_environment):
    fake = bridge_environment
    _setup_rich_server(fake)

    m = maapi_mod.Maapi()
    with pytest.raises(maagic_mod.Error):
        m._session_id()
    m.start_user_session("admin", "system")

    # Unsupported stubs on CommitParams, Transaction, Maapi
    cp = maapi_mod.CommitParams()
    for name in (
        "commit_queue_async", "commit_queue_atomic", "commit_queue_block_others",
        "commit_queue_bypass", "commit_queue_lock", "commit_queue_non_atomic",
        "commit_queue_sync", "confirm_network_state", "confirm_network_state_re_deploy_all",
        "confirm_network_state_re_evaluate_policies", "dry_run_cli_c", "dry_run_cli_c_reverse",
        "dry_run_native_reverse", "no_deploy", "no_lsa", "no_out_of_sync_check",
        "no_revision_drop", "reconcile_attach_non_service_config",
        "reconcile_detach_non_service_config", "reconcile_discard_non_service_config",
        "reconcile_keep_non_service_config", "use_lsa", "with_service_meta_data",
        "get_commit_queue_error_option", "get_commit_queue_sync_timeout",
        "get_confirm_network_state_mode", "get_confirm_network_state_scope",
        "get_no_overwrite_scope", "get_tagvalues", "get_trace_id",
    ):
        with pytest.raises(NotImplementedError):
            getattr(cp, name)()
    for name, arg in (
        ("commit_queue_error_option", 1),
        ("confirm_network_state_mode", 1),
        ("confirm_network_state_scope", 1),
        ("no_overwrite", 1),
        ("set_dry_run_outformat", 1),
        ("set_reconcile_exclude_paths", []),
        ("set_reconcile_include_paths", []),
        ("trace_id", "t1"),
    ):
        with pytest.raises(NotImplementedError):
            getattr(cp, name)(arg)

    with m.start_write_trans() as tw:
        assert tw.prepare() is True
        assert tw.commit() is None
        for tstub in (
            lambda: tw.hide_group("g"),
            lambda: tw.unhide_group("g"),
            lambda: tw.start_progress_span("m"),
            lambda: tw.end_progress_span("s"),
            lambda: tw.progress_info("m"),
        ):
            with pytest.raises(NotImplementedError):
                tstub()

    # Transaction __exit__ on error before apply -> abort
    with pytest.raises(RuntimeError):
        with m.start_write_trans() as tw_err:
            raise RuntimeError("abort-me")

    # run_with_retry: False -> abort, ConflictError retry -> True, exhaustion, non-conflict error
    assert m.run_with_retry(lambda tr: False) is False
    fake.inject_error("Apply", "CONFLIT", "retry-once", times=1)
    assert m.run_with_retry(lambda tr: True, max_num_retries=2) is True
    fake.inject_error("Apply", "CONFLIT", "always-conflict", times=3)
    with pytest.raises(maapi_mod.ConflictError):
        m.run_with_retry(lambda tr: True, max_num_retries=1)
    with pytest.raises(ValueError):
        m.run_with_retry(lambda tr: (_ for _ in ()).throw(ValueError("fatal")))

    # copy_tree + shared_* helpers + read-only enforcement
    with m.start_write_trans() as tw:
        m.shared_create(tw.th, "/sv:box")
        m.shared_create(tw.th, "/sv:box/flag")
        m.shared_insert(tw.th, "/sv:box/tags{t1}")
        m.shared_insert(tw.th, "/sv:box/tags{t2}")
        m.shared_set_elem(tw.th, "fast", "/sv:box/mode")
        m.shared_set_elem2(tw.th, "fast", "/sv:box/mode")
        m.shared_set_values(
            tw.th,
            {
                "items{i1}": None,
                "items{i1}/val": "v1",
                "items{i2}": None,
                "items{i2}/val": True,
            },
            "/sv:box",
        )
        tag_item = types.SimpleNamespace(tag="items{i1}/val", v="v1-updated")
        m.shared_set_values(tw.th, [tag_item], "/sv:box")
        with pytest.raises(TypeError):
            m.shared_set_values(tw.th, [123], "/sv:box")

        m.shared_copy_tree(tw.th, "/sv:box", "/sv:dest")
        assert m.exists(tw.th, "/sv:dest")
        assert m.exists(tw.th, "/sv:dest/flag")
        assert m.safe_get_elem(tw.th, "/sv:dest/mode") == "fast"
        assert m.safe_get_elem(tw.th, "/sv:dest/items{i1}/val") == "v1-updated"
        assert m.safe_get_elem(tw.th, "/sv:dest/missing") is None

        with pytest.raises(maagic_mod.Error):
            m.copy_tree(tw.th, "/sv:nonexistent", "/sv:dest")

        vars_obj = template_mod.Variables()
        vars_obj.add("V", "1")
        m.shared_apply_template(tw.th, "tmpl", "/sv:box", vars=vars_obj)

        # safe_create when already exists & safe_delete when present/absent
        assert m.safe_create(tw.th, "/sv:box") is None
        m.safe_delete(tw.th, "/sv:dest")
        assert not m.exists(tw.th, "/sv:dest")
        assert m.safe_delete(tw.th, "/sv:dest") is None

    with m.start_read_trans() as tr:
        with pytest.raises(maagic_mod.Error):
            m.safe_create(tr.th, "/sv:box")
        with pytest.raises(maagic_mod.Error):
            m.safe_delete(tr.th, "/sv:box")
        with pytest.raises(maagic_mod.Error):
            m.shared_apply_template(tr.th, "tmpl", "/sv:box")

    for mstub in (
        lambda: m.attach(1),
        lambda: m.attach_init(),
        lambda: m.detach(1),
        lambda: m.authenticate("u", "p", 1),
        lambda: m.clear_read_intent(1),
        lambda: m.get_read_intent(1),
        lambda: m.set_read_intent(1, "/a"),
        lambda: m.cursor(1, "/a"),
        lambda: m.destroy_cursor(None),
        lambda: m.find_next(None, 1, ()),
        lambda: m.get_next(None),
        lambda: m.get_objects(None, 1, 1),
        lambda: m.query_free_result(None),
        lambda: m.do_display(1, "/a"),
        lambda: m.get_running_db_status(),
        lambda: m.get_template_variables("t", 1),
        lambda: m.get_trans_mode(1),
        lambda: m.load_schemas(),
        lambda: m.netconf_ssh_call_home("127.0.0.1"),
        lambda: m.netconf_ssh_call_home_opaque("127.0.0.1", "x"),
        lambda: m.progress_info("m"),
        lambda: m.start_progress_span("m"),
        lambda: m.end_progress_span("s"),
        lambda: m.report_progress(1, 0, "m"),
        lambda: m.report_progress_start(1, 0, "m"),
        lambda: m.report_progress_stop(1, "p"),
        lambda: m.report_service_progress(1, 0, "m", "/a"),
        lambda: m.report_service_progress_start(1, 0, "m", "/a"),
        lambda: m.report_service_progress_stop(1, "p"),
        lambda: m.safe_get_object(1, 1, "/a"),
        lambda: m.start_trans_in_trans(1, ncs.READ),
        lambda: m.write_service_log_entry("/a", "m", 1, 1),
    ):
        with pytest.raises(NotImplementedError):
            mstub()

    m.end_user_session()
    m.close()
