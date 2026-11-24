"""Locked tests of `ncs.application`, `ncs.template`, `ncs.log` and of the VM startup (WP615T).

The Python VM is launched as the server will launch it: a SEPARATE PROCESS
`python3 -s -B -c "import ncs.application as a; a._demarrer_vm()"`, with `NOS_PONT_ADRESSE`,
`NOS_PONT_JETON`, `NOS_VM_NOM` (fixture `environnement_pont`) and a `PYTHONPATH` that gives the
folder of `ncs`, the bridge dependencies, then the folder `python/` of a mini package WRITTEN BY THE
TEST in a temporary folder. The fake server of `conftest.py` (WP613T, unmodified) plays the
bridge: this file only completes its INSTANCE (reply of `Bonjour`, attachment to the
transaction of a service, test model), without defining a second server.

What the test package code does is recorded, line by line, in JSON in the file given by
`NOS_TEST_SORTIE` (function `noter`): it is the witness of what happens in the VM.

Conventions kept (see the report `agentwork/reports/wp615t.md`):
  - callback transaction: the VM cites the identifier of the service transaction received in the
    request, directly or through `OuvrirTransaction(rattachee_a=...)`; this fake server then returns the SAME
    identifier. Never `OuvrirSession`, never `OuvrirTransaction(base=...)`.
  - log: default level `info` (as in NSO); the `debug` lines are not sent.
  - `op` of the modification callbacks: documented NSO values (creation 0, update 1,
    deletion 2).
They are red as long as WP615 (and WP613, WP614) have not written the bodies (`NotImplementedError`).
Written by the project: no code, text or example from NSO; data and names invented."""

import json
import os
import re
import site
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import google.protobuf
import grpc
import pytest

import ncs
import ncs.application
import ncs.cdb
import ncs.dp
import ncs.log
import ncs.maagic
import ncs.maapi
import ncs.template
from ncs._proto import pont_python_pb2 as problem

SUFFIX = "non pris en charge par NOS"
PYTHON_ROOT = str(Path(__file__).resolve().parent.parent)
TIMEOUT = 5  # seconds: longest wait of each step
TP_A = "00-0123456789abcdef0123456789abcdef-0011223344556677-01"
TP_B = "00-fedcba9876543210fedcba9876543210-8899aabbccddeeff-01"

# ---------------------------------------------------------------------------------------------
# Paths: canonical form (module prefix at each step), as in test_maagic.py
# ---------------------------------------------------------------------------------------------

_STEP = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')


def _canonical(path):
    """Canonical form of a key path: module prefix at EACH step."""
    path = str(path)
    if path in ("", "/"):
        return "/"
    sortie = []
    module = None
    for m in _STEP.finditer(path):
        name = m.group(1)
        if ":" in name:
            module, name = name.split(":", 1)
        sortie.append("/%s:%s%s" % (module, name, m.group(2) or ""))
    return "".join(sortie)


class _Data(dict):
    """Data of the fake server: each key is brought back to the canonical form."""

    def __contains__(self, path):
        return dict.__contains__(self, _canonical(path))

    def __getitem__(self, path):
        return dict.__getitem__(self, _canonical(path))

    def __setitem__(self, path, value):
        dict.__setitem__(self, _canonical(path), value)

    def __delitem__(self, path):
        dict.__delitem__(self, _canonical(path))

    def get(self, path, default_value=None):
        return dict.get(self, _canonical(path), default_value)

    def pop(self, path, *default_value):
        return dict.pop(self, _canonical(path), *default_value)


class _Model(dict):
    """Schema of the fake server: the lookup returns the requested path in canonical form."""

    def get(self, path, default_value=None):
        return dict.get(self, _canonical(path), default_value)


_NS = {"ncs": "urn:nos-test:ncs", "sv": "urn:nos-test:sv", "ex": "urn:nos-test:ex"}


def _model():
    """Invented test model: devices (`ncs`), a service (`sv`), a device config (`ex`)."""
    m = {}

    def n(path, kind, type_yang="", children=(), keys=()):
        canonical = _canonical(path)
        module, name = canonical.rsplit("/", 1)[-1].split(":", 1)
        m[canonical] = {"name": name, "namespace": _NS[module], "kind": kind, "type_yang": type_yang,
                    "keys": list(keys), "children": list(children), "presence": False, "config": True}

    m["/"] = {"name": "", "namespace": "", "kind": "autre", "type_yang": "", "keys": [],
              "children": ["ncs:devices", "sv:svc"], "presence": False, "config": True}
    n("/ncs:devices", "conteneur", children=["device"])
    d = "/ncs:devices/device"
    n(d, "liste", keys=["name"], children=["name", "address", "device-type", "config"])
    n(d + "/name", "feuille", "string")
    n(d + "/address", "feuille", "string")
    kinds = ["cli", "netconf", "generic", "snmp"]
    n(d + "/device-type", "conteneur", children=["ne-type"] + kinds)
    n(d + "/device-type/ne-type", "autre", "choice", children=kinds)
    for g in kinds:
        n(d + "/device-type/ne-type/" + g, "autre", "case", children=[g])
        for base in (d + "/device-type/" + g, d + "/device-type/ne-type/" + g + "/" + g):
            n(base, "conteneur", children=["ned-id"])
            n(base + "/ned-id", "feuille", "identityref")
    n(d + "/config", "conteneur", children=["ex:sys"])
    n(d + "/config/ex:sys", "conteneur", children=["hostname", "iface"])
    n(d + "/config/ex:sys/hostname", "feuille", "string")
    n(d + "/config/ex:sys/iface", "liste", keys=["name"], children=["name", "mtu"])
    n(d + "/config/ex:sys/iface/name", "feuille", "string")
    n(d + "/config/ex:sys/iface/mtu", "feuille", "uint16")
    n("/sv:svc", "liste", keys=["name"], children=["name", "vlan", "device"])
    n("/sv:svc/name", "feuille", "string")
    n("/sv:svc/vlan", "feuille", "uint16")
    n("/sv:svc/device", "feuille", "string")
    return m


_DATA = {
    "/ncs:devices/device{pe1}/name": "pe1",
    "/ncs:devices/device{pe1}/device-type/cli/ned-id": "exned-1.0:exned-1.0",
    "/ncs:devices/device{pe2}/name": "pe2",
    "/ncs:devices/device{pe2}/device-type/netconf/ned-id": "exnc-2.1:exnc-2.1",
    "/ncs:devices/device{pe3}/name": "pe3",
    "/ncs:devices/device{pe3}/address": "192.0.2.3",
    "/sv:svc{a}/name": "a",
    "/sv:svc{a}/device": "pe1",
    "/sv:svc{b}/name": "b",
    "/sv:svc{b}/device": "pe2",
    "/sv:svc{bad}/name": "bad",
}


def _prepare(faux):
    """Completes the INSTANCE of the fake server: test model, data, attachment to the
    service transactions (the server returns the identifier of the service transaction)."""
    faux.load_model(_model())
    faux._model = _Model(faux._model)
    faux.data = _Data()
    for path, value in _DATA.items():
        faux.data[path] = value
    faux.transactions_service = set()

    def exists(path):
        c = _canonical(path)
        return c in faux.data or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in list(faux.data))

    faux._exists = exists
    open_base = faux._rpc_OpenTransaction
    close_base = faux._rpc_CloseTransaction

    def ouvrir(request, context):
        if request.WhichOneof("target") == "rattachee_a":
            if request.rattachee_a not in faux.transactions_service:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "pas un create en cours")
            return problem.OuvrirTransactionReponse(transaction=request.rattachee_a)
        return open_base(request, context)

    def close(request, context):
        if request.context.transaction in faux.transactions_service:
            return problem.FermerTransactionReponse()  # the transaction of the service stays with the server
        return close_base(request, context)

    faux._rpc_OpenTransaction = ouvrir
    faux._rpc_CloseTransaction = close


def _transaction_service(faux, identifiant):
    """Declares `identifiant` as the transaction of an ongoing create (write allowed)."""
    with faux._lock:
        faux._transactions[identifiant] = {"session": 0, "mode": problem.MODE_ECRITURE, "base": None}
        faux.transactions_service.add(identifiant)
    return identifiant


def _hello(faux, components, demande="THREADING", effective="THREADING", delai_arret_ms=1000):
    """Reply of `Bonjour`: components to start (package, component, class) and delays."""

    def hello(request, context):
        response = problem.BonjourReponse(
            version_protocole=1, emulated_ncs_version="6.1.21",
            delai_nouvelle_session_ms=30000, delai_requete_ms=30000, delai_action_ms=30000,
            delai_arret_ms=delai_arret_ms, max_simultaneous_callbacks=8,
            max_message_size=16 * 1024 * 1024, max_log_line_size=8192,
            modele_rappel_demande=problem.CallbackModel.Value("CALLBACK_MODEL_" + demande),
            modele_rappel_effectif=problem.CallbackModel.Value("CALLBACK_MODEL_" + effective),
            delai_ouverture_flux_ms=10000, periode_surveillance_parent_ms=0)
        for package, component, class_name in components:
            response.components.add(package=package, component=component, class_name=class_name)
        return response

    faux._rpc_Hello = hello


def _create(faux, point, path, transaction, properties=(), traceparent=""):
    """Sends a `create` request on the stream; returns its `id_demande`."""
    return faux.send_callback(
        "create", context={"vm": faux.vm, "transaction": transaction, "traceparent": traceparent},
        point=point, service_path=path,
        properties=[{"name": n, "value": v} for n, v in properties], timeout_ms=5000)


def _modification(faux, phase, operation, point, path, transaction, properties=()):
    return faux.send_callback(
        "modification", context={"vm": faux.vm, "transaction": transaction, "traceparent": ""},
        phase="PHASE_" + phase, operation="OPERATION_" + operation, point=point,
        service_path=path, properties=[{"name": n, "value": v} for n, v in properties],
        timeout_ms=5000)


def _response(faux, id_demande, timeout=TIMEOUT):
    """Waits for the VM reply to request `id_demande` (dictionary of `ReponseRappel`)."""
    fin = time.monotonic() + timeout
    with faux._cond:
        while True:
            for r in faux.callback_responses:
                if int(r.get("id_demande", 0)) == id_demande:
                    return r
            reste = fin - time.monotonic()
            if reste <= 0:
                raise AssertionError("aucune reponse a la demande %s en %s s" % (id_demande, timeout))
            faux._cond.wait(reste)


def _properties(response):
    assert "success" in response, response
    return [(p["name"], p["value"]) for p in response["success"].get("properties", [])]


def _wait(condition, timeout=TIMEOUT, message="condition"):
    fin = time.monotonic() + timeout
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() > fin:
            raise AssertionError("%s : rien en %s s" % (message, timeout))
        time.sleep(0.02)


def _calls_with_context(faux, since=0):
    """Pairs (name, fields) of the calls received from index `depuis` that carry a `Contexte`."""
    with faux._lock:
        return [(n, c) for n, c in faux.appels[since:] if "context" in c]


def _bridge_paths():
    """Folders where `grpc` and `google.protobuf` are located (as `ConfigPont::chemins_python_pont`)."""
    chemins = []
    for module, high in ((grpc, "grpc"), (google.protobuf, "google")):
        p = Path(module.__file__).resolve()
        while p.name != high:
            p = p.parent
        chemins.append(str(p.parent))
    chemins.append(site.getusersitepackages())
    return chemins


# ---------------------------------------------------------------------------------------------
# Mini test package and VM in a separate process
# ---------------------------------------------------------------------------------------------

_HEADER = '''\
import json as _json
import os as _os
import threading as _threading
import time as _time

import ncs
from ncs.application import Application, Service

_VERROU_TEMOIN = _threading.Lock()


def noter(genre, **champs):
    """Ecrit un evenement dans le fichier temoin du test."""
    champs["genre"] = genre
    champs["t"] = _time.monotonic()
    champs["fil"] = _threading.get_ident()
    ligne = _json.dumps(champs, default=repr) + "\\n"
    with _VERROU_TEMOIN:
        with open(_os.environ["NOS_TEST_SORTIE"], "a", encoding="utf-8") as f:
            f.write(ligne)


def couples(proplist):
    return [[a, b] for a, b in proplist]


def couples_bien_formes(proplist):
    return isinstance(proplist, list) and all(
        isinstance(p, tuple) and len(p) == 2 and isinstance(p[0], str) and isinstance(p[1], str)
        for p in proplist)

'''


class _Vm(object):
    """A VM launched in a separate process, with its witness file."""

    def __init__(self, faux, folder, packages):
        self.faux = faux
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.sortie = self.folder / "temoin.jsonl"
        self.sortie.write_text("", encoding="utf-8")
        self.erreurs = self.folder / "stderr.txt"
        package_paths = []
        for name, code in packages.items():
            python = self.folder / ("paquet-" + name) / "python"
            (python / name).mkdir(parents=True)
            (python / name / "__init__.py").write_text("", encoding="utf-8")
            (python / name / "main.py").write_text(_HEADER + textwrap.dedent(code), encoding="utf-8")
            package_paths.append(str(python))
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([PYTHON_ROOT] + _bridge_paths() + package_paths)
        env["NOS_TEST_SORTIE"] = str(self.sortie)
        env["PYTHONUNBUFFERED"] = "1"
        self._error_flow = open(self.erreurs, "wb")
        self.processus = subprocess.Popen(
            [sys.executable, "-s", "-B", "-c", "import ncs.application as a; a._start_vm()"],
            env=env, stdin=subprocess.DEVNULL, stdout=self._error_flow, stderr=self._error_flow,
            cwd=str(self.folder))

    def stderr(self):
        try:
            return self.erreurs.read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError:
            return ""

    def events(self, kind=None):
        texte = self.sortie.read_text(encoding="utf-8")
        lines = [json.loads(l) for l in texte.split("\n")[:-1] if l.strip()]
        return [e for e in lines if kind is None or e["genre"] == kind]

    def wait(self, kind, count=1, timeout=TIMEOUT):
        """Waits for `nombre` events `genre`; returns the list; otherwise fails with the output of the VM."""
        fin = time.monotonic() + timeout
        while True:
            found_all = self.events(kind)
            if len(found_all) >= count:
                return found_all
            if time.monotonic() > fin or (self.processus.poll() is not None and not found_all):
                raise AssertionError("evenement %r attendu %d fois, vu %d fois (code %r)\n%s" % (
                    kind, count, len(found_all), self.processus.poll(), self.stderr()))
            time.sleep(0.02)

    def ready(self, component_count=1, timeout=TIMEOUT):
        """Waits for the stream `Rappels` to open and for the state of each component to be signaled."""
        def alive_and(condition):
            def verify():
                if self.processus.poll() is not None:
                    raise AssertionError("la VM est sortie avant d'etre prete")
                return condition()
            return verify

        try:
            _wait(alive_and(lambda: "Callbacks" in self.faux.names()), timeout, "ouverture du flux Rappels")
            _wait(alive_and(lambda: self.faux.count_items("ComponentState") >= component_count), timeout,
                      "ComponentState")
        except AssertionError as error:
            raise AssertionError("%s (code %r)\n%s" % (error, self.processus.poll(), self.stderr()))

    def fin(self, timeout):
        return self.processus.wait(timeout)

    def kill(self):
        if self.processus.poll() is None:
            self.processus.kill()
            self.processus.wait(5)
        self._error_flow.close()


@pytest.fixture
def launch_vm(bridge_environment, tmp_path):
    """Factory: `lancer_vm({nom: code de main.py}, composants, **options de Bonjour)` -> `_Vm`."""
    faux = bridge_environment
    _prepare(faux)
    vms = []

    def launch(packages, components, **options):
        _hello(faux, components, **options)
        vm = _Vm(faux, tmp_path / ("vm%d" % len(vms)), packages)
        vms.append(vm)
        return vm

    yield launch
    for vm in vms:
        vm.kill()


def _evaluate_xpath_literal(texte):
    """Evaluates an XPath string literal ('..', "..") or a `concat()` of literals; returns the string."""
    texte = texte.strip()
    concat = texte.startswith("concat(") and texte.endswith(")")
    body = texte[len("concat("):-1] if concat else texte
    chunks = []
    i = 0
    while True:
        while i < len(body) and body[i] in " \t":
            i += 1
        assert i < len(body) and body[i] in "'\"", "litteral XPath mal forme : %r" % texte
        quote = body[i]
        j = body.index(quote, i + 1)
        chunks.append(body[i + 1:j])
        i = j + 1
        while i < len(body) and body[i] in " \t":
            i += 1
        if i >= len(body):
            break
        assert concat and body[i] == ",", "litteral XPath mal forme : %r" % texte
        i += 1
    assert (len(chunks) >= 2) if concat else (len(chunks) == 1), texte
    return "".join(chunks)


# ---------------------------------------------------------------------------------------------
# VM startup, components, registration
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-VM-04, NSO-PYAPI-VM-07, NSO-PYAPI-APPLICATION-01
def test_start_vm_imports_and_instantiates_class(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        noter("import", jeton_visible="NOS_PONT_JETON" in _os.environ)


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                pass


        class Main(Application):
            def __new__(cls, *args, **kwds):
                noter("instance")
                return super().__new__(cls)

            def setup(self):
                noter("setup", app=isinstance(self, ncs.application.Application),
                      est_un_fil=isinstance(self, _threading.Thread), ident=id(self))
                self.register_service("pt-demarrage", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()

    assert fake_server.names()[0] == "Hello"
    hello = fake_server.fields("Hello")[0]
    assert hello["version_protocole"] == 1
    assert hello["vm"] == fake_server.vm
    imports = vm.wait("import")
    assert len(imports) == 1
    assert imports[0]["jeton_visible"] is False  # token removed before the import of the package code
    assert len(vm.events("instance")) == 1
    setups = vm.events("setup")
    assert len(setups) == 1
    assert setups[0]["app"] is True and setups[0]["est_un_fil"] is True

    names = fake_server.names()
    records = fake_server.fields("RecordPoint")
    assert [e["point"] for e in records] == ["pt-demarrage"]
    assert records[0]["context"]["vm"] == fake_server.vm
    states = fake_server.fields("ComponentState")
    assert len(states) == 1
    assert states[0]["status"] == "COMPONENT_STATUS_STARTS"
    assert (states[0]["package"], states[0]["component"], states[0]["class_name"]) == (
        "p-essai", "principal", "essai.main.Main")
    assert names.index("RecordPoint") < names.index("ComponentState")
    opening = fake_server.fields("Callbacks")[0]
    assert opening == {"opening": {"vm": fake_server.vm}}
    assert vm.processus.poll() is None


# exigence: NSO-PYAPI-APPLICATION-04, NSO-PYAPI-APPLICATION-09
def test_register_service_and_init_args(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class MonService(Service):
            def init(self, init_args):
                noter("init", init_args=init_args, ident=id(self))

            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", ident=id(self))


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", MonService)
                noter("apres-pt-1")
                self.register_service("pt-2", MonService, "arg")
                noter("apres-pt-2")
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()

    points = fake_server.fields("RecordPoint")
    assert sorted(p["point"] for p in points) == ["pt-1", "pt-2"]
    for p in points:
        assert "MonService" in p["class_name"]


        assert p["pre_modification"] is False and p["post_modification"] is False
    assert fake_server.fields("ComponentState")[0]["status"] == "COMPONENT_STATUS_STARTS"

    inits = vm.events("init")
    with_arg = [e for e in inits if e["init_args"] == "arg"]
    assert len(with_arg) == 1
    assert all(e["init_args"] in (None, "arg") for e in inits)
    assert len(inits) <= 2
    # init('arg') at construction, during register_service('pt-2', ...).
    apres1 = vm.events("apres-pt-1")[0]["t"]
    apres2 = vm.events("apres-pt-2")[0]["t"]
    assert apres1 <= with_arg[0]["t"] <= apres2

    t2 = _transaction_service(fake_server, 900021)
    t1 = _transaction_service(fake_server, 900022)
    r2 = _response(fake_server, _create(fake_server, "pt-2", "/sv:svc{a}", t2))
    r1 = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{b}", t1))
    assert "success" in r2 and "success" in r1
    creates = vm.wait("create", 2)
    assert creates[0]["ident"] == with_arg[0]["ident"]  # same instance as the one initialized
    assert creates[1]["ident"] != creates[0]["ident"]  # one instance per point


def test_cdb_subscribers_receive_committed_change_batches_in_priority_order(fake_server, bridge_environment, launch_vm):
    vm = launch_vm({"essai": """
        class Handler(ncs.cdb.Subscriber):
            def __init__(self, name, priority, fail=False):
                super().__init__(name=name)
                self.name = name
                self.fail = fail

            def pre_iterate(self):
                return []

            def iterate(self, kp, op, oldv, newv, state):
                noter("iterate", who=self.name, kp=kp, op=op, oldv=oldv, newv=newv)
                if self.fail:
                    raise RuntimeError("subscriber failure")
                state.append(op)
                return ncs.ITER_RECURSE

            def post_iterate(self, state):
                noter("post", who=self.name, state=state)


        class OperationalHandler(ncs.cdb.OperSubscriber):
            def iterate(self, kp, op, oldv, newv, state):
                noter("operational", kp=kp, op=op)
                return ncs.ITER_RECURSE


        class Main(Application):
            def setup(self):
                first = Handler("first", 10, True)
                first.register("/sv:svc", priority=10)
                second = Handler("second", 20)
                second.register("/sv:svc", priority=20)
                operational = OperationalHandler()
                operational.register("/oper:state", priority=5)
                self.register_subscriber(first)
                self.register_subscriber(second)
                self.register_subscriber(operational)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()

    registrations = fake_server.fields("RecordCdbSubscriber")
    assert [r["priority"] for r in registrations] == [10, 20, 5]
    assert [r["operational"] for r in registrations] == [False, False, True]
    for edit in ("create", "modify", "delete"):
        with ncs.maapi.single_write_trans("admin", "python") as transaction:
            if edit == "create":
                transaction.create("/sv:svc{name='a'}")
            elif edit == "modify":
                transaction.set_elem("20", "/sv:svc{name='a'}/sv:vlan")
            else:
                transaction.delete("/sv:svc{name='a'}")
            transaction.apply()
    _wait(lambda: len(vm.events("post")) == 3)

    events = vm.events("iterate")
    assert [(event["who"], event["op"]) for event in events] == [
        ("first", 1), ("second", 1), ("first", 4), ("second", 4), ("first", 2), ("second", 2)]
    assert [(event["who"], event["state"]) for event in vm.events("post")] == [
        ("second", [1]), ("second", [4]), ("second", [2])]
    _wait(lambda: any("subscriber failure" in entry["message"]
                      for entry in fake_server.fields("Log")), message="subscriber exception logged")


def test_oper_subscriber_registers_on_a_service_plan_path(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class PlanSubscriber(ncs.cdb.OperSubscriber):
            def iterate(self, kp, op, oldv, newv, state):
                noter("plan-state", kp=kp, op=op)
                return ncs.ITER_RECURSE


        class Main(Application):
            def setup(self):
                subscriber = PlanSubscriber()
                subscriber.register("/sv:svc/plan", priority=5)
                self.register_subscriber(subscriber)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()

    registrations = fake_server.fields("RecordCdbSubscriber")
    assert len(registrations) == 1
    assert registrations[0]["keypath"] == "/sv:svc/plan"
    assert registrations[0]["priority"] == 5
    assert registrations[0]["operational"] is True


# exigence: NSO-PYAPI-APPLICATION-02, NSO-PYAPI-APPLICATION-03
def test_setup_raises_exception_teardown_immediately(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create")


        class Casse(Application):
            def setup(self):
                noter("setup-casse")
                raise RuntimeError("panne-setup")

            def teardown(self):
                noter("teardown-casse")


        class Sain(Application):
            def setup(self):
                self.register_service("pt-sain", S)
                noter("setup-sain")

            def teardown(self):
                noter("teardown-sain")
    """}, [("p-essai", "casse", "essai.main.Casse"), ("p-essai", "sain", "essai.main.Sain")])
    vm.ready(2)

    assert len(vm.wait("teardown-casse")) == 1
    states = {e["component"]: e for e in fake_server.fields("ComponentState")}
    failure = states["casse"]
    assert failure["status"] == "COMPONENT_STATUS_IN_FAILURE"
    assert failure["class_name"] == "essai.main.Casse"
    assert "RuntimeError" in failure["last_error"]["class_name"]
    assert "panne-setup" in failure["last_error"]["message"]
    assert "panne-setup" in failure["last_error"]["trace"]
    assert states["sain"]["status"] == "COMPONENT_STATUS_STARTS"
    assert [p["point"] for p in fake_server.fields("RecordPoint")] == ["pt-sain"]

    # The VM stays alive and serves the other component.
    t = _transaction_service(fake_server, 900031)
    assert "success" in _response(fake_server, _create(fake_server, "pt-sain", "/sv:svc{a}", t))
    assert len(vm.wait("create")) == 1
    assert len(vm.events("teardown-casse")) == 1
    assert vm.events("teardown-sain") == []
    assert vm.processus.poll() is None


# ---------------------------------------------------------------------------------------------
# Service callbacks
# ---------------------------------------------------------------------------------------------

_OBSERVER_SERVICE = """
    class S(Service):
        @Service.create
        def cb_create(self, tctx, root, service, proplist):
            noter("create", tctx=tctx is not None,
                  root=isinstance(root, ncs.maagic.Root),
                  service=isinstance(service, ncs.maagic.Node) and not isinstance(service, ncs.maagic.Root),
                  th_root=ncs.maagic.get_trans(root).th, th_service=ncs.maagic.get_trans(service).th,
                  chemin=str(ncs.maagic.get_node_path(service)), nom=str(service.name),
                  equipement=str(root.svc[str(service.name)].device),
                  proplist=couples(proplist), formes=couples_bien_formes(proplist))


    class Main(Application):
        def setup(self):
            self.register_service("pt-1", S)
"""


# exigence: NSO-PYAPI-CBCREATE-01, NSO-SERVICE-MAPPING-07
def test_create_receives_tctx_root_service_proplist(fake_server, launch_vm):
    vm = launch_vm({"essai": _OBSERVER_SERVICE}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    t = _transaction_service(fake_server, 900041)
    start = len(fake_server.appels)
    r = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t,
                                       [("k1", "v1"), ("k2", "v 2")]))
    assert "success" in r, r
    e = vm.wait("create")[0]
    assert e["tctx"] is True
    assert e["root"] is True and e["service"] is True
    assert e["th_root"] == t and e["th_service"] == t
    assert _canonical(e["chemin"]) == _canonical("/sv:svc{a}")
    assert e["nom"] == "a" and e["equipement"] == "pe1"
    assert e["proplist"] == [["k1", "v1"], ["k2", "v 2"]]
    assert e["formes"] is True
    # Reads are done in the service transaction.
    reads = [c for c in fake_server.fields("Read", start)]
    assert {_canonical(c["path"]) for c in reads} >= {_canonical("/sv:svc{a}/name"), _canonical("/sv:svc{a}/device")}
    assert all(c["context"]["transaction"] == t for c in reads)
    assert all(c["context"]["vm"] == fake_server.vm for c in reads)
    assert "OpenSession" not in fake_server.names(start)


# exigence: NSO-PYAPI-CBCREATE-02, NSO-SERVICE-MAPPING-12
def test_create_returns_modified_proplist(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", proplist=couples(proplist))
                passages = dict(proplist).get("passages", "0")
                nouvelle = [p for p in proplist if p[0] != "passages"]
                nouvelle.append(("passages", str(int(passages) + 1)))
                return nouvelle


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    t1 = _transaction_service(fake_server, 900051)
    r1 = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t1, [("garde", "x y")]))
    assert _properties(r1) == [("garde", "x y"), ("passages", "1")]

    # The server keeps the list and returns it to the next create of the same service.
    t2 = _transaction_service(fake_server, 900052)
    r2 = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t2, _properties(r1)))
    assert _properties(r2) == [("garde", "x y"), ("passages", "2")]
    seen_items = [e["proplist"] for e in vm.wait("create", 2)]
    assert seen_items == [[["garde", "x y"]], [["garde", "x y"], ["passages", "1"]]]


# exigence: NSO-PYAPI-CBCREATE-02
def test_create_without_return_keeps_proplist(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", n=len(proplist))


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    entry = [("a", "1"), ("b", ""), ("c", "x'y\"z")]
    t1 = _transaction_service(fake_server, 900061)
    assert _properties(_response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t1, entry))) == entry
    t2 = _transaction_service(fake_server, 900062)
    assert _properties(_response(fake_server, _create(fake_server, "pt-1", "/sv:svc{b}", t2))) == []
    assert [e["n"] for e in vm.wait("create", 2)] == [3, 0]


# exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-REFCOUNT-02
def test_create_writes_in_service_transaction(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                service.vlan = 42
                dev = root.devices.device[service.device]
                dev.config.sys.hostname = "h-" + str(service.name)
                dev.config.sys.iface.create("ge-" + str(service.name))
                noter("create")


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    t = _transaction_service(fake_server, 900071)
    start = len(fake_server.appels)
    assert "success" in _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t))

    writes = {(_canonical(c["path"]), c["value"]): c for c in fake_server.fields("Write", start)}
    assert set(writes) == {(_canonical("/sv:svc{a}/vlan"), "42"),
                              (_canonical("/ncs:devices/device{pe1}/config/ex:sys/hostname"), "h-a")}
    created = fake_server.fields("Create", start)
    assert [_canonical(c["path"]) for c in created] == [
        _canonical("/ncs:devices/device{pe1}/config/ex:sys/iface{ge-a}")]
    # All writes in the service transaction (the server deduces "shared" from it).
    for c in list(writes.values()) + created:
        assert c["context"]["transaction"] == t
    assert fake_server.data.get("/sv:svc{a}/vlan") == "42"
    assert "/ncs:devices/device{pe1}/config/ex:sys/iface{ge-a}" in fake_server.data
    # Never a new session or new transaction on a database.
    names = fake_server.names(start)
    assert "OpenSession" not in names
    for o in fake_server.fields("OpenTransaction", start):
        assert o.get("rattachee_a") == t and "base" not in o
    assert "Apply" not in names and "Validate" not in names


# exigence: BRIEF-PROD-1, NSO-PYAPI-VM-06
def test_create_raises_exception_vm_continues(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                if str(service.name) == "bad":
                    raise ValueError("x")
                if str(service.name) == "b":
                    raise KeyError("cle-absente")
                noter("create-ok")
                return [("ok", "1")]


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    r = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{bad}", _transaction_service(fake_server, 900081)))
    assert "error" in r and "success" not in r, r
    error = r["error"]
    assert error["code"] == "CODE_ERREUR_EXCEPTION"
    assert error["class_name"].rsplit(".", 1)[-1] == "ValueError"
    assert error["message"] == "x"
    assert "ValueError" in error["trace"] and "cb_create" in error["trace"]

    r2 = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{b}", _transaction_service(fake_server, 900082)))
    assert r2["error"]["class_name"].rsplit(".", 1)[-1] == "KeyError"

    # The service loop continues: the next callback is served normally.
    r3 = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", _transaction_service(fake_server, 900083)))
    assert _properties(r3) == [("ok", "1")]
    assert len(vm.wait("create-ok")) == 1
    assert vm.processus.poll() is None


# exigence: NSO-PYAPI-CBCREATE-03, NSO-SERVICE-MAPPING-09
def test_pre_and_post_modification(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create")

            @Service.pre_modification
            def cb_pre_modification(self, tctx, op, kp, root, proplist):
                noter("pre", op=op, kp=str(kp), root=isinstance(root, ncs.maagic.Root),
                      th=ncs.maagic.get_trans(root).th, nom=str(root.svc["a"].name),
                      proplist=couples(proplist), formes=couples_bien_formes(proplist))
                return proplist + [("pre", str(op))]

            @Service.post_modification
            def cb_post_modification(self, tctx, op, kp, root, proplist):
                noter("post", op=op, kp=str(kp), root=isinstance(root, ncs.maagic.Root),
                      th=ncs.maagic.get_trans(root).th, proplist=couples(proplist))
                return proplist + [("post", str(op))]


        class Main(Application):
            def setup(self):
                self.register_service("pt-mod", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    point = fake_server.fields("RecordPoint")[0]
    assert point["point"] == "pt-mod"
    assert point["pre_modification"] is True and point["post_modification"] is True

    expected_op = {"CREATION": 0, "MODIFICATION": 1, "DELETION": 2}
    number_value = 900090
    for operation, op in expected_op.items():
        for phase, kind in (("PRE_MODIFICATION", "pre"), ("POST_MODIFICATION", "post")):
            number_value += 1
            t = _transaction_service(fake_server, number_value)
            r = _response(fake_server, _modification(fake_server, phase, operation, "pt-mod",
                                                     "/sv:svc{a}", t, [("k", "v")]))
            assert _properties(r) == [("k", "v"), (kind, str(op))], (operation, phase, r)
            e = vm.events(kind)[-1]
            assert e["op"] == op
            assert _canonical(e["kp"]) == _canonical("/sv:svc{a}")
            assert e["root"] is True and e["th"] == t
            assert e["proplist"] == [["k", "v"]]
    assert len(vm.events("pre")) == 3 and len(vm.events("post")) == 3
    assert all(e["nom"] == "a" and e["formes"] is True for e in vm.events("pre"))
    assert vm.events("create") == []


# ---------------------------------------------------------------------------------------------
# Templates and variables
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-TEMPLATE-01, NSO-PYAPI-TEMPLATE-02, NSO-TEMPLATE-API-04, NSO-TEMPLATE-VALEUR-10
def test_template_apply_sends_variable_name_context(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        import ncs.template


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                variables = ncs.template.Variables()
                variables.add("VLAN", 10)
                variables.add("NOM", "o'k")
                modele = ncs.template.Template(service)
                modele.apply("mon-template", variables)
                modele.apply("sans-variables")
                ncs.template.Template(root.devices.device["pe1"]).apply("tpl-equipement", variables)
                noter("create")


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    t = _transaction_service(fake_server, 900101)
    start = len(fake_server.appels)
    assert "success" in _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}", t))

    applied_list = fake_server.fields("ApplyTemplate", start)
    assert [a["name"] for a in applied_list] == ["mon-template", "sans-variables", "tpl-equipement"]
    variables = [{"name": "VLAN", "value": "'10'"}, {"name": "NOM", "value": "\"o'k\""}]
    assert applied_list[0]["variables"] == variables
    assert applied_list[1]["variables"] == []
    assert applied_list[2]["variables"] == variables
    assert _canonical(applied_list[0]["context_path"]) == _canonical("/sv:svc{a}")
    assert _canonical(applied_list[1]["context_path"]) == _canonical("/sv:svc{a}")
    assert _canonical(applied_list[2]["context_path"]) == _canonical("/ncs:devices/device{pe1}")
    for a in applied_list:
        assert a["context"]["transaction"] == t
        assert a["flags"] == 0


# exigence: NSO-PYAPI-TEMPLATE-01
def test_template_with_transaction_requires_path(fake_server, bridge_environment):
    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        start = len(fake_server.appels)
        ncs.template.Template(t, "/sv:svc{b}").apply("tpl-a")
        applied_list = fake_server.fields("ApplyTemplate", start)
        assert len(applied_list) == 1
        assert applied_list[0]["name"] == "tpl-a"
        assert _canonical(applied_list[0]["context_path"]) == _canonical("/sv:svc{b}")
        assert applied_list[0]["context"]["transaction"] == t.th

        # Without a path, with a transaction: refused, nothing is sent.
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.template.Template(t).apply("tpl-b")
        # The root node is refused.
        root = ncs.maagic.get_root(t)
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.template.Template(root).apply("tpl-c")
        assert len(fake_server.fields("ApplyTemplate", start)) == 1

        # Any other node attached to the transaction: its path is the context.
        ncs.template.Template(root.svc["a"]).apply("tpl-d")
        last = fake_server.fields("ApplyTemplate", start)[-1]
        assert last["name"] == "tpl-d"
        assert _canonical(last["context_path"]) == _canonical("/sv:svc{a}")
        assert last["context"]["transaction"] == t.th


# exigence: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-04
def test_variables_add_quoting_rules():
    v = ncs.template.Variables()
    v.add("SIMPLE", "abc def")
    v.add("APOS", "it's")
    v.add("DOUBLE", 'say "hi"')
    v.add("LES-DEUX", "A'B\"C")
    v.add("PIEGE", "'\"'\"")
    v.add("VIDE", "")
    v.add("ENTIER", 42)
    v.add("NEGATIF", -7)
    v.add("VRAI", True)
    v.add("FAUX", False)
    couples = [tuple(x) for x in v]
    assert [c[0] for c in couples] == ["SIMPLE", "APOS", "DOUBLE", "LES-DEUX", "PIEGE", "VIDE",
                                       "ENTIER", "NEGATIF", "VRAI", "FAUX"]
    values = dict(couples)
    assert values["SIMPLE"] == "'abc def'"
    assert values["APOS"] == '"it\'s"'
    assert values["DOUBLE"] == "'say \"hi\"'"
    assert values["VIDE"] == "''"
    assert values["ENTIER"] == "'42'"
    assert values["NEGATIF"] == "'-7'"
    assert values["VRAI"] in ("'true'", "'True'")
    assert values["FAUX"] in ("'false'", "'False'")
    for name, origin in (("LES-DEUX", "A'B\"C"), ("PIEGE", "'\"'\"")):
        assert values[name].startswith("concat(")
        assert _evaluate_xpath_literal(values[name]) == origin
    for name in ("SIMPLE", "APOS", "DOUBLE", "VIDE", "ENTIER"):
        assert _evaluate_xpath_literal(values[name]) == {
            "SIMPLE": "abc def", "APOS": "it's", "DOUBLE": 'say "hi"', "VIDE": "", "ENTIER": "42"}[name]


# exigence: NSO-PYAPI-TEMPLATE-05
def test_variables_add_plain(fake_server, bridge_environment):
    v = ncs.template.Variables()
    v.add_plain("BRUT", "a'b\"c")
    v.add_plain("EXPR", "concat('x', \"y\")")
    v.add_plain("CITE", "'deja'")
    assert [tuple(x) for x in v] == [("BRUT", "a'b\"c"), ("EXPR", "concat('x', \"y\")"), ("CITE", "'deja'")]

    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        start = len(fake_server.appels)
        ncs.template.Template(t, "/sv:svc{a}").apply("tpl-brut", v)
        applied_list = fake_server.fields("ApplyTemplate", start)
    assert applied_list[0]["variables"] == [
        {"name": "BRUT", "value": "a'b\"c"}, {"name": "EXPR", "value": "concat('x', \"y\")"},
        {"name": "CITE", "value": "'deja'"}]


# exigence: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-05, NSO-PYAPI-TEMPLATE-06
def test_variables_init_and_list_behavior(fake_server, bridge_environment):
    assert len(ncs.template.Variables()) == 0
    assert len(ncs.template.Variables(None)) == 0
    initial = ncs.template.Variables([("A", 1), ("B", "x")])
    assert isinstance(initial, list)
    assert len(initial) == 2
    assert [tuple(x)[0] for x in initial] == ["A", "B"]
    from_generator = ncs.template.Variables((n, "'v'") for n in ("G1", "G2", "G3"))
    assert [tuple(x) for x in from_generator] == [("G1", "'v'"), ("G2", "'v'"), ("G3", "'v'")]

    v = ncs.template.Variables()
    v.add("M", "m")
    v.append(("Z", "'z'"))
    v.extend([("C", "'c'"), ("D", "'d'")])
    v.insert(0, ("A", "'a'"))
    assert v.pop() == ("D", "'d'")
    assert [tuple(x)[0] for x in v] == ["A", "M", "Z", "C"]
    v.sort()
    assert [tuple(x)[0] for x in v] == ["A", "C", "M", "Z"]
    assert len(v) == 4
    assert [n for n, _ in v] == ["A", "C", "M", "Z"]

    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        start = len(fake_server.appels)
        ncs.template.Template(t, "/sv:svc{a}").apply("tpl-ordre", v)
        sent_items = fake_server.fields("ApplyTemplate", start)[0]["variables"]
    assert sent_items == [{"name": "A", "value": "'a'"}, {"name": "C", "value": "'c'"},
                        {"name": "M", "value": "'m'"}, {"name": "Z", "value": "'z'"}]


# ---------------------------------------------------------------------------------------------
# Log, stop, helpers
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01, NSO-PYAPI-LOG-05
def test_log_levels_sent_to_server(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                self.log.info("ligne-create ", 7)
                noter("create")


        class Main(Application):
            def setup(self):
                noter("setup", log=isinstance(self.log, ncs.log.Log))
                self.log.debug("ligne-debug")
                self.log.info("ligne-info")
                self.log.warning("ligne-warning")
                self.log.error("ligne-error")
                self.log.critical("ligne-critical")
                try:
                    raise ValueError("cause-exception")
                except ValueError:
                    self.log.exception("ligne-exception")
                self.debug("app-debug")
                self.info("app-info")
                self.warning("app-warning")
                self.error("app-error")
                self.critical("app-critical")
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    assert vm.events("setup")[0]["log"] is True
    assert "success" in _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}",
                                                      _transaction_service(fake_server, 900111)))
    expected_values = {
        "ligne-info": "LEVEL_INFO", "ligne-warning": "LEVEL_WARNING",
        "ligne-error": "LEVEL_ERROR", "ligne-critical": "LEVEL_CRITICAL",
        "ligne-exception": "LEVEL_ERROR", "app-info": "LEVEL_INFO",
        "app-warning": "LEVEL_WARNING", "app-error": "LEVEL_ERROR",
        "app-critical": "LEVEL_CRITICAL", "ligne-create 7": "LEVEL_INFO",
    }

    def lines():
        return fake_server.fields("Log")

    _wait(lambda: all(any(texte in j["message"] for j in lines()) for texte in expected_values),
              message="lignes de journal")
    for texte, level in expected_values.items():
        found_items = [j for j in lines() if texte in j["message"]]
        assert len(found_items) == 1, (texte, found_items)
        assert found_items[0]["level"] == level, (texte, found_items[0])
        assert found_items[0]["context"]["vm"] == fake_server.vm
        assert found_items[0]["component"] != ""
    # Default level: info; debug lines are not emitted.
    assert not any("debug" in j["message"] for j in lines())


# exigence: NSO-PYAPI-APPLICATION-03, NSO-PYAPI-VM-07
def test_stop_calls_teardown_and_exits_cleanly(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class Main(Application):
            def setup(self):
                noter("setup")

            def teardown(self):
                noter("teardown")
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    assert vm.events("teardown") == []
    departure = time.monotonic()
    fake_server.send_callback("stop", timeout_ms=1000)
    code = vm.fin(TIMEOUT)
    duration = time.monotonic() - departure
    assert code == 0, vm.stderr()
    assert duration < ncs.application.Application.APP_WORKER_STOP_TIMEOUT_S + 2.5
    teardowns = vm.events("teardown")
    assert len(teardowns) == 1
    assert teardowns[0]["t"] >= departure


# exigence: NSO-PYAPI-APPLICATION-08
def test_get_device_and_get_ned_id(fake_server, bridge_environment):
    _prepare(fake_server)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        pe1 = ncs.application.get_device(root, "pe1")
        assert isinstance(pe1, ncs.maagic.Node)
        assert _canonical(ncs.maagic.get_node_path(pe1)) == _canonical("/ncs:devices/device{pe1}")
        assert str(pe1.name) == "pe1"
        ned = ncs.application.get_ned_id(pe1)
        assert isinstance(ned, str) and ned == "exned-1.0:exned-1.0"

        # From a transaction, then from any node attached to the transaction.
        pe2 = ncs.application.get_device(t, "pe2")
        assert _canonical(ncs.maagic.get_node_path(pe2)) == _canonical("/ncs:devices/device{pe2}")
        assert ncs.application.get_ned_id(pe2) == "exnc-2.1:exnc-2.1"
        pe3 = ncs.application.get_device(root.svc["a"], "pe3")
        assert _canonical(ncs.maagic.get_node_path(pe3)) == _canonical("/ncs:devices/device{pe3}")
        assert ncs.application.get_ned_id(pe3) is None  # device without ned-id

        with pytest.raises((KeyError, ncs.maagic.Error)):
            ncs.application.get_device(root, "inconnu")
        reads = fake_server.fields("Read")
        assert all(c["context"]["transaction"] == t.th for c in reads)


# exigence: BRIEF-PROD-7
def test_import_ncs_exposes_submodules(tmp_path):
    script = textwrap.dedent("""
        import sys
        import ncs
        assert "grpc" not in sys.modules, "import ncs ne doit pas charger grpc"
        for nom in ("maapi", "maagic", "application", "template", "log"):
            module = getattr(ncs, nom)
            assert module is sys.modules["ncs." + nom], nom
        assert ncs.__nos_compat__ == {"api": "1", "ncs": "6.1.21"}


        class S(ncs.application.Service):
            @ncs.application.Service.create
            def cb_create(self, tctx, root, service, proplist):
                return proplist

            @ncs.application.Service.pre_modification
            def cb_pre_modification(self, tctx, op, kp, root, proplist):
                return proplist

            @ncs.application.Service.post_modification
            def cb_post_modification(self, tctx, op, kp, root, proplist):
                return proplist


        class A(ncs.application.Application):
            def setup(self):
                self.register_service("p", S)


        assert callable(S.cb_create) and callable(S.cb_pre_modification)
        assert issubclass(A, ncs.application.Application)
        v = ncs.template.Variables([("A", "'a'")])
        v.add("B", "b")
        assert [tuple(x) for x in v] == [("A", "'a'"), ("B", "'b'")]
        recu = []


        class Objet(object):
            def info(self, message):
                recu.append(message)


        ncs.log.Log(Objet()).info("x", 1)
        assert recu == ["x1"], recu
        print("import-ok")
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_")}
    env["PYTHONPATH"] = os.pathsep.join([PYTHON_ROOT] + _bridge_paths())
    outcome = subprocess.run([sys.executable, "-s", "-B", "-c", script], env=env, cwd=str(tmp_path),
                              capture_output=True, text=True, timeout=30)
    assert outcome.returncode == 0, outcome.stderr[-3000:]
    assert outcome.stdout.strip() == "import-ok"


# exigence: BRIEF-JUR-4
def test_nano_service_action_validation_unsupported(fake_server, launch_vm):
    # Actions, NanoService, PlanComponent, and CDB subscribers are supported.
    assert isinstance(ncs.dp.Action(), ncs.dp.Action)
    assert isinstance(ncs.application.NanoService(), ncs.application.NanoService)
    pc = ncs.application.PlanComponent("/sv:svc{s1}", "vm1", "vn:vm")
    pc.append_state("ncs:init")
    pc.set_reached("ncs:init")
    assert pc.get_status("ncs:init") == "reached"
    pc.set_failed("ncs:ready")
    assert pc.get_status("ncs:ready") == "failed"

    subscriber = ncs.cdb.Subscriber()
    assert isinstance(subscriber, threading.Thread)
    assert subscriber._registrations == []

    vm = launch_vm({"essai": """
        import ncs.dp


        class Nano(ncs.application.NanoService):
            @ncs.application.NanoService.create
            def cb_nano_create(self, *args):
                pass


        class Act(ncs.dp.Action):
            @ncs.dp.Action.action
            def cb_action(self, *args):
                pass


        class Main(Application):
            def setup(self):
                for nom, appel in (
                        ("register_nano_service", lambda: self.register_nano_service("pn", "ct", "st", Nano)),
                        ("register_action", lambda: self.register_action("pa", Act)),
                        ("register_validation", lambda: self.register_validation("pv", object))):
                    try:
                        appel()
                        noter("refus", nom=nom, classe=None, message="")
                    except Exception as e:
                        noter("refus", nom=nom, classe=type(e).__name__, message=str(e))
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    refus = {e["nom"]: e for e in vm.wait("refus", 3)}
    assert sorted(refus) == ["register_action", "register_nano_service", "register_validation"]
    # Nano-service and action registrations succeed; a non-ValidationPoint class is refused.
    assert refus["register_nano_service"]["classe"] is None, refus
    assert refus["register_action"]["classe"] is None, refus
    assert refus["register_validation"]["classe"] == "TypeError", refus
    assert "ValidationPoint" in refus["register_validation"]["message"], refus
    assert fake_server.fields("ComponentState")[0]["status"] == "COMPONENT_STATUS_STARTS"
    assert len(fake_server.fields("RecordNanoService")) == 1


# exigence: NSO-PYAPI-VM-05
def test_two_create_in_parallel_two_transactions(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        _BARRIERE = _threading.Barrier(2, timeout=4)


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                nom = str(service.name)
                _BARRIERE.wait()  # both callbacks are running at the same time
                service.vlan = 100 if nom == "a" else 200
                _BARRIERE.wait()
                noter("create", nom=nom, th=ncs.maagic.get_trans(root).th)
                return [("instance", nom)]


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    ta = _transaction_service(fake_server, 900131)
    tb = _transaction_service(fake_server, 900132)
    start = len(fake_server.appels)
    ida = _create(fake_server, "pt-1", "/sv:svc{a}", ta)
    idb = _create(fake_server, "pt-1", "/sv:svc{b}", tb)
    ra = _response(fake_server, ida)
    rb = _response(fake_server, idb)
    assert _properties(ra) == [("instance", "a")], ra
    assert _properties(rb) == [("instance", "b")], rb
    seen_items = {e["nom"]: e["th"] for e in vm.wait("create", 2)}
    assert seen_items == {"a": ta, "b": tb}
    writes = {_canonical(c["path"]): (c["value"], c["context"]["transaction"])
                 for c in fake_server.fields("Write", start)}
    assert writes == {_canonical("/sv:svc{a}/vlan"): ("100", ta), _canonical("/sv:svc{b}/vlan"): ("200", tb)}


# exigence: NSO-PYAPI-LOG-02, NSO-PYAPI-LOG-03
def test_ncs_log_wraps_and_fatal():
    class Object(object):
        def __init__(self):
            self.received = []

        def _note(self, level, message, *reste):
            self.received.append((level, message))

        def debug(self, message, *reste):
            self._note("debug", message)

        def info(self, message, *reste):
            self._note("info", message)

        def warning(self, message, *reste):
            self._note("warning", message)

        def error(self, message, *reste):
            self._note("error", message)

        def critical(self, message, *reste):
            self._note("critical", message)

    object_value = Object()
    log = ncs.log.Log(object_value)
    log.info("got ", 3, " values from ", "foo")
    log.debug("d", 1.5)
    log.warning("w")
    log.error("e", None)
    log.critical("c")
    log.fatal("f-", 9)
    assert object_value.received == [("info", "got 3 values from foo"), ("debug", "d1.5"), ("warning", "w"),
                          ("error", "eNone"), ("critical", "c"), ("critical", "f-9")]

    object_value.received = []
    try:
        raise ValueError("cause-boom")
    except ValueError:
        log.exception("echec ", 2)
    assert len(object_value.received) == 1
    level, message = object_value.received[0]
    assert level in ("error", "critical")
    assert "echec 2" in message and "cause-boom" in message

    autre = Object()
    horodate = ncs.log.Log(autre, add_timestamp=True)
    horodate.info("msg-", 1)
    assert len(autre.received) == 1
    level, message = autre.received[0]
    assert level == "info"
    assert message.endswith("msg-1") and message != "msg-1"
    assert re.search(r"\d{2}:\d{2}", message[:-len("msg-1")])


# exigence: NSO-PYAPI-DELAI-04
def test_app_worker_stop_timeout_is_one_second(fake_server, launch_vm):
    assert ncs.application.Application.APP_WORKER_STOP_TIMEOUT_S == 1
    vm = launch_vm({"essai": """
        class Main(Application):
            def setup(self):
                noter("setup", delai=self.APP_WORKER_STOP_TIMEOUT_S)

            def teardown(self):
                noter("teardown")
                _time.sleep(30)  # teardown blocked: the VM exits anyway after the timeout
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    assert vm.wait("setup")[0]["delai"] == 1
    departure = time.monotonic()
    fake_server.send_callback("stop", timeout_ms=1000)
    code = vm.fin(TIMEOUT)
    duration = time.monotonic() - departure
    assert len(vm.events("teardown")) == 1
    assert code == 0, vm.stderr()
    assert 0.9 <= duration < 1 + 2.5


# exigence: NSO-PYAPI-CBCREATE-05
def test_service_property_maapi_and_start_stop(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            def start(self):
                noter("start", ident=id(self))

            def stop(self):
                noter("stop", ident=id(self))

            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                m = self.maapi
                refus = None
                try:
                    self.maapi = None
                except AttributeError as e:
                    refus = type(e).__name__
                noter("create", ident=id(self), maapi=isinstance(m, ncs.maapi.Maapi),
                      meme=self.maapi is m, refus=refus)


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    assert isinstance(ncs.application.Service.__dict__["maapi"], property)
    assert ncs.application.Service.__dict__["maapi"].fset is None
    starts = vm.wait("start")
    assert len(starts) == 1
    assert "success" in _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{a}",
                                                      _transaction_service(fake_server, 900141)))
    e = vm.wait("create")[0]
    assert e["maapi"] is True and e["meme"] is True and e["refus"] == "AttributeError"
    assert e["ident"] == starts[0]["ident"] and starts[0]["t"] < e["t"]
    assert vm.events("stop") == []
    fake_server.send_callback("stop", timeout_ms=1000)
    assert vm.fin(TIMEOUT) == 0
    stops = vm.events("stop")
    assert len(stops) == 1 and stops[0]["ident"] == starts[0]["ident"]


# exigence: NSO-PYAPI-VM-05
def test_multiprocessing_received_in_hello_warns(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", pid=_os.getpid())


        class Main(Application):
            def setup(self):
                noter("setup", pid=_os.getpid())
                self.register_service("pt-1", S)
                self.register_service("pt-2", S)
    """}, [("p-essai", "principal", "essai.main.Main")], demande="MULTIPROCESSING", effective="THREADING")
    vm.ready()
    warnings = _wait(
        lambda: [j for j in fake_server.fields("Log")
                 if j["level"] == "LEVEL_WARNING" and "multiprocessing" in j["message"].lower()],
        message="avertissement multiprocessing")
    assert len(warnings) == 1
    assert warnings[0]["context"]["vm"] == fake_server.vm
    for number_value, point in ((900151, "pt-1"), (900152, "pt-2")):
        assert "success" in _response(fake_server, _create(fake_server, point, "/sv:svc{a}",
                                                          _transaction_service(fake_server, number_value)))
    pid = vm.wait("setup")[0]["pid"]
    assert [e["pid"] for e in vm.wait("create", 2)] == [pid, pid]  # threads, not processes
    assert pid == vm.processus.pid


# exigence: BRIEF-SIG-4
def test_traceparent_of_request_in_callback_calls(fake_server, launch_vm):
    vm = launch_vm({"essai": """
        import ncs.template


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                service.vlan = 5
                lu = str(service.device)
                ncs.template.Template(service).apply("tpl-trace")
                self.log.info("trace-" + str(service.name))
                noter("create", lu=lu)


        class Main(Application):
            def setup(self):
                self.log.info("hors-rappel")
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.ready()
    _wait(lambda: any("hors-rappel" in j["message"] for j in fake_server.fields("Log")),
              message="journal de setup")
    all_ = []
    for name, number_value, tp in (("a", 900161, TP_A), ("b", 900162, TP_B)):
        start = len(fake_server.appels)
        r = _response(fake_server, _create(fake_server, "pt-1", "/sv:svc{%s}" % name,
                                           _transaction_service(fake_server, number_value), traceparent=tp))
        assert "success" in r, r
        _wait(lambda: any(("trace-" + name) in j["message"] for j in fake_server.fields("Log", start)),
                  message="journal du rappel")
        appels = _calls_with_context(fake_server, start)
        names = {n for n, _ in appels}
        assert {"Write", "Read", "ApplyTemplate", "Log"} <= names, names
        for n, c in appels:
            assert c["context"]["traceparent"] == tp, (n, c)
        all_.append(tp)
    assert all_ == [TP_A, TP_B]
    hors = [j for j in fake_server.fields("Log") if "hors-rappel" in j["message"]][0]
    assert hors["context"]["traceparent"] not in (TP_A, TP_B)
    assert len(vm.wait("create", 2)) == 2


def test_service_callback_state_is_per_thread():
    """One Service instance serves several threads: transaction, maapi and log must not leak between them."""
    service = ncs.application.Service(None, "pt-1")
    barrier = threading.Barrier(4, timeout=4)
    seen = {}
    errors = []

    def callback(index):
        try:
            service._current_maapi = "maapi-%d" % index
            service._current_trans = "trans-%d" % index
            service._local.log = "log-%d" % index
            barrier.wait()  # every thread has written its own state
            seen[index] = (service.maapi, service._current_trans, service.log)
            barrier.wait()
            service._current_maapi = None
            service._current_trans = None
            service._local.log = None
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=callback, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert not errors, errors
    for i in range(4):
        assert seen[i] == ("maapi-%d" % i, "trans-%d" % i, "log-%d" % i)
    assert service.maapi is None and service._current_trans is None
    assert service.log is service._default_log
