"""Locked tests of `ncs.maagic` (WP614T).

They talk to the fake server of `conftest.py` (WP613T, unmodified) through a transaction
`ncs.maapi`: the calls received are checked (paths, values, read batches) and the state of the data
of the fake server. They are red as long as WP614 has not written the bodies (`NotImplementedError`).

Test model: written by the project (two invented modules, `ex` and `ox`), given to the fake server
by `charger_modele`. Model conventions (to be followed by `maagic.py`):
  - `Schema("/")` describes the root; its `enfants` are qualified (`ex:top`). A child of another
    node is qualified (`ox:value`) only when it comes from another module (added by augment);
    the order of `enfants` is the loading order (the first module wins over a collision).
  - a choice is a node of kind `autre` and of `type_yang` `choice` whose `enfants` are its
    cases; a case is of kind `autre`, of `type_yang` `case`, with its leaves in `enfants`. The
    leaves of a case are also listed in the `enfants` of the container, and the model answers to the data path (`/ex:top/ip`)
    as well as to the schema path (`/ex:top/mode/by-ip/ip`).
  - `type_yang`: names of base YANG types (`uint16`, `string`, `boolean`, `decimal64`,
    `enumeration`, `bits`, `empty`, `identityref`, `leafref`).
  - a leaf-list value is addressed like a list entry (`/ex:top/tags{a}`) and the
    leaf-list is read by `ListerCles`; the parent of a `..` is always a container in these tests.
  - `ListerCles`, the deletion of a whole list and the exclusivity of cases are added to the fake
    server by `_preparer` (methods set on the instance): no second fake server.
The paths the client sends may carry the module prefix at each step or only when it changes: the fake server of these tests brings them back to a canonical form (`_canon`) before use."""

import collections
import decimal
import re

import pytest

import ncs
import ncs.maagic
import ncs.maapi
from ncs._proto import pont_python_pb2 as problem

SUFFIX = "non pris en charge par NOS"

# ---------------------------------------------------------------------------------------------
# Tools: canonical path forms, test model, complete fake server
# ---------------------------------------------------------------------------------------------

_STEP = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')
_KEYS = re.compile(r'\{(?:"[^"]*"|[^}])*\}')


def _canonical(path):
    """Canonical form: module prefix at EACH step (`/ex:top/ex:lst{k}/ex:port`)."""
    if path in ("", "/"):
        return "/"
    sortie = []
    module = None
    for m in _STEP.finditer(path):
        name = m.group(1)
        keys = m.group(2) or ""
        if ":" in name:
            module, name = name.split(":", 1)
        sortie.append("/%s:%s%s" % (module, name, keys))
    return "".join(sortie)


def _without_keys(path):
    return _KEYS.sub("", path)


class _Data(dict):
    """Data of the fake server: every key is brought back to the canonical form."""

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


_NS = {"ex": "urn:nos-test:ex", "ox": "urn:nos-test:ox"}


def _model():
    m = {}

    def n(path, kind, type_yang="", children=(), keys=(), presence=False, config=True):
        canonical = _canonical(path)
        module, name = canonical.rsplit("/", 1)[-1].split(":", 1)
        m[canonical] = {"name": name, "namespace": _NS[module], "kind": kind, "type_yang": type_yang,
                    "keys": list(keys), "children": list(children), "presence": presence, "config": config}

    m["/"] = {"name": "", "namespace": "", "kind": "autre", "type_yang": "", "keys": [],
              "children": ["ex:top"], "presence": False, "config": True}
    n("/ex:top", "conteneur", children=[
        "name", "listen-ports", "keep_alive", "port", "enabled", "backup", "ratio", "desc", "mtu",
        "state", "perms", "flag", "kind", "peer", "value", "ox:value", "tags", "pres", "sub", "mode",
        "ip", "host", "uptime", "lst", "link", "big", "cache"])
    for name, type_yang in [("name", "string"), ("listen-ports", "uint16"), ("keep_alive", "string"),
                           ("port", "uint16"), ("enabled", "boolean"), ("backup", "boolean"),
                           ("ratio", "decimal64"), ("desc", "string"), ("mtu", "uint32"),
                           ("state", "enumeration"), ("perms", "bits"), ("flag", "empty"),
                           ("kind", "identityref"), ("peer", "leafref"), ("value", "string"),
                           ("ip", "string"), ("host", "string")]:
        n("/ex:top/" + name, "feuille", type_yang)
    n("/ex:top/ox:value", "feuille", "string")
    n("/ex:top/uptime", "feuille", "uint32", config=False)
    n("/ex:top/tags", "liste_de_feuilles", "string")
    n("/ex:top/pres", "conteneur", children=["level"], presence=True)
    n("/ex:top/pres/level", "feuille", "uint8")
    n("/ex:top/mode", "autre", "choice", children=["by-ip", "by-name"])
    n("/ex:top/mode/by-ip", "autre", "case", children=["ip"])
    n("/ex:top/mode/by-name", "autre", "case", children=["host"])
    n("/ex:top/mode/by-ip/ip", "feuille", "string")
    n("/ex:top/mode/by-name/host", "feuille", "string")
    n("/ex:top/sub", "conteneur", children=["x", "y", "e", "st", "max-conns", "items", "oper"])
    for name, type_yang, config in [("x", "string", True), ("y", "uint16", True), ("e", "empty", True),
                                   ("st", "enumeration", True), ("max-conns", "uint16", True),
                                   ("oper", "uint32", False)]:
        n("/ex:top/sub/" + name, "feuille", type_yang, config=config)
    n("/ex:top/sub/items", "liste", keys=["iid"], children=["iid", "v"])
    n("/ex:top/sub/items/iid", "feuille", "string")
    n("/ex:top/sub/items/v", "feuille", "string")
    n("/ex:top/lst", "liste", keys=["name"], children=["name", "port"])
    n("/ex:top/lst/name", "feuille", "string")
    n("/ex:top/lst/port", "feuille", "uint16")
    n("/ex:top/link", "liste", keys=["a", "b"], children=["a", "b", "cost"])
    n("/ex:top/link/a", "feuille", "string")
    n("/ex:top/link/b", "feuille", "string")
    n("/ex:top/link/cost", "feuille", "uint16")
    n("/ex:top/big", "liste", keys=["idx"], children=["idx"])
    n("/ex:top/big/idx", "feuille", "string")
    # Subtree read only by the schema cache test (no other test touches it).
    n("/ex:top/cache", "conteneur", children=["c1", "cl"])
    n("/ex:top/cache/c1", "feuille", "uint16")
    n("/ex:top/cache/cl", "liste", keys=["id"], children=["id", "port"])
    n("/ex:top/cache/cl/id", "feuille", "string")
    n("/ex:top/cache/cl/port", "feuille", "uint16")
    return m


def _keys_of(faux, path):
    """Keys of the entries of list `chemin`, in the order of the data (value lists)."""
    base = _canonical(path) + "{"
    fin = re.compile(r'((?:"[^"]*"|[^}])*)\}')
    views = []
    for k in list(faux.data):
        if k.startswith(base):
            m = fin.match(k, len(base))
            values = [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', m.group(1))]
            if values not in views:
                views.append(values)
    return views


def _prepare(faux, data=None):
    """Loads the test model, completes the fake server (ListerCles, list deletion,
    exclusivity of cases) and sets the data. Nothing here defines a second fake server."""
    faux.load_model(_model())
    faux._model = _Model(faux._model)
    faux.data = _Data()
    faux.batches = []

    def exists(path):
        c = _canonical(path)
        return c in faux.data or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in faux.data)

    faux._exists = exists

    def delete(request, context):
        response = problem.SupprimerReponse()
        c = _canonical(request.path)
        if not exists(c):
            return faux._error(response, "DONNEES", "l'element n'existe pas")
        for k in [k for k in list(faux.data)
                  if k == c or k.startswith(c + "/") or k.startswith(c + "{")]:
            del faux.data[k]
        return response

    faux._rpc_Delete = delete

    def list_entries(request, context):
        all_of_them = _keys_of(faux, request.path)
        start = 0
        since = None
        if request.HasField("since"):
            since = list(request.since.values)
            start = all_of_them.index(since) + 1 if since in all_of_them else len(all_of_them)
        lot = min(request.batch_size or 1000, 1000)
        chunk = all_of_them[start:start + lot]
        faux.batches.append({"path": _canonical(request.path), "since": since,
                          "batch_size": request.batch_size, "rendues": len(chunk)})
        response = problem.ListerClesReponse(sequence=start + lot < len(all_of_them))
        for values in chunk:
            response.keys.add().values.extend(values)
        if response.sequence:
            response.resumption.values.extend(chunk[-1])
        return response

    faux._rpc_ListKeys = list_entries

    exclusifs = {_canonical("/ex:top/ip"): _canonical("/ex:top/host"), _canonical("/ex:top/host"): _canonical("/ex:top/ip")}

    def with_exclusion(name):
        original = getattr(faux, "_rpc_" + name)

        def appel(request, context):
            autre = exclusifs.get(_canonical(request.path))
            if autre is not None:
                faux.data.pop(autre, None)  # the server applies the exclusivity of the cases
            return original(request, context)

        setattr(faux, "_rpc_" + name, appel)

    with_exclusion("Write")
    with_exclusion("Create")
    for path, value in (data or {}).items():
        faux.data[path] = value


def _transaction():
    return ncs.maapi.single_write_trans("admin", "python")


def _writes(faux, since=0):
    return [(_canonical(c["path"]), c["value"]) for c in faux.fields("Write", since)]


def _paths(faux, rpc, since=0):
    return [_canonical(c["path"]) for c in faux.fields(rpc, since)]


def _key_text(key):
    if isinstance(key, str):
        return key
    if isinstance(key, (tuple, list)):
        return " ".join(_key_text(x) for x in key)
    return str(key).strip("{}")


def _case_name(value):
    if value is None:
        return None
    if isinstance(value, ncs.maagic.Case):
        return value._name
    if hasattr(value, "get_value"):
        return value.get_value()
    return str(value)


# ---------------------------------------------------------------------------------------------
# Root, navigation, names
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-01
def test_get_root_attached_to_transaction(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/name": "r1"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        assert isinstance(root, ncs.maagic.Root)
        assert ncs.maagic.get_trans(root) is t
        assert root.top.name == "r1"
    assert fake_server.fields("Read")[0]["context"]["transaction"] == fake_server.ids_transactions[0]


# exigence: NSO-PYAPI-MAAGIC-01
def test_get_root_shared_passes_flag(fake_server, bridge_environment):
    # The WP601 contract has no "shared" field: both forms send the same `Ecrire`
    # (the server deduces sharing from the transaction). So we require that the shared write
    # arrives, identical, and that `shared` is accepted by `get_root` as well as by `get_node`.
    _prepare(fake_server)
    with _transaction() as t:
        ncs.maagic.get_root(t, shared=True).top.name = "r1"
        shared_flag = fake_server.fields("Write")
        ncs.maagic.get_root(t).top.name = "r2"
        simple = fake_server.fields("Write")[1:]
        ncs.maagic.get_node(t, "/ex:top/sub", shared=True).x = "s"
    assert len(shared_flag) == 1 and len(simple) == 1
    assert (_canonical(shared_flag[0]["path"]), shared_flag[0]["value"]) == ("/ex:top/ex:name", "r1")
    assert (_canonical(simple[0]["path"]), simple[0]["value"]) == ("/ex:top/ex:name", "r2")
    assert shared_flag[0]["context"] == simple[0]["context"]
    assert fake_server.data["/ex:top/sub/x"] == "s"


# exigence: NSO-PYAPI-MAAGIC-03
def test_navigation_container_list_element_leaf(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "8080", "/ex:top/lst{k1}/name": "k1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert isinstance(top, ncs.maagic.Container)
        assert isinstance(top, ncs.maagic.Node)
        lst = top.lst
        assert isinstance(lst, ncs.maagic.List)
        element = lst["k1"]
        assert isinstance(element, ncs.maagic.ListElement)
        assert element.port == 8080
        assert element.name == "k1"
        assert top._name == "top"
        assert lst._name == "lst"
        assert ncs.maagic.get_root(t).ex__top.lst["k1"].port == 8080


# exigence: NSO-PYAPI-MAAGIC-03
def test_names_with_dashes_underscored(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/listen-ports": "8443", "/ex:top/keep_alive": "oui",
                             "/ex:top/sub/max-conns": "5"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.listen_ports == 8443
        assert top.ex__listen_ports == 8443
        assert top.keep_alive == "oui"  # a YANG underscore stays an underscore
        assert top.sub.max_conns == 5
        top.listen_ports = 9000
    assert _writes(fake_server) == [("/ex:top/ex:listen-ports", "9000")]
    assert fake_server.data["/ex:top/listen-ports"] == "9000"


# exigence: NSO-PYAPI-MAAGIC-03
def test_module_prefix_and_name_collision(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/value": "vx", "/ex:top/ox:value": "vo", "/ex:top/port": "80"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.value == "vx"  # without prefix: the module loaded first
        assert top.ex__value == "vx"
        assert top.ox__value == "vo"  # with prefix: the right module
        assert top.ex__port == 80
        with pytest.raises(AttributeError):
            top.zz__value
        top.ox__value = "o2"
    assert _writes(fake_server) == [("/ex:top/ox:value", "o2")]
    assert fake_server.data["/ex:top/value"] == "vx"
    assert fake_server.data["/ex:top/ox:value"] == "o2"


# exigence: NSO-PYAPI-MAAGIC-03
def test_unknown_name_attribute_error(fake_server, bridge_environment):
    _prepare(fake_server)
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        top = root.top
        with pytest.raises(AttributeError) as info:
            top.inexistant
        texte = str(info.value)
        assert "inexistant" in texte
        assert re.search(r"/(ex:)?top", texte)
        assert not hasattr(top, "inexistant")
        assert getattr(top, "inexistant", "absent") == "absent"
        with pytest.raises(AttributeError):
            root.inexistant
        with pytest.raises(AttributeError):
            top.zz__port


# ---------------------------------------------------------------------------------------------
# Reading, writing, deleting leaves
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-04
def test_read_leaf_python_types(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/port": "8080", "/ex:top/name": "r1", "/ex:top/enabled": "true",
                             "/ex:top/backup": "false", "/ex:top/ratio": "12.5"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.port == 8080
        assert type(top.port) is int
        assert top.name == "r1"
        assert type(top.name) is str
        assert top.enabled is True
        assert top.backup is False
        assert isinstance(top.ratio, (float, decimal.Decimal))
        assert float(top.ratio) == 12.5


# exigence: NSO-PYAPI-MAAGIC-04
def test_read_absent_leaf_gives_none(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/desc": "", "/ex:top/name": "r1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.mtu is None
        assert top.enabled is None
        assert top.desc == ""  # a present empty string is not an absent leaf
        assert top.desc is not None


# exigence: NSO-PYAPI-MAAGIC-05
def test_write_by_assignment_and_type_error(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/port": "8080"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        top.port = 42
        top.ratio = 1.5
        top.name = "r2"
        assert _writes(fake_server) == [
            ("/ex:top/ex:port", "42"), ("/ex:top/ex:ratio", "1.5"), ("/ex:top/ex:name", "r2")]
        fake_server.inject_error("Write", "DONNEES", "/ex:top/port : valeur invalide")
        with pytest.raises(ncs.maagic.Error) as info:
            top.port = "abc"
        assert isinstance(info.value, ncs.maagic.Error)
    assert fake_server.data["/ex:top/port"] == "42"  # nothing written by the failure
    assert "abc" not in fake_server.data.values()


# exigence: NSO-PYAPI-MAAGIC-06
def test_deletion_by_del(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/port": "8080", "/ex:top/name": "r1", "/ex:top/lst{k1}/port": "1",
                             "/ex:top/lst{k2}/port": "2", "/ex:top/pres/level": "3"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        local = top.port
        del local  # only deletes the Python variable
        assert fake_server.count_items("Delete") == 0
        assert fake_server.data["/ex:top/port"] == "8080"
        del top.port
        del top.lst["k1"]
        del top.pres
    assert sorted(_paths(fake_server, "Delete")) == sorted(
        [_canonical("/ex:top/port"), _canonical("/ex:top/lst{k1}"), _canonical("/ex:top/pres")])
    assert "/ex:top/port" not in fake_server.data
    assert "/ex:top/lst{k1}/port" not in fake_server.data
    assert "/ex:top/pres/level" not in fake_server.data
    assert fake_server.data["/ex:top/name"] == "r1"  # the neighbor stays
    assert fake_server.data["/ex:top/lst{k2}/port"] == "2"


# ---------------------------------------------------------------------------------------------
# Lists
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-09
def test_list_access_and_lazy_iteration(fake_server, bridge_environment):
    data = {"/ex:top/link{r1 eth0}/cost": "5"}
    for i in range(250):
        data["/ex:top/big{e%03d}" % i] = ""
    _prepare(fake_server, data)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        big = top.big
        assert isinstance(big, ncs.maagic.List)
        assert "e007" in big
        assert "zz" not in big
        assert isinstance(big["e007"], ncs.maagic.ListElement)
        assert isinstance(top.link["r1", "eth0"], ncs.maagic.ListElement)
        assert top.link["r1", "eth0"].cost == 5
        assert len(big) == 250

        # we stop after the first element: a single batch read
        fake_server.batches.clear()
        start = len(fake_server.appels)
        for premier in big:
            break
        assert fake_server.names(start).count("ListKeys") == 1
        assert [(lot["since"], lot["batch_size"]) for lot in fake_server.batches] == [(None, 100)]
        assert isinstance(premier, ncs.maagic.ListElement)
        assert _canonical(ncs.maagic.get_node_path(premier)) == _canonical("/ex:top/big{e000}")

        # full iteration: three batches (100, 100, 50), resumed from the last key of the previous one
        fake_server.batches.clear()
        start = len(fake_server.appels)
        # (not `list(big)`: `list()` first calls `len()`, which reads the whole list once more)
        elements = [element for element in big]
        assert fake_server.names(start).count("ListKeys") == 3
        assert [lot["rendues"] for lot in fake_server.batches] == [100, 100, 50]
        assert [lot["since"] for lot in fake_server.batches] == [None, ["e099"], ["e199"]]
        assert all(lot["batch_size"] == 100 for lot in fake_server.batches)
        assert len(elements) == 250
        assert _canonical(ncs.maagic.get_node_path(elements[249])) == _canonical("/ex:top/big{e249}")
    assert max(c["batch_size"] for c in fake_server.fields("ListKeys")) == 100


# exigence: NSO-PYAPI-MAAGIC-09, NSO-PYAPI-MAAGIC-06
def test_list_create_and_delete(fake_server, bridge_environment):
    _prepare(fake_server)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        element = top.lst.create("k9")
        assert isinstance(element, ncs.maagic.ListElement)
        assert "/ex:top/lst{k9}" in fake_server.data
        assert isinstance(top.link.create(("a", "b")), ncs.maagic.ListElement)
        assert isinstance(top.link.create("c", "d"), ncs.maagic.ListElement)
        assert isinstance(top.link.create(ncs.maapi.Key(("g", "h"))), ncs.maagic.ListElement)
        for key in ("{a b}", "{c d}", "{g h}"):
            assert "/ex:top/link" + key in fake_server.data
        assert _paths(fake_server, "Create") == [_canonical(p) for p in (
            "/ex:top/lst{k9}", "/ex:top/link{a b}", "/ex:top/link{c d}", "/ex:top/link{g h}")]
        top.lst.create("k10")
        del top.lst["k9"]
        assert "/ex:top/lst{k9}" not in fake_server.data
        assert "/ex:top/lst{k10}" in fake_server.data
        top.link.delete()
    assert not [k for k in fake_server.data if "link" in k]
    assert "/ex:top/lst{k10}" in fake_server.data


# exigence: NSO-PYAPI-MAAGIC-09
def test_list_absent_element_keyerror(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "1", "/ex:top/link{a b}/cost": "1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        with pytest.raises(KeyError):
            top.lst["zz"]
        with pytest.raises(KeyError):
            top.link["a", "zz"]
        assert "zz" not in top.lst
        assert "k1" in top.lst
    assert fake_server.count_items("Create") == 0  # reading an absent entry does not create it


# exigence: NSO-PYAPI-MAAGIC-10
def test_list_keys_and_filter_xpath(fake_server, bridge_environment):
    data = {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2", "/ex:top/link{r1 eth0}/cost": "5"}
    for i in range(250):
        data["/ex:top/big{e%03d}" % i] = ""
    _prepare(fake_server, data)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert [_key_text(k) for k in top.lst.keys()] == ["k1", "k2"]
        assert [_key_text(k) for k in top.link.keys()] == ["r1 eth0"]
        assert top.lst.exists("k1") is True
        assert top.lst.exists("zz") is False
        assert top.link.exists(("r1", "eth0")) is True

        # filter() with no expression: a lazy iterator (no call before the first element)
        start = len(fake_server.appels)
        iterateur = top.big.filter()
        assert not isinstance(iterateur, (list, tuple))
        assert fake_server.names(start).count("ListKeys") == 0
        premier = next(iter(iterateur))
        assert isinstance(premier, ncs.maagic.ListElement)
        assert fake_server.names(start).count("ListKeys") == 1

        # The `.proto` has no XPath field: an expression is refused clearly, never
        # ignored by returning unfiltered entries.
        with pytest.raises(NotImplementedError) as info:
            top.lst.keys("port > 1")
        assert str(info.value).endswith(SUFFIX)
        with pytest.raises(NotImplementedError) as info2:
            list(top.lst.filter("port > 1"))
        assert str(info2.value).endswith(SUFFIX)


# exigence: NSO-PYAPI-MAAGIC-11
def test_list_move_ordered_list(fake_server, bridge_environment):
    # The `.proto` has no move call: `move` is refused clearly (never simulated by
    # deletion and recreation, which would lose data) for each of the four directions.
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    assert (ncs.maagic.MOVE_FIRST, ncs.maagic.MOVE_BEFORE, ncs.maagic.MOVE_AFTER, ncs.maagic.MOVE_LAST) == (1, 2, 3, 4)
    with _transaction() as t:
        lst = ncs.maagic.get_root(t).top.lst
        demandes = [(("k1", ncs.maagic.MOVE_BEFORE, "k2"), {}), (("k1", ncs.maagic.MOVE_AFTER), {"to": "k2"}),
                    (("k2", ncs.maagic.MOVE_FIRST), {}), (("k1", ncs.maagic.MOVE_LAST), {})]
        for args, kwargs in demandes:
            with pytest.raises(NotImplementedError) as info:
                lst.move(*args, **kwargs)
            assert str(info.value).endswith(SUFFIX)
            assert "move" in str(info.value)
    for rpc in ("Write", "Create", "Delete"):
        assert fake_server.count_items(rpc) == 0
    assert fake_server.data["/ex:top/lst{k1}/port"] == "1"
    assert fake_server.data["/ex:top/lst{k2}/port"] == "2"


# ---------------------------------------------------------------------------------------------
# Containers, empty, enum, bits, leaf-list, choice
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-07
def test_presence_container(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/sub/x": "one", "/ex:top/name": "r1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        present = top.pres
        assert isinstance(present, ncs.maagic.PresenceContainer)
        assert present.exists() is False
        assert bool(present) is False
        present.create()
        assert "/ex:top/pres" in fake_server.data
        assert present.exists() is True
        assert bool(present) is True
        present.delete()
        assert "/ex:top/pres" not in fake_server.data
        assert present.exists() is False

        # container without presence: delete empties the content, the container remains
        sub = top.sub
        assert isinstance(sub, ncs.maagic.Container)
        sub.delete()
        assert "/ex:top/sub/x" not in fake_server.data
        assert isinstance(top.sub, ncs.maagic.Container)
        assert top.sub.x is None
    assert fake_server.data["/ex:top/name"] == "r1"


def test_absent_non_presence_container_is_a_usable_object(fake_server, bridge_environment):
    _prepare(fake_server)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        cache = top.cache
        assert isinstance(cache, ncs.maagic.Container)
        assert ncs.maagic.get_node_path(cache) == "/ex:top/ex:cache"
        assert cache.c1 is None
        assert isinstance(cache.cl, ncs.maagic.List)


# exigence: NSO-PYAPI-MAAGIC-07, NSO-PYAPI-MAAGIC-12
def test_leaf_empty(fake_server, bridge_environment):
    _prepare(fake_server)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.flag.exists() is False
        assert ncs.maagic.as_pyval(top.flag) is False
        top.flag.create()
        assert "/ex:top/flag" in fake_server.data
        assert top.flag.exists() is True
        assert ncs.maagic.as_pyval(top.flag) is True
        top.flag.delete()
        assert "/ex:top/flag" not in fake_server.data
        assert ncs.maagic.as_pyval(top.flag) is False
    assert _paths(fake_server, "Delete") == [_canonical("/ex:top/flag")]


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05
def test_enum_and_bits(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/state": "up", "/ex:top/perms": "read write"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.state == "up"
        assert top.state != "down"
        assert str(top.state) == "up"
        assert set(str(top.perms).split()) == {"read", "write"}
        top.state = "down"
        top.perms = "read exec"
        top.state = ncs.maagic.Enum("up", 1)
        assert _writes(fake_server) == [
            ("/ex:top/ex:state", "down"), ("/ex:top/ex:perms", "read exec"), ("/ex:top/ex:state", "up")]
        fake_server.inject_error("Write", "DONNEES", "/ex:top/state : valeur hors enumeration")
        with pytest.raises(ncs.maagic.Error):
            top.state = "sideways"
    assert fake_server.data["/ex:top/state"] == "up"
    assert fake_server.data["/ex:top/perms"] == "read exec"


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-06
def test_leaf_list(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/tags{a}": "", "/ex:top/tags{b}": ""})
    with _transaction() as t:
        tags = ncs.maagic.get_root(t).top.tags
        assert isinstance(tags, ncs.maagic.LeafList)
        assert tags.as_list() == ["a", "b"]
        assert "a" in tags
        assert "zz" not in tags
        tags.create("c")
        assert "/ex:top/tags{c}" in fake_server.data
        tags.remove("a")
        assert "/ex:top/tags{a}" not in fake_server.data
        assert tags.as_list() == ["b", "c"]
    assert fake_server.data["/ex:top/tags{b}"] == ""


# exigence: NSO-PYAPI-MAAGIC-08
def test_choice_case(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/ip": "192.0.2.1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert _case_name(top.mode) == "by-ip"
        assert top.ip == "192.0.2.1"
        assert top.host is None
        top.host = "h1"  # writing in the other case changes the case
        assert _writes(fake_server) == [("/ex:top/ex:host", "h1")]
        assert _case_name(top.mode) == "by-name"
        assert top.ip is None
        assert top.host == "h1"
        del top.host
        assert _case_name(top.mode) is None
    assert "/ex:top/host" not in fake_server.data


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05
def test_identityref_and_leafref(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/kind": "ex:ethernet", "/ex:top/peer": "k1", "/ex:top/lst{k1}/port": "1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert str(top.kind) == "ex:ethernet"
        assert str(top.peer) == "k1"
        top.kind = "ex:loopback"
        top.peer = "k2"
    assert _writes(fake_server) == [("/ex:top/ex:kind", "ex:loopback"), ("/ex:top/ex:peer", "k2")]
    assert fake_server.data["/ex:top/kind"] == "ex:loopback"


# exigence: NSO-PYAPI-MAAGIC-05
def test_operational_data_write(fake_server, bridge_environment):
    # Temporary choice (S17 of WP619T): outside a service callback, writing a `config false` node
    # is refused with an error that names the path; reading is normal. The refusal can come
    # from the client (it sees `config` in the schema) or from the server (it knows whether a callback is in progress,
    # and within a callback writing is allowed, see WP615T): the fake server refuses here as the
    # real one would, and the test accepts both ways.
    _prepare(fake_server, {"/ex:top/uptime": "5000"})
    avant = dict(fake_server.data)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.uptime == 5000
        assert type(top.uptime) is int
        fake_server.inject_error("Write", "DONNEES", "/ex:top/uptime : donnee operationnelle")
        with pytest.raises(ncs.maagic.Error) as info:
            top.uptime = 6000
        assert re.search(r"top.*uptime", str(info.value))
        assert top.uptime == 5000
    assert dict(fake_server.data) == avant


# ---------------------------------------------------------------------------------------------
# get_node, cd, get_node_path, get_trans, get_maapi
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-02
def test_get_node_and_cd(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "8080", "/ex:top/lst{k2}/port": "9090",
                             "/ex:top/sub/x": "one"})
    with _transaction() as t:
        n = ncs.maagic.get_node(t, "/ex:top/lst{k1}")  # absolute path with a transaction
        assert isinstance(n, ncs.maagic.ListElement)
        assert _canonical(ncs.maagic.get_node_path(n)) == _canonical("/ex:top/lst{k1}")
        assert n.port == 8080
        sub = ncs.maagic.get_node(t, "/ex:top/sub")
        assert isinstance(sub, ncs.maagic.Container)
        assert sub.x == "one"
        # `..` from a container: its parent `top` (unambiguously)
        neighbor = ncs.maagic.cd(sub, "../lst{k2}")
        assert isinstance(neighbor, ncs.maagic.ListElement)
        assert _canonical(ncs.maagic.get_node_path(neighbor)) == _canonical("/ex:top/lst{k2}")
        assert neighbor.port == 9090
        assert isinstance(ncs.maagic.cd(n, "/ex:top/sub"), ncs.maagic.Container)  # absolute from a node
        top = ncs.maagic.get_node(t, "/ex:top")
        assert ncs.maagic.cd(top, "lst{k1}").port == 8080  # relative to a child
        assert ncs.maagic.get_node(sub, "../lst{k2}").port == 9090  # relative with a node
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.maagic.get_node(t, "lst{k1}")  # relative: a node is needed as first argument


# exigence: NSO-PYAPI-MAAGIC-13
def test_get_node_path_and_node_comparison(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        a = root.top.lst["k1"]
        b = ncs.maagic.get_node(t, "/ex:top/lst{k1}")
        autre = root.top.lst["k2"]
        path = ncs.maagic.get_node_path(a)
        assert isinstance(path, str)
        assert path == ncs.maagic.get_node_path(b)  # we do not rely on `==` between nodes
        assert _canonical(path) == _canonical("/ex:top/lst{k1}")
        assert ncs.maagic.get_node_path(autre) != path
        assert ncs.maagic.get_node_path(root) in (None, "/")


# exigence: NSO-PYAPI-MAAGIC-13
def test_get_node_path_as_dict_key(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        seen_items = {}
        for node in (root.top.lst["k1"], root.top.lst["k2"], root.top.lst["k1"],
                      ncs.maagic.get_node(t, "/ex:top/lst{k2}")):
            path = ncs.maagic.get_node_path(node)
            seen_items[path] = seen_items.get(path, 0) + 1
        assert len(seen_items) == 2
        assert sorted(seen_items.values()) == [2, 2]
        assert seen_items[ncs.maagic.get_node_path(root.top.lst["k1"])] == 2


# exigence: NSO-PYAPI-MAAGIC-16
def test_get_trans_get_maapi(fake_server, bridge_environment):
    _prepare(fake_server, {"/ex:top/lst{k1}/port": "1"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        element = root.top.lst["k1"]
        assert ncs.maagic.get_trans(element).th == t.th
        assert ncs.maagic.get_trans(t) is t
        assert ncs.maagic.get_maapi(root.top) is t.maapi
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_trans(object())
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_maapi(object())
    assert issubclass(ncs.maagic.BackendError, ncs.maagic.Error)
    with ncs.maapi.Maapi() as m:
        root = ncs.maagic.get_root(m)
        assert ncs.maagic.get_maapi(root) is m
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_trans(root)


# ---------------------------------------------------------------------------------------------
# as_pyval
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-12
def test_as_pyval_variants(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/ex:top/sub/x": "one", "/ex:top/sub/y": "7", "/ex:top/sub/e": "", "/ex:top/sub/st": "up",
        "/ex:top/sub/max-conns": "5", "/ex:top/sub/oper": "99",
        "/ex:top/sub/items{i1}/v": "a", "/ex:top/sub/items{i2}/v": "b"})
    with _transaction() as t:
        sub = ncs.maagic.get_root(t).top.sub
        default_value = ncs.maagic.as_pyval(sub)
        assert isinstance(default_value, dict)
        assert default_value["x"] == "one"
        assert default_value["y"] == 7
        assert default_value["e"] is True
        assert default_value["max_conns"] == 5
        assert default_value["st"] == "up" and type(default_value["st"]) is str
        assert default_value.get("oper") is None  # operational: None without include_oper
        liste = default_value["items"]
        assert isinstance(liste, list)
        assert [element["v"] for element in liste] == ["a", "b"]
        assert ncs.maagic.as_pyval(sub.items) == liste
        assert ncs.maagic.as_pyval(sub.e) is True
        assert ncs.maagic.as_pyval(sub, include_operations=True)["oper"] == 99
        raw = ncs.maagic.as_pyval(sub, enum_as_string=False)["st"]
        assert isinstance(raw, ncs.maagic.Enum)
        assert raw == "up"
        assert ncs.maagic.NODE_NAME_PY_SHORT == 3
        assert "max_conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_PY_SHORT)
        assert "ex__max_conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_PY_FULL)
        assert "max-conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_SHORT)
        assert "ex:max-conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_FULL)
        assert "max-conns" not in ncs.maagic.as_pyval(sub)


# ---------------------------------------------------------------------------------------------
# Stubs, schema cache
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-14, NSO-PYAPI-MAAGIC-15, NSO-PYAPI-MAAGIC-17, BRIEF-JUR-4
def test_actions_and_trees_in_memory_unsupported(fake_server, bridge_environment):
    _prepare(fake_server)
    with _transaction() as t:
        root = ncs.maagic.get_root(t)  # the rest of the API works: only these names are refused
        assert root.top is not None
        appels = [
            ("get_memory_root", lambda: ncs.maagic.get_memory_root(t)),
            ("get_memory_node", lambda: ncs.maagic.get_memory_node(t, "/ex:top")),
            ("set_memory_tree", lambda: ncs.maagic.set_memory_tree(root)),
            ("shared_set_memory_tree", lambda: ncs.maagic.shared_set_memory_tree(root)),
            ("get_tagvalues", lambda: ncs.maagic.get_tagvalues(root.top)),
            ("set_values_xml", lambda: ncs.maagic.set_values_xml(root.top, "<top/>")),
            ("shared_set_values_xml", lambda: ncs.maagic.shared_set_values_xml(root.top, "<top/>")),
            ("Action.request", lambda: ncs.maagic.Action.request(object())),
            ("Action", lambda: ncs.maagic.Action(t)),
        ]
        for name, appel in appels:
            with pytest.raises(NotImplementedError) as info:
                appel()
            texte = str(info.value)
            assert name in texte
            assert texte.endswith(SUFFIX)
    for rpc in ("Write", "Create", "Delete"):
        assert fake_server.count_items(rpc) == 0


# exigence: BRIEF-TEST-1
def test_schema_cached_one_call_per_node(fake_server, bridge_environment):
    # The cache is valid for the whole process: other tests may have put `/` and `/ex:top` there. This
    # test therefore counts only the nodes of the subtree `/ex:top/cache`, read by itself alone.
    _prepare(fake_server, {"/ex:top/cache/c1": "8080", "/ex:top/cache/cl{k1}/port": "1",
                             "/ex:top/cache/cl{k2}/port": "2"})
    propres = {_canonical(p) for p in ("/ex:top/cache", "/ex:top/cache/c1", "/ex:top/cache/cl",
                                   "/ex:top/cache/cl/port")}

    def per_node(since=0):
        return collections.Counter(_canonical(_without_keys(c["path"])) for c in fake_server.fields("Schema", since))

    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        for _ in range(100):
            assert root.top.cache.c1 == 8080
        for _ in range(100):
            assert root.top.cache.cl["k1"].port == 1
        assert root.top.cache.cl["k2"].port == 2  # other key, same schema node
        counts = per_node()
        assert propres <= set(counts)  # each node was indeed requested from the server
        assert max(counts.values()) == 1  # ... only once
        assert counts[_canonical("/ex:top/cache/cl/port")] == 1
    avant = fake_server.count_items("Schema")
    with _transaction() as t2:  # the cache is valid for the lifetime of the process
        assert ncs.maagic.get_root(t2).top.cache.cl["k1"].port == 1
    assert fake_server.count_items("Schema") == avant

    # Schema reload (`LOAD_SCHEMAS_RELOAD`, NSO-PYAPI-MAAPI-01): the cache is empty, the
    # node is requested again from the server.
    start = len(fake_server.appels)
    with ncs.maapi.Maapi(load_schemas=ncs.maapi.LOAD_SCHEMAS_RELOAD) as m:
        with ncs.maapi.Session(m, "admin", "python"):
            t3 = m.start_read_trans()
            assert ncs.maagic.get_root(t3).top.cache.c1 == 8080
            t3.finish()
    after = per_node(start)
    assert after[_canonical("/ex:top/cache/c1")] == 1
