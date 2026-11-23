"""Unit tests for `ncs.maagic` `/ncs:devices` inventory navigation, qualified `prefix__name` /
`module__name` access, bracket access, unselected choice cases, and per-device `config` schemas."""

import re

import pytest

import ncs
import ncs.application
import ncs.maagic
import ncs.maapi
from ncs._proto import pont_python_pb2 as problem

_STEP = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')


def _canonical(path, prefixes=None):
    path = str(path)
    if path in ("", "/"):
        return "/"
    prefixes = prefixes or {}
    out = []
    module = None
    for m in _STEP.finditer(path):
        name = m.group(1)
        keys = m.group(2) or ""
        if ":" in name:
            mod, name = name.split(":", 1)
            module = prefixes.get(mod, mod)
        out.append("/%s:%s%s" % (module, name, keys))
    return "".join(out)


_PREFIXES = {
    "ncs": "tailf-ncs",
    "ls": "link-service",
    "ex": "example-mod",
    "ox": "other-mod",
    "xr": "x-router",
}

_NS = {
    "tailf-ncs": "http://tail-f.com/ns/ncs",
    "link-service": "urn:example:link-service",
    "example-mod": "urn:example:mod",
    "other-mod": "urn:other:mod",
    "x-router": "urn:example:x-router",
}


class _Data(dict):
    def __contains__(self, path):
        return dict.__contains__(self, _canonical(path, _PREFIXES))

    def __getitem__(self, path):
        return dict.__getitem__(self, _canonical(path, _PREFIXES))

    def __setitem__(self, path, value):
        dict.__setitem__(self, _canonical(path, _PREFIXES), value)

    def __delitem__(self, path):
        dict.__delitem__(self, _canonical(path, _PREFIXES))

    def get(self, path, default=None):
        return dict.get(self, _canonical(path, _PREFIXES), default)


def _inventory_model():
    m = {}

    def add(path, kind, type_yang="", children=(), keys=(), presence=False, config=True, prefixes=None):
        canon = _canonical(path, _PREFIXES)
        mod, name = canon.rsplit("/", 1)[-1].split(":", 1)
        m[canon] = {
            "name": name,
            "namespace": _NS.get(mod, ""),
            "kind": kind,
            "type_yang": type_yang,
            "keys": list(keys),
            "children": list(children),
            "presence": presence,
            "config": config,
            "prefixes": dict(_PREFIXES if prefixes is None else prefixes),
        }

    m["/"] = {
        "name": "",
        "namespace": "",
        "kind": "autre",
        "type_yang": "",
        "keys": [],
        "children": ["tailf-ncs:devices", "tailf-ncs:services", "example-mod:top"],
        "presence": False,
        "config": True,
        "prefixes": dict(_PREFIXES),
    }

    add("/tailf-ncs:devices", "conteneur", children=["device"])
    d = "/tailf-ncs:devices/device"
    add(d, "liste", keys=["name"], children=["name", "address", "port", "authgroup", "device-type", "state", "config"])
    add(d + "/name", "feuille", "string")
    add(d + "/address", "feuille", "string")
    add(d + "/port", "feuille", "uint16")
    add(d + "/authgroup", "feuille", "string")
    add(d + "/state", "conteneur", children=["admin-state", "ned-warning"], config=False)
    add(d + "/state/admin-state", "feuille", "string", config=False)
    add(d + "/state/ned-warning", "feuille", "string", config=False)
    add(d + "/device-type", "conteneur", children=["netconf", "cli", "generic", "snmp", "protocol"], presence=True)
    add(d + "/device-type/protocol", "autre", "choice", children=["netconf", "cli", "generic", "snmp"])
    for case in ("netconf", "cli", "generic", "snmp"):
        add(d + "/device-type/protocol/" + case, "autre", "case", children=[case])
        add(d + "/device-type/" + case, "conteneur", children=["ned-id"], presence=True)
        add(d + "/device-type/" + case + "/ned-id", "feuille", "identityref")

    # Per-device config schemas: r1 has x-router:router, r2 has x-router:system.
    m[_canonical("/tailf-ncs:devices/device{r1}/config", _PREFIXES)] = {
        "name": "config",
        "namespace": _NS["tailf-ncs"],
        "kind": "conteneur",
        "type_yang": "",
        "keys": [],
        "children": ["x-router:router"],
        "presence": False,
        "config": True,
        "prefixes": {"ncs": "tailf-ncs", "xr": "x-router"},
    }
    add("/tailf-ncs:devices/device{r1}/config/x-router:router", "conteneur", children=["hostname", "iface"])
    add("/tailf-ncs:devices/device{r1}/config/x-router:router/hostname", "feuille", "string")
    add("/tailf-ncs:devices/device{r1}/config/x-router:router/iface", "liste", keys=["name"], children=["name", "description"])
    add("/tailf-ncs:devices/device{r1}/config/x-router:router/iface/name", "feuille", "string")
    add("/tailf-ncs:devices/device{r1}/config/x-router:router/iface/description", "feuille", "string")

    m[_canonical("/tailf-ncs:devices/device{r2}/config", _PREFIXES)] = {
        "name": "config",
        "namespace": _NS["tailf-ncs"],
        "kind": "conteneur",
        "type_yang": "",
        "keys": [],
        "children": ["x-router:system"],
        "presence": False,
        "config": True,
        "prefixes": {"ncs": "tailf-ncs", "xr": "x-router"},
    }
    add("/tailf-ncs:devices/device{r2}/config/x-router:system", "conteneur", children=["host-name"])
    add("/tailf-ncs:devices/device{r2}/config/x-router:system/host-name", "feuille", "string")

    # Services augmented by link-service (prefix ls)
    add("/tailf-ncs:services", "conteneur", children=["link-service:link"])
    add("/tailf-ncs:services/link-service:link", "liste", keys=["name"], children=["name", "device"])
    add("/tailf-ncs:services/link-service:link/name", "feuille", "string")
    add("/tailf-ncs:services/link-service:link/device", "feuille", "string")

    # Collision module: example-mod (prefix ex) vs other-mod (prefix ox)
    add("/example-mod:top", "conteneur", children=["value", "other-mod:value", "listen-port"])
    add("/example-mod:top/value", "feuille", "string")
    add("/example-mod:top/other-mod:value", "feuille", "string")
    add("/example-mod:top/listen-port", "feuille", "uint16")
    return m


def _keys_of(faux, path):
    base = _canonical(path, _PREFIXES) + "{"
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
    model = _inventory_model()
    faux.load_model(model)
    faux.data = _Data()

    def exists(path):
        c = _canonical(path, _PREFIXES)
        return c in faux.data or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in list(faux.data)
        )

    faux._exists = exists

    def list_keys(request, context):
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

    faux._rpc_ListKeys = list_keys

    def schema_rpc(request, context):
        response = problem.SchemaReponse()
        canon = _canonical(request.path, _PREFIXES)
        desc = model.get(canon)
        if desc is None:
            stripped = re.sub(r'\{(?:"[^"]*"|[^}])*\}', "", canon)
            desc = model.get(stripped)
        if desc is None:
            return faux._error(response, "DONNEES", "unknown schema node: " + request.path)
        kinds = {
            "autre": problem.NODE_KIND_OTHER,
            "conteneur": problem.NODE_KIND_CONTAINER,
            "liste": problem.NODE_KIND_LIST,
            "feuille": problem.NODE_KIND_LEAF,
            "liste_de_feuilles": problem.NODE_KIND_LEAF_LIST,
        }
        node = response.node
        node.name = desc["name"]
        node.namespace = desc["namespace"]
        node.kind = kinds[desc["kind"]]
        node.type_yang = desc["type_yang"]
        node.keys.extend(desc["keys"])
        node.children.extend(desc["children"])
        node.presence = bool(desc["presence"])
        node.config = bool(desc["config"])
        for pref, mod in desc.get("prefixes", {}).items():
            node.prefixes.add(name=pref, value=mod)
        return response

    faux._rpc_Schema = schema_rpc

    for path, val in (data or {}).items():
        faux.data[path] = val


def test_qualified_prefix_and_module_access_everywhere(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/tailf-ncs:devices/device{r1}/name": "r1",
        "/tailf-ncs:devices/device{r1}/address": "192.0.2.1",
        "/tailf-ncs:devices/device{r1}/port": "830",
        "/tailf-ncs:devices/device{r1}/authgroup": "default",
        "/tailf-ncs:devices/device{r1}/device-type/netconf/ned-id": "ned_a-nc-1.0:ned_a-nc-1.0",
        "/tailf-ncs:services/link-service:link{l1}/name": "l1",
        "/tailf-ncs:services/link-service:link{l1}/device": "r1",
        "/example-mod:top/value": "from-ex",
        "/example-mod:top/other-mod:value": "from-ox",
        "/example-mod:top/listen-port": "8443",
    })
    with ncs.maapi.single_read_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)

        # Root qualified access: YANG prefix, module name with dash->underscore, unqualified, and brackets.
        assert root.ncs__devices.device["r1"].address == "192.0.2.1"
        assert root.tailf_ncs__devices.device["r1"].port == 830
        assert root.devices.device["r1"].authgroup == "default"
        assert root["devices"]["device"]["r1"]["address"] == "192.0.2.1"
        assert root["ncs:devices"]["device"]["r1"]["port"] == 830
        assert root["tailf-ncs:devices"]["tailf-ncs:device"]["r1"]["ncs:authgroup"] == "default"

        # Non-root qualified access (same module and augmented module) + dashes/underscores.
        dev = root.ncs__devices.ncs__device["r1"]
        assert dev.ncs__device_type.ncs__netconf.ncs__ned_id == "ned_a-nc-1.0:ned_a-nc-1.0"
        assert dev.tailf_ncs__device_type.tailf_ncs__netconf.ned_id == "ned_a-nc-1.0:ned_a-nc-1.0"
        assert dev["device-type"]["netconf"]["ned-id"] == "ned_a-nc-1.0:ned_a-nc-1.0"
        assert dev["device_type"]["netconf"]["ned_id"] == "ned_a-nc-1.0:ned_a-nc-1.0"

        # Augmented child addressed by YANG prefix, module name, and brackets.
        assert root.ncs__services.ls__link["l1"].device == "r1"
        assert root.ncs__services.link_service__link["l1"].device == "r1"
        assert root["ncs:services"]["ls:link"]["l1"]["device"] == "r1"
        assert root["services"]["link-service:link"]["l1"]["device"] == "r1"

        # Module collision disambiguation by prefix and module name.
        top = root.ex__top
        assert top.value == "from-ex"
        assert top.ex__value == "from-ex"
        assert top.example_mod__value == "from-ex"
        assert top.ox__value == "from-ox"
        assert top.other_mod__value == "from-ox"
        assert top["ox:value"] == "from-ox"
        assert top["other-mod:value"] == "from-ox"
        assert top.ex__listen_port == 8443
        assert top["listen-port"] == 8443

        # Unknown attributes and bracket keys raise clear AttributeError / KeyError.
        for bad_attr in ("zz__devices", "unknown_node"):
            with pytest.raises(AttributeError) as info:
                getattr(root, bad_attr)
            assert bad_attr in str(info.value)
        for bad_key in ("zz:devices", "unknown-node"):
            with pytest.raises(KeyError):
                _ = root[bad_key]
        with pytest.raises(AttributeError) as info2:
            _ = dev.zz__address
        assert "zz__address" in str(info2.value)
        with pytest.raises(KeyError):
            _ = dev["zz:address"]


def test_devices_iteration_keys_and_unselected_choice_case(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/tailf-ncs:devices/device{r1}/name": "r1",
        "/tailf-ncs:devices/device{r1}/address": "192.0.2.1",
        "/tailf-ncs:devices/device{r1}/port": "830",
        "/tailf-ncs:devices/device{r1}/state/admin-state": "unlocked",
        "/tailf-ncs:devices/device{r1}/device-type/netconf": "",
        "/tailf-ncs:devices/device{r1}/device-type/netconf/ned-id": "ned_a-nc-1.0:ned_a-nc-1.0",
        "/tailf-ncs:devices/device{r2}/name": "r2",
        "/tailf-ncs:devices/device{r2}/address": "192.0.2.2",
        "/tailf-ncs:devices/device{r2}/port": "22",
        "/tailf-ncs:devices/device{r2}/state/admin-state": "unlocked",
        "/tailf-ncs:devices/device{r2}/device-type/cli": "",
        "/tailf-ncs:devices/device{r2}/device-type/cli/ned-id": "ned_b-cli-2.0:ned_b-cli-2.0",
        "/tailf-ncs:devices/device{r3}/name": "r3",
        "/tailf-ncs:devices/device{r3}/address": "192.0.2.3",
        "/tailf-ncs:devices/device{r3}/port": "830",
        "/tailf-ncs:devices/device{r3}/device-type/netconf": "",
    })
    with ncs.maapi.single_read_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        devices = root.ncs__devices.device

        assert len(devices) == 3
        assert devices.keys() == ["r1", "r2", "r3"]
        assert "r1" in devices and "r2" in devices and "r3" in devices
        assert "r99" not in devices
        assert [d.name for d in devices] == ["r1", "r2", "r3"]
        with pytest.raises(KeyError):
            _ = devices["r99"]

        # r1: NETCONF case selected; cli/generic/snmp cases return None without error.
        r1 = devices["r1"]
        assert r1.state.admin_state == "unlocked"
        assert r1.device_type.protocol == "netconf"
        assert r1.device_type.netconf.ned_id == "ned_a-nc-1.0:ned_a-nc-1.0"
        assert r1.device_type.cli.ned_id is None
        assert r1.device_type.generic.ned_id is None
        assert r1.device_type.snmp.ned_id is None
        assert r1["device-type"]["cli"]["ned-id"] is None
        assert ncs.application.get_ned_id(r1) == "ned_a-nc-1.0:ned_a-nc-1.0"

        # r2: CLI case selected; netconf/generic return None without error.
        r2 = devices["r2"]
        assert r2.device_type.protocol == "cli"
        assert r2.device_type.netconf.ned_id is None
        assert r2.device_type.cli.ned_id == "ned_b-cli-2.0:ned_b-cli-2.0"
        assert r2.device_type.generic.ned_id is None
        assert ncs.application.get_ned_id(r2) == "ned_b-cli-2.0:ned_b-cli-2.0"

        # r3: no ned-id set on any case -> None everywhere.
        r3 = devices["r3"]
        assert r3.device_type.netconf.ned_id is None
        assert r3.device_type.cli.ned_id is None
        assert r3.device_type.generic.ned_id is None
        assert ncs.application.get_ned_id(r3) is None


def test_device_config_uses_per_device_schema_and_writes(fake_server, bridge_environment):
    _prepare(fake_server, {
        "/tailf-ncs:devices/device{r1}/name": "r1",
        "/tailf-ncs:devices/device{r1}/config/x-router:router/hostname": "r1-init",
        "/tailf-ncs:devices/device{r2}/name": "r2",
        "/tailf-ncs:devices/device{r2}/config/x-router:system/host-name": "r2-init",
    })
    with ncs.maapi.single_write_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        r1 = root.ncs__devices.device["r1"]
        r2 = root.ncs__devices.device["r2"]

        assert r1.config.router.hostname == "r1-init"
        assert r1.config.xr__router.hostname == "r1-init"
        assert r2.config.system.host_name == "r2-init"
        assert r2.config.xr__system.host_name == "r2-init"

        # Distinct schemas per device: r1 does not have `system`, r2 does not have `router`.
        with pytest.raises(AttributeError):
            _ = r1.config.system
        with pytest.raises(AttributeError):
            _ = r2.config.router

        iface = r1.config.router.iface.create("eth0")
        iface.description = "written-via-maagic"
        assert r1.config.router.iface["eth0"].description == "written-via-maagic"
