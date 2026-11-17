"""Locked tests of the SNMP MIB to YANG conversion (WP1114T), following RFC 6643.

Conventions fixed by these tests (the contract leaves them open; WP1114 must follow them):

* `convert_mib(mib, out_yang_dir, out_map_path)` writes `<out_yang_dir>/<module>.yang`, the extension module
  `<out_yang_dir>/nos-snmp-map.yang` and the map file at `out_map_path`. The YANG module name is the MIB name in lower
  case (`NOS-TEST-MIB` gives `nos-test-mib`). Imported MIBs are looked up next to the converted file; the standard
  SNMPv2 base modules are built in. The directories of the outputs exist before the call.
* Namespace `urn:nos:snmp:<module>`; prefix: the module name without a trailing `-mib`, hyphens removed.
* Names: kebab case of the full SMI identifier (`ifAdminStatus` gives `if-admin-status`, `HTTPPort` gives
  `http-port`); on a collision the object with the higher OID gets the suffix `-2`, `-3`, ...
* A scalar group (parent OID of scalars) becomes a container; a table becomes a list named after its entry, inside a
  container named after the parent OID of the table; an `AUGMENTS` entry becomes an `augment` of the base list.
* The command line is `nos-snmp-mib2yang --mib-dir DIR --mib NAME [--out DIR | --init-package DIR --name NAME]`:
  `--out` writes `DIR/yang/*.yang` and `DIR/mappings/<module>.map.json`; `--init-package` writes a whole adapter
  package (`adapter.yaml`, `bin/nos-snmp-adapter`, `yang/`, `mappings/`, `README.md`). Warnings go to stderr as
  `warning: <identifier>: <reason>`; errors go to stderr as `<file>:<line>: <message>` with exit code 2.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SNMP_ROOT = HERE.parent
FIXTURES = HERE / "fixtures"
GOLDEN = FIXTURES / "golden"
sys.path.insert(0, str(SNMP_ROOT))

from nos_snmp import cli, mib2yang  # noqa: E402

MODULES = {"NOS-TEST-MIB": "nos-test-mib", "NOS-TEST-TYPES-MIB": "nos-test-types-mib"}
BASE = "1.3.6.1.3.99998"
PORTS = "/nos-test-mib:nos-test-ports/nos-test-port-entry"
ADDRS = "/nos-test-mib:nos-test-addresses/nos-test-addr-entry"
SYSTEM = "/nos-test-mib:nos-test-system"
SCALAR_LEAVES = [
    "nos-test-sys-name", "nos-test-sys-descr", "nos-test-sys-enabled", "nos-test-sys-uptime", "nos-test-sys-address",
    "nos-test-sys-object-id", "nos-test-sys-load", "nos-test-sys-retries", "nos-test-sys-vlan", "nos-test-sys-mode",
    "nos-test-sys-options", "nos-test-sys-percent", "nos-test-sys-flags", "nos-test-sys-rx-packets",
    "nos-test-sys-rx-bytes", "nos-test-sys-password", "nos-test-sys-http-port", "nos-test-sys-http-port-2",
    "nos-test-sys-state",
]


# ---------------------------------------------------------------- helpers


class Stmt:
    """One YANG statement: keyword, argument, children."""

    def __init__(self, kw, arg=None):
        self.kw = kw
        self.arg = arg
        self.children = []

    def all(self, kw):
        return [c for c in self.children if c.kw == kw]

    def one(self, kw, arg=None):
        found = [c for c in self.children if c.kw == kw and (arg is None or c.arg == arg)]
        assert len(found) == 1, f"expected one {kw} {arg!r} in {self.kw} {self.arg!r}, found {len(found)}"
        return found[0]

    def has(self, kw, arg=None):
        return any(c.kw == kw and (arg is None or c.arg == arg) for c in self.children)

    def val(self, kw):
        return self.one(kw).arg


def _tokens(text):
    toks = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in "{};+":
            toks.append((c, False))
            i += 1
        elif c == '"':
            i += 1
            buf = []
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    buf.append({"n": "\n", "t": "\t"}.get(text[i + 1], text[i + 1]))
                    i += 2
                else:
                    buf.append(text[i])
                    i += 1
            i += 1
            toks.append(("".join(buf), True))
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{};":
                j += 1
            toks.append((text[i:j], False))
            i = j
    return toks


def parse_yang(text):
    """Parse YANG text into a tree of `Stmt`; the root is the `module` statement."""
    toks = _tokens(text)
    pos = 0

    def stmt():
        nonlocal pos
        kw, _ = toks[pos]
        pos += 1
        arg = None
        if toks[pos][0] not in ("{", ";") or toks[pos][1]:
            arg = toks[pos][0]
            pos += 1
            while toks[pos] == ("+", False):
                arg += toks[pos + 1][0]
                pos += 2
        node = Stmt(kw, arg)
        if toks[pos] == (";", False):
            pos += 1
            return node
        assert toks[pos] == ("{", False), f"bad YANG near {kw} {arg}"
        pos += 1
        while toks[pos] != ("}", False):
            node.children.append(stmt())
        pos += 1
        return node

    root = stmt()
    assert pos == len(toks), "trailing text after the module"
    return root


def convert(tmp_path, mib, sub="out"):
    """Convert one fixture MIB; return (yang path, map path, yang tree, map dict)."""
    yang_dir = tmp_path / sub / "yang"
    map_path = tmp_path / sub / "mappings" / (MODULES[mib] + ".map.json")
    yang_dir.mkdir(parents=True, exist_ok=True)
    map_path.parent.mkdir(parents=True, exist_ok=True)
    yang_file, map_file = mib2yang.convert_mib(str(FIXTURES / (mib + ".mib")), str(yang_dir), str(map_path))
    yang_path, mpath = Path(yang_file), Path(map_file)
    assert yang_path == yang_dir / (MODULES[mib] + ".yang")
    assert mpath == map_path
    return yang_path, mpath, parse_yang(yang_path.read_text(encoding="utf-8")), json.loads(
        mpath.read_text(encoding="utf-8"))


def convert_both(tmp_path, sub="out"):
    types = convert(tmp_path, "NOS-TEST-TYPES-MIB", sub)
    main = convert(tmp_path, "NOS-TEST-MIB", sub)
    return main, types


def leaf_of(parent, name):
    return parent.one("leaf", name)


def container(root, name):
    return root.one("container", name)


def port_list(root):
    return container(root, "nos-test-ports").one("list", "nos-test-port-entry")


def addr_list(root):
    return container(root, "nos-test-addresses").one("list", "nos-test-addr-entry")


def system(root):
    return container(root, "nos-test-system")


def node_by_oid(mapd, oid):
    found = [n for n in mapd["nodes"] if n["oid"] == oid]
    assert len(found) == 1, f"no single map node with oid {oid}"
    return found[0]


def column(node, leaf):
    found = [c for c in node["columns"] if c["leaf"] == leaf]
    assert len(found) == 1, f"no single column {leaf}"
    return found[0]


def type_name(leaf):
    return leaf.one("type").arg


def run_cli(argv, capsys):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# ---------------------------------------------------------------- tests


# exigence: NSO-DEVICE-ARBRE-09
def test_scalar_group_becomes_a_container(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    group = system(root)
    assert [c.arg for c in group.all("leaf")] == SCALAR_LEAVES
    assert not group.all("list")
    node = mapd["nodes"][0]
    assert node["path"] == SYSTEM and node["kind"] == "scalars" and node["oid"] == BASE + ".1.1"


# exigence: NSO-DEVICE-ARBRE-09
def test_read_write_is_config_true_and_read_only_is_config_false(tmp_path):
    (_, _, root, _), _ = convert_both(tmp_path)
    group = system(root)
    for name in ("nos-test-sys-name", "nos-test-sys-descr", "nos-test-sys-vlan", "nos-test-sys-password"):
        assert not leaf_of(group, name).has("config"), name
    for name in ("nos-test-sys-uptime", "nos-test-sys-load", "nos-test-sys-rx-bytes", "nos-test-sys-state"):
        assert leaf_of(group, name).val("config") == "false", name
    ports = port_list(root)
    for name in ("nos-test-port-name", "nos-test-port-mtu", "nos-test-port-row-status", "nos-test-port-index"):
        assert not leaf_of(ports, name).has("config"), name
    for name in ("nos-test-port-state", "nos-test-port-rx-octets", "nos-test-port-speed"):
        assert leaf_of(ports, name).val("config") == "false", name


# exigence: NSO-DEVICE-ARBRE-09
def test_table_becomes_a_list_with_the_index_as_key(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    ports = port_list(root)
    assert ports.val("key") == "nos-test-port-index"
    assert [c.arg for c in ports.all("leaf")] == [
        "nos-test-port-index", "nos-test-port-name", "nos-test-port-state", "nos-test-port-mtu",
        "nos-test-port-rx-octets", "nos-test-port-speed", "nos-test-port-row-status"]
    node = node_by_oid(mapd, BASE + ".1.2.1.1")
    assert node["path"] == PORTS and node["kind"] == "table" and node["index"] == ["nos-test-port-index"]


# exigence: NSO-DEVICE-ARBRE-09
def test_multi_column_index_gives_a_composite_key(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    addrs = addr_list(root)
    assert addrs.val("key").split() == ["nos-test-addr-port-index", "nos-test-addr-value"]
    assert [c.arg for c in addrs.all("leaf")][:2] == ["nos-test-addr-port-index", "nos-test-addr-value"]
    node = node_by_oid(mapd, BASE + ".1.3.1.1")
    assert node["path"] == ADDRS
    assert node["index"] == ["nos-test-addr-port-index", "nos-test-addr-value"]


# exigence: NSO-DEVICE-ARBRE-09
def test_augments_table_becomes_a_yang_augment(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    augments = root.all("augment")
    assert len(augments) == 1
    aug = augments[0]
    assert aug.arg == "/nostest:nos-test-ports/nostest:nos-test-port-entry"
    assert aug.val("snmpmap:oid") == BASE + ".1.2.2.1"
    assert [c.arg for c in aug.all("leaf")] == ["nos-test-port-in-errors", "nos-test-port-out-errors"]
    assert not port_list(root).has("leaf", "nos-test-port-in-errors")
    node = node_by_oid(mapd, BASE + ".1.2.2.1")
    assert node["path"] == PORTS and node["index"] == ["nos-test-port-index"]
    assert column(node, "nos-test-port-in-errors")["oid"] == BASE + ".1.2.2.1.1"


# exigence: NSO-DEVICE-ARBRE-09
def test_integer_ranges_and_octet_string_sizes_become_range_and_length(tmp_path):
    (_, _, root, _), _ = convert_both(tmp_path)
    group = system(root)
    vlan = leaf_of(group, "nos-test-sys-vlan").one("type")
    assert vlan.arg == "int32" and vlan.val("range") == "1..4094"
    descr = leaf_of(group, "nos-test-sys-descr").one("type")
    assert descr.arg == "string" and descr.val("length") == "0..255"
    password = leaf_of(group, "nos-test-sys-password").one("type")
    assert password.arg == "string" and password.val("length") == "0..32"
    mtu = leaf_of(port_list(root), "nos-test-port-mtu").one("type")
    assert mtu.arg == "int32" and mtu.val("range") == "68..9216"
    prefix = leaf_of(addr_list(root), "nos-test-addr-prefix-length").one("type")
    assert prefix.arg == "uint32" and prefix.val("range") == "0..32"


# exigence: NSO-DEVICE-ARBRE-09
def test_enumerations_become_yang_enumeration_with_the_same_values(tmp_path):
    (_, _, root, mapd), (_, _, types, _) = convert_both(tmp_path)
    mode = leaf_of(system(root), "nos-test-sys-mode").one("type")
    assert mode.arg == "enumeration"
    assert [(e.arg, e.val("value")) for e in mode.all("enum")] == [("auto", "1"), ("manual", "2")]
    state = types.one("typedef", "nos-test-state").one("type")
    assert state.arg == "enumeration"
    assert [(e.arg, e.val("value")) for e in state.all("enum")] == [("idle", "1"), ("busy", "2"), ("failed", "3")]
    assert column(mapd["nodes"][0], "nos-test-sys-mode")["enum"] == {"auto": 1, "manual": 2}


# exigence: NSO-DEVICE-ARBRE-09
def test_bits_become_yang_bits_with_positions(tmp_path):
    (_, _, root, _), (_, _, types, _) = convert_both(tmp_path)
    options = leaf_of(system(root), "nos-test-sys-options").one("type")
    assert options.arg == "bits"
    assert [(b.arg, b.val("position")) for b in options.all("bit")] == [("alpha", "0"), ("beta", "1"), ("gamma", "3")]
    flags = types.one("typedef", "nos-test-flags").one("type")
    assert flags.arg == "bits"
    assert [(b.arg, b.val("position")) for b in flags.all("bit")] == [("red", "0"), ("green", "1"), ("blue", "2")]


# exigence: NSO-DEVICE-ARBRE-09
def test_truthvalue_becomes_boolean_and_displaystring_becomes_string_with_length(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    group = system(root)
    assert type_name(leaf_of(group, "nos-test-sys-enabled")) == "boolean"
    descr = leaf_of(group, "nos-test-sys-descr").one("type")
    assert descr.arg == "string" and descr.has("length")
    assert column(mapd["nodes"][0], "nos-test-sys-enabled")["smi_type"] == "TruthValue"
    assert column(mapd["nodes"][0], "nos-test-sys-descr")["smi_type"] == "DisplayString"


# exigence: NSO-DEVICE-ARBRE-09
def test_textual_convention_becomes_a_typedef_keeping_the_display_hint(tmp_path):
    (_, _, root, _), (_, _, types, _) = convert_both(tmp_path)
    name = types.one("typedef", "nos-test-name")
    assert name.val("snmpmap:display-hint") == "32a"
    assert name.one("type").arg == "string" and name.one("type").val("length") == "1..32"
    percent = types.one("typedef", "nos-test-percent")
    assert percent.val("snmpmap:display-hint") == "d-2"
    assert percent.one("type").arg == "int32" and percent.one("type").val("range") == "0..10000"
    assert [t.arg for t in types.all("typedef")] == [
        "nos-test-flags", "nos-test-name", "nos-test-percent", "nos-test-state"]
    assert type_name(leaf_of(system(root), "nos-test-sys-name")) == "nostesttypes:nos-test-name"
    assert type_name(leaf_of(system(root), "nos-test-sys-percent")) == "nostesttypes:nos-test-percent"
    assert type_name(leaf_of(port_list(root), "nos-test-port-state")) == "nostesttypes:nos-test-state"


# exigence: NSO-DEVICE-ARBRE-09
def test_counters_gauges_timeticks_and_addresses_use_the_rfc6643_type_table(tmp_path):
    (_, _, root, _), _ = convert_both(tmp_path)
    group = system(root)
    expected = {
        "nos-test-sys-rx-packets": "yang:counter32",
        "nos-test-sys-rx-bytes": "yang:counter64",
        "nos-test-sys-load": "yang:gauge32",
        "nos-test-sys-uptime": "yang:timeticks",
        "nos-test-sys-address": "inet:ipv4-address",
        "nos-test-sys-retries": "uint32",
        "nos-test-sys-object-id": "yang:object-identifier",
    }
    for leaf, yang_type in expected.items():
        assert type_name(leaf_of(group, leaf)) == yang_type, leaf
    assert type_name(leaf_of(port_list(root), "nos-test-port-rx-octets")) == "yang:counter64"
    assert type_name(leaf_of(addr_list(root), "nos-test-addr-value")) == "inet:ipv4-address"
    imports = {i.arg: i.val("prefix") for i in root.all("import")}
    assert imports["ietf-yang-types"] == "yang" and imports["ietf-inet-types"] == "inet"


# exigence: NSO-DEVICE-ARBRE-11
def test_rowstatus_columns_are_flagged_in_the_map_and_kept_as_enumeration(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    row_status = leaf_of(port_list(root), "nos-test-port-row-status").one("type")
    assert row_status.arg == "enumeration"
    assert [(e.arg, e.val("value")) for e in row_status.all("enum")] == [
        ("active", "1"), ("notInService", "2"), ("notReady", "3"), ("createAndGo", "4"), ("createAndWait", "5"),
        ("destroy", "6")]
    assert port_list(root).val("snmpmap:rowstatus") == BASE + ".1.2.1.1.7"
    assert addr_list(root).val("snmpmap:rowstatus") == BASE + ".1.3.1.1.4"
    assert node_by_oid(mapd, BASE + ".1.2.1.1")["rowstatus"] == BASE + ".1.2.1.1.7"
    assert node_by_oid(mapd, BASE + ".1.3.1.1")["rowstatus"] == BASE + ".1.3.1.1.4"
    assert "rowstatus" not in node_by_oid(mapd, BASE + ".1.2.2.1")
    column_row_status = column(node_by_oid(mapd, BASE + ".1.2.1.1"), "nos-test-port-row-status")
    assert column_row_status["smi_type"] == "RowStatus" and column_row_status["enum"]["createAndGo"] == 4


# exigence: NSO-DEVICE-NOTIF-02
def test_notification_becomes_a_yang_notification_with_its_objects(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    notifs = root.all("notification")
    assert [n.arg for n in notifs] == ["nos-test-port-change"]
    note = notifs[0]
    assert note.val("snmpmap:oid") == BASE + ".2.1"
    assert [c.arg for c in note.all("leaf")] == ["nos-test-port-name", "nos-test-port-state"]
    assert type_name(note.one("leaf", "nos-test-port-name")) == "nostesttypes:nos-test-name"
    assert type_name(note.one("leaf", "nos-test-port-state")) == "nostesttypes:nos-test-state"
    assert len(mapd["notifications"]) == 1
    entry = mapd["notifications"][0]
    assert entry["name"] == "nos-test-port-change" and entry["oid"] == BASE + ".2.1"
    assert entry["kind"] == "event" and entry["severity"] == "indeterminate"
    assert entry["payload"] == [BASE + ".1.2.1.1.2", BASE + ".1.2.1.1.3"]


# exigence: NSO-DEVICE-ARBRE-09
def test_module_header_has_namespace_prefix_revision_and_description(tmp_path):
    (_, _, root, _), (_, _, types, _) = convert_both(tmp_path)
    assert root.kw == "module" and root.arg == "nos-test-mib"
    assert root.val("yang-version") == "1.1"
    assert root.val("namespace") == "urn:nos:snmp:nos-test-mib"
    assert root.val("prefix") == "nostest"
    assert [r.arg for r in root.all("revision")] == ["2026-11-17"]
    assert "Invented test module" in root.val("description")
    assert types.arg == "nos-test-types-mib"
    assert types.val("namespace") == "urn:nos:snmp:nos-test-types-mib"
    assert types.val("prefix") == "nostesttypes"
    assert [r.arg for r in types.all("revision")] == ["2026-11-17"]
    assert types.val("description").strip()


# exigence: NSO-DEVICE-ARBRE-09
def test_identifiers_become_yang_names_and_collisions_are_resolved(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    group = system(root)
    names = [c.arg for c in group.all("leaf")]
    assert "nos-test-sys-rx-packets" in names and "nos-test-sys-object-id" in names
    assert leaf_of(group, "nos-test-sys-http-port").val("snmpmap:oid") == BASE + ".1.1.17"
    assert leaf_of(group, "nos-test-sys-http-port-2").val("snmpmap:oid") == BASE + ".1.1.18"
    assert len(names) == len(set(names))
    identifier = re.compile(r"^[a-z][a-z0-9-]*$")
    for stmt in [root] + root.children:
        if stmt.kw in ("container", "list", "notification"):
            assert identifier.match(stmt.arg), stmt.arg
    for col in mapd["nodes"][0]["columns"]:
        assert identifier.match(col["leaf"]), col["leaf"]


# exigence: NSO-DEVICE-ARBRE-11
def test_oid_is_kept_in_the_extension_statement_and_in_the_map_file(tmp_path):
    (_, _, root, mapd), _ = convert_both(tmp_path)
    yang_oids = {}

    def walk(stmt):
        for child in stmt.children:
            if child.kw == "leaf" and child.has("snmpmap:oid"):
                yang_oids[child.arg] = child.val("snmpmap:oid")
            walk(child)

    walk(root)
    map_oids = {c["leaf"]: c["oid"] for n in mapd["nodes"] for c in n["columns"]}
    notification_leaves = {"nos-test-port-name", "nos-test-port-state"}
    assert {k: v for k, v in map_oids.items()} == yang_oids
    assert len(map_oids) == 19 + 7 + 2 + 4
    assert map_oids["nos-test-sys-name"] == BASE + ".1.1.1"
    assert map_oids["nos-test-port-rx-octets"] == BASE + ".1.2.1.1.5"
    assert map_oids["nos-test-addr-prefix-length"] == BASE + ".1.3.1.1.3"
    assert notification_leaves <= set(map_oids)
    assert port_list(root).val("snmpmap:oid") == BASE + ".1.2.1.1"
    assert addr_list(root).val("snmpmap:oid") == BASE + ".1.3.1.1"


# exigence: NSO-DEVICE-ARBRE-11
def test_map_file_lists_access_type_index_enums_and_sensitive_flag(tmp_path):
    (_, _, _, mapd), (_, _, _, types_map) = convert_both(tmp_path)
    assert mapd["format"] == 1 and mapd["mib"] == "NOS-TEST-MIB" and mapd["yang_module"] == "nos-test-mib"
    assert types_map == {"format": 1, "mib": "NOS-TEST-TYPES-MIB", "yang_module": "nos-test-types-mib",
                         "nodes": [], "notifications": []}
    assert [n["kind"] for n in mapd["nodes"]] == ["scalars", "table", "table", "table"]
    scalars = mapd["nodes"][0]
    assert "index" not in scalars
    assert column(scalars, "nos-test-sys-name")["smi_type"] == "NosTestName"
    assert column(scalars, "nos-test-sys-uptime")["smi_type"] == "TimeTicks"
    assert column(scalars, "nos-test-sys-mode")["smi_type"] == "INTEGER"
    assert column(scalars, "nos-test-sys-options")["smi_type"] == "BITS"
    assert column(scalars, "nos-test-sys-object-id")["smi_type"] == "OBJECT IDENTIFIER"
    assert column(scalars, "nos-test-sys-name")["access"] == "read-write"
    assert column(scalars, "nos-test-sys-uptime")["access"] == "read-only"
    assert column(scalars, "nos-test-sys-uptime")["state"] is True
    assert "state" not in column(scalars, "nos-test-sys-name")
    ports = node_by_oid(mapd, BASE + ".1.2.1.1")
    assert column(ports, "nos-test-port-index")["access"] == "not-accessible"
    assert column(ports, "nos-test-port-mtu")["access"] == "read-create"
    sensitive = [c["leaf"] for n in mapd["nodes"] for c in n["columns"] if c["sensitive"]]
    assert sensitive == ["nos-test-sys-password"]
    assert all(isinstance(c["sensitive"], bool) for n in mapd["nodes"] for c in n["columns"])


# exigence: NSO-DEVICE-ARBRE-09
def test_imports_between_mibs_become_yang_imports(tmp_path):
    (_, _, root, _), (types_path, _, types, _) = convert_both(tmp_path)
    imports = {i.arg: i.val("prefix") for i in root.all("import")}
    assert imports["nos-test-types-mib"] == "nostesttypes"
    assert imports["nos-snmp-map"] == "snmpmap"
    assert types_path.is_file()
    assert "nos-test-mib" not in {i.arg for i in types.all("import")}
    # The importing MIB converts on its own: the imported MIB is read from the same directory.
    alone = tmp_path / "alone"
    (alone / "yang").mkdir(parents=True)
    (alone / "m").mkdir()
    yang_file, _ = mib2yang.convert_mib(str(FIXTURES / "NOS-TEST-MIB.mib"), str(alone / "yang"),
                                        str(alone / "m" / "nos-test-mib.map.json"))
    assert 'import nos-test-types-mib' in Path(yang_file).read_text(encoding="utf-8")


# exigence: BRIEF-TRACE-1
def test_unsupported_constructs_are_reported_never_silently_dropped(tmp_path, capsys):
    mibs = tmp_path / "mibs"
    mibs.mkdir()
    (mibs / "NOS-WARN-MIB.mib").write_text(
        """NOS-WARN-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Opaque, experimental
        FROM SNMPv2-SMI
    DisplayString
        FROM SNMPv2-TC;

nosWarn MODULE-IDENTITY
    LAST-UPDATED "202611170000Z"
    ORGANIZATION "NOS project (test)"
    CONTACT-INFO "none"
    DESCRIPTION  "Invented module with one hard to convert object."
    ::= { experimental 99996 }

nosWarnName OBJECT-TYPE
    SYNTAX      DisplayString (SIZE (0..16))
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "A plain object."
    ::= { nosWarn 1 }

nosWarnBlob OBJECT-TYPE
    SYNTAX      Opaque
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "An opaque value."
    ::= { nosWarn 2 }

END
""",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code, _, err = run_cli(["--mib-dir", str(mibs), "--mib", "NOS-WARN-MIB", "--out", str(out)], capsys)
    assert code == 0, err
    yang_text = (out / "yang" / "nos-warn-mib.yang").read_text(encoding="utf-8")
    assert "leaf nos-warn-name" in yang_text
    # The opaque object is either converted or reported by name with a reason; it is never lost silently.
    converted = "leaf nos-warn-blob" in yang_text
    reported = re.search(r"warning: .*nosWarnBlob.*: \S+", err) is not None
    assert converted or reported, err


# exigence: BRIEF-TEST-1
def test_output_is_deterministic_byte_for_byte(tmp_path):
    first = convert_both(tmp_path, "run1")
    second = convert_both(tmp_path, "run2")
    for (y1, m1, _, _), (y2, m2, _, _) in zip(first, second):
        assert y1.read_bytes() == y2.read_bytes()
        assert m1.read_bytes() == m2.read_bytes()
        assert b"\r" not in y1.read_bytes() and y1.read_bytes().endswith(b"\n")
        assert m1.read_bytes().endswith(b"\n")
    ext1 = (tmp_path / "run1" / "yang" / "nos-snmp-map.yang").read_bytes()
    ext2 = (tmp_path / "run2" / "yang" / "nos-snmp-map.yang").read_bytes()
    assert ext1 == ext2


# exigence: NSO-DEVICE-ARBRE-09
def test_generated_yang_equals_the_golden_files_written_by_hand(tmp_path):
    (main_y, main_m, _, _), (types_y, types_m, _, _) = convert_both(tmp_path)
    assert main_y.read_text(encoding="utf-8") == (GOLDEN / "nos-test-mib.yang").read_text(encoding="utf-8")
    assert types_y.read_text(encoding="utf-8") == (GOLDEN / "nos-test-types-mib.yang").read_text(encoding="utf-8")
    assert json.loads(main_m.read_text(encoding="utf-8")) == json.loads(
        (GOLDEN / "nos-test-mib.map.json").read_text(encoding="utf-8"))
    assert json.loads(types_m.read_text(encoding="utf-8")) == json.loads(
        (GOLDEN / "nos-test-types-mib.map.json").read_text(encoding="utf-8"))


# exigence: NSO-DEVICE-ARBRE-09
def test_extension_module_nos_snmp_map_is_emitted_once_and_imported(tmp_path):
    convert_both(tmp_path)
    yang_dir = tmp_path / "out" / "yang"
    ext_path = yang_dir / "nos-snmp-map.yang"
    assert ext_path.is_file()
    first_bytes = ext_path.read_bytes()
    ext = parse_yang(first_bytes.decode("utf-8"))
    assert ext.arg == "nos-snmp-map"
    assert ext.val("namespace") == "urn:nos:snmp:map" and ext.val("prefix") == "snmpmap"
    defined = {e.arg for e in ext.all("extension")}
    assert {"oid", "smi-type", "access", "rowstatus", "sensitive", "display-hint"} <= defined
    modules = [p for p in sorted(yang_dir.glob("*.yang")) if parse_yang(p.read_text(encoding="utf-8")).arg == "nos-snmp-map"]
    assert modules == [ext_path]
    assert sorted(p.name for p in yang_dir.glob("*.yang")) == [
        "nos-snmp-map.yang", "nos-test-mib.yang", "nos-test-types-mib.yang"]
    # A second conversion into the same directory leaves the extension module unchanged.
    convert(tmp_path, "NOS-TEST-MIB")
    assert ext_path.read_bytes() == first_bytes
    for name in ("nos-test-mib.yang", "nos-test-types-mib.yang"):
        module = parse_yang((yang_dir / name).read_text(encoding="utf-8"))
        assert {i.arg: i.val("prefix") for i in module.all("import")}["nos-snmp-map"] == "snmpmap"
    used = set(re.findall(r"snmpmap:([a-z-]+)", (yang_dir / "nos-test-mib.yang").read_text(encoding="utf-8")))
    assert used <= defined


# exigence: NSO-DEVICE-NEDID-02
def test_cli_generates_files_and_init_package_creates_a_valid_adapter_package(tmp_path, capsys):
    out = tmp_path / "out"
    code, _, err = run_cli(["--mib-dir", str(FIXTURES), "--mib", "NOS-TEST-MIB", "--out", str(out)], capsys)
    assert code == 0, err
    assert (out / "yang" / "nos-test-mib.yang").is_file()
    assert (out / "yang" / "nos-snmp-map.yang").is_file()
    assert json.loads((out / "mappings" / "nos-test-mib.map.json").read_text(encoding="utf-8"))["format"] == 1

    package = tmp_path / "package"
    code, _, err = run_cli(["--mib-dir", str(FIXTURES), "--mib", "NOS-TEST-MIB", "--init-package", str(package),
                            "--name", "test-snmp"], capsys)
    assert code == 0, err
    import yaml

    manifest = yaml.safe_load((package / "adapter.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "test-snmp"
    assert manifest["protocol"] == "nos.adapter.v1"
    assert str(manifest["version"]).strip()
    executable = package / manifest["runtime"]["executable"]
    assert manifest["runtime"]["type"] == "process"
    assert executable.is_file() and os.access(executable, os.X_OK)
    yang_dir = package / manifest["yang_dir"]
    assert yang_dir.is_dir() and (package / "mappings").is_dir()
    assert (yang_dir / "nos-snmp-map.yang").is_file()
    assert json.loads((package / "mappings" / "nos-test-mib.map.json").read_text(encoding="utf-8"))["format"] == 1
    assert (package / "README.md").read_text(encoding="utf-8").strip()
    # Every module imported by a shipped module is shipped too (the ietf modules are provided by NOS).
    shipped = {p.stem for p in yang_dir.glob("*.yang")}
    assert {"nos-test-mib", "nos-test-types-mib"} <= shipped
    for path in yang_dir.glob("*.yang"):
        for imported in parse_yang(path.read_text(encoding="utf-8")).all("import"):
            assert imported.arg in shipped or imported.arg.startswith("ietf-"), imported.arg


# exigence: BRIEF-PROD-1
def test_cli_reports_missing_mib_and_parse_errors_with_file_and_line(tmp_path, capsys):
    mibs = tmp_path / "mibs"
    mibs.mkdir()
    out = tmp_path / "out"
    code, _, err = run_cli(["--mib-dir", str(mibs), "--mib", "NOS-NOPE-MIB", "--out", str(out)], capsys)
    assert code == 2
    assert "NOS-NOPE-MIB" in err and "Traceback" not in err
    (mibs / "NOS-BAD-MIB.mib").write_text(
        """NOS-BAD-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, experimental
        FROM SNMPv2-SMI;

nosBadObject OBJECT-TYPE SYNTAX WHAT-IS-THIS MAX-ACCESS ???
    STATUS      current
    ::= { nosBad 1 }

END
""",
        encoding="utf-8",
    )
    code, _, err = run_cli(["--mib-dir", str(mibs), "--mib", "NOS-BAD-MIB", "--out", str(out)], capsys)
    assert code == 2
    assert re.search(r"NOS-BAD-MIB(\.mib)?:\d+", err), err
    assert "Traceback" not in err
    assert not list(out.rglob("nos-bad-mib*"))


# exigence: BRIEF-SEC-1
def test_conversion_does_not_open_any_network_connection(tmp_path, monkeypatch, capsys):
    attempts = []

    def refuse(name):
        def blocked(*args, **kwargs):
            attempts.append(name)
            raise AssertionError(f"network access attempted: {name}")

        return blocked

    for name in ("connect", "connect_ex", "sendto", "bind", "listen"):
        monkeypatch.setattr(socket.socket, name, refuse("socket." + name))
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, refuse(name))
    (main_y, main_m, _, _), (types_y, _, _, _) = convert_both(tmp_path)
    assert main_y.is_file() and main_m.is_file() and types_y.is_file()
    code, _, err = run_cli(["--mib-dir", str(FIXTURES), "--mib", "NOS-TEST-MIB", "--out", str(tmp_path / "cli")],
                           capsys)
    assert code == 0, err
    assert attempts == []
