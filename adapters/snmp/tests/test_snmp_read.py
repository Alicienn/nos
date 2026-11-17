"""Locked tests of the SNMP v1/v2c reading (WP1115T): GET, GETNEXT, GETBULK, RFC 7951 JSON, fingerprint.

The tests run the adapter against `snmp_sim.SnmpSim`, a pure Python SNMP agent on loopback UDP, and
call it through the adapter protocol (`AdapterHarness`, or a launched process for the package tests).

Conventions fixed by these tests (the contract leaves them open; WP1115 must follow them):

* A package serves the YANG modules of its `yang/` directory that have a map file
  `mappings/<module>.map.json`; `settings.models` (a list of module names) restricts that set, and an
  unknown module name is a `VALIDATION` fault. The package directory is the parent of `nos_snmp`.
* The community is read from the secret `community` of `connect`. Settings are validated by `connect`:
  an unknown key or a bad value gives a `VALIDATION` fault whose message names the key.
* `get_config` and `get_state` return the data of the served modules, RFC 7951: the first level is
  qualified by the module (`module:container`), deeper names are not; list entries carry their key
  leaves (rebuilt from the instance part of the OIDs); INTEGER and Integer32 are numbers, enumerations
  are their YANG names, 64-bit counters are strings, a sensitive column is never rendered.
* A column with a textual convention is rendered with the `DISPLAY-HINT` that the converter wrote
  on the YANG typedef (`snmpmap:display-hint`): `1x:` gives `1a:2b:...`, `32a` gives the text.
* `change_indicator_oid` is the full OID of the instance (for example ending in `.0`).
* A device is addressed by its name; `Describe` reports the fingerprint kind of the adapter's devices.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
from pathlib import Path

import pytest
import yaml

from nos_adapter import FaultCode, FaultEffect, FingerprintKind, RollbackStrategy, ValidationFailed
from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter.testing import AdapterHarness
from nos_snmp.adapter import SnmpAdapter
from nos_snmp.config import parse_settings
from snmp_sim import Counter64, Integer, OctetString

SNMP_DIR = Path(__file__).resolve().parent.parent

BASE = "1.3.6.1.3.99999"
ROOT = "nos-snmp-example:example-objects"
OID_HOST = f"{BASE}.1.1.0"
OID_LOCATION = f"{BASE}.1.2.0"
OID_INDICATOR = f"{BASE}.7.1.0"
COL_NAME, COL_MTU, COL_ADMIN, COL_STATUS, COL_SECRET, COL_OCTETS = 2, 3, 4, 5, 6, 7

HINT_ROOT = "nos-hint-mib:hint-objects"
OID_HINT_ADDR = "1.3.6.1.3.99996.1.1.0"
OID_HINT_LABEL = "1.3.6.1.3.99996.1.2.0"

SETTING_KEYS = (
    "version",
    "timeout_s",
    "retries",
    "max_repetitions",
    "max_varbinds_per_pdu",
    "max_walk_varbinds",
    "models",
    "change_indicator_oid",
    "row_creation",
    "allow_weak_crypto",
    "context_name",
    "trap_listen",
    "trap_sources",
    "trap_kinds",
    "config_change_traps",
)

SAMPLE_SETTINGS = {
    "version": "v2c",
    "timeout_s": 2.5,
    "retries": 1,
    "max_repetitions": 10,
    "max_varbinds_per_pdu": 5,
    "max_walk_varbinds": 1000,
    "models": ["nos-snmp-example"],
    "change_indicator_oid": "1.3.6.1.3.99999.7.1.0",
    "row_creation": "create_and_wait",
    "allow_weak_crypto": False,
    "context_name": "ctx",
    "trap_listen": "",
    "trap_sources": [],
    "trap_kinds": [],
    "config_change_traps": True,
}
SCHEMA_TYPES = {"string": str, "number": (int, float), "integer": int, "boolean": bool, "array": list}

CODE = {name: int(getattr(FaultCode, name)) for name in ("TIMEOUT", "UNREACHABLE", "VALIDATION", "AUTH_FAILED", "NOT_CONNECTED")}


# ----- helpers ---------------------------------------------------------------------------------


def cell(column: int, index: int) -> str:
    """OID of one cell of the interface table."""
    return f"{BASE}.1.3.1.{column}.{index}"


def example_objects(host="router-1", location="lab", rows=(), secret="not-a-real-secret"):
    """Objects of the example MIB: two scalars and one table row per `(index, name, mtu, admin, octets)`."""
    objects = {}
    if host is not None:
        objects[OID_HOST] = host
    if location is not None:
        objects[OID_LOCATION] = location
    for index, name, mtu, admin, octets in rows:
        objects[cell(COL_NAME, index)] = name
        objects[cell(COL_MTU, index)] = Integer(mtu)
        objects[cell(COL_ADMIN, index)] = Integer(admin)
        objects[cell(COL_STATUS, index)] = Integer(1)
        objects[cell(COL_SECRET, index)] = OctetString(secret)
        objects[cell(COL_OCTETS, index)] = Counter64(octets)
    return objects


def make_rows(count: int, first: int = 1):
    return [(first + i, f"eth{i}", 1400 + i, 1 + (i % 2), 1000 + i) for i in range(count)]


def new_sim(sim_factory, rand, objects, **kwargs):
    """Start an agent that accepts one random community; return `(sim, community)`."""
    community = "c" + rand(8)
    return sim_factory(communities=[community], objects=objects, **kwargs), community


async def connect(h, sim, community, device="dev1", **settings):
    merged = {"version": "v2c", "timeout_s": 5, "retries": 0}
    merged.update(settings)
    return await h.connect(device, sim.address[0], sim.address[1], merged, secrets={"community": community.encode()})


def fault_of(*responses):
    """The fault of the first response that has one, or None."""
    for response in responses:
        if response.HasField("fault"):
            return response.fault
    return None


async def connected(h, sim, community, device="dev1", **settings):
    answer = await connect(h, sim, community, device, **settings)
    assert not answer.HasField("fault"), answer.fault.message


async def read_config(h, device="dev1"):
    answer = await h.get_config(device)
    assert not answer.HasField("fault"), answer.fault.message
    return json.loads(answer.data_json)


async def read_state(h, device="dev1"):
    answer = await h.get_state(device)
    assert not answer.HasField("fault"), answer.fault.message
    return json.loads(answer.data_json)


def entries(data, root=ROOT):
    return {e["example-if-index"]: e for e in data[root].get("example-if-entry", [])}


def pdus(sim, kind):
    return [e for e in sim.pdu_journal() if e["pdu"] == kind]


def all_names(value):
    """Every object key found in a JSON value, at any depth."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from all_names(child)
    elif isinstance(value, list):
        for child in value:
            yield from all_names(child)


def serving():
    return AdapterHarness(SnmpAdapter())


# ----- reading ---------------------------------------------------------------------------------


# exigence: NSO-DEVICE-ARBRE-11
def test_v2c_get_config_walks_the_read_write_objects(sim_factory, rand, run):
    host, location = "host-" + rand(4), "room-" + rand(4)
    sim, community = new_sim(sim_factory, rand, example_objects(host, location, make_rows(3)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            config = await read_config(h)
            node = config[ROOT]
            assert node["example-host-name"] == host
            assert node["example-location"] == location
            rows = entries(config)
            assert sorted(rows) == [1, 2, 3]
            assert rows[2]["example-if-name"] == "eth1"
            assert rows[2]["example-if-mtu"] == 1401

    run(go())
    assert {e["version"] for e in sim.pdu_journal()} == {"v2c"}


# exigence: NSO-DEVICE-ARBRE-11
def test_v1_agent_is_read_with_get_next_and_no_getbulk(sim_factory, rand, run):
    host = "host-" + rand(4)
    sim, community = new_sim(sim_factory, rand, example_objects(host, "lab", make_rows(4)), v2c=False, v3=False)

    async def go():
        async with serving() as h:
            await connected(h, sim, community, version="v1")
            config = await read_config(h)
            assert config[ROOT]["example-host-name"] == host
            assert sorted(entries(config)) == [1, 2, 3, 4]

    run(go())
    journal = sim.pdu_journal()
    assert pdus(sim, "getnext")
    assert not pdus(sim, "getbulk")
    assert {e["version"] for e in journal} == {"v1"}
    assert all(e.get("response") in ("ok", "noSuchName") for e in journal)


# exigence: NSO-DEVICE-ARBRE-11
def test_getbulk_is_used_on_v2c_with_the_configured_max_repetitions(sim_factory, rand, run):
    repetitions = 5 + secrets.randbelow(5)
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(12)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_repetitions=repetitions)
            assert sorted(entries(await read_config(h))) == list(range(1, 13))

    run(go())
    bulks = pdus(sim, "getbulk")
    assert len(bulks) >= 2
    assert {e["max_repetitions"] for e in bulks} == {repetitions}
    assert not pdus(sim, "getnext")


# exigence: NSO-DEVICE-ARBRE-09
def test_table_rows_become_list_entries_with_keys_from_the_index(sim_factory, rand, run):
    indexes = sorted(secrets.randbelow(100000) + 1 for _ in range(3))
    indexes = sorted(set(indexes + [7, 4242]))
    rows = [(i, f"port-{i}", 1500, 1, i) for i in indexes]
    sim, community = new_sim(sim_factory, rand, example_objects(rows=rows))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            config = await read_config(h)
            listed = config[ROOT]["example-if-entry"]
            assert isinstance(listed, list)
            assert [e["example-if-index"] for e in listed] == indexes
            for entry in listed:
                assert entry["example-if-name"] == f"port-{entry['example-if-index']}"
                assert isinstance(entry["example-if-index"], int)

    run(go())


# exigence: NSO-DEVICE-ARBRE-11
def test_read_only_objects_are_in_get_state_not_in_get_config(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(2)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            config = await read_config(h)
            for entry in config[ROOT]["example-if-entry"]:
                assert "example-if-in-octets" not in entry
            state = await read_state(h)
            rows = entries(state)
            assert rows[1]["example-if-in-octets"] == "1000"
            assert rows[2]["example-if-in-octets"] == "1001"
            assert "example-host-name" not in state[ROOT]
            assert "example-if-mtu" not in rows[1]

    run(go())


# exigence: NSO-DEVICE-ARBRE-09
def test_enum_values_are_rendered_with_their_yang_names(sim_factory, rand, run):
    rows = [(1, "a", 1500, 1, 0), (2, "b", 1500, 2, 0)]
    sim, community = new_sim(sim_factory, rand, example_objects(rows=rows))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            rendered = entries(await read_config(h))
            assert rendered[1]["example-if-admin"] == "up"
            assert rendered[2]["example-if-admin"] == "down"
            sim.set_object(cell(COL_ADMIN, 1), Integer(2))
            assert entries(await read_config(h))[1]["example-if-admin"] == "down"

    run(go())


# exigence: NSO-DEVICE-ARBRE-09
def test_octet_string_is_rendered_by_its_display_hint(sim_factory, rand, process_factory, hint_package, run):
    label = "edge-" + rand(4)
    address = bytes([0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0xF1])
    sim, community = new_sim(sim_factory, rand, {OID_HINT_ADDR: OctetString(address), OID_HINT_LABEL: label})
    proc = process_factory(hint_package / "bin" / "nos-snmp-adapter", {"PYTHONPATH": str(SNMP_DIR.parent / "sdk-python")})
    settings = {"version": "v2c", "timeout_s": 5, "retries": 0, "models": ["nos-hint-mib"]}

    answer = proc.connect("hint1", sim.address, settings, community)
    assert not answer.HasField("fault"), answer.fault.message
    data = proc.get_config("hint1")
    assert not data.HasField("fault"), data.fault.message
    node = json.loads(data.data_json)[HINT_ROOT]
    assert node["hint-hw-addr"].lower() == "1a:2b:3c:4d:5e:f1"
    assert node["hint-label"] == label


# exigence: NSO-DEVICE-ARBRE-09
def test_json_names_are_module_qualified_per_rfc7951(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(2)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            for data in (await read_config(h), await read_state(h)):
                assert list(data) == [ROOT]
                nested = list(all_names(data[ROOT]))
                assert nested
                assert not [name for name in nested if ":" in name]

    run(go())


# ----- faults and limits -----------------------------------------------------------------------


# exigence: NSO-DEVICE-CONNECT-13
def test_timeout_and_retries_give_a_timeout_fault(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(2)))
    sim.set_silent(True)

    async def go():
        async with serving() as h:
            answer = await connect(h, sim, community, timeout_s=0.3, retries=1)
            fault = fault_of(answer) or fault_of(await h.get_config("dev1"))
            assert fault is not None
            assert fault.code == CODE["TIMEOUT"]
            assert fault.effect == int(FaultEffect.UNCHANGED)

    run(go())
    sent = [e for e in sim.pdu_journal() if e.get("response") == "silent"]
    assert len(sent) >= 2


# exigence: NSO-DEVICE-CONNECT-13
def test_unreachable_agent_gives_an_unreachable_fault(closed_udp_port, rand, run):
    class Nowhere:
        address = ("127.0.0.1", closed_udp_port)

    async def go():
        async with serving() as h:
            answer = await connect(h, Nowhere, "c" + rand(6), timeout_s=1, retries=0)
            fault = fault_of(answer) or fault_of(await h.get_config("dev1"))
            assert fault is not None
            assert fault.code == CODE["UNREACHABLE"]
            assert fault.effect == int(FaultEffect.UNCHANGED)

    run(go())


# exigence: NSO-DEVICE-ARBRE-11
def test_no_such_object_and_no_such_instance_are_skipped_not_fatal(sim_factory, rand, run):
    host = "host-" + rand(4)
    objects = example_objects(host, None, [(1, "a", 1500, 1, 1), (2, "b", 1500, 1, 2), (3, "c", 1500, 1, 3)])
    sim, community = new_sim(sim_factory, rand, objects)
    sim.set_exception(cell(COL_MTU, 2), "noSuchInstance")
    sim.set_exception(OID_LOCATION, "noSuchObject")

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            config = await read_config(h)
            assert config[ROOT]["example-host-name"] == host
            assert "example-location" not in config[ROOT]
            rows = entries(config)
            assert sorted(rows) == [1, 2, 3]
            assert "example-if-mtu" not in rows[2]
            assert rows[1]["example-if-mtu"] == 1500
            assert rows[3]["example-if-mtu"] == 1500
            assert rows[2]["example-if-name"] == "b"

    run(go())


# exigence: NSO-DEVICE-ARBRE-11
def test_toobig_reduces_the_bulk_size_and_retries(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(12)))
    sim.set_too_big_threshold(5)

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_repetitions=25)
            rows = entries(await read_config(h))
            assert sorted(rows) == list(range(1, 13))
            assert [rows[i]["example-if-name"] for i in range(1, 13)] == [f"eth{i}" for i in range(12)]

    run(go())
    assert [e for e in sim.pdu_journal() if e.get("response") == "tooBig"]
    repetitions = [e["max_repetitions"] for e in pdus(sim, "getbulk")]
    assert repetitions[0] == 25
    assert min(repetitions) < 25
    assert min(repetitions) <= 5


# exigence: BRIEF-SEC-1
def test_walk_is_bounded_by_max_walk_varbinds(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(12)))

    async def go():
        async with serving() as h:
            answer = await connect(h, sim, community, device="small", max_walk_varbinds=10)
            fault = fault_of(answer)
            if fault is None:
                result = await h.get_config("small")
                fault = fault_of(result)
                assert not result.data_json.strip() or json.loads(result.data_json) == {}
            assert fault is not None
            assert fault.code == CODE["VALIDATION"]
            assert "max_walk_varbinds" in fault.message
            await connected(h, sim, community, device="large", max_walk_varbinds=100000)
            assert sorted(entries(await read_config(h, "large"))) == list(range(1, 13))

    run(go())


# ----- fingerprint -----------------------------------------------------------------------------


# exigence: NSO-DEVICE-CHECKSYNC-01
def test_fingerprint_hash_is_stable_without_change_and_changes_after_a_set(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(3)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            first = await h.fingerprint("dev1")
            assert not first.HasField("fault"), first.fault.message
            assert first.kind == int(FingerprintKind.HASH_OF_CONFIG)
            assert 0 < len(first.value.encode("utf-8")) <= 256
            assert (await h.fingerprint("dev1")).value == first.value
            sim.set_object(cell(COL_OCTETS, 1), Counter64(999999))
            assert (await h.fingerprint("dev1")).value == first.value
            sim.set_object(OID_HOST, "renamed-" + rand(4))
            changed = await h.fingerprint("dev1")
            assert not changed.HasField("fault"), changed.fault.message
            assert changed.value != first.value
            sim.set_object(OID_HOST, "router-1")
            assert (await h.fingerprint("dev1")).value == first.value

    run(go())


# exigence: NSO-DEVICE-CHECKSYNC-07
def test_fingerprint_uses_the_change_indicator_oid_when_configured(sim_factory, rand, run):
    objects = example_objects(rows=make_rows(3))
    objects[OID_INDICATOR] = Integer(5)
    sim, community = new_sim(sim_factory, rand, objects)

    async def go():
        async with serving() as h:
            await connected(h, sim, community, change_indicator_oid=OID_INDICATOR)
            sim.clear_journal()
            first = await h.fingerprint("dev1")
            assert not first.HasField("fault"), first.fault.message
            assert first.kind == int(FingerprintKind.DEVICE_SIGNATURE)
            journal = sim.pdu_journal()
            assert len(journal) == 1
            assert journal[0]["pdu"] == "get"
            assert journal[0]["oids"] == [OID_INDICATOR]
            assert (await h.fingerprint("dev1")).value == first.value
            sim.set_object(OID_HOST, "renamed-" + rand(4))
            assert (await h.fingerprint("dev1")).value == first.value
            sim.set_object(OID_INDICATOR, Integer(6))
            assert (await h.fingerprint("dev1")).value != first.value

    run(go())


# exigence: NSO-DEVICE-CHECKSYNC-02
def test_describe_declares_the_fingerprint_kind_from_the_settings(sim_factory, rand, run):
    objects = example_objects(rows=make_rows(1))
    objects[OID_INDICATOR] = Integer(1)
    sim, community = new_sim(sim_factory, rand, objects)

    async def go():
        async with serving() as h:
            described = await h.describe()
            assert not described.HasField("fault")
            caps = described.capabilities
            assert caps.protocol_version == 1
            assert caps.adapter_name == "snmp"
            assert caps.atomic_commit is False
            assert caps.rollback == int(RollbackStrategy.INVERSE_COMMANDS)
            assert caps.notifications is True
            assert caps.state_data is True
            assert caps.actions is False
            for key in SETTING_KEYS:
                assert f'"{key}"' in caps.settings_schema_json
            assert caps.fingerprint == int(FingerprintKind.HASH_OF_CONFIG)
            await connected(h, sim, community)
            assert (await h.describe()).capabilities.fingerprint == int(FingerprintKind.HASH_OF_CONFIG)
        async with serving() as h:
            await connected(h, sim, community, change_indicator_oid=OID_INDICATOR)
            caps = (await h.describe()).capabilities
            assert caps.fingerprint == int(FingerprintKind.DEVICE_SIGNATURE)
            assert caps.fingerprint_cheap is True

    run(go())


# ----- secrets, sessions, settings -------------------------------------------------------------


# exigence: BRIEF-SEC-5
def test_community_comes_from_credentials_and_never_appears_in_logs_or_faults(sim_factory, rand, run, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    community = "s3cr3t-" + rand(8)
    wrong = "w0ng-" + rand(8)
    sim = sim_factory(communities=[community], objects=example_objects(rows=make_rows(2)))
    messages = []

    async def go():
        async with serving() as h:
            await connected(h, sim, community, device="good")
            assert entries(await read_config(h, "good"))
            assert (await h.fingerprint("good")).value
            bad = await connect(h, sim, wrong, device="bad", timeout_s=0.3, retries=0)
            fault = fault_of(bad) or fault_of(await h.get_config("bad"))
            assert fault is not None
            assert fault.code in (CODE["TIMEOUT"], CODE["AUTH_FAILED"])
            messages.append(fault.message)
            absent = await h.connect("none", sim.address[0], sim.address[1], {"version": "v2c"}, secrets={})
            assert absent.fault.code == CODE["AUTH_FAILED"]
            messages.append(absent.fault.message)
            in_settings = await h.connect(
                "inline", sim.address[0], sim.address[1], {"version": "v2c", "community": community}, secrets={}
            )
            assert in_settings.fault.code == CODE["VALIDATION"]
            messages.append(in_settings.fault.message)

    run(go())
    out, err = capfd.readouterr()
    haystack = "\n".join(messages + [caplog.text, out, err, json.dumps(sim.pdu_journal())])
    for secret in (community, wrong):
        assert secret not in haystack
        assert secret.encode().hex() not in haystack.lower()


# exigence: NSO-DEVICE-NEDID-01
def test_several_devices_use_separate_sessions_in_one_process(sim_factory, rand, run):
    sim_a, comm_a = new_sim(sim_factory, rand, example_objects("alpha-" + rand(3), "a", make_rows(2)))
    sim_b, comm_b = new_sim(sim_factory, rand, example_objects("beta-" + rand(3), "b", make_rows(5)))
    host_a = sim_a.get_object(OID_HOST).value.decode()
    host_b = sim_b.get_object(OID_HOST).value.decode()

    async def go():
        async with serving() as h:
            await connected(h, sim_a, comm_a, device="a")
            await connected(h, sim_b, comm_b, device="b")
            config_a, config_b = await asyncio.gather(read_config(h, "a"), read_config(h, "b"))
            assert config_a[ROOT]["example-host-name"] == host_a
            assert config_b[ROOT]["example-host-name"] == host_b
            assert len(entries(config_a)) == 2
            assert len(entries(config_b)) == 5
            before = (await h.fingerprint("b")).value
            sim_a.set_object(OID_HOST, "changed-" + rand(3))
            assert (await h.fingerprint("b")).value == before
            assert (await read_config(h, "a"))[ROOT]["example-host-name"] != host_a
            assert (await read_config(h, "b"))[ROOT]["example-host-name"] == host_b
            assert not fault_of(await h.disconnect("a"))
            gone = await h.get_config("a")
            assert gone.fault.code == CODE["NOT_CONNECTED"]
            assert (await read_config(h, "b"))[ROOT]["example-host-name"] == host_b

    run(go())
    assert sim_a.pdu_journal() and sim_b.pdu_journal()


# exigence: NSO-DEVICE-NEDID-07
def test_settings_validation_refuses_unknown_keys_and_bad_versions(sim_factory, rand, run):
    sim, community = new_sim(sim_factory, rand, example_objects(rows=make_rows(1)))

    async def go():
        async with serving() as h:
            cases = [
                ({"version": "v2c", "bogus_key": 1}, "bogus_key"),
                ({"version": "v9"}, "version"),
                ({"version": 2}, "version"),
                ({"version": "v2c", "max_repetitions": "ten"}, "max_repetitions"),
                ({"version": "v2c", "timeout_s": -1}, "timeout_s"),
            ]
            for number, (settings, key) in enumerate(cases):
                answer = await h.connect(
                    f"bad{number}", sim.address[0], sim.address[1], settings, secrets={"community": community.encode()}
                )
                assert answer.HasField("fault"), settings
                assert answer.fault.code == CODE["VALIDATION"]
                assert key in answer.fault.message
                assert answer.fault.effect == int(FaultEffect.UNCHANGED)
            await connected(h, sim, community, device="fine")
            assert entries(await read_config(h, "fine"))

    run(go())


# ----- package and process ---------------------------------------------------------------------


# exigence: NSO-DEVICE-NEDID-02
def test_package_manifest_and_launcher_are_valid():
    manifest = yaml.safe_load((SNMP_DIR / "adapter.yaml").read_text(encoding="utf-8"))
    assert set(manifest) <= {"name", "version", "protocol", "runtime", "yang_dir", "readme", "settings_schema"}
    assert manifest["name"] == "snmp"
    assert re.fullmatch(r"\d+\.\d+\.\d+", str(manifest["version"]))
    assert manifest["protocol"] == "nos.adapter.v1"
    assert manifest["runtime"]["type"] == "process"
    for relative in (manifest["runtime"]["executable"], manifest["yang_dir"]):
        assert not os.path.isabs(relative)
        assert ".." not in Path(relative).parts
    launcher = SNMP_DIR / manifest["runtime"]["executable"]
    assert launcher == SNMP_DIR / "bin" / "nos-snmp-adapter"
    assert launcher.is_file()
    assert os.access(launcher, os.X_OK)
    assert launcher.read_text(encoding="utf-8").startswith("#!")
    schema = manifest["settings_schema"]
    assert set(schema) == set(SETTING_KEYS)
    assert schema["version"]["required"] is True
    assert all(not schema[key]["required"] for key in SETTING_KEYS if key != "version")
    assert set(SAMPLE_SETTINGS) == set(SETTING_KEYS)
    for key, sample in SAMPLE_SETTINGS.items():
        assert isinstance(sample, SCHEMA_TYPES[schema[key]["type"]]), key
    parsed = parse_settings(dict(SAMPLE_SETTINGS))
    for key, sample in SAMPLE_SETTINGS.items():
        assert getattr(parsed, key) == sample, key
    with pytest.raises(ValidationFailed, match="bogus_key"):
        parse_settings({"version": "v2c", "bogus_key": 1})
    modules = sorted((SNMP_DIR / manifest["yang_dir"]).glob("*.yang"))
    names = {re.search(r"^module\s+([\w.-]+)", p.read_text(encoding="utf-8"), re.M).group(1) for p in modules}
    assert "nos-snmp-example" in names
    for name in names - {"nos-snmp-map"}:
        mapped = json.loads((SNMP_DIR / "mappings" / f"{name}.map.json").read_text(encoding="utf-8"))
        assert mapped["format"] == 1
        assert mapped["yang_module"] == name


# exigence: BRIEF-PROD-1, BRIEF-TRACE-1
def test_launcher_serves_the_adapter_protocol_as_a_process(sim_factory, rand, process_factory):
    host = "host-" + rand(4)
    sim, community = new_sim(sim_factory, rand, example_objects(host, "lab", make_rows(2)))
    proc = process_factory()

    described = proc.call("Describe", pb.DescribeRequest())
    assert not described.HasField("fault"), described.fault.message
    assert described.capabilities.protocol_version == 1
    assert described.capabilities.adapter_name == "snmp"
    assert proc.call("Ping", pb.PingRequest()) is not None
    answer = proc.connect("dev1", sim.address, {"version": "v2c", "timeout_s": 5, "retries": 0}, community)
    assert not answer.HasField("fault"), answer.fault.message
    data = proc.get_config("dev1")
    assert not data.HasField("fault"), data.fault.message
    assert json.loads(data.data_json)[ROOT]["example-host-name"] == host
    assert proc.proc is not None and proc.proc.poll() is None


# exigence: NSO-DEVICE-ARBRE-09
def test_models_setting_selects_which_yang_modules_are_served(sim_factory, rand, process_factory, hint_package):
    objects = example_objects(rows=make_rows(2))
    objects[OID_HINT_ADDR] = OctetString(bytes([1, 2, 3, 4, 5, 6]))
    objects[OID_HINT_LABEL] = "label"
    sim, community = new_sim(sim_factory, rand, objects)
    proc = process_factory(hint_package / "bin" / "nos-snmp-adapter", {"PYTHONPATH": str(SNMP_DIR.parent / "sdk-python")})

    def settings(models):
        return {"version": "v2c", "timeout_s": 5, "retries": 0, "models": models}

    def requested():
        return [oid for e in sim.pdu_journal() for oid in e.get("oids", [])]

    answer = proc.connect("only-hint", sim.address, settings(["nos-hint-mib"]), community)
    assert not answer.HasField("fault"), answer.fault.message
    data = proc.get_config("only-hint")
    assert not data.HasField("fault"), data.fault.message
    assert list(json.loads(data.data_json)) == [HINT_ROOT]
    assert requested()
    assert not [oid for oid in requested() if oid.startswith(BASE + ".")]

    sim.clear_journal()
    answer = proc.connect("only-example", sim.address, settings(["nos-snmp-example"]), community)
    assert not answer.HasField("fault"), answer.fault.message
    data = proc.get_config("only-example")
    assert not data.HasField("fault"), data.fault.message
    assert list(json.loads(data.data_json)) == [ROOT]
    assert requested()
    assert not [oid for oid in requested() if oid.startswith("1.3.6.1.3.99996.")]

    answer = proc.connect("unknown", sim.address, settings(["no-such-module"]), community)
    assert answer.HasField("fault")
    assert answer.fault.code == CODE["VALIDATION"]
    assert "no-such-module" in answer.fault.message
