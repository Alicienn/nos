"""Locked tests of SNMP writing and rollback (WP1117T): plan, SET, row status, revert, dry run.

The tests run the adapter against `SnmpSim`, a pure Python SNMP agent on loopback UDP (the `WriteSim`
subclass below records the SET values and can lose replies or fail the n-th SET), and call it through
the adapter protocol (`AdapterHarness`). Every community, text, number and address is drawn at run time.

Contract points left open by WP1101 / WP1112, and the choice these tests fix (WP1117 must follow them):

* Paths and values of changes (RFC 7951). A leaf is changed with `MERGE` and the JSON value of the leaf
  (`/nos-snmp-example:example-objects/example-host-name`, `"edge-1"`). A row is addressed by
  `<container>/example-if-entry[example-if-index=N]`; `CREATE` of a row carries a JSON object with the key
  leaf and the read-create columns (never the row status leaf), `DELETE` carries an empty value.
* One `NativeStep` per varbind, in change order (a created row: one step per column, then one for the
  row status); its text holds the dotted instance OID and, unless the object is sensitive, the new value.
  A sensitive object has `sensitive: true` and the text `***` instead of the old and the new value.
* `prepare` reads the current values of the touched objects (GET or walk, no SET), keeps them under the
  token, and refuses at once, with `VALIDATION` and the leaf name in the message and without any SET:
  a read-only or not-accessible leaf, a value outside the YANG `range`, an unknown enumeration name.
* `commit` sends the SETs in plan order, `max_varbinds_per_pdu` varbinds per PDU, and returns a non-empty
  `revert_token` and `steps_applied` (the number of varbinds written). Before any SET it compares the
  current values with the ones read by `prepare`: a difference is `CONFLICT`, effect `UNCHANGED`, no SET.
* Device errors: `REJECTED_BY_DEVICE`, effect `UNCHANGED` when no PDU was applied before, and a message
  that holds the YANG leaf name or the instance OID of the failing varbind (the `error-index`, 1-based
  inside the PDU). A reply lost on a SET is `TIMEOUT`, then the adapter reads the objects back: values
  all as before is `UNCHANGED`, new values is `MODIFIED`, no answer to the read-back is `UNCERTAIN`.
* A failure at the 2nd or later PDU writes the previous values of the applied PDUs back. When that undo
  works the effect is `UNCHANGED` (the device is as before); when the undo is refused too, `MODIFIED`.
* Rows: `row_creation: create_and_go` (default) is one PDU with the row status `createAndGo` (4) and
  every column; `create_and_wait` writes `createAndWait` (5) with or before the columns, and the last
  PDU is the row status alone set to `active` (1). `DELETE` is one PDU, the row status alone, `destroy` (6);
  the index leaf is never written.
* `revert(revert_token)`: writes the previous values back (one or more PDUs, previous values read by
  `prepare`); a row created by the transaction gets `destroy`; a row deleted by it is recreated with the
  non-sensitive columns saved by `prepare`, with `createAndGo`. A sensitive column is never read, so it is
  not restored (WP1117 may say so in a warning). A second `revert` of the same token is a success and
  sends nothing. `abort` drops the prepared state: the token is dead (`VALIDATION` or `CONFLICT` at a later
  `commit`), a second `abort` is a success.
* Encoding: INTEGER and Integer32 as SMI integers, text and `DISPLAY-HINT` strings (`1x:`) as OCTET
  STRING bytes, `IpAddress` as the application type, `OBJECT IDENTIFIER` as an OID, `BITS` as an octet
  string with the bit named by position `n` at `0x80 >> (n % 8)` of byte `n // 8`, RFC 7951 names in
  one space-separated string.
* `Describe` already declares `atomic_commit: false` and `INVERSE_COMMANDS`; the first test also checks
  that a commit hands out the token that this strategy needs.
"""

from __future__ import annotations

import json
import logging
import secrets
import shutil
from pathlib import Path
from typing import Any

import pytest

from nos_adapter import ChangeOp, FaultCode, FaultEffect, RollbackStrategy
from nos_adapter.testing import AdapterHarness
from nos_snmp.adapter import SnmpAdapter
from snmp_sim import (
    P_SET,
    T_INTEGER,
    T_IPADDRESS,
    T_OCTETS,
    T_OID,
    WRONG_VALUE,
    Counter64,
    Integer,
    IpAddress,
    ObjectId,
    OctetString,
    SnmpSim,
    decode_message,
    oid_text,
)

SNMP_DIR = Path(__file__).resolve().parent.parent

BASE = "1.3.6.1.3.99999"
EX = "/nos-snmp-example:example-objects"
OID_HOST = f"{BASE}.1.1.0"
OID_LOCATION = f"{BASE}.1.2.0"
COL_INDEX, COL_NAME, COL_MTU, COL_ADMIN, COL_STATUS, COL_SECRET, COL_OCTETS = 1, 2, 3, 4, 5, 6, 7
DEVICE = "dev1"

LEAF_HOST = "example-host-name"
LEAF_LOCATION = "example-location"
LEAF_NAME = "example-if-name"
LEAF_MTU = "example-if-mtu"
LEAF_ADMIN = "example-if-admin"
LEAF_SECRET = "example-if-secret"
LEAF_OCTETS = "example-if-in-octets"

WRITE_MIB = """\
NOS-WRITE-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Integer32, IpAddress, experimental
        FROM SNMPv2-SMI
    TEXTUAL-CONVENTION, DisplayString
        FROM SNMPv2-TC;

nosWrite MODULE-IDENTITY
    LAST-UPDATED "202611170000Z"
    ORGANIZATION "NOS project (test)"
    CONTACT-INFO "none"
    DESCRIPTION  "Invented module for the SNMP write tests."
    ::= { experimental 99995 }

NosMac ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "1x:"
    STATUS       current
    DESCRIPTION  "A hardware address."
    SYNTAX       OCTET STRING (SIZE (0..6))

writeObjects OBJECT IDENTIFIER ::= { nosWrite 1 }

writeInt OBJECT-TYPE
    SYNTAX      Integer32 (0..1000)
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "An integer."
    ::= { writeObjects 1 }

writeText OBJECT-TYPE
    SYNTAX      DisplayString (SIZE (0..32))
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "A text."
    ::= { writeObjects 2 }

writeAddr OBJECT-TYPE
    SYNTAX      IpAddress
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "An address."
    ::= { writeObjects 3 }

writeOid OBJECT-TYPE
    SYNTAX      OBJECT IDENTIFIER
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "An object identifier."
    ::= { writeObjects 4 }

writeMac OBJECT-TYPE
    SYNTAX      NosMac
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "A hardware address."
    ::= { writeObjects 5 }

writeFlags OBJECT-TYPE
    SYNTAX      BITS { alpha(0), beta(1), gamma(2), delta(9) }
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "Flags."
    ::= { writeObjects 6 }

END
"""


# ----- a test agent that records SET values and misbehaves on demand -----------------------------


class WriteSim(SnmpSim):
    """`SnmpSim` that keeps the SET varbinds (test values only), fails chosen SETs and loses replies."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.set_log: list[list[tuple[str, Any]]] = []
        self.fail_sets: set[int] = set()  # 1-based numbers of the SET PDUs answered `wrongValue`
        self.fail_from: int | None = None  # every SET from this number on is answered `wrongValue`
        self.lost_reply: str | None = None  # "applied" or "not-applied": the SET reply is never sent
        self.silent_after_lost = False  # after a lost reply the agent stops answering everything

    def _execute_set(self, v2, pdu, access):  # type: ignore[no-untyped-def]
        number = len(self.set_log) + 1
        self.set_log.append([(oid_text(oid), value) for oid, value in pdu.varbinds])
        if number in self.fail_sets or (self.fail_from is not None and number >= self.fail_from):
            return WRONG_VALUE, 1, pdu.varbinds
        return super()._execute_set(v2, pdu, access)

    def _handle(self, data: bytes) -> bytes | None:
        mode = self.lost_reply
        try:
            _, _, pdu = decode_message(data)
        except ValueError:
            pdu = None
        if mode is None or pdu is None or pdu.kind != P_SET:
            return super()._handle(data)
        if mode == "applied":
            super()._handle(data)
        else:
            self.set_log.append([(oid_text(oid), value) for oid, value in pdu.varbinds])
            self._record(
                version="v2c", pdu="set", request_id=pdu.request_id,
                oids=[oid_text(oid) for oid, _ in pdu.varbinds], answered=False, response="lost",
            )
        if self.silent_after_lost:
            self.set_silent(True)
        return None


@pytest.fixture
def make_sim():
    """Return `make(objects, **kwargs)` giving `(sim, community)`; every agent is stopped at teardown."""
    made: list[WriteSim] = []

    def make(objects: dict[str, Any], **kwargs: Any) -> tuple[WriteSim, str]:
        community = "c" + secrets.token_hex(8)
        sim = WriteSim(communities=[community], objects=objects, **kwargs)
        sim.start()
        made.append(sim)
        return sim, community

    yield make
    for sim in made:
        sim.stop()


@pytest.fixture(scope="session")
def typed_package(tmp_path_factory):
    """A copy of the package with one more module (`NOS-WRITE-MIB`), converted by the real converter."""
    from nos_snmp import mib2yang

    root = tmp_path_factory.mktemp("snmp-write-package") / "snmp"
    shutil.copytree(SNMP_DIR, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "mibs"))
    mib_dir = root.parent / "write-mib"
    mib_dir.mkdir()
    mib_path = mib_dir / "NOS-WRITE-MIB.mib"
    mib_path.write_text(WRITE_MIB, encoding="utf-8")
    mib2yang.convert_mib(str(mib_path), str(root / "yang"), str(root / "mappings" / "nos-write-mib.map.json"))
    return root


# ----- helpers ---------------------------------------------------------------------------------


def cell(column: int, index: int) -> str:
    return f"{BASE}.1.3.1.{column}.{index}"


def example_objects(host="router-1", location="lab", rows=(), secret="not-a-real-secret"):
    """Objects of the example MIB: two scalars and one table row per `(index, name, mtu, admin)`."""
    objects: dict[str, Any] = {OID_HOST: host, OID_LOCATION: location}
    for index, name, mtu, admin in rows:
        objects[cell(COL_NAME, index)] = name
        objects[cell(COL_MTU, index)] = Integer(mtu)
        objects[cell(COL_ADMIN, index)] = Integer(admin)
        objects[cell(COL_STATUS, index)] = Integer(1)
        objects[cell(COL_SECRET, index)] = OctetString(secret)
        objects[cell(COL_OCTETS, index)] = Counter64(1000 + index)
    return objects


def make_rows(count: int, first: int = 1):
    return [(first + i, f"eth{i}", 1400 + i, 1 + (i % 2)) for i in range(count)]


def serving(package: Any = None) -> AdapterHarness:
    return AdapterHarness(SnmpAdapter(package_dir=str(package) if package else None))


def leaf_path(leaf: str) -> str:
    return f"{EX}/{leaf}"


def row_path(index: int) -> str:
    return f"{EX}/example-if-entry[example-if-index={index}]"


def cell_path(index: int, leaf: str) -> str:
    return f"{row_path(index)}/{leaf}"


def merge(path: str, value: Any) -> tuple[str, int, str]:
    return (path, int(ChangeOp.MERGE), json.dumps(value))


def create_row(index: int, name: str, mtu: int, admin: str = "up") -> tuple[str, int, str]:
    body = {"example-if-index": index, LEAF_NAME: name, LEAF_MTU: mtu, LEAF_ADMIN: admin}
    return (row_path(index), int(ChangeOp.CREATE), json.dumps(body))


def delete_row(index: int) -> tuple[str, int, str]:
    return (row_path(index), int(ChangeOp.DELETE), "")


def fresh_text(prefix: str = "t") -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


def fresh_mtu(avoid: int = 0) -> int:
    while True:
        value = 68 + secrets.randbelow(9216 - 68 + 1)
        if value != avoid:
            return value


async def connected(h, sim, community, **settings):
    merged = {"version": "v2c", "timeout_s": 5, "retries": 0, "max_varbinds_per_pdu": 20}
    merged.update(settings)
    answer = await h.connect(DEVICE, sim.address[0], sim.address[1], merged, secrets={"community": community.encode()})
    assert not answer.HasField("fault"), answer.fault.message


async def prepared(h, txn, changes, dry_run=False):
    answer = await h.prepare(DEVICE, txn, changes, None, dry_run)
    assert not answer.HasField("fault"), answer.fault.message
    return answer


async def committed(h, txn, token):
    answer = await h.commit(DEVICE, txn, token)
    assert not answer.HasField("fault"), answer.fault.message
    return answer


def sets_of(sim):
    return [e for e in sim.pdu_journal() if e["pdu"] == "set"]


def varbinds(sim, number):
    """The varbinds of the n-th SET (1-based), as `{oid: SnmpValue}`."""
    return dict(sim.set_log[number - 1])


def snapshot(sim, oids):
    return {oid: sim.get_object(oid) for oid in oids}


def names_object(message, leaf, oid):
    return leaf in message or oid in message


def refused_at_prepare(answer, leaf):
    assert answer.HasField("fault")
    assert answer.fault.code == int(FaultCode.VALIDATION), answer.fault.message
    assert leaf in answer.fault.message


# ----- declaration and plan --------------------------------------------------------------------


# exigence: NSO-TXN-ATOMIQUE-01
def test_describe_declares_non_atomic_commit_with_inverse_commands(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    new_host = fresh_text("host")

    async def go():
        async with serving() as h:
            caps = (await h.describe()).capabilities
            assert caps.atomic_commit is False
            assert caps.rollback == int(RollbackStrategy.INVERSE_COMMANDS)
            await connected(h, sim, community)
            plan = await prepared(h, "t-describe", [merge(leaf_path(LEAF_HOST), new_host)])
            done = await committed(h, "t-describe", plan.token)
            assert done.revert_token
            assert done.steps_applied == 1

    run(go())
    assert sim.get_object(OID_HOST) == OctetString(new_host)


# exigence: NSO-TXN-DRYRUN-03
def test_prepare_reads_the_previous_values_and_returns_the_set_plan(make_sim, run):
    old_host, new_host = fresh_text("old"), fresh_text("new")
    old_mtu = 1400
    new_mtu = fresh_mtu(old_mtu)
    sim, community = make_sim(example_objects(old_host, "lab", make_rows(2)))
    before = sim.objects()
    mtu_oid = cell(COL_MTU, 1)

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            sim.clear_journal()
            plan = await prepared(
                h, "t-plan", [merge(leaf_path(LEAF_HOST), new_host), merge(cell_path(1, LEAF_MTU), new_mtu)]
            )
            assert plan.token
            assert not plan.nothing_to_do
            assert len(plan.plan) == 2
            assert OID_HOST in plan.plan[0].text and new_host in plan.plan[0].text
            assert mtu_oid in plan.plan[1].text and str(new_mtu) in plan.plan[1].text
            assert not any(step.sensitive for step in plan.plan)
            config = json.loads((await h.get_config(DEVICE)).data_json)
            assert config["nos-snmp-example:example-objects"][LEAF_HOST] == old_host

    run(go())
    reads = [e for e in sim.pdu_journal() if e["pdu"] in ("get", "getnext", "getbulk")]
    assert reads
    assert not sets_of(sim)
    assert sim.set_log == []
    assert sim.objects() == before


# exigence: NSO-TXN-DRYRUN-01
def test_dry_run_prepare_sends_no_set_and_returns_the_same_plan(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(2)))
    before = sim.objects()
    changes = [
        merge(leaf_path(LEAF_LOCATION), fresh_text("room")),
        merge(cell_path(2, LEAF_NAME), fresh_text("port")),
        merge(cell_path(2, LEAF_ADMIN), "down"),
    ]

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            dry = await prepared(h, "t-dry", changes, dry_run=True)
            assert sim.set_log == []
            real = await prepared(h, "t-real", changes)
            assert [(s.text, s.sensitive) for s in dry.plan] == [(s.text, s.sensitive) for s in real.plan]
            assert len(dry.plan) == 3
            assert dry.nothing_to_do == real.nothing_to_do
            aborted = await h.abort(DEVICE, "t-real", real.token)
            assert not aborted.HasField("fault"), aborted.fault.message

    run(go())
    assert sets_of(sim) == []
    assert sim.objects() == before


# ----- writing leaves --------------------------------------------------------------------------


# exigence: NSO-TXN-ATOMIQUE-02
def test_commit_sends_one_set_pdu_when_it_fits(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(2)))
    name, mtu = fresh_text("port"), fresh_mtu(1400)
    changes = [merge(cell_path(1, LEAF_NAME), name), merge(cell_path(1, LEAF_MTU), mtu), merge(cell_path(1, LEAF_ADMIN), "down")]

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_varbinds_per_pdu=10)
            plan = await prepared(h, "t-one", changes)
            done = await committed(h, "t-one", plan.token)
            assert done.steps_applied == 3

    run(go())
    journal = sets_of(sim)
    assert len(journal) == 1
    assert journal[0]["oids"] == [cell(COL_NAME, 1), cell(COL_MTU, 1), cell(COL_ADMIN, 1)]
    assert sim.get_object(cell(COL_NAME, 1)) == OctetString(name)
    assert sim.get_object(cell(COL_MTU, 1)) == Integer(mtu)
    assert sim.get_object(cell(COL_ADMIN, 1)) == Integer(2)
    assert sim.get_object(cell(COL_NAME, 2)) == OctetString("eth1")


# exigence: NSO-DEVICE-ARBRE-11
def test_modify_a_leaf_round_trip(make_sim, run):
    old_host, location = fresh_text("old"), fresh_text("room")
    new_host = fresh_text("new")
    sim, community = make_sim(example_objects(old_host, location))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-leaf", [merge(leaf_path(LEAF_HOST), new_host)])
            await committed(h, "t-leaf", plan.token)
            config = json.loads((await h.get_config(DEVICE)).data_json)
            node = config["nos-snmp-example:example-objects"]
            assert node[LEAF_HOST] == new_host
            assert node[LEAF_LOCATION] == location

    run(go())


# ----- rows ------------------------------------------------------------------------------------


# exigence: NSO-DEVICE-ARBRE-11
def test_create_row_uses_rowstatus_create_and_go(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    index = 100 + secrets.randbelow(900)
    name, mtu = fresh_text("new"), fresh_mtu()
    status = cell(COL_STATUS, index)

    async def go():
        async with serving() as h:
            await connected(h, sim, community, row_creation="create_and_go")
            plan = await prepared(h, "t-go", [create_row(index, name, mtu, "up")])
            assert len(plan.plan) == 4
            done = await committed(h, "t-go", plan.token)
            assert done.steps_applied == 4

    run(go())
    assert len(sim.set_log) == 1
    sent = varbinds(sim, 1)
    assert set(sent) == {status, cell(COL_NAME, index), cell(COL_MTU, index), cell(COL_ADMIN, index)}
    assert sent[status] == Integer(4)
    assert sent[cell(COL_NAME, index)] == OctetString(name)
    assert sent[cell(COL_MTU, index)] == Integer(mtu)
    assert sent[cell(COL_ADMIN, index)] == Integer(1)
    assert cell(COL_INDEX, index) not in sent


# exigence: NSO-DEVICE-ARBRE-11
def test_create_row_uses_create_and_wait_then_active_when_configured(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    index = 100 + secrets.randbelow(900)
    name, mtu = fresh_text("new"), fresh_mtu()
    status = cell(COL_STATUS, index)
    columns = {cell(COL_NAME, index), cell(COL_MTU, index), cell(COL_ADMIN, index)}

    async def go():
        async with serving() as h:
            await connected(h, sim, community, row_creation="create_and_wait")
            plan = await prepared(h, "t-wait", [create_row(index, name, mtu, "down")])
            await committed(h, "t-wait", plan.token)

    run(go())
    assert len(sim.set_log) >= 2
    first = varbinds(sim, 1)
    assert first[status] == Integer(5)
    written = {oid: value for number in range(1, len(sim.set_log)) for oid, value in varbinds(sim, number).items()}
    assert columns <= set(written)
    assert written[cell(COL_NAME, index)] == OctetString(name)
    assert written[cell(COL_MTU, index)] == Integer(mtu)
    assert sim.set_log[-1] == [(status, Integer(1))]
    assert sim.get_object(status) == Integer(1)


# exigence: NSO-DEVICE-ARBRE-11
def test_delete_row_uses_rowstatus_destroy(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(3)))
    status = cell(COL_STATUS, 2)

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-del", [delete_row(2)])
            assert plan.plan
            assert any(status in step.text for step in plan.plan)
            await committed(h, "t-del", plan.token)

    run(go())
    assert sim.set_log == [[(status, Integer(6))]]
    assert sim.get_object(cell(COL_STATUS, 1)) == Integer(1)
    assert sim.get_object(cell(COL_STATUS, 3)) == Integer(1)


# ----- validation at prepare -------------------------------------------------------------------


# exigence: NSO-TXN-ATOMIQUE-02
def test_read_only_object_is_refused_at_prepare(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            alone = await h.prepare(DEVICE, "t-ro", [merge(cell_path(1, LEAF_OCTETS), "5")])
            refused_at_prepare(alone, LEAF_OCTETS)
            mixed = await h.prepare(
                DEVICE, "t-ro2", [merge(leaf_path(LEAF_HOST), fresh_text()), merge(cell_path(1, LEAF_OCTETS), "7")]
            )
            refused_at_prepare(mixed, LEAF_OCTETS)

    run(go())
    assert sets_of(sim) == []
    assert sim.set_log == []


# exigence: NSO-TXN-ATOMIQUE-02
def test_out_of_range_and_unknown_enum_are_refused_at_prepare(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    too_low = secrets.randbelow(68)
    too_high = 9217 + secrets.randbelow(100000)
    unknown = "mode-" + secrets.token_hex(3)

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            low = await h.prepare(DEVICE, "t-low", [merge(cell_path(1, LEAF_MTU), too_low)])
            refused_at_prepare(low, LEAF_MTU)
            high = await h.prepare(DEVICE, "t-high", [merge(cell_path(1, LEAF_MTU), too_high)])
            refused_at_prepare(high, LEAF_MTU)
            enum = await h.prepare(DEVICE, "t-enum", [merge(cell_path(1, LEAF_ADMIN), unknown)])
            refused_at_prepare(enum, LEAF_ADMIN)
            fine = await prepared(h, "t-fine", [merge(cell_path(1, LEAF_MTU), fresh_mtu(1400))])
            assert fine.token

    run(go())
    assert sets_of(sim) == []


# ----- device errors ---------------------------------------------------------------------------


# exigence: NSO-TXN-ATOMIQUE-02
def test_wrong_value_is_mapped_to_rejected_by_device_naming_the_object(make_sim, run):
    old_host = fresh_text("old")
    sim, community = make_sim(example_objects(old_host))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-wrong", [merge(leaf_path(LEAF_HOST), fresh_text("new"))])
            sim.fail_next_set(10, 1)
            answer = await h.commit(DEVICE, "t-wrong", plan.token)
            assert answer.HasField("fault")
            assert answer.fault.code == int(FaultCode.REJECTED_BY_DEVICE), answer.fault.message
            assert answer.fault.effect == int(FaultEffect.UNCHANGED)
            assert names_object(answer.fault.message, LEAF_HOST, OID_HOST)

    run(go())
    assert sim.get_object(OID_HOST) == OctetString(old_host)


# exigence: NSO-TXN-ATOMIQUE-02
def test_error_index_identifies_the_failing_varbind(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    changes = [
        merge(cell_path(1, LEAF_NAME), fresh_text("port")),
        merge(cell_path(1, LEAF_MTU), fresh_mtu(1400)),
        merge(cell_path(1, LEAF_ADMIN), "down"),
    ]

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_varbinds_per_pdu=10)
            plan = await prepared(h, "t-index", changes)
            sim.fail_next_set(10, 2)
            answer = await h.commit(DEVICE, "t-index", plan.token)
            assert answer.HasField("fault")
            assert answer.fault.code == int(FaultCode.REJECTED_BY_DEVICE), answer.fault.message
            message = answer.fault.message
            assert names_object(message, LEAF_MTU, cell(COL_MTU, 1))
            assert not names_object(message, LEAF_NAME, cell(COL_NAME, 1))
            assert not names_object(message, LEAF_ADMIN, cell(COL_ADMIN, 1))

    run(go())
    assert sim.get_object(cell(COL_NAME, 1)) == OctetString("eth0")


# exigence: NSO-TXN-ATOMIQUE-02
def test_v1_error_statuses_are_mapped(make_sim, run):
    old_host = fresh_text("old")
    sim, community = make_sim(example_objects(old_host), v2c=False, v3=False)

    async def go():
        async with serving() as h:
            await connected(h, sim, community, version="v1")
            for status in (2, 3, 4):  # noSuchName, badValue, readOnly
                txn = f"t-v1-{status}"
                plan = await prepared(h, txn, [merge(leaf_path(LEAF_HOST), fresh_text("new"))])
                sim.fail_next_set(status, 1)
                answer = await h.commit(DEVICE, txn, plan.token)
                assert answer.HasField("fault"), status
                assert answer.fault.code == int(FaultCode.REJECTED_BY_DEVICE), (status, answer.fault.message)
                assert answer.fault.effect == int(FaultEffect.UNCHANGED)
                assert names_object(answer.fault.message, LEAF_HOST, OID_HOST)

    run(go())
    assert {e["version"] for e in sim.pdu_journal()} == {"v1"}
    assert sim.get_object(OID_HOST) == OctetString(old_host)


# ----- several PDUs ----------------------------------------------------------------------------


def five_changes():
    return [
        merge(leaf_path(LEAF_HOST), fresh_text("host")),
        merge(leaf_path(LEAF_LOCATION), fresh_text("room")),
        merge(cell_path(1, LEAF_NAME), fresh_text("port")),
        merge(cell_path(1, LEAF_MTU), fresh_mtu(1400)),
        merge(cell_path(1, LEAF_ADMIN), "down"),
    ]


# exigence: NSO-TXN-ATOMIQUE-02
def test_multi_pdu_commit_splits_by_max_varbinds_per_pdu(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    changes = five_changes()

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_varbinds_per_pdu=2)
            plan = await prepared(h, "t-split", changes)
            done = await committed(h, "t-split", plan.token)
            assert done.steps_applied == 5

    run(go())
    chunks = [e["oids"] for e in sets_of(sim)]
    assert chunks == [
        [OID_HOST, OID_LOCATION],
        [cell(COL_NAME, 1), cell(COL_MTU, 1)],
        [cell(COL_ADMIN, 1)],
    ]
    assert sim.get_object(cell(COL_ADMIN, 1)) == Integer(2)


# exigence: NSO-TXN-ATOMIQUE-03
def test_mid_failure_in_a_multi_pdu_commit_undoes_applied_pdus_and_reports_the_effect(make_sim, run):
    old_host, old_location = fresh_text("old"), fresh_text("oldroom")
    changes = [
        merge(leaf_path(LEAF_HOST), fresh_text("host")),
        merge(leaf_path(LEAF_LOCATION), fresh_text("room")),
        merge(cell_path(1, LEAF_NAME), fresh_text("port")),
        merge(cell_path(1, LEAF_MTU), fresh_mtu(1400)),
    ]
    touched = [OID_HOST, OID_LOCATION, cell(COL_NAME, 1), cell(COL_MTU, 1)]

    async def attempt(sim, community, txn):
        async with serving() as h:
            await connected(h, sim, community, max_varbinds_per_pdu=2)
            plan = await prepared(h, txn, changes)
            return await h.commit(DEVICE, txn, plan.token)

    # the undo works: the device is as before, the fault says `UNCHANGED`
    sim, community = make_sim(example_objects(old_host, old_location, make_rows(1)))
    sim.fail_sets = {2}
    initial = snapshot(sim, touched)
    answer = run(attempt(sim, community, "t-mid-a"))
    assert answer.HasField("fault")
    assert answer.fault.code == int(FaultCode.REJECTED_BY_DEVICE), answer.fault.message
    assert answer.fault.effect == int(FaultEffect.UNCHANGED)
    assert names_object(answer.fault.message, LEAF_NAME, cell(COL_NAME, 1))
    assert not answer.revert_token
    assert len(sim.set_log) >= 3
    undone = {oid: value for number in range(3, len(sim.set_log) + 1) for oid, value in varbinds(sim, number).items()}
    assert undone[OID_HOST] == OctetString(old_host)
    assert undone[OID_LOCATION] == OctetString(old_location)
    assert snapshot(sim, touched) == initial

    # the undo is refused too: the first PDU stays applied, the fault says `MODIFIED`
    sim2, community2 = make_sim(example_objects(old_host, old_location, make_rows(1)))
    sim2.fail_from = 2
    initial2 = snapshot(sim2, touched)
    answer2 = run(attempt(sim2, community2, "t-mid-b"))
    assert answer2.HasField("fault")
    assert answer2.fault.code == int(FaultCode.REJECTED_BY_DEVICE), answer2.fault.message
    assert answer2.fault.effect == int(FaultEffect.MODIFIED)
    assert len(sim2.set_log) >= 3
    assert sim2.get_object(OID_HOST) != initial2[OID_HOST]
    assert sim2.get_object(cell(COL_NAME, 1)) == initial2[cell(COL_NAME, 1)]


# ----- revert ----------------------------------------------------------------------------------


# exigence: NSO-TXN-ROLLBACK-01
def test_revert_restores_the_previous_values(make_sim, run):
    sim, community = make_sim(example_objects(fresh_text("old"), fresh_text("room"), make_rows(2)))
    touched = [OID_HOST, cell(COL_NAME, 1), cell(COL_MTU, 1), cell(COL_ADMIN, 1)]
    initial = snapshot(sim, touched)
    changes = [
        merge(leaf_path(LEAF_HOST), fresh_text("host")),
        merge(cell_path(1, LEAF_NAME), fresh_text("port")),
        merge(cell_path(1, LEAF_MTU), fresh_mtu(1400)),
        merge(cell_path(1, LEAF_ADMIN), "down"),
    ]

    async def go():
        async with serving() as h:
            await connected(h, sim, community, max_varbinds_per_pdu=3)
            plan = await prepared(h, "t-rev", changes)
            done = await committed(h, "t-rev", plan.token)
            assert done.revert_token
            assert snapshot(sim, touched) != initial
            answer = await h.revert(DEVICE, "t-rev", done.revert_token)
            assert not answer.HasField("fault"), answer.fault.message

    run(go())
    assert snapshot(sim, touched) == initial
    assert sim.get_object(cell(COL_NAME, 2)) == OctetString("eth1")


# exigence: NSO-TXN-ROLLBACK-01
def test_revert_of_a_created_row_destroys_it(make_sim, run):
    sim, community = make_sim(example_objects(rows=make_rows(1)))
    index = 100 + secrets.randbelow(900)
    status = cell(COL_STATUS, index)

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-undo-create", [create_row(index, fresh_text("new"), fresh_mtu())])
            done = await committed(h, "t-undo-create", plan.token)
            assert sim.get_object(status) == Integer(4)
            answer = await h.revert(DEVICE, "t-undo-create", done.revert_token)
            assert not answer.HasField("fault"), answer.fault.message

    run(go())
    assert sim.set_log[-1] == [(status, Integer(6))]
    assert sim.get_object(status) == Integer(6)
    assert sim.get_object(cell(COL_STATUS, 1)) == Integer(1)


# exigence: NSO-TXN-ROLLBACK-01
def test_revert_of_a_deleted_row_recreates_it_with_the_saved_columns(make_sim, run):
    name = fresh_text("port")
    mtu = fresh_mtu()
    rows = [(1, "eth0", 1400, 1), (2, name, mtu, 2)]
    sim, community = make_sim(example_objects(rows=rows))
    row_cells = [cell(column, 2) for column in range(COL_NAME, COL_OCTETS + 1)]

    async def go():
        async with serving() as h:
            await connected(h, sim, community, row_creation="create_and_go")
            plan = await prepared(h, "t-undo-del", [delete_row(2)])
            done = await committed(h, "t-undo-del", plan.token)
            for oid in row_cells:  # a real agent drops the cells of a destroyed row
                sim.remove_object(oid)
            answer = await h.revert(DEVICE, "t-undo-del", done.revert_token)
            assert not answer.HasField("fault"), answer.fault.message

    run(go())
    last = dict(sim.set_log[-1])
    assert last[cell(COL_STATUS, 2)] == Integer(4)
    assert {cell(COL_NAME, 2), cell(COL_MTU, 2), cell(COL_ADMIN, 2)} <= set(last)
    assert sim.get_object(cell(COL_NAME, 2)) == OctetString(name)
    assert sim.get_object(cell(COL_MTU, 2)) == Integer(mtu)
    assert sim.get_object(cell(COL_ADMIN, 2)) == Integer(2)
    assert sim.get_object(cell(COL_STATUS, 2)) == Integer(4)
    assert cell(COL_INDEX, 2) not in last
    assert sim.get_object(cell(COL_NAME, 1)) == OctetString("eth0")


# exigence: NSO-TXN-ROLLBACK-01
def test_revert_is_idempotent(make_sim, run):
    old_host = fresh_text("old")
    other = fresh_text("outside")
    sim, community = make_sim(example_objects(old_host))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-idem", [merge(leaf_path(LEAF_HOST), fresh_text("new"))])
            done = await committed(h, "t-idem", plan.token)
            first = await h.revert(DEVICE, "t-idem", done.revert_token)
            assert not first.HasField("fault"), first.fault.message
            assert sim.get_object(OID_HOST) == OctetString(old_host)
            sent = len(sim.set_log)
            sim.set_object(OID_HOST, other)
            second = await h.revert(DEVICE, "t-idem", done.revert_token)
            assert not second.HasField("fault"), second.fault.message
            assert len(sim.set_log) == sent

    run(go())
    assert sim.get_object(OID_HOST) == OctetString(other)


# ----- concurrency, secrets, abort, timeouts ---------------------------------------------------


# exigence: NSO-TXN-ATOMIQUE-02
def test_stale_base_is_detected_when_values_changed_between_prepare_and_commit(make_sim, run):
    sim, community = make_sim(example_objects(fresh_text("old"), "lab", make_rows(1)))
    outside = fresh_text("outside")

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(
                h, "t-stale", [merge(leaf_path(LEAF_HOST), fresh_text("new")), merge(cell_path(1, LEAF_MTU), fresh_mtu(1400))]
            )
            sim.set_object(OID_HOST, outside)
            answer = await h.commit(DEVICE, "t-stale", plan.token)
            assert answer.HasField("fault")
            assert answer.fault.code == int(FaultCode.CONFLICT), answer.fault.message
            assert answer.fault.effect == int(FaultEffect.UNCHANGED)

    run(go())
    assert sim.set_log == []
    assert sets_of(sim) == []
    assert sim.get_object(OID_HOST) == OctetString(outside)
    assert sim.get_object(cell(COL_MTU, 1)) == Integer(1400)


# exigence: BRIEF-SEC-5
def test_sensitive_objects_are_masked_in_the_plan_but_sent_in_the_set(make_sim, run, caplog):
    caplog.set_level(logging.DEBUG)
    old_secret, new_secret, failing_secret = (secrets.token_hex(12) for _ in range(3))
    sim, community = make_sim(example_objects(rows=make_rows(1), secret=old_secret))
    secret_oid = cell(COL_SECRET, 1)
    new_name = fresh_text("port")
    seen: list[str] = []

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(
                h, "t-sec", [merge(cell_path(1, LEAF_NAME), new_name), merge(cell_path(1, LEAF_SECRET), new_secret)]
            )
            seen.append(str(plan))
            masked = [step for step in plan.plan if step.sensitive]
            clear = [step for step in plan.plan if not step.sensitive]
            assert len(masked) == 1 and len(clear) == 1
            assert "***" in masked[0].text
            assert new_name in clear[0].text
            done = await committed(h, "t-sec", plan.token)
            seen.append(str(done))
            assert sim.get_object(secret_oid) == OctetString(new_secret)
            again = await prepared(h, "t-sec-2", [merge(cell_path(1, LEAF_SECRET), failing_secret)])
            seen.append(str(again))
            sim.fail_next_set(10, 1)
            failed = await h.commit(DEVICE, "t-sec-2", again.token)
            assert failed.HasField("fault")
            assert failed.fault.code == int(FaultCode.REJECTED_BY_DEVICE)
            seen.append(failed.fault.message)

    run(go())
    everything = "\n".join(seen) + "\n" + caplog.text
    for value in (old_secret, new_secret, failing_secret):
        assert value not in everything
    assert sim.get_object(secret_oid) == OctetString(new_secret)


# exigence: NSO-TXN-ATOMIQUE-02
def test_abort_discards_the_prepared_state_and_sends_nothing(make_sim, run):
    old_host = fresh_text("old")
    sim, community = make_sim(example_objects(old_host))

    async def go():
        async with serving() as h:
            await connected(h, sim, community)
            plan = await prepared(h, "t-abort", [merge(leaf_path(LEAF_HOST), fresh_text("new"))])
            first = await h.abort(DEVICE, "t-abort", plan.token)
            assert not first.HasField("fault"), first.fault.message
            late = await h.commit(DEVICE, "t-abort", plan.token)
            assert late.HasField("fault")
            assert late.fault.code in (int(FaultCode.VALIDATION), int(FaultCode.CONFLICT)), late.fault.message
            second = await h.abort(DEVICE, "t-abort", plan.token)
            assert not second.HasField("fault"), second.fault.message

    run(go())
    assert sim.set_log == []
    assert sets_of(sim) == []
    assert sim.get_object(OID_HOST) == OctetString(old_host)


async def lost_reply_scenario(make_sim, mode, silent_after):
    old_host = fresh_text("old")
    new_host = fresh_text("new")
    sim, community = make_sim(example_objects(old_host))
    sim.lost_reply = mode
    sim.silent_after_lost = silent_after
    async with serving() as h:
        await connected(h, sim, community, timeout_s=1, retries=0)
        plan = await prepared(h, "t-lost", [merge(leaf_path(LEAF_HOST), new_host)])
        answer = await h.commit(DEVICE, "t-lost", plan.token)
    return sim, answer, old_host, new_host


# exigence: NSO-TXN-ATOMIQUE-03
def test_commit_timeout_reads_back_to_decide_the_effect(make_sim, run):
    # the SET never arrived: the read-back shows the old value
    sim, answer, old_host, _ = run(lost_reply_scenario(make_sim, "not-applied", False))
    assert answer.HasField("fault")
    assert answer.fault.code == int(FaultCode.TIMEOUT), answer.fault.message
    assert answer.fault.effect == int(FaultEffect.UNCHANGED)
    assert len(sets_of(sim)) == 1
    assert sim.get_object(OID_HOST) == OctetString(old_host)

    # the SET was applied and only the reply was lost: the read-back shows the new value
    sim, answer, _, new_host = run(lost_reply_scenario(make_sim, "applied", False))
    assert answer.HasField("fault")
    assert answer.fault.code == int(FaultCode.TIMEOUT), answer.fault.message
    assert answer.fault.effect == int(FaultEffect.MODIFIED)
    assert len(sets_of(sim)) == 1
    assert sim.get_object(OID_HOST) == OctetString(new_host)

    # the agent does not answer the read-back either: nobody knows
    sim, answer, _, _ = run(lost_reply_scenario(make_sim, "not-applied", True))
    assert answer.HasField("fault")
    assert answer.fault.code == int(FaultCode.TIMEOUT), answer.fault.message
    assert answer.fault.effect == int(FaultEffect.UNCERTAIN)
    assert len(sets_of(sim)) == 1


# ----- value encoding --------------------------------------------------------------------------


# exigence: NSO-DEVICE-ARBRE-11
def test_json_values_are_encoded_with_the_smi_types_not_as_strings(make_sim, run, typed_package):
    prefix = "1.3.6.1.3.99995.1"
    oids = {name: f"{prefix}.{number}.0" for number, name in enumerate(("int", "text", "addr", "oid", "mac", "flags"), 1)}
    initial = {
        oids["int"]: Integer(1),
        oids["text"]: OctetString("x"),
        oids["addr"]: IpAddress("10.0.0.1"),
        oids["oid"]: ObjectId("1.3.6.1.3.99995.9.1"),
        oids["mac"]: OctetString(bytes(6)),
        oids["flags"]: OctetString(bytes(2)),
    }
    sim, community = make_sim(initial)
    number = 2 + secrets.randbelow(998)
    text = fresh_text("lbl")
    address = f"10.{secrets.randbelow(256)}.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}"
    target = f"1.3.6.1.3.99995.9.{2 + secrets.randbelow(1000)}"
    raw_mac = secrets.token_bytes(6)
    mac = ":".join(f"{byte:02x}" for byte in raw_mac)
    root = "/nos-write-mib:write-objects"
    changes = [
        merge(f"{root}/write-int", number),
        merge(f"{root}/write-text", text),
        merge(f"{root}/write-addr", address),
        merge(f"{root}/write-oid", target),
        merge(f"{root}/write-mac", mac),
        merge(f"{root}/write-flags", "alpha gamma delta"),
    ]

    async def go():
        async with serving(typed_package) as h:
            await connected(h, sim, community, models=["nos-write-mib"])
            plan = await prepared(h, "t-types", changes)
            assert len(plan.plan) == 6
            done = await committed(h, "t-types", plan.token)
            assert done.steps_applied == 6

    run(go())
    got = {name: sim.get_object(oid) for name, oid in oids.items()}
    assert got["int"].tag == T_INTEGER and got["int"].value == number
    assert got["text"].tag == T_OCTETS and got["text"].value == text.encode()
    assert got["addr"].tag == T_IPADDRESS and got["addr"].value == address
    assert got["oid"].tag == T_OID and got["oid"].value == target
    assert got["mac"].tag == T_OCTETS and got["mac"].value == raw_mac
    assert got["flags"].tag == T_OCTETS and got["flags"].value == b"\xa0\x40"
