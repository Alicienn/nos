"""Locked tests of SNMP traps and informs (WP1118T): reception, translation to notifications, limits, secrets.

The tests run the adapter in process (`AdapterHarness`) against `SnmpSim` / `UsmSim` agents, and send the
traps with the small sender written below (pure Python BER, UDP on loopback, ports chosen by the system,
test sources `127.0.0.1`, `127.0.0.2` and `127.0.0.3`, which are all local addresses on Linux). Communities,
user names, pass phrases and trap OIDs are drawn at run time. There is no timing threshold: waits are
events (a notification, a counter) bounded by a large guard.

Conventions fixed by these tests (the contract leaves them open; WP1118 must follow them):

* Listener. `connect` with a non-empty `trap_listen` (`"<ipv4>:<port>"`, port 0 allowed) starts a UDP listener,
  or joins the one that another device opened with the same `trap_listen` text. A text that is not an
  `ipv4:port` gives a `VALIDATION` fault and binds nothing. The listener binds that address only, and is
  closed when its last device disconnects; the streams that wait on it then end. Traps that arrive before a
  stream is opened wait in the bounded queue. No `trap_listen`: no listener.
* Diagnostic surface of `SnmpAdapter` (used by the tests only): `trap_address(device)` returns the bound
  `(host, port)` or `None`; `trap_counters()` returns a dict of integers with the keys `received` (datagrams
  that reached the socket), `unknown_source`, `malformed` (not BER, truncated, too large, an unsupported version, or not a trap or
  inform PDU), `auth_failed` (wrong trap community, unknown user, wrong digest), `duplicates` (inform
  retransmission), `rate_limited`, `overflow`, `delivered` (entered the queue).
* Source. A trap is attributed to the device whose `trap_sources` (list of IPv4 texts) holds the source
  address; with an empty list, to the device whose connect address is the source. Another source is dropped.
* Community. The credential secret `trap_community` (optional) is the community that v1 and v2c traps and
  informs must carry; without it the community is not checked. A trap that fails is dropped, without ack.
  SNMPv3: a device with the v3 credentials of `test_snmp_v3` accepts the traps of its own user, the keys
  being localized to the engine identity found in the message; another user, or a wrong digest, is dropped.
  Traps of any version are accepted whatever the polling version of the device.
* Inform. It is acknowledged with a Response PDU (same request-id, no error, the same varbinds) to the
  sender; every retransmission is acknowledged, only the first is delivered (key: source and request-id).
* Limits. Module constants of `nos_snmp.traps`, read when a listener is created or later: `QUEUE_SIZE`
  (pending notifications), `RATE_BURST` and `RATE_PER_SECOND` (token bucket per source address),
  `MAX_PACKET_BYTES` (a larger datagram is malformed). Overflow drops notifications and counts them.
* Notification. `payload_json` of a trap mapped by the model is `{"<yang_module>:<name>": {leaf: value}}`
  with one leaf per varbind named in the `payload` OIDs of the map (the instance suffix is ignored, an
  enumeration gives its name, text gives text); other varbinds are left out. An unmapped trap OID is an
  `EVENT` with severity `WARNING` and a payload that holds the trap OID and every varbind (OID and value) as
  JSON scalars whose strings carry no control character. `native_text` holds the trap OID, never a secret.
  `time_ms` is the reception time in milliseconds. Sequence numbers increase strictly per adapter.
* Kind. The `kind` of the map entry (`event`, `alarm`, `config-change`, `state`) unless `trap_kinds`
  (settings, list of `"<kind>:<trap oid>"`) says otherwise (it wins). A `config-change` trap gives
  `CONFIG_CHANGE` only when `config_change_traps` is true, else `EVENT`.
* Severity. The `severity` of the map entry is a severity name, or the OID of a varbind whose value is a
  `NotificationSeverity` number 0 to 5; a missing varbind or another value gives `WARNING`.
* Direct function. `trap_to_notification(device, sequence, trap_oid, varbinds, mapping)` takes the varbinds
  as a dict `{oid text: int | bytes | str}` and applies the map only (no `trap_kinds`).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import shutil
import socket
from pathlib import Path
from typing import Any

import pytest

from nos_adapter import FaultCode, NotificationKind, NotificationSeverity
from nos_adapter.testing import AdapterHarness
from nos_snmp import traps
from nos_snmp.adapter import SnmpAdapter
from nos_snmp.mapping import load_model
from nos_snmp.traps import trap_to_notification
from snmp_sim import (
    P_INFORM,
    P_RESPONSE,
    P_TRAP_V1,
    P_TRAP_V2,
    SNMP_TRAP_OID,
    SYS_UPTIME_OID,
    T_INTEGER,
    T_SEQUENCE,
    IpAddress,
    ObjectId,
    TimeTicks,
    _signed,
    _tlv,
    coerce,
    decode_message,
    encode_message,
    encode_oid,
    encode_pdu,
    encode_value,
    oid_text,
    parse_oid,
)
from test_snmp_v3 import UsmSim, credentials_of, leaks, new_user

SNMP_DIR = Path(__file__).resolve().parent.parent
GUARD = 60.0

BASE = "1.3.6.1.3.99999"
MODULE = "nos-snmp-example"
LINK_CHANGE = "example-link-change"
LINK_TRAP = f"{BASE}.2.1"
IF_NAME = f"{BASE}.1.3.1.2"
IF_ADMIN = f"{BASE}.1.3.1.4"
HOST_OID = f"{BASE}.1.1.0"
EXTRA_OID = f"{BASE}.6.1"
SEVERITY_OID = f"{BASE}.5.1"
GENERIC_TRAPS = ("1.3.6.1.6.3.1.1.5.1", "1.3.6.1.6.3.1.1.5.2", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.6.3.1.1.5.4")
LOCAL_ADDRESSES = ("127.0.0.1", "127.0.0.2", "127.0.0.3")

KIND = {name: int(getattr(NotificationKind, name)) for name in ("EVENT", "ALARM", "CONFIG_CHANGE", "STATE")}
SEVERITY = {name: int(getattr(NotificationSeverity, name)) for name in ("INDETERMINATE", "WARNING", "MINOR", "MAJOR", "CRITICAL", "CLEARED")}

BASE_SETTINGS: dict[str, Any] = {"version": "v2c", "timeout_s": 5, "retries": 0, "trap_listen": "127.0.0.1:0"}


# ----- the sender: pure Python BER over UDP ----------------------------------------------------


def fresh_oid(group: int) -> str:
    """A trap OID in the experimental tree, different at every call."""
    return f"{BASE}.{group}.{secrets.randbelow(10**7) + 1}"


def _extra(varbinds: list[tuple[str, Any]]) -> list[tuple[Any, Any]]:
    return [(parse_oid(oid), coerce(value)) for oid, value in varbinds]


def v2_packet(kind: int, community: str, trap_oid: str, varbinds: list[tuple[str, Any]] = (), request_id: int | None = None) -> bytes:
    """A v2c trap (`P_TRAP_V2`) or inform (`P_INFORM`) message."""
    head = [(parse_oid(SYS_UPTIME_OID), TimeTicks(0)), (parse_oid(SNMP_TRAP_OID), ObjectId(trap_oid))]
    rid = request_id if request_id is not None else secrets.randbelow(1 << 30) + 1
    return encode_message(1, community.encode(), encode_pdu(kind, rid, 0, 0, head + _extra(list(varbinds))))


def v1_packet(community: str, enterprise: str, generic: int, specific: int, varbinds: list[tuple[str, Any]] = ()) -> bytes:
    """A v1 Trap-PDU (RFC 1157)."""
    body = _tlv(0x06, encode_oid(parse_oid(enterprise))) + encode_value(IpAddress("127.0.0.1"))
    body += _tlv(T_INTEGER, _signed(generic)) + _tlv(T_INTEGER, _signed(specific)) + encode_value(TimeTicks(0))
    body += _tlv(T_SEQUENCE, b"".join(_tlv(T_SEQUENCE, _tlv(0x06, encode_oid(o)) + encode_value(v)) for o, v in _extra(list(varbinds))))
    return encode_message(0, community.encode(), _tlv(P_TRAP_V1, body))


def v3_packet(sim: UsmSim, name: str, trap_oid: str, varbinds: list[tuple[str, Any]] = ()) -> bytes:
    """A v3 trap sealed by the engine of `sim` for its user `name` (level of that user)."""
    head = [(parse_oid(SYS_UPTIME_OID), TimeTicks(0)), (parse_oid(SNMP_TRAP_OID), ObjectId(trap_oid))]
    pdu = encode_pdu(P_TRAP_V2, secrets.randbelow(1 << 30) + 1, 0, 0, head + _extra(list(varbinds)))
    return sim._seal(secrets.randbelow(1 << 30) + 1, sim.users[name].level, name.encode(), sim._scoped(b"", pdu))


class Sender:
    """A UDP socket bound to one local source address."""

    def __init__(self, source: str = "127.0.0.1") -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((source, 0))
        self.sock.setblocking(False)

    def send(self, packet: bytes, target: tuple[str, int]) -> None:
        self.sock.sendto(packet, target)

    async def answer(self) -> bytes:
        """The next datagram received, waited for with a large guard."""
        return await asyncio.wait_for(asyncio.get_running_loop().sock_recv(self.sock, 65535), GUARD)

    def silent(self) -> bool:
        """True when nothing is waiting to be read."""
        try:
            self.sock.recv(65535)
        except BlockingIOError:
            return True
        return False

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def senders():
    """Return `make(source)` giving a `Sender`; all are closed at teardown."""
    made: list[Sender] = []

    def make(source: str = "127.0.0.1") -> Sender:
        sender = Sender(source)
        made.append(sender)
        return sender

    yield make
    for sender in made:
        sender.close()


@pytest.fixture
def usm_factory():
    """Return `make(**kwargs)` giving a started `UsmSim`; all are stopped at teardown."""
    made: list[UsmSim] = []

    def make(**kwargs: Any) -> UsmSim:
        sim = UsmSim(**kwargs)
        sim.start()
        made.append(sim)
        return sim

    yield make
    for sim in made:
        sim.stop()


# ----- the adapter side ------------------------------------------------------------------------


def make_package(tmp_path: Path, notifications: list[dict[str, Any]]) -> Path:
    """A copy of the SNMP package whose example model carries `notifications` in its map file."""
    root = tmp_path / "package" / "snmp"
    shutil.copytree(SNMP_DIR, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "mibs"))
    path = root / "mappings" / f"{MODULE}.map.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["notifications"] = notifications
    path.write_text(json.dumps(data), encoding="utf-8")
    return root


def entry(name: str, oid: str, kind: str = "event", severity: str = "indeterminate", payload: list[str] = ()) -> dict[str, Any]:
    return {"name": name, "oid": oid, "kind": kind, "severity": severity, "payload": list(payload)}


def serving(package: Path) -> AdapterHarness:
    return AdapterHarness(SnmpAdapter(str(package)))


async def attach(h, sim, device: str, community: str = "public", trap_community: str | None = None, sources=("127.0.0.1",), **settings) -> None:
    """Connect `device` (a v2c agent) with the trap settings; check that it works."""
    merged = dict(BASE_SETTINGS, trap_sources=list(sources))
    merged.update(settings)
    secrets_map = {"community": community.encode()}
    if trap_community is not None:
        secrets_map["trap_community"] = trap_community.encode()
    answer = await h.connect(device, sim.address[0], sim.address[1], merged, secrets=secrets_map)
    assert not answer.HasField("fault"), answer.fault.message


def target_of(h, device: str) -> tuple[str, int]:
    address = h.adapter.trap_address(device)
    assert address is not None, "the device has no trap listener"
    return address


def counters(h) -> dict[str, int]:
    return dict(h.adapter.trap_counters())


async def wait_counter(h, name: str, value: int) -> None:
    """Wait until the counter `name` reaches `value` (an event, with a large guard)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + GUARD
    while counters(h).get(name, 0) < value:
        assert loop.time() < deadline, f"counter {name} stayed at {counters(h).get(name, 0)}, wanted {value}"
        await asyncio.sleep(0.005)


@contextlib.asynccontextmanager
async def watching(h, devices: list[str] | None = None):
    """Open the notification stream; it is closed on exit."""
    stream = h.notifications(devices)
    try:
        yield stream
    finally:
        await stream.aclose()


async def take(stream, count: int) -> list[Any]:
    """The next `count` notifications, each waited for with a large guard."""
    return [await asyncio.wait_for(stream.__anext__(), GUARD) for _ in range(count)]


def body(note) -> dict[str, Any]:
    return json.loads(note.payload_json)


def scalars(value: Any) -> list[Any]:
    """Every JSON scalar and key of `value`."""
    if isinstance(value, dict):
        return [item for k, v in value.items() for item in [k, *scalars(v)]]
    if isinstance(value, list):
        return [item for v in value for item in scalars(v)]
    return [value]


def texts_of(*parts: Any) -> str:
    return "\n".join(str(part) for part in parts)


# ----- translation of traps --------------------------------------------------------------------


# exigence: NSO-DEVICE-NOTIF-02
def test_v2c_trap_becomes_a_notification_with_the_yang_payload(tmp_path, sim_factory, senders, rand, run):
    community = "c-" + rand(4)
    package = make_package(
        tmp_path,
        [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME, IF_ADMIN])],
    )
    sim = sim_factory(communities=[community])
    label = "eth" + rand(3)

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1", community)
            sender = senders()
            sender.send(
                v2_packet(
                    P_TRAP_V2,
                    community,
                    LINK_TRAP,
                    [(IF_NAME + ".7", label), (IF_ADMIN + ".7", 2), (EXTRA_OID + ".0", 5)],
                ),
                target_of(h, "dev1"),
            )
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return note

    note = run(go())
    assert note.device == "dev1"
    assert note.kind == KIND["EVENT"]
    assert note.severity == SEVERITY["MINOR"]
    assert body(note) == {f"{MODULE}:{LINK_CHANGE}": {"example-if-name": label, "example-if-admin": "down"}}
    assert note.time_ms > 10**12
    assert LINK_TRAP in note.native_text
    assert community not in texts_of(note.native_text, note.payload_json)


# exigence: NSO-DEVICE-NOTIF-02
def test_v1_trap_is_translated_following_rfc3584(tmp_path, sim_factory, senders, rand, run):
    community = "c-" + rand(4)
    enterprise = fresh_oid(9)
    specific = secrets.randbelow(200) + 1
    specific_oid = f"{enterprise}.0.{specific}"  # RFC 3584 section 3.1: enterprise, 0, specific-trap
    package = make_package(
        tmp_path,
        [
            entry("example-vendor-alarm", specific_oid, "alarm", "major", [IF_NAME]),
            entry("example-link-down", GENERIC_TRAPS[2], "event", "warning", [IF_NAME]),
        ],
    )
    sim = sim_factory(communities=[community])
    label_a, label_b = "a" + rand(3), "b" + rand(3)
    unmapped_generic = 3  # linkUp: snmpTrapOID 1.3.6.1.6.3.1.1.5.4

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1", community)
            sender = senders()
            target = target_of(h, "dev1")
            sender.send(v1_packet(community, enterprise, 6, specific, [(IF_NAME + ".1", label_a)]), target)
            sender.send(v1_packet(community, "1.3.6.1.4.1.99999", 2, 0, [(IF_NAME + ".1", label_b)]), target)
            sender.send(v1_packet(community, "1.3.6.1.4.1.99999", unmapped_generic, 0, [(EXTRA_OID + ".0", 1)]), target)
            async with watching(h) as stream:
                return await take(stream, 3)

    vendor, link_down, link_up = run(go())
    assert (vendor.kind, vendor.severity) == (KIND["ALARM"], SEVERITY["MAJOR"])
    assert body(vendor) == {f"{MODULE}:example-vendor-alarm": {"example-if-name": label_a}}
    assert (link_down.kind, link_down.severity) == (KIND["EVENT"], SEVERITY["WARNING"])
    assert body(link_down) == {f"{MODULE}:example-link-down": {"example-if-name": label_b}}
    assert link_up.kind == KIND["EVENT"]
    assert GENERIC_TRAPS[3] in scalars(body(link_up))


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_v3_trap_from_a_known_usm_user_is_accepted_and_an_unknown_user_is_dropped(
    tmp_path, usm_factory, senders, rand, run, caplog, capfd
):
    caplog.set_level(logging.DEBUG)
    known, stranger = "k" + rand(4), "s" + rand(4)
    known_user = new_user(rand, "sha256", "aes128")
    stranger_user = new_user(rand, "sha256", "aes128")
    sim = usm_factory(users={known: known_user, stranger: stranger_user}, objects={HOST_OID: "host-" + rand(3)})
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    label = "eth" + rand(3)

    async def go():
        async with serving(package) as h:
            settings = dict(BASE_SETTINGS, version="v3", trap_sources=["127.0.0.1"])
            answer = await h.connect(
                "dev1", sim.address[0], sim.address[1], settings, username=known, secrets=credentials_of(known_user)
            )
            assert not answer.HasField("fault"), answer.fault.message
            sender = senders()
            target = target_of(h, "dev1")
            sender.send(v3_packet(sim, stranger, LINK_TRAP, [(IF_NAME + ".1", "stranger")]), target)
            tampered = bytearray(v3_packet(sim, known, LINK_TRAP, [(IF_NAME + ".1", "tampered")]))
            tampered[-1] ^= 0x01  # the digest no longer matches
            sender.send(bytes(tampered), target)
            await wait_counter(h, "auth_failed", 2)
            sender.send(v3_packet(sim, known, LINK_TRAP, [(IF_NAME + ".1", label)]), target)
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return note, counters(h)

    note, stats = run(go())
    assert body(note) == {f"{MODULE}:{LINK_CHANGE}": {"example-if-name": label}}
    assert stats["auth_failed"] == 2
    assert stats["delivered"] == 1
    out, err = capfd.readouterr()
    haystack = texts_of(caplog.text, out, err, note.native_text, note.payload_json)
    passwords = [known_user.auth_password, known_user.priv_password, stranger_user.auth_password, stranger_user.priv_password]
    assert leaks(haystack, passwords, [sim.engine_id_bytes]) == []


# exigence: NSO-DEVICE-NOTIF-02
def test_inform_is_acknowledged_to_the_sender(tmp_path, sim_factory, senders, rand, run):
    community = "c-" + rand(4)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory(communities=[community])
    request_id = secrets.randbelow(1 << 30) + 1
    label = "eth" + rand(3)
    sent = [(IF_NAME + ".4", label), (EXTRA_OID + ".0", 9)]

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1", community)
            sender = senders()
            sender.send(v2_packet(P_INFORM, community, LINK_TRAP, sent, request_id), target_of(h, "dev1"))
            reply = await sender.answer()
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return reply, note

    reply, note = run(go())
    version, _community, pdu = decode_message(reply)
    assert version == 1
    assert pdu is not None and pdu.kind == P_RESPONSE
    assert pdu.request_id == request_id
    assert (pdu.first, pdu.second) == (0, 0)
    assert [oid_text(oid) for oid, _ in pdu.varbinds] == [SYS_UPTIME_OID, SNMP_TRAP_OID] + [oid for oid, _ in sent]
    assert body(note) == {f"{MODULE}:{LINK_CHANGE}": {"example-if-name": label}}


# exigence: NSO-DEVICE-NOTIF-02
def test_retransmitted_inform_is_delivered_once(tmp_path, sim_factory, senders, rand, run):
    community = "c-" + rand(4)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory(communities=[community])
    request_id = secrets.randbelow(1 << 30) + 1
    first, marker = "first" + rand(3), "marker" + rand(3)

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1", community)
            sender = senders()
            target = target_of(h, "dev1")
            packet = v2_packet(P_INFORM, community, LINK_TRAP, [(IF_NAME + ".1", first)], request_id)
            for _ in range(2):
                sender.send(packet, target)
                _, _, pdu = decode_message(await sender.answer())  # every retransmission is acknowledged
                assert pdu is not None and pdu.request_id == request_id
            sender.send(v2_packet(P_TRAP_V2, community, LINK_TRAP, [(IF_NAME + ".1", marker)]), target)
            async with watching(h) as stream:
                notes = await take(stream, 2)
            return notes, counters(h)

    notes, stats = run(go())
    leaf = lambda note: body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"]  # noqa: E731
    assert [leaf(note) for note in notes] == [first, marker]
    assert stats["duplicates"] == 1


# ----- sources ---------------------------------------------------------------------------------


# exigence: NSO-DEVICE-NEDID-01
def test_source_address_selects_the_device(tmp_path, sim_factory, senders, rand, run):
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim_a, sim_b = sim_factory(), sim_factory()
    mark_a, mark_b = "a" + rand(4), "b" + rand(4)

    async def go():
        async with serving(package) as h:
            await attach(h, sim_a, "device-a", sources=("127.0.0.1",))
            await attach(h, sim_b, "device-b", sources=("127.0.0.2",))
            assert target_of(h, "device-a") == target_of(h, "device-b")  # one listener, two devices
            target = target_of(h, "device-a")
            senders("127.0.0.2").send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", mark_b)]), target)
            senders("127.0.0.1").send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", mark_a)]), target)
            async with watching(h) as stream:
                return await take(stream, 2)

    notes = run(go())
    seen = {body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"]: note.device for note in notes}
    assert seen == {mark_a: "device-a", mark_b: "device-b"}


# exigence: BRIEF-SEC-1
def test_unknown_source_is_dropped_and_counted(tmp_path, sim_factory, senders, rand, run):
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory()
    stranger_mark, good_mark = "x" + rand(4), "g" + rand(4)

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1", sources=("127.0.0.1",))
            target = target_of(h, "dev1")
            stranger = senders("127.0.0.3")
            stranger.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", stranger_mark)]), target)
            stranger.send(v2_packet(P_INFORM, "public", LINK_TRAP, [(IF_NAME + ".1", stranger_mark)]), target)
            await wait_counter(h, "unknown_source", 2)
            assert stranger.silent()  # no acknowledgement to a source that is not allowed
            senders("127.0.0.1").send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", good_mark)]), target)
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return note, counters(h)

    note, stats = run(go())
    assert note.device == "dev1"
    assert body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"] == good_mark
    assert stats["unknown_source"] == 2
    assert stats["delivered"] == 1


# ----- kind and severity -----------------------------------------------------------------------


# exigence: NSO-OPS-ALARME-17
def test_trap_kind_mapping_gives_alarm_event_or_config_change(tmp_path, sim_factory, senders, rand, run):
    mapped_event, mapped_alarm, mapped_state, overridden = (fresh_oid(8) for _ in range(4))
    unmapped_alarm, unmapped_plain, unmapped_change = (fresh_oid(8) for _ in range(3))
    package = make_package(
        tmp_path,
        [
            entry("example-note-event", mapped_event, "event"),
            entry("example-note-alarm", mapped_alarm, "alarm"),
            entry("example-note-state", mapped_state, "state"),
            entry("example-note-over", overridden, "event"),
        ],
    )
    sim = sim_factory()
    sequence = [mapped_event, mapped_alarm, mapped_state, overridden, unmapped_alarm, unmapped_plain, unmapped_change]

    async def go():
        async with serving(package) as h:
            await attach(
                h,
                sim,
                "dev1",
                config_change_traps=True,
                trap_kinds=[f"alarm:{overridden}", f"alarm:{unmapped_alarm}", f"config-change:{unmapped_change}"],
            )
            sender = senders()
            for oid in sequence:
                sender.send(v2_packet(P_TRAP_V2, "public", oid), target_of(h, "dev1"))
            async with watching(h) as stream:
                return await take(stream, len(sequence))

    notes = run(go())
    assert [note.kind for note in notes] == [
        KIND["EVENT"],
        KIND["ALARM"],
        KIND["STATE"],
        KIND["ALARM"],
        KIND["ALARM"],
        KIND["EVENT"],
        KIND["CONFIG_CHANGE"],
    ]


# exigence: NSO-OPS-ALARME-17
def test_severity_comes_from_the_configured_varbind_or_defaults_to_warning(tmp_path, sim_factory, senders, rand, run):
    by_varbind, by_name, unmapped = fresh_oid(8), fresh_oid(8), fresh_oid(8)
    notifications = [
        entry("example-sev-varbind", by_varbind, "alarm", SEVERITY_OID),
        entry("example-sev-name", by_name, "alarm", "major"),
    ]
    package = make_package(tmp_path, notifications)
    sim = sim_factory()
    cases = [
        (by_varbind, [(SEVERITY_OID + ".0", 4)], "CRITICAL"),
        (by_varbind, [(SEVERITY_OID + ".0", 2)], "MINOR"),
        (by_varbind, [(SEVERITY_OID + ".0", 5)], "CLEARED"),
        (by_varbind, [], "WARNING"),  # the configured varbind is missing
        (by_varbind, [(SEVERITY_OID + ".0", 99)], "WARNING"),  # not a severity
        (by_name, [], "MAJOR"),
        (unmapped, [], "WARNING"),
    ]

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1")
            sender = senders()
            for oid, extra, _ in cases:
                sender.send(v2_packet(P_TRAP_V2, "public", oid, extra), target_of(h, "dev1"))
            async with watching(h) as stream:
                return await take(stream, len(cases))

    notes = run(go())
    assert [note.severity for note in notes] == [SEVERITY[name] for _, _, name in cases]
    # The translation function alone follows the same rules.
    mapping = load_model(str(package), MODULE)
    direct = trap_to_notification("dev9", 41, by_varbind, {SEVERITY_OID + ".0": 4}, mapping)
    assert (direct.device, direct.sequence) == ("dev9", 41)
    assert (direct.kind, direct.severity) == (NotificationKind.ALARM, NotificationSeverity.CRITICAL)
    assert trap_to_notification("dev9", 42, by_varbind, {}, mapping).severity == NotificationSeverity.WARNING


# exigence: NSO-DEVICE-NOTIF-03
def test_unknown_trap_oid_becomes_a_generic_event_with_the_raw_varbinds(tmp_path, sim_factory, senders, rand, run):
    unmapped = fresh_oid(8)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "alarm", "major", [IF_NAME])])
    sim = sim_factory()
    text = "ok-" + rand(4)
    dirty = text.encode() + b"\x00\x1b[31m\r\n\x07"
    counter = secrets.randbelow(10**6) + 1000
    varbinds = [(EXTRA_OID + ".1", counter), (EXTRA_OID + ".2", dirty), (EXTRA_OID + ".3", "plain-" + rand(3))]

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1")
            senders().send(v2_packet(P_TRAP_V2, "public", unmapped, varbinds), target_of(h, "dev1"))
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return note

    note = run(go())
    assert (note.kind, note.severity) == (KIND["EVENT"], SEVERITY["WARNING"])
    found = scalars(body(note))
    shown = {str(item) for item in found}
    assert unmapped in shown
    for oid, _ in varbinds:
        assert oid in shown
    assert str(counter) in shown and varbinds[2][1] in shown
    assert any(isinstance(item, str) and text in item for item in found)
    assert not [item for item in found if isinstance(item, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in item)]
    # The translation function alone does the same, with the plain Python values of a decoded trap.
    mapping = load_model(str(package), MODULE)
    direct = trap_to_notification("dev9", 7, unmapped, {EXTRA_OID + ".2": dirty, EXTRA_OID + ".1": counter}, mapping)
    assert (direct.kind, direct.severity) == (NotificationKind.EVENT, NotificationSeverity.WARNING)
    flat = scalars(json.loads(direct.payload_json))
    assert any(isinstance(item, str) and text in item for item in flat)
    assert not [item for item in flat if isinstance(item, str) and any(ord(ch) < 32 for ch in item)]


# exigence: NSO-DEVICE-NOTIF-02
def test_config_change_traps_produce_a_config_change_notification(tmp_path, sim_factory, senders, rand, run):
    changed, plain, listed = fresh_oid(8), fresh_oid(8), fresh_oid(8)
    package = make_package(
        tmp_path,
        [entry("example-config-changed", changed, "config-change"), entry("example-note-plain", plain, "event")],
    )
    sim_a, sim_b = sim_factory(), sim_factory()

    async def go():
        async with serving(package) as h:
            await attach(h, sim_a, "watched", sources=("127.0.0.1",), config_change_traps=True, trap_kinds=[f"config-change:{listed}"])
            await attach(h, sim_b, "quiet", sources=("127.0.0.2",), config_change_traps=False)
            target = target_of(h, "watched")
            watched, quiet = senders("127.0.0.1"), senders("127.0.0.2")
            watched.send(v2_packet(P_TRAP_V2, "public", changed), target)
            watched.send(v2_packet(P_TRAP_V2, "public", listed), target)
            quiet.send(v2_packet(P_TRAP_V2, "public", changed), target)
            watched.send(v2_packet(P_TRAP_V2, "public", plain), target)
            async with watching(h) as stream:
                return await take(stream, 4)

    notes = run(go())
    assert [(note.device, note.kind) for note in notes] == [
        ("watched", KIND["CONFIG_CHANGE"]),
        ("watched", KIND["CONFIG_CHANGE"]),
        ("quiet", KIND["EVENT"]),  # the device did not ask for config-change traps
        ("watched", KIND["EVENT"]),
    ]


# ----- the listener and its limits -------------------------------------------------------------


# exigence: BRIEF-SEC-1
def test_listener_binds_only_the_configured_address_and_port(tmp_path, sim_factory, senders, rand, run):
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory()
    label = "eth" + rand(3)

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "none", trap_listen="")
            assert h.adapter.trap_address("none") is None  # no setting, no listener
            for bad in ("not-an-address", "127.0.0.1:70000", "127.0.0.1:port", "127.0.0.1"):
                answer = await h.connect("bad", sim.address[0], sim.address[1], dict(BASE_SETTINGS, trap_listen=bad), secrets={"community": b"public"})
                assert answer.HasField("fault") and answer.fault.code == int(FaultCode.VALIDATION)
            await attach(h, sim, "dev1")
            host, port = target_of(h, "dev1")
            assert host == "127.0.0.1" and 0 < port < 65536
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
                with pytest.raises(OSError):
                    taken.bind(("127.0.0.1", port))  # the configured address and port are in use
            # The listener is not on the wildcard address: another local address is free on that port.
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.bind(("127.0.0.2", port))
            probe.setblocking(False)
            sender = senders()
            sender.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", "elsewhere")]), ("127.0.0.2", port))
            await asyncio.wait_for(asyncio.get_running_loop().sock_recv(probe, 65535), GUARD)
            probe.close()
            sender.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", label)]), (host, port))
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            return note, counters(h)

    note, stats = run(go())
    assert body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"] == label
    assert stats["received"] == 1  # the datagram to the other address never reached the listener


# exigence: BRIEF-TEST-6
def test_queue_is_bounded_and_overflow_is_counted(tmp_path, sim_factory, senders, rand, run, monkeypatch):
    monkeypatch.setattr(traps, "QUEUE_SIZE", 3)
    monkeypatch.setattr(traps, "RATE_BURST", 10**6)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory()
    marks = [f"m{n}-" + rand(3) for n in range(8)]
    last = "last-" + rand(3)

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1")
            sender = senders()
            target = target_of(h, "dev1")
            for mark in marks:
                sender.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", mark)]), target)
            await wait_counter(h, "overflow", 5)  # nobody reads: three are kept, five are lost and counted
            assert counters(h)["received"] == len(marks)
            async with watching(h) as stream:
                kept = await take(stream, 3)
                sender.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", last)]), target)
                (after,) = await take(stream, 1)  # the queue held three and no more
            return kept, after

    kept, after = run(go())
    leaf = lambda note: body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"]  # noqa: E731
    assert len({leaf(note) for note in kept}) == 3 and {leaf(note) for note in kept} <= set(marks)
    assert leaf(after) == last


# exigence: BRIEF-TEST-6
def test_trap_flood_is_rate_limited_per_source(tmp_path, sim_factory, senders, rand, run, monkeypatch):
    monkeypatch.setattr(traps, "RATE_BURST", 5)
    monkeypatch.setattr(traps, "RATE_PER_SECOND", 0.001)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim_a, sim_b = sim_factory(), sim_factory()
    last = "last-" + rand(3)

    async def go():
        async with serving(package) as h:
            await attach(h, sim_a, "flooder", sources=("127.0.0.1",))
            await attach(h, sim_b, "calm", sources=("127.0.0.2",))
            target = target_of(h, "flooder")
            flooder, calm = senders("127.0.0.1"), senders("127.0.0.2")
            for n in range(12):
                flooder.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", f"f{n}")]), target)
            for n in range(3):
                calm.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", f"c{n}")]), target)
            await wait_counter(h, "received", 15)
            stats = counters(h)
            calm.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", last)]), target)
            async with watching(h) as stream:
                notes = await take(stream, 9)
            return stats, notes

    stats, notes = run(go())
    assert stats["rate_limited"] == 7  # twelve sent, a burst of five allowed
    assert stats["delivered"] == 8
    assert [note.device for note in notes].count("flooder") == 5  # one source cannot starve the other
    assert [note.device for note in notes].count("calm") == 4
    assert body(notes[-1])[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"] == last


# exigence: BRIEF-TEST-7
def test_malformed_packets_are_dropped_without_crashing(tmp_path, sim_factory, senders, rand, run, monkeypatch):
    monkeypatch.setattr(traps, "MAX_PACKET_BYTES", 1200)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory()
    label = "eth" + rand(3)
    good = v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", "x")])
    wrong_pdu = encode_message(1, b"public", encode_pdu(0xA0, 7, 0, 0, [(parse_oid(HOST_OID), coerce(0))]))  # a GET
    empty_oid = _tlv(T_SEQUENCE, _tlv(T_INTEGER, b"\x01") + _tlv(0x04, b"public") + _tlv(P_TRAP_V2, _tlv(T_INTEGER, b"\x01") * 3 + _tlv(T_SEQUENCE, _tlv(T_SEQUENCE, _tlv(0x06, b"") + _tlv(0x05, b"")))))
    bad = [
        b"\x30",
        b"\xff" + secrets.token_bytes(63),
        good[: len(good) - 5],  # the declared length is larger than the datagram
        wrong_pdu,
        encode_message(9, b"public", good[-20:]),  # a version that does not exist
        empty_oid,
        v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", "z" * 1500)]),  # larger than the limit
    ]

    async def go():
        async with serving(package) as h:
            await attach(h, sim, "dev1")
            sender = senders()
            target = target_of(h, "dev1")
            for packet in bad:
                sender.send(packet, target)
            await wait_counter(h, "malformed", len(bad))
            assert sender.silent()
            sender.send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", label)]), target)
            async with watching(h) as stream:
                (note,) = await take(stream, 1)
            assert not (await h.get_config("dev1")).HasField("fault")  # the adapter still works
            return note, counters(h)

    note, stats = run(go())
    assert body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"] == label
    assert stats["malformed"] == len(bad)
    assert stats["delivered"] == 1


# exigence: BRIEF-SEC-5
def test_trap_community_is_validated_when_configured(tmp_path, sim_factory, senders, rand, run, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    poll_a, poll_b = "pa-" + rand(5), "pb-" + rand(5)
    right, wrong, anything = "tc-" + rand(5), "bad-" + rand(5), "any-" + rand(5)
    sim_a, sim_b = sim_factory(communities=[poll_a]), sim_factory(communities=[poll_b])

    async def go():
        async with serving(package) as h:
            await attach(h, sim_a, "guarded", poll_a, trap_community=right, sources=("127.0.0.1",))
            await attach(h, sim_b, "open", poll_b, sources=("127.0.0.2",))
            target = target_of(h, "guarded")
            guarded, free = senders("127.0.0.1"), senders("127.0.0.2")
            guarded.send(v2_packet(P_TRAP_V2, wrong, LINK_TRAP, [(IF_NAME + ".1", "wrong")]), target)
            guarded.send(v2_packet(P_INFORM, wrong, LINK_TRAP, [(IF_NAME + ".1", "wrong")]), target)
            guarded.send(v1_packet(wrong, "1.3.6.1.4.1.99999", 6, 1, [(IF_NAME + ".1", "wrong")]), target)
            await wait_counter(h, "auth_failed", 3)
            assert guarded.silent()  # a wrong community gets no acknowledgement
            guarded.send(v2_packet(P_TRAP_V2, right, LINK_TRAP, [(IF_NAME + ".1", "right")]), target)
            free.send(v2_packet(P_TRAP_V2, anything, LINK_TRAP, [(IF_NAME + ".1", "open")]), target)
            async with watching(h) as stream:
                notes = await take(stream, 2)
            return notes, counters(h)

    notes, stats = run(go())
    assert [(note.device, body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"]) for note in notes] == [
        ("guarded", "right"),
        ("open", "open"),
    ]
    assert stats["auth_failed"] == 3 and stats["delivered"] == 2
    out, err = capfd.readouterr()
    haystack = texts_of(caplog.text, out, err, *[n.native_text + n.payload_json for n in notes])
    for community in (poll_a, poll_b, right, wrong, anything):
        assert community not in haystack


# ----- sequence numbers and life cycle ---------------------------------------------------------


# exigence: NSO-DEVICE-NOTIF-02
def test_notification_sequence_numbers_increase_per_adapter(tmp_path, sim_factory, senders, rand, run):
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim_a, sim_b = sim_factory(), sim_factory()

    async def go():
        async with serving(package) as h:
            await attach(h, sim_a, "dev-a", sources=("127.0.0.1",))
            await attach(h, sim_b, "dev-b", sources=("127.0.0.2",))
            target = target_of(h, "dev-a")
            a, b = senders("127.0.0.1"), senders("127.0.0.2")
            for n in range(6):
                (a if n % 2 == 0 else b).send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", f"n{n}")]), target)
            async with watching(h) as stream:
                return await take(stream, 6)

    notes = run(go())
    numbers = [note.sequence for note in notes]
    assert numbers == sorted(set(numbers))  # strictly increasing, one number per notification
    assert {note.device for note in notes} == {"dev-a", "dev-b"}


# exigence: BRIEF-PROD-1
def test_describe_declares_notifications_and_stream_ends_on_shutdown(tmp_path, sim_factory, senders, rand, run):
    package = make_package(tmp_path, [entry(LINK_CHANGE, LINK_TRAP, "event", "minor", [IF_NAME])])
    sim = sim_factory()
    label = "eth" + rand(3)

    async def go():
        async with serving(package) as h:
            described = await h.describe()
            assert not described.HasField("fault")
            assert described.capabilities.notifications is True
            await attach(h, sim, "dev1")
            host, port = target_of(h, "dev1")
            senders().send(v2_packet(P_TRAP_V2, "public", LINK_TRAP, [(IF_NAME + ".1", label)]), (host, port))
            async with watching(h) as stream:
                (note,) = await take(stream, 1)  # the stream is open and live
                answer = await h.disconnect("dev1")
                assert not answer.HasField("fault")
                with pytest.raises(StopAsyncIteration):
                    await asyncio.wait_for(stream.__anext__(), GUARD)
            assert h.adapter.trap_address("dev1") is None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as again:
                again.bind((host, port))  # the port is free again
            return note

    note = run(go())
    assert body(note)[f"{MODULE}:{LINK_CHANGE}"]["example-if-name"] == label
