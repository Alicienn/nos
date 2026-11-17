"""Receive SNMP traps and informs and convert them to NOS notifications (WP1118).

One UDP socket is opened per distinct `trap_listen` text and shared by the devices that use it. Everything that comes
from the network is untrusted: a datagram is never read beyond `MAX_PACKET_BYTES`, a packet from an address that no
device owns is dropped before it is parsed, each source has a token bucket, the queue of pending notifications is
bounded, and a malformed packet is counted and dropped. Communities, keys and user names never reach a log, a fault
or a notification: no log call is made in this module and notification texts are built from OIDs and values only.

Counters (see `TrapHub.counters`): `received`, `unknown_source`, `malformed`, `auth_failed`, `duplicates`,
`rate_limited`, `overflow`, `delivered`.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import re
import socket
import struct
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from nos_adapter import Notification, NotificationKind, NotificationSeverity, ValidationFailed
from nos_snmp.mapping import MapFile, TrapMap, to_json
from nos_snmp.snmp_client import (
    T_INTEGER,
    T_OCTETS,
    T_SEQUENCE,
    BerError,
    SnmpValue,
    _decode_integer,
    _decode_oid,
    _decode_value,
    _ensure,
    _expect,
    _integer,
    _read,
    _tlv,
    oid_text,
)
from nos_snmp.usm import (
    FLAG_AUTH,
    FLAG_PRIV,
    HASHES,
    _build_message,
    _cipher,
    _mac,
    parse_message,
)

QUEUE_SIZE = 1024
RATE_BURST = 100
RATE_PER_SECOND = 20.0
MAX_PACKET_BYTES = 16384

MAX_VARBINDS = 128
MAX_TEXT_CHARS = 256
DEDUP_SIZE = 4096
DEDUP_SECONDS = 120.0
TIME_WINDOW_SECONDS = 150  # RFC 3414 section 2.2.3
MAX_ENGINES = 16
READ_BATCH = 64

PDU_RESPONSE, PDU_INFORM, PDU_TRAP_V2, PDU_TRAP_V1 = 0xA2, 0xA6, 0xA7, 0xA4
T_IPADDRESS, T_TIMETICKS = 0x40, 0x43
SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
SNMP_TRAP_ENTERPRISE_OID = "1.3.6.1.6.3.1.1.4.3.0"
GENERIC_TRAP_PREFIX = "1.3.6.1.6.3.1.1.5."

COUNTER_NAMES = ("received", "unknown_source", "malformed", "auth_failed", "duplicates", "rate_limited", "overflow", "delivered")
KINDS = {
    "event": NotificationKind.EVENT,
    "alarm": NotificationKind.ALARM,
    "config-change": NotificationKind.CONFIG_CHANGE,
    "state": NotificationKind.STATE,
}
SEVERITIES = {member.name.lower(): member for member in NotificationSeverity}
LISTEN_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$")
OID_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,127}$")


# ----- settings --------------------------------------------------------------------------------


def parse_listen(text: str) -> tuple[str, int]:
    """Validate `trap_listen` (`"ipv4:port"`, port 0 allowed); raise `ValidationFailed` when it is not."""
    found = LISTEN_RE.match(text) if isinstance(text, str) else None
    try:
        host = str(ipaddress.IPv4Address(found.group(1))) if found else ""
    except ValueError:
        host = ""
    if not host or int(found.group(2)) > 65535:  # type: ignore[union-attr]
        raise ValidationFailed("setting trap_listen: must be an IPv4 address and a port such as 127.0.0.1:162")
    return host, int(found.group(2))  # type: ignore[union-attr]


def parse_sources(items: list[str]) -> set[str]:
    """Normalize the `trap_sources` list of IPv4 texts."""
    out: set[str] = set()
    for item in items:
        try:
            out.add(str(ipaddress.IPv4Address(item)))
        except ValueError:
            raise ValidationFailed("setting trap_sources: every item must be an IPv4 address") from None
    return out


def parse_kinds(items: list[str]) -> dict[str, str]:
    """Turn the `trap_kinds` list of `"<kind>:<trap oid>"` into `{oid: kind}`."""
    out: dict[str, str] = {}
    for item in items:
        kind, _, oid = item.partition(":")
        if kind not in KINDS or not OID_RE.match(oid):
            raise ValidationFailed("setting trap_kinds: every item must look like alarm:<oid> (kinds: event, alarm, config-change, state)")
        out[oid] = kind
    return out


# ----- texts and notifications -----------------------------------------------------------------


def clean(text: str, limit: int = MAX_TEXT_CHARS) -> str:
    """A short text without control characters."""
    return "".join(ch if ch.isprintable() else "?" for ch in text[:limit])


def _plain(value: SnmpValue) -> Any:
    """A JSON scalar for any SNMP value."""
    kind = value.kind
    if kind in ("integer", "counter32", "gauge32", "timeticks"):
        return value.value
    if kind == "counter64":
        return str(value.value)
    if kind in ("octets", "opaque"):
        return clean(bytes(value.value).decode("utf-8", "replace"))
    if kind == "oid":
        return oid_text(value.value)
    if kind == "ipaddress":
        return value.value
    return None


def _as_value(value: Any) -> SnmpValue:
    if isinstance(value, bool):
        return SnmpValue("integer", int(value))
    if isinstance(value, int):
        return SnmpValue("integer", value)
    if isinstance(value, (bytes, bytearray)):
        return SnmpValue("octets", bytes(value))
    return SnmpValue("octets", str(value).encode("utf-8", "replace"))


def _find(varbinds: dict[str, SnmpValue], oid: str) -> SnmpValue | None:
    """The varbind of `oid` or of one of its instances."""
    exact = varbinds.get(oid)
    if exact is not None:
        return exact
    prefix = oid + "."
    for key, value in varbinds.items():
        if key.startswith(prefix):
            return value
    return None


def _severity(setting: str, varbinds: dict[str, SnmpValue]) -> NotificationSeverity:
    named = SEVERITIES.get(setting.lower())
    if named is not None:
        return named
    if OID_RE.match(setting):
        found = _find(varbinds, setting)
        if found is not None and found.kind == "integer" and isinstance(found.value, int) and 0 <= found.value <= 5:
            return NotificationSeverity(found.value)
    return NotificationSeverity.WARNING


def _mapped_payload(mapping: MapFile, trap: TrapMap, varbinds: dict[str, SnmpValue]) -> dict[str, Any]:
    columns = {column.oid: column for node in mapping.nodes for column in node.columns}
    leaves: dict[str, Any] = {}
    for oid in trap.payload:
        column = columns.get(oid)
        value = _find(varbinds, oid)
        if column is None or value is None or column.sensitive:
            continue
        rendered = to_json(column, value)
        if rendered is None:
            continue
        leaves[column.leaf] = clean(rendered) if isinstance(rendered, str) else rendered
    return {f"{mapping.yang_module}:{trap.name}": leaves}


def build_notification(
    device: str,
    sequence: int,
    time_ms: int,
    trap_oid: str,
    varbinds: dict[str, SnmpValue],
    models: list[MapFile],
    kinds: dict[str, str],
    config_changes: bool,
) -> Notification:
    """Map one trap with the models of a device, its `trap_kinds` and its `config_change_traps` setting."""
    found = next(((m, t) for m in models for t in m.traps if t.oid == trap_oid), None)
    kind_name = kinds.get(trap_oid) or (found[1].kind if found else "event")
    kind = KINDS.get(kind_name, NotificationKind.EVENT)
    if kind == NotificationKind.CONFIG_CHANGE and not config_changes:
        kind = NotificationKind.EVENT
    if found is None:
        severity = NotificationSeverity.WARNING
        payload: dict[str, Any] = {
            "trap-oid": trap_oid,
            "varbinds": {oid: _plain(value) for oid, value in list(varbinds.items())[:MAX_VARBINDS]},
        }
    else:
        severity = _severity(found[1].severity, varbinds)
        payload = _mapped_payload(found[0], found[1], varbinds)
    return Notification(
        device=device,
        sequence=sequence,
        time_ms=time_ms,
        kind=kind,
        severity=severity,
        payload_json=json.dumps(payload, separators=(",", ":")),
        native_text=f"trap {trap_oid}",
    )


def trap_to_notification(
    device: str, sequence: int, trap_oid: str, varbinds: dict[str, Any], mapping: MapFile
) -> Notification:
    """Map one trap to a `Notification` with the map file only; `varbinds` is `{oid text: int | bytes | str}`."""
    values = {oid: _as_value(value) for oid, value in varbinds.items()}
    return build_notification(device, sequence, int(time.time() * 1000), trap_oid, values, [mapping], {}, True)


# ----- decoding --------------------------------------------------------------------------------


@dataclass
class _Trap:
    """A decoded trap or inform, whatever its version."""

    request_id: int
    inform: bool
    trap_oid: str
    varbinds: dict[str, SnmpValue]
    raw_varbinds: bytes = b""
    ack_head: bytes = b""  # v1, v2c: version and community; v3: context engine id and name
    community: bytes = b""


def _varbind_list(data: bytes, pos: int, stop: int) -> dict[str, SnmpValue]:
    """Decode the varbinds that lie between `pos` and `stop` (the content of the list)."""
    out: dict[str, SnmpValue] = {}
    count = 0
    while pos < stop:
        count += 1
        _ensure(count <= MAX_VARBINDS, "too many varbinds")
        inner, after = _expect(data, pos, stop, T_SEQUENCE)
        start, end = _expect(data, inner, after, 0x06)
        oid = oid_text(_decode_oid(data[start:end]))
        tag, start, end = _read(data, end, after)
        out[oid] = _decode_value(tag, data[start:end])
        pos = after
    return out


def _v2_pdu(data: bytes, pos: int, end: int) -> tuple[int, int, dict[str, SnmpValue], bytes]:
    """Decode a trap or inform PDU: `(tag, request id, varbinds, raw varbind list)`."""
    tag, pos, pdu_end = _read(data, pos, end)
    _ensure(tag in (PDU_INFORM, PDU_TRAP_V2), "not a notification PDU")
    numbers = []
    for _ in range(3):
        start, pos = _expect(data, pos, pdu_end, T_INTEGER)
        numbers.append(_decode_integer(data[start:pos], True))
    list_start = pos
    pos, list_end = _expect(data, pos, pdu_end, T_SEQUENCE)
    return tag, numbers[0], _varbind_list(data, pos, list_end), data[list_start:list_end]


def _v2_trap(tag: int, request_id: int, varbinds: dict[str, SnmpValue], raw: bytes) -> _Trap:
    items = list(varbinds.items())
    _ensure(len(items) >= 2 and items[1][0] == SNMP_TRAP_OID and items[1][1].kind == "oid", "no snmpTrapOID")
    trap_oid = oid_text(items[1][1].value)
    rest = dict(items[:1] + items[2:])
    return _Trap(request_id, tag == PDU_INFORM, trap_oid, rest, raw)


def _v1_trap(data: bytes, pos: int, end: int) -> _Trap:
    """Decode a v1 Trap-PDU and translate it as RFC 3584 section 3 says."""
    tag, pos, pdu_end = _read(data, pos, end)
    _ensure(tag == PDU_TRAP_V1, "not a v1 trap PDU")
    start, pos = _expect(data, pos, pdu_end, 0x06)
    enterprise_oid = _decode_oid(data[start:pos])
    enterprise = oid_text(enterprise_oid)
    tag, start, pos = _read(data, pos, pdu_end)
    _ensure(tag == T_IPADDRESS and pos - start == 4, "bad agent address")
    numbers = []
    for _ in range(2):
        start, pos = _expect(data, pos, pdu_end, T_INTEGER)
        numbers.append(_decode_integer(data[start:pos], True))
    generic, specific = numbers
    start, pos = _expect(data, pos, pdu_end, T_TIMETICKS)
    uptime = _decode_integer(data[start:pos], False)
    pos, list_end = _expect(data, pos, pdu_end, T_SEQUENCE)
    varbinds = {SYS_UPTIME_OID: SnmpValue("timeticks", uptime)}
    varbinds.update(_varbind_list(data, pos, list_end))
    varbinds[SNMP_TRAP_ENTERPRISE_OID] = SnmpValue("oid", enterprise_oid)
    _ensure(0 <= generic <= 6 and specific >= 0, "bad trap type")
    trap_oid = f"{enterprise}.0.{specific}" if generic == 6 else f"{GENERIC_TRAP_PREFIX}{generic + 1}"
    return _Trap(0, False, trap_oid, varbinds)


def _ack_pdu(request_id: int, raw_varbinds: bytes) -> bytes:
    """The Response PDU that acknowledges an inform: same request id, no error, the same varbinds."""
    return _tlv(PDU_RESPONSE, _integer(request_id) + _integer(0) + _integer(0) + raw_varbinds)


# ----- the devices -----------------------------------------------------------------------------


@dataclass
class TrapDevice:
    """What the listener must know about a device: who may send, how to check it, how to translate."""

    name: str
    sources: set[str]
    models: list[MapFile]
    kinds: dict[str, str]
    config_changes: bool
    community: bytes | None = None
    security: Any = None  # a `usm.UsmSecurity` for a v3 device
    engines: OrderedDict[bytes, tuple[int, int]] = field(default_factory=OrderedDict)

    def __repr__(self) -> str:
        return f"TrapDevice(name={self.name!r})"


class TrapHub:
    """The listeners of one adapter, the queue of pending notifications, the counters and the sequence numbers."""

    def __init__(self) -> None:
        self.counters = dict.fromkeys(COUNTER_NAMES, 0)
        self._listeners: dict[str, TrapListener] = {}
        self._devices: dict[str, tuple[TrapDevice, TrapListener]] = {}
        self._pending: deque[Notification] = deque()
        self._waiters: list[asyncio.Future[None]] = []
        self._sequence = 0

    # ----- life cycle --------------------------------------------------------------------------

    def register(self, device: TrapDevice, listen: str) -> None:
        """Attach `device` to the listener of `listen`, opening it if needed; replaces an earlier entry of the name."""
        listener = self._listeners.get(listen)
        if listener is None:
            listener = TrapListener(self, listen)
            listener.open()
            self._listeners[listen] = listener
        previous = self._devices.get(device.name)
        listener.add(device)
        self._devices[device.name] = (device, listener)
        if previous is not None and previous[1] is listener:
            return
        if previous is not None:
            self._release(previous[0], previous[1])

    def unregister(self, name: str) -> None:
        """Detach the device `name`; the listener is closed with its last device."""
        found = self._devices.pop(name, None)
        if found is not None:
            self._release(found[0], found[1])

    def _release(self, device: TrapDevice, listener: TrapListener) -> None:
        listener.remove(device)
        if not listener.devices:
            listener.close()
            self._listeners = {text: item for text, item in self._listeners.items() if item is not listener}
            if not self._listeners:
                self._pending.clear()
            self._wake()

    def address(self, name: str) -> tuple[str, int] | None:
        """The bound `(host, port)` of the listener of `name`, or `None`."""
        found = self._devices.get(name)
        return found[1].address if found is not None else None

    # ----- queue -------------------------------------------------------------------------------

    def push(self, device: TrapDevice, trap_oid: str, varbinds: dict[str, SnmpValue]) -> None:
        """Translate a trap and queue it; the oldest pending notification is dropped when the queue is full."""
        self._sequence += 1
        note = build_notification(
            device.name, self._sequence, int(time.time() * 1000), trap_oid, varbinds, device.models, device.kinds, device.config_changes
        )
        self.counters["delivered"] += 1
        self._pending.append(note)
        while len(self._pending) > max(1, QUEUE_SIZE):
            self._pending.popleft()
            self.counters["overflow"] += 1
        self._wake()

    def _wake(self) -> None:
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    def _take(self, wanted: set[str] | None) -> Notification | None:
        for index, note in enumerate(self._pending):
            if wanted is None or note.device in wanted:
                del self._pending[index]
                return note
        return None

    def _alive(self, wanted: set[str] | None) -> bool:
        if wanted is None:
            return bool(self._devices)
        return any(name in self._devices for name in wanted)

    async def stream(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Yield notifications; ends when no device that it follows has a listener any more."""
        wanted = set(devices) or None
        while True:
            note = self._take(wanted)
            if note is not None:
                yield note
                continue
            if not self._alive(wanted):
                return
            waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiters.append(waiter)
            try:
                await waiter
            finally:
                if waiter in self._waiters:
                    self._waiters.remove(waiter)


class TrapListener:
    """One UDP socket, bound to one address, shared by the devices that name it in `trap_listen`."""

    def __init__(self, hub: TrapHub, listen: str) -> None:
        self.hub = hub
        self.listen = listen
        self.devices: dict[str, TrapDevice] = {}
        self.address: tuple[str, int] | None = None
        self._sock: socket.socket | None = None
        self._sources: dict[str, list[TrapDevice]] = {}
        self._buckets: dict[str, tuple[float, float]] = {}
        self._seen: OrderedDict[tuple[str, int], float] = OrderedDict()

    # ----- life cycle --------------------------------------------------------------------------

    def open(self) -> None:
        """Bind the socket and start reading it."""
        host, port = parse_listen(self.listen)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            sock.bind((host, port))
        except OSError:
            sock.close()
            raise ValidationFailed("setting trap_listen: cannot listen on this address and port") from None
        self._sock = sock
        self.address = (host, sock.getsockname()[1])
        asyncio.get_running_loop().add_reader(sock.fileno(), self._readable)

    def close(self) -> None:
        """Stop reading and close the socket."""
        sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            asyncio.get_running_loop().remove_reader(sock.fileno())
        except (RuntimeError, ValueError):
            pass
        sock.close()
        self.address = None

    def add(self, device: TrapDevice) -> None:
        old = self.devices.get(device.name)
        if old is not None:
            self.remove(old)
        self.devices[device.name] = device
        for source in device.sources:
            self._sources.setdefault(source, []).append(device)

    def remove(self, device: TrapDevice) -> None:
        self.devices.pop(device.name, None)
        for source in list(self._sources):
            self._sources[source] = [item for item in self._sources[source] if item is not device]
            if not self._sources[source]:
                del self._sources[source]
                self._buckets.pop(source, None)

    # ----- reception ---------------------------------------------------------------------------

    def _readable(self) -> None:
        for _ in range(READ_BATCH):
            sock = self._sock
            if sock is None:
                return
            try:
                data, addr = sock.recvfrom(MAX_PACKET_BYTES + 1)  # one byte more than allowed: the rest is never read
            except (BlockingIOError, InterruptedError):
                return
            except ConnectionError:
                continue
            except OSError:
                return
            try:
                self._handle(data, addr[0], addr)
            except Exception:  # noqa: BLE001 - a packet must never stop the listener
                self.hub.counters["malformed"] += 1

    def _allow(self, source: str) -> bool:
        now = time.monotonic()
        tokens, last = self._buckets.get(source, (float(RATE_BURST), now))
        tokens = min(float(RATE_BURST), tokens + (now - last) * RATE_PER_SECOND)
        allowed = tokens >= 1.0
        self._buckets[source] = (tokens - 1.0 if allowed else tokens, now)
        return allowed

    def _handle(self, data: bytes, source: str, addr: Any) -> None:
        counters = self.hub.counters
        counters["received"] += 1
        candidates = self._sources.get(source)
        if not candidates:
            counters["unknown_source"] += 1
            return
        if not self._allow(source):
            counters["rate_limited"] += 1
            return
        if len(data) > MAX_PACKET_BYTES:
            counters["malformed"] += 1
            return
        try:
            version = _message_version(data)
            if version in (0, 1):
                result = self._community_trap(data, version, candidates)
            elif version == 3:
                result = self._v3_trap(data, candidates)
            else:
                raise BerError("unsupported version")
        except (BerError, ValueError, IndexError, OverflowError, TypeError, struct.error):
            counters["malformed"] += 1
            return
        if result is None:
            counters["auth_failed"] += 1
            return
        device, trap, ack = result
        if trap.inform and ack is not None:
            self._send(ack, addr)
        if trap.inform and self._duplicate(source, trap.request_id):
            counters["duplicates"] += 1
            return
        self.hub.push(device, trap.trap_oid, trap.varbinds)

    def _send(self, packet: bytes, addr: Any) -> None:
        if self._sock is None:
            return
        try:
            self._sock.sendto(packet, addr)
        except OSError:
            pass

    def _duplicate(self, source: str, request_id: int) -> bool:
        now = time.monotonic()
        key = (source, request_id)
        seen = self._seen.get(key)
        if seen is not None and now - seen < DEDUP_SECONDS:
            return True
        self._seen[key] = now
        self._seen.move_to_end(key)
        while len(self._seen) > DEDUP_SIZE:
            self._seen.popitem(last=False)
        return False

    # ----- v1 and v2c --------------------------------------------------------------------------

    def _community_trap(
        self, data: bytes, version: int, candidates: list[TrapDevice]
    ) -> tuple[TrapDevice, _Trap, bytes | None] | None:
        pos, end = _expect(data, 0, len(data), T_SEQUENCE)
        _, pos = _expect(data, pos, end, T_INTEGER)
        start, pos_after = _expect(data, pos, end, T_OCTETS)
        community = data[start:pos_after]
        if version == 0:
            trap = _v1_trap(data, pos_after, end)
        else:
            tag, request_id, varbinds, raw = _v2_pdu(data, pos_after, end)
            trap = _v2_trap(tag, request_id, varbinds, raw)
        trap.community = community
        for device in candidates:
            if device.community is None or hmac.compare_digest(device.community, community):
                ack = None
                if trap.inform:
                    ack = _tlv(T_SEQUENCE, _integer(version) + _tlv(T_OCTETS, community) + _ack_pdu(trap.request_id, trap.raw_varbinds))
                return device, trap, ack
        return None

    # ----- v3 ----------------------------------------------------------------------------------

    def _v3_trap(self, data: bytes, candidates: list[TrapDevice]) -> tuple[TrapDevice, _Trap, bytes | None] | None:
        message = parse_message(data)
        flags = message.flags
        _ensure(message.model == 3 and message.engine_id != b"" and not (flags & FLAG_PRIV and not flags & FLAG_AUTH), "bad security parameters")
        for device in candidates:
            checked = _check_v3(device, message, data)
            if checked is None:
                continue
            plain, keys = checked
            scoped, scoped_end = _expect(plain, 0, len(plain), T_SEQUENCE)
            start, pos = _expect(plain, scoped, scoped_end, T_OCTETS)
            context_engine = plain[start:pos]
            start, pos = _expect(plain, pos, scoped_end, T_OCTETS)
            context_name = plain[start:pos]
            tag, request_id, varbinds, raw = _v2_pdu(plain, pos, scoped_end)
            trap = _v2_trap(tag, request_id, varbinds, raw)
            ack = None
            if trap.inform:
                pdu = _ack_pdu(request_id, raw)
                scoped_reply = _tlv(T_SEQUENCE, _tlv(T_OCTETS, context_engine) + _tlv(T_OCTETS, context_name) + pdu)
                ack = _seal_v3(device.security, keys, message, scoped_reply)
            return device, trap, ack
        return None


def _message_version(data: bytes) -> int:
    pos, end = _expect(data, 0, len(data), T_SEQUENCE)
    start, stop = _expect(data, pos, end, T_INTEGER)
    return _decode_integer(data[start:stop], True)


def _check_v3(device: TrapDevice, message: Any, data: bytes) -> tuple[bytes, tuple[bytes, bytes]] | None:
    """Verify user, level, digest and time window of a v3 message for `device`; return the plain scoped PDU and the keys."""
    security = device.security
    if security is None or message.user != security.user or (message.flags & 3) != security.flags:
        return None
    auth_key, priv_key = security.localized(message.engine_id)
    if security.auth:
        if len(message.auth) != HASHES[security.auth][1]:
            return None
        copy = bytearray(data)
        copy[message.auth_span[0] : message.auth_span[1]] = b"\x00" * len(message.auth)
        if not hmac.compare_digest(_mac(security.auth, auth_key, bytes(copy)), message.auth):
            return None
        if not _in_window(device, message):
            return None
    if not security.priv:
        return data[message.body :], (auth_key, priv_key)
    if len(message.priv) != 8:
        raise BerError("bad privacy parameters")
    start, stop = _expect(data, message.body, len(data), T_OCTETS)
    cipher = data[start:stop]
    if security.priv == "des":
        _ensure(len(cipher) % 8 == 0, "bad length")
        iv = bytes(a ^ b for a, b in zip(priv_key[8:16], message.priv))
        return _cipher("des", priv_key[:8], iv, cipher, False), (auth_key, priv_key)
    iv = struct.pack(">II", message.boots & 0xFFFFFFFF, message.time & 0xFFFFFFFF) + message.priv
    return _cipher(security.priv, priv_key, iv, cipher, False), (auth_key, priv_key)


def _in_window(device: TrapDevice, message: Any) -> bool:
    """Refuse an authenticated message older than the last one seen from the same engine (replay); remember it."""
    last = device.engines.get(message.engine_id)
    if last is not None and (message.boots < last[0] or (message.boots == last[0] and message.time + TIME_WINDOW_SECONDS < last[1])):
        return False
    current = (message.boots, message.time)
    device.engines[message.engine_id] = max(current, last) if last is not None else current
    device.engines.move_to_end(message.engine_id)
    while len(device.engines) > MAX_ENGINES:
        device.engines.popitem(last=False)
    return True


def _seal_v3(security: Any, keys: tuple[bytes, bytes], message: Any, scoped: bytes) -> bytes:
    """The acknowledgement of a v3 inform: same engine, user and level as the inform (RFC 3414, the sender is authoritative)."""
    auth_key, priv_key = keys
    body, salt = scoped, b""
    if security.priv:
        if security.priv == "des":
            salt = struct.pack(">II", message.boots & 0xFFFFFFFF, int.from_bytes(os.urandom(4), "big"))
            iv = bytes(a ^ b for a, b in zip(priv_key[8:16], salt))
            body = _tlv(T_OCTETS, _cipher("des", priv_key[:8], iv, scoped + b"\x00" * (-len(scoped) % 8), True))
        else:
            salt = os.urandom(8)
            iv = struct.pack(">II", message.boots & 0xFFFFFFFF, message.time & 0xFFFFFFFF) + salt
            body = _tlv(T_OCTETS, _cipher(security.priv, priv_key, iv, scoped, True))
    flags = (FLAG_AUTH if security.auth else 0) | (FLAG_PRIV if security.priv else 0)
    placeholder = b"\x00" * HASHES[security.auth][1] if security.auth else b""
    packet = _build_message(message.msg_id, flags, message.engine_id, message.boots, message.time, security.user, placeholder, salt, body)
    if security.auth:
        start, stop = parse_message(packet).auth_span
        packet = packet[:start] + _mac(security.auth, auth_key, packet) + packet[stop:]
    return packet
