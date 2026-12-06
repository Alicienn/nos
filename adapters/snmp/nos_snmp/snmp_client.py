"""Pure Python SNMP v1/v2c client: BER codec, GET, GETNEXT, GETBULK, retries, timeouts (WP1115).

No third-party library is used: the codec below covers the protocol data units of RFC 3416 that a manager sends and
receives. Everything read from the network is untrusted: lengths are checked, a malformed datagram is dropped, and the
number of varbinds of a walk is bounded by `max_walk_varbinds`. A community string is only held as bytes inside the
session and never appears in an error message or in `repr`.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import socket
from dataclasses import dataclass
from typing import Any, Callable

from nos_adapter import (
    AuthFailed,
    NotConnected,
    RejectedByDevice,
    Timeout,
    Unreachable,
    ValidationFailed,
)
from nos_snmp.config import SnmpCredentials, SnmpSettings

# BER tags
T_INTEGER, T_OCTETS, T_NULL, T_OID, T_SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
T_IPADDRESS, T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_OPAQUE, T_COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
T_NO_SUCH_OBJECT, T_NO_SUCH_INSTANCE, T_END_OF_MIB_VIEW = 0x80, 0x81, 0x82
PDU_GET, PDU_GETNEXT, PDU_RESPONSE, PDU_GETBULK = 0xA0, 0xA1, 0xA2, 0xA5

# Error statuses (RFC 3416)
NO_ERROR, TOO_BIG, NO_SUCH_NAME = 0, 1, 2
NO_ACCESS, AUTHORIZATION_ERROR = 6, 16

MAX_OID_ARCS = 128
MAX_V3_ROUNDS = 4
PROBE_OID = "1.3.6.1.2.1.1.3.0"
OID_TEXT_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,127}$")

Oid = tuple[int, ...]

KIND_BY_TAG = {
    T_INTEGER: "integer",
    T_OCTETS: "octets",
    T_NULL: "null",
    T_OID: "oid",
    T_IPADDRESS: "ipaddress",
    T_COUNTER32: "counter32",
    T_GAUGE32: "gauge32",
    T_TIMETICKS: "timeticks",
    T_OPAQUE: "opaque",
    T_COUNTER64: "counter64",
    T_NO_SUCH_OBJECT: "nosuchobject",
    T_NO_SUCH_INSTANCE: "nosuchinstance",
    T_END_OF_MIB_VIEW: "endofmibview",
}
MISSING_KINDS = ("nosuchobject", "nosuchinstance", "endofmibview", "null")


class BerError(ValueError):
    """A datagram that is not a well-formed SNMP v1/v2c message."""


@dataclass(frozen=True, repr=False)
class SnmpValue:
    """A typed value read from a device. The `repr` never shows the value (it can be a secret)."""

    kind: str
    value: Any = None

    def __repr__(self) -> str:
        return f"SnmpValue({self.kind})"


@dataclass
class Reply:
    """A decoded SNMP message: its protocol version, request identifier, error fields and varbinds."""

    version: int
    pdu_tag: int
    request_id: int
    status: int
    index: int
    varbinds: list[tuple[Oid, SnmpValue]]


class WalkBudget:
    """Counts the varbinds read by one operation and refuses to go past `limit`."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def take(self, count: int = 1) -> None:
        """Account for `count` varbinds; raise `ValidationFailed` when the limit is passed."""
        self.used += count
        if self.used > self.limit:
            raise ValidationFailed(
                f"the device returned more than max_walk_varbinds ({self.limit}) objects; raise the setting or narrow `models`"
            )


# ----- OID helpers ----------------------------------------------------------------------------


def parse_oid(text: str) -> Oid:
    """Turn `"1.3.6.1"` into a tuple of integers; raise `ValidationFailed` when it is not an OID."""
    arcs = tuple(int(part) for part in text.split(".")) if isinstance(text, str) and OID_TEXT_RE.match(text) else ()
    valid = len(arcs) >= 2 and arcs[0] <= 2 and (arcs[0] == 2 or arcs[1] <= 39) and max(arcs) <= 0xFFFFFFFF
    if not valid:
        raise ValidationFailed("invalid OID in the model or in the settings")
    return arcs


def oid_text(oid: Oid) -> str:
    """Dotted text of an OID tuple."""
    return ".".join(str(arc) for arc in oid)


# ----- BER encoding ---------------------------------------------------------------------------


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _integer(value: int) -> bytes:
    size = max(1, (value.bit_length() + 8) // 8)
    return _tlv(T_INTEGER, value.to_bytes(size, "big", signed=True))


def _base128(number: int) -> bytes:
    out = [number & 0x7F]
    number >>= 7
    while number:
        out.append(0x80 | (number & 0x7F))
        number >>= 7
    return bytes(reversed(out))


def _oid(oid: Oid) -> bytes:
    body = _base128(40 * oid[0] + oid[1])
    for arc in oid[2:]:
        body += _base128(arc)
    return _tlv(T_OID, body)


def encode_pdu(tag: int, request_id: int, first: int, second: int, oids: list[Oid]) -> bytes:
    """Encode a GET, GETNEXT or GETBULK PDU. For GETBULK `first` and `second` are non-repeaters and max-repetitions."""
    varbinds = b"".join(_tlv(T_SEQUENCE, _oid(oid) + _tlv(T_NULL, b"")) for oid in oids)
    return _tlv(tag, _integer(request_id) + _integer(first) + _integer(second) + _tlv(T_SEQUENCE, varbinds))


def encode_request(version: int, community: bytes, tag: int, request_id: int, first: int, second: int, oids: list[Oid]) -> bytes:
    """Encode a v1 or v2c GET, GETNEXT or GETBULK message."""
    pdu = encode_pdu(tag, request_id, first, second, oids)
    return _tlv(T_SEQUENCE, _integer(version) + _tlv(T_OCTETS, community) + pdu)


# ----- BER decoding ---------------------------------------------------------------------------


def _ensure(condition: bool, reason: str = "malformed message") -> None:
    if not condition:
        raise BerError(reason)


def _read(data: bytes, pos: int, limit: int) -> tuple[int, int, int]:
    """Return `(tag, content_start, content_end)` of the TLV at `pos`; the content must stay below `limit`."""
    _ensure(pos + 2 <= limit and data[pos] & 0x1F != 0x1F, "bad tag")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    count = first & 0x7F if first >= 0x80 else 0
    _ensure(count <= 4 and pos + count <= limit and (first < 0x80 or count > 0), "bad length")
    size = int.from_bytes(data[pos : pos + count], "big") if count else first
    _ensure(pos + count + size <= limit, "length too large")
    return tag, pos + count, pos + count + size


def _decode_integer(content: bytes, signed: bool) -> int:
    _ensure(0 < len(content) <= 9, "bad integer")
    return int.from_bytes(content, "big", signed=signed)


def _decode_oid(content: bytes) -> Oid:
    _ensure(len(content) > 0 and not content[-1] & 0x80, "bad OID")
    arcs: list[int] = []
    number = 0
    for byte in content:
        number = (number << 7) | (byte & 0x7F)
        _ensure(number <= 0xFFFFFFFFFFFF, "arc too large")
        if not byte & 0x80:
            first = min(number // 40, 2)
            arcs += [number] if arcs else [first, number - 40 * first]
            number = 0
        _ensure(len(arcs) <= MAX_OID_ARCS, "OID too long")
    return tuple(arcs)


def _decode_value(tag: int, content: bytes) -> SnmpValue:
    kind = KIND_BY_TAG.get(tag, "")
    _ensure(bool(kind), "unknown value type")
    if tag == T_INTEGER or tag in (T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        return SnmpValue(kind, _decode_integer(content, tag == T_INTEGER))
    if tag == T_OID:
        return SnmpValue(kind, _decode_oid(content))
    if tag == T_IPADDRESS:
        _ensure(len(content) == 4, "bad IpAddress")
        return SnmpValue(kind, ".".join(str(b) for b in content))
    if tag in (T_OCTETS, T_OPAQUE):
        return SnmpValue(kind, bytes(content))
    return SnmpValue(kind)


def decode_message(data: bytes) -> Reply:
    """Decode an SNMP v1/v2c message; raise `BerError` when it is malformed."""
    try:
        return _decode_message(data)
    except (IndexError, OverflowError) as exc:
        raise BerError("malformed message") from exc


def _expect(data: bytes, pos: int, limit: int, tag: int) -> tuple[int, int]:
    found, start, stop = _read(data, pos, limit)
    _ensure(found == tag, "unexpected element")
    return start, stop


def _decode_message(data: bytes) -> Reply:
    pos, end = _expect(data, 0, len(data), T_SEQUENCE)
    start, stop = _expect(data, pos, end, T_INTEGER)
    version = _decode_integer(data[start:stop], True)
    _, pos = _expect(data, stop, end, T_OCTETS)
    return decode_pdu(data, pos, end, version)


def decode_pdu(data: bytes, pos: int, end: int, version: int) -> Reply:
    """Decode the PDU at `pos` (it must end before `end`); raise `BerError` when it is malformed."""
    pdu_tag, pos, pdu_end = _read(data, pos, end)
    numbers = []
    for _ in range(3):
        start, pos = _expect(data, pos, pdu_end, T_INTEGER)
        numbers.append(_decode_integer(data[start:pos], True))
    pos, list_end = _expect(data, pos, pdu_end, T_SEQUENCE)
    varbinds: list[tuple[Oid, SnmpValue]] = []
    while pos < list_end:
        inner, after = _expect(data, pos, list_end, T_SEQUENCE)
        start, stop = _expect(data, inner, after, T_OID)
        oid = _decode_oid(data[start:stop])
        tag, start, stop = _read(data, stop, after)
        varbinds.append((oid, _decode_value(tag, data[start:stop])))
        pos = after
    return Reply(version, pdu_tag, numbers[0], numbers[1], numbers[2], varbinds)


# ----- transport ------------------------------------------------------------------------------


class _Protocol(asyncio.DatagramProtocol):
    """Collects the datagrams received on the session socket; a socket error is queued as `None`."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)

    def datagram_received(self, data: bytes, addr: Any) -> None:
        try:
            self.queue.put_nowait(data)
        except asyncio.QueueFull:
            pass

    def error_received(self, exc: Exception) -> None:
        try:
            self.queue.put_nowait(None)
        except asyncio.QueueFull:
            pass

    def drain(self) -> None:
        while not self.queue.empty():
            self.queue.get_nowait()


class SnmpSession:
    """One session per device: GET, bounded WALK, SET and close."""

    def __init__(
        self, address: str, port: int, settings: SnmpSettings, credentials: SnmpCredentials
    ) -> None:
        self.address = address
        self.port = port
        self.settings = settings
        self.credentials = credentials
        self._wire_version = {"v1": 0, "v2c": 1, "v3": 3}[settings.version]
        self._bulk = settings.version != "v1"
        self._repetitions = settings.max_repetitions
        self._pdu_size = settings.max_varbinds_per_pdu
        self._request_id = secrets.randbelow(1 << 30) + 1
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _Protocol | None = None
        self._io_lock = asyncio.Lock()
        self._usm: Any = None
        if settings.version == "v3":
            from nos_snmp import usm  # imported here: `usm` itself uses the codec of this module

            self._usm = usm.UsmClient(usm.build_security(credentials, settings))

    def __repr__(self) -> str:
        return f"SnmpSession(address={self.address!r}, port={self.port}, version={self.settings.version!r})"

    async def open(self) -> None:
        """Create the UDP socket; no packet is sent."""
        loop = asyncio.get_running_loop()
        try:
            transport, protocol = await loop.create_datagram_endpoint(_Protocol, remote_addr=(self.address, self.port))
        except socket.gaierror as exc:
            raise Unreachable("cannot resolve the device address") from exc
        except (OSError, UnicodeError, ValueError, OverflowError) as exc:
            raise Unreachable("cannot open a socket to the device") from exc
        self._transport, self._protocol = transport, protocol  # type: ignore[assignment]

    def new_budget(self) -> WalkBudget:
        """A fresh varbind budget for one read operation."""
        return WalkBudget(self.settings.max_walk_varbinds)

    async def _exchange_unlocked(self, packet: bytes, accept: Callable[[bytes], Any]) -> Any:
        """Send `packet`, retry on silence, and return the first answer for which `accept` gives something (caller holds `_io_lock`)."""
        if self._transport is None or self._protocol is None:
            raise NotConnected("the SNMP session is closed")
        loop = asyncio.get_running_loop()
        for _attempt in range(self.settings.retries + 1):
            self._protocol.drain()
            try:
                self._transport.sendto(packet)
            except OSError as exc:
                raise Unreachable("cannot send to the device") from exc
            deadline = loop.time() + self.settings.timeout_s
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    item = await asyncio.wait_for(self._protocol.queue.get(), remaining)
                except asyncio.TimeoutError:
                    break
                if item is None:
                    raise Unreachable("the device cannot be reached")
                found = accept(item)
                if found is not None:
                    return found
        raise Timeout("the device did not answer in time")

    async def _exchange(self, packet: bytes, accept: Callable[[bytes], Any]) -> Any:
        """Send `packet` serialized under `_io_lock`, retry on silence, and return the matching answer."""
        async with self._io_lock:
            return await self._exchange_unlocked(packet, accept)

    async def _request(self, tag: int, oids: list[Oid], first: int = 0, second: int = 0) -> Reply:
        """Send one request, retry on silence, and return the matching response."""
        async with self._io_lock:
            if self._transport is None or self._protocol is None:
                raise NotConnected("the SNMP session is closed")
            self._request_id = self._request_id % 0x7FFFFFFF + 1
            request_id = self._request_id
            if self._usm is not None:
                return await self._request_v3_unlocked(encode_pdu(tag, request_id, first, second, oids), request_id)
            packet = encode_request(self._wire_version, self.credentials.community, tag, request_id, first, second, oids)

            def accept(item: bytes) -> Reply | None:
                try:
                    reply = decode_message(item)
                except BerError:
                    return None
                matches = reply.request_id == request_id and reply.pdu_tag == PDU_RESPONSE
                return reply if matches and reply.version == self._wire_version else None

            return await self._exchange_unlocked(packet, accept)

    async def _request_v3_unlocked(self, pdu: bytes, request_id: int) -> Reply:
        """SNMPv3 request (caller holds `_io_lock`): discover the engine once, then resend after a time or engine report."""
        usm = self._usm
        for _round in range(MAX_V3_ROUNDS):
            if not usm.ready:
                msg_id, packet = usm.discovery_message()
                usm.adopt_discovery(await self._exchange_unlocked(packet, lambda item: usm.accept(item, msg_id, None)))
            msg_id, packet = usm.request_message(pdu)
            received = await self._exchange_unlocked(packet, lambda item: usm.accept(item, msg_id, request_id))
            if received.kind == "response":
                return received.reply
            usm.handle_report(received)  # raises a fault, or asks for one more round
        raise RejectedByDevice("the SNMPv3 engine did not settle on a time and an identity")

    async def _request_v3(self, pdu: bytes, request_id: int) -> Reply:
        """SNMPv3 request serialized under `_io_lock`."""
        async with self._io_lock:
            return await self._request_v3_unlocked(pdu, request_id)

    @staticmethod
    def _refuse(status: int) -> None:
        """Raise the fault that matches an SNMP error status that the caller does not handle."""
        if status in (NO_ACCESS, AUTHORIZATION_ERROR):
            raise AuthFailed("the device denied access to the requested objects")
        raise RejectedByDevice(f"the device answered SNMP error status {status}")

    async def check_reachable(self) -> None:
        """Send one GET; any well-formed answer proves that the device and the community are reachable."""
        await self._request(PDU_GET, [parse_oid(PROBE_OID)])

    async def get(self, oids: list[str]) -> dict[str, SnmpValue]:
        """Read scalar instances; objects that do not exist are left out. Raise `Timeout`, `Unreachable` or `AuthFailed`."""
        pending = [parse_oid(oid) for oid in oids]
        found: dict[str, SnmpValue] = {}
        while pending:
            chunk = pending[: self._pdu_size]
            reply = await self._request(PDU_GET, chunk)
            if reply.status == NO_ERROR:
                for oid, value in reply.varbinds:
                    if value.kind not in MISSING_KINDS:
                        found[oid_text(oid)] = value
                pending = pending[len(chunk) :]
            elif reply.status == TOO_BIG:
                if self._pdu_size == 1:
                    raise RejectedByDevice("the device cannot answer a request of one object")
                self._pdu_size = max(1, self._pdu_size // 2)
            elif reply.status == NO_SUCH_NAME and 1 <= reply.index <= len(chunk):
                pending.pop(reply.index - 1)
            else:
                self._refuse(reply.status)
        return found

    async def walk_many(self, roots: list[str], budget: WalkBudget | None = None) -> list[list[tuple[Oid, SnmpValue]]]:
        """Walk the subtrees under `roots` together (GETBULK on v2c, GETNEXT on v1); one result list per root."""
        budget = budget or self.new_budget()
        root_oids = [parse_oid(root) for root in roots]
        results: list[list[tuple[Oid, SnmpValue]]] = [[] for _ in root_oids]
        last = list(root_oids)
        position = 0
        while position < len(root_oids):
            group = list(range(position, min(len(root_oids), position + self._pdu_size)))
            await self._walk_group(group, root_oids, last, results, budget)
            position = group[-1] + 1
        return results

    async def _walk_group(
        self, group: list[int], roots: list[Oid], last: list[Oid], results: list[list[tuple[Oid, SnmpValue]]], budget: WalkBudget
    ) -> None:
        active = list(group)
        while active:
            oids = [last[i] for i in active]
            if self._bulk:
                reply = await self._request(PDU_GETBULK, oids, 0, self._repetitions)
            else:
                reply = await self._request(PDU_GETNEXT, oids)
            if reply.status == TOO_BIG:
                if self._bulk and self._repetitions > 1:
                    self._repetitions = max(1, self._repetitions // 2)
                    continue
                if len(active) > 1:
                    middle = len(active) // 2
                    await self._walk_group(active[:middle], roots, last, results, budget)
                    await self._walk_group(active[middle:], roots, last, results, budget)
                    return
                raise RejectedByDevice("the device cannot answer a request of one object")
            if reply.status == NO_SUCH_NAME and 1 <= reply.index <= len(active):
                active.pop(reply.index - 1)
                continue
            if reply.status != NO_ERROR:
                self._refuse(reply.status)
            finished: set[int] = set()
            progress = 0
            for number, (oid, value) in enumerate(reply.varbinds):
                column = active[number % len(active)]
                if column in finished:
                    continue
                root = roots[column]
                if value.kind == "endofmibview" or oid[: len(root)] != root or oid <= last[column]:
                    finished.add(column)
                    continue
                budget.take()
                results[column].append((oid, value))
                last[column] = oid
                progress += 1
            if not progress and not finished:
                return
            active = [i for i in active if i not in finished]

    async def walk(self, root_oid: str) -> list[tuple[str, Any]]:
        """Walk under `root_oid`, at most `max_walk_varbinds` varbinds."""
        rows = (await self.walk_many([root_oid]))[0]
        return [(oid_text(oid), value) for oid, value in rows]

    async def set(self, varbinds: list[tuple[str, str, Any]]) -> None:
        """Write `(oid, smi_type, value)` varbinds in PDUs of at most `max_varbinds_per_pdu`."""
        raise NotImplementedError("WP1117")

    async def close(self) -> None:
        """Release the session."""
        transport, self._transport = self._transport, None
        if transport is not None:
            transport.close()


async def open_session(
    address: str, port: int, settings: SnmpSettings, credentials: SnmpCredentials
) -> SnmpSession:
    """Create a session; a v3 session is built on `nos_snmp.usm` and refuses weak algorithms before any packet."""
    session = SnmpSession(address, port, settings, credentials)
    await session.open()
    return session
