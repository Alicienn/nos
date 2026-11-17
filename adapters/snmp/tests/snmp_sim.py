"""A small SNMP agent for tests, in pure Python (standard library only), on loopback UDP.

The agent speaks SNMPv1 and SNMPv2c: GET, GETNEXT, GETBULK and SET, with a BER codec written here.
It listens on `127.0.0.1` with a port chosen by the system. It is meant for the tests of every SNMP
adapter package (read, SNMPv3, SET, traps), so it offers knobs for faults:

    sim = SnmpSim(communities=["c0ffee"], objects={"1.3.6.1.3.99999.1.1.0": "router"})
    host, port = sim.start()
    sim.set_object("1.3.6.1.3.99999.1.1.0", "other-name")   # out-of-band change
    sim.set_silent(True)                                     # the agent stops answering
    sim.set_too_big_threshold(5)                             # more than 5 varbinds: `tooBig`
    sim.fail_next_set(error_status=10, error_index=1)        # the next SET fails (10 = commitFailed)
    sim.send_trap((host, trap_port), "1.3.6.1.3.99999.2.1", varbinds=[...])
    journal = sim.pdu_journal()                              # one dict per request received
    sim.stop()

Values are Python `int` (INTEGER), `bytes` or `str` (OCTET STRING), or one of the typed helpers
`Integer`, `OctetString`, `Counter32`, `Gauge32`, `TimeTicks`, `Counter64`, `IpAddress`, `ObjectId`.

The journal never holds a community string, a user key or a SET value: only the protocol version,
the PDU kind, the request identifier, the OIDs and the answer. Community strings are kept in the
agent and are never written anywhere.

SNMPv3 is not spoken yet: the `users` and `v3` arguments are accepted so that the API is final, the
engine identity can be restarted (`restart_engine`), and a v3 message is recorded as `unsupported`
and left unanswered. The SNMPv3 test package extends this file.
"""

from __future__ import annotations

import bisect
import secrets
import socket
import threading
from dataclasses import dataclass
from typing import Any, Iterable

LOCALHOST = "127.0.0.1"
GUARD_SECONDS = 30.0

# Error statuses (RFC 3416).
NO_ERROR = 0
TOO_BIG = 1
NO_SUCH_NAME = 2
GEN_ERR = 5
WRONG_VALUE = 10
NOT_WRITABLE = 17
COMMIT_FAILED = 14

# BER tags.
T_INTEGER = 0x02
T_OCTETS = 0x04
T_NULL = 0x05
T_OID = 0x06
T_SEQUENCE = 0x30
T_IPADDRESS = 0x40
T_COUNTER32 = 0x41
T_GAUGE32 = 0x42
T_TIMETICKS = 0x43
T_OPAQUE = 0x44
T_COUNTER64 = 0x46
T_NO_SUCH_OBJECT = 0x80
T_NO_SUCH_INSTANCE = 0x81
T_END_OF_MIB_VIEW = 0x82

P_GET = 0xA0
P_GETNEXT = 0xA1
P_RESPONSE = 0xA2
P_SET = 0xA3
P_TRAP_V1 = 0xA4
P_GETBULK = 0xA5
P_INFORM = 0xA6
P_TRAP_V2 = 0xA7

PDU_NAMES = {
    P_GET: "get",
    P_GETNEXT: "getnext",
    P_RESPONSE: "response",
    P_SET: "set",
    P_TRAP_V1: "trap-v1",
    P_GETBULK: "getbulk",
    P_INFORM: "inform",
    P_TRAP_V2: "trap-v2",
}

VERSION_NUMBERS = {"v1": 0, "v2c": 1}
VERSION_NAMES = {0: "v1", 1: "v2c", 3: "v3"}

SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"

Oid = tuple[int, ...]


@dataclass(frozen=True)
class SnmpValue:
    """A typed SNMP value: a BER `tag` and a Python `value`."""

    tag: int
    value: Any = None


def Integer(value: int) -> SnmpValue:
    return SnmpValue(T_INTEGER, int(value))


def OctetString(value: bytes | str) -> SnmpValue:
    return SnmpValue(T_OCTETS, value.encode("utf-8") if isinstance(value, str) else bytes(value))


def Counter32(value: int) -> SnmpValue:
    return SnmpValue(T_COUNTER32, int(value))


def Gauge32(value: int) -> SnmpValue:
    return SnmpValue(T_GAUGE32, int(value))


def TimeTicks(value: int) -> SnmpValue:
    return SnmpValue(T_TIMETICKS, int(value))


def Counter64(value: int) -> SnmpValue:
    return SnmpValue(T_COUNTER64, int(value))


def IpAddress(value: str) -> SnmpValue:
    return SnmpValue(T_IPADDRESS, value)


def ObjectId(value: str) -> SnmpValue:
    return SnmpValue(T_OID, value)


NULL = SnmpValue(T_NULL)
NO_SUCH_OBJECT = SnmpValue(T_NO_SUCH_OBJECT)
NO_SUCH_INSTANCE = SnmpValue(T_NO_SUCH_INSTANCE)
END_OF_MIB_VIEW = SnmpValue(T_END_OF_MIB_VIEW)

EXCEPTION_KINDS = {"noSuchObject": NO_SUCH_OBJECT, "noSuchInstance": NO_SUCH_INSTANCE}


def coerce(value: Any) -> SnmpValue:
    """Turn a Python value into an `SnmpValue`."""
    if isinstance(value, SnmpValue):
        return value
    if isinstance(value, bool):
        raise TypeError("bool is not an SNMP value")
    if isinstance(value, int):
        return Integer(value)
    if isinstance(value, (bytes, bytearray, str)):
        return OctetString(value)
    raise TypeError(f"unsupported SNMP value: {type(value).__name__}")


def parse_oid(text: str | Oid) -> Oid:
    """Turn `"1.3.6.1"` (a leading dot is allowed) into a tuple of integers."""
    if isinstance(text, tuple):
        return text
    parts = text.strip().lstrip(".").split(".")
    return tuple(int(p) for p in parts if p != "")


def oid_text(oid: Oid) -> str:
    """Dotted text of an OID tuple."""
    return ".".join(str(n) for n in oid)


# ---------------------------------------------------------------------------------------------
# BER codec
# ---------------------------------------------------------------------------------------------


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _signed(value: int) -> bytes:
    size = max(1, (value.bit_length() + 8) // 8)
    return value.to_bytes(size, "big", signed=True)


def _unsigned(value: int) -> bytes:
    value &= (1 << 64) - 1
    size = max(1, (value.bit_length() + 7) // 8)
    raw = value.to_bytes(size, "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def _base128(number: int) -> bytes:
    out = [number & 0x7F]
    number >>= 7
    while number:
        out.append(0x80 | (number & 0x7F))
        number >>= 7
    return bytes(reversed(out))


def encode_oid(oid: Oid) -> bytes:
    """BER content of an OBJECT IDENTIFIER (without tag and length)."""
    if len(oid) < 2:
        oid = (oid + (0, 0))[:2] if oid else (0, 0)
    body = _base128(40 * oid[0] + oid[1])
    for arc in oid[2:]:
        body += _base128(arc)
    return body


def encode_value(value: SnmpValue) -> bytes:
    """Full TLV of a value."""
    tag = value.tag
    if tag == T_INTEGER:
        return _tlv(tag, _signed(value.value))
    if tag in (T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        return _tlv(tag, _unsigned(value.value))
    if tag in (T_OCTETS, T_OPAQUE):
        return _tlv(tag, bytes(value.value))
    if tag == T_OID:
        return _tlv(tag, encode_oid(parse_oid(value.value)))
    if tag == T_IPADDRESS:
        return _tlv(tag, bytes(int(p) for p in value.value.split(".")))
    return _tlv(tag, b"")


def encode_varbind(oid: Oid, value: SnmpValue) -> bytes:
    return _tlv(T_SEQUENCE, _tlv(T_OID, encode_oid(oid)) + encode_value(value))


def encode_pdu(kind: int, request_id: int, status: int, index: int, varbinds: list[tuple[Oid, SnmpValue]]) -> bytes:
    body = _tlv(T_INTEGER, _signed(request_id)) + _tlv(T_INTEGER, _signed(status)) + _tlv(T_INTEGER, _signed(index))
    body += _tlv(T_SEQUENCE, b"".join(encode_varbind(o, v) for o, v in varbinds))
    return _tlv(kind, body)


def encode_message(version: int, community: bytes, pdu: bytes) -> bytes:
    return _tlv(T_SEQUENCE, _tlv(T_INTEGER, _signed(version)) + _tlv(T_OCTETS, community) + pdu)


def read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one TLV at `pos`; return `(tag, content, next_position)`. Raise `ValueError` if malformed."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag = data[pos]
    size = data[pos + 1]
    pos += 2
    if size & 0x80:
        count = size & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad length")
        size = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + size
    if end > len(data):
        raise ValueError("truncated")
    return tag, data[pos:end], end


def _decode_oid(content: bytes) -> Oid:
    arcs: list[int] = []
    number = 0
    for byte in content:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(number)
            number = 0
    if not arcs:
        raise ValueError("empty oid")
    first = arcs[0]
    head = (0, first) if first < 40 else (1, first - 40) if first < 80 else (2, first - 80)
    return head + tuple(arcs[1:])


def decode_value(tag: int, content: bytes) -> SnmpValue:
    if tag == T_INTEGER:
        return SnmpValue(tag, int.from_bytes(content, "big", signed=True))
    if tag in (T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        return SnmpValue(tag, int.from_bytes(content, "big"))
    if tag in (T_OCTETS, T_OPAQUE):
        return SnmpValue(tag, bytes(content))
    if tag == T_OID:
        return SnmpValue(tag, oid_text(_decode_oid(content)))
    if tag == T_IPADDRESS:
        return SnmpValue(tag, ".".join(str(b) for b in content))
    return SnmpValue(tag)


@dataclass
class Pdu:
    """A decoded v1/v2c PDU."""

    kind: int
    request_id: int
    first: int  # error-status, or non-repeaters for GETBULK
    second: int  # error-index, or max-repetitions for GETBULK
    varbinds: list[tuple[Oid, SnmpValue]]


@dataclass
class Message:
    """A decoded v1/v2c message."""

    version: int
    community: bytes
    pdu: Pdu


def decode_message(data: bytes) -> tuple[int, bytes | None, Pdu | None]:
    """Decode a datagram; v3 and unknown versions give `(version, None, None)`."""
    tag, body, _ = read_tlv(data, 0)
    if tag != T_SEQUENCE:
        raise ValueError("not a sequence")
    tag, content, pos = read_tlv(body, 0)
    if tag != T_INTEGER:
        raise ValueError("no version")
    version = int.from_bytes(content, "big", signed=True)
    if version not in (0, 1):
        return version, None, None
    tag, community, pos = read_tlv(body, pos)
    if tag != T_OCTETS:
        raise ValueError("no community")
    kind, pdu_body, _ = read_tlv(body, pos)
    pos = 0
    ints = []
    for _ in range(3):
        tag, content, pos = read_tlv(pdu_body, pos)
        if tag != T_INTEGER:
            raise ValueError("bad pdu header")
        ints.append(int.from_bytes(content, "big", signed=True))
    tag, varbind_list, _ = read_tlv(pdu_body, pos)
    if tag != T_SEQUENCE:
        raise ValueError("no varbinds")
    varbinds: list[tuple[Oid, SnmpValue]] = []
    pos = 0
    while pos < len(varbind_list):
        tag, item, pos = read_tlv(varbind_list, pos)
        if tag != T_SEQUENCE:
            raise ValueError("bad varbind")
        tag, oid_content, inner = read_tlv(item, 0)
        if tag != T_OID:
            raise ValueError("bad varbind oid")
        vtag, vcontent, _ = read_tlv(item, inner)
        varbinds.append((_decode_oid(oid_content), decode_value(vtag, vcontent)))
    return version, bytes(community), Pdu(kind, ints[0], ints[1], ints[2], varbinds)


# ---------------------------------------------------------------------------------------------
# The agent
# ---------------------------------------------------------------------------------------------


class SnmpSim:
    """A test SNMP agent on `127.0.0.1` (port chosen by the system)."""

    def __init__(
        self,
        users: dict[str, Any] | None = None,
        communities: Iterable[str] | dict[str, str] | None = None,
        objects: dict[str, Any] | None = None,
        v1: bool = True,
        v2c: bool = True,
        v3: bool = True,
    ) -> None:
        self.users = dict(users or {})
        if communities is None:
            communities = {"public": "read-write"}
        if isinstance(communities, dict):
            self._communities = {str(k).encode(): str(v) for k, v in communities.items()}
        else:
            self._communities = {str(c).encode(): "read-write" for c in communities}
        self.v1 = v1
        self.v2c = v2c
        self.v3 = v3
        self._objects: dict[Oid, SnmpValue] = {}
        self._keys: list[Oid] = []
        self._exceptions: dict[Oid, SnmpValue] = {}
        for text, value in (objects or {}).items():
            self._objects[parse_oid(text)] = coerce(value)
        self._keys = sorted(self._objects)
        self._lock = threading.Lock()
        self._journal: list[dict[str, Any]] = []
        self._silent = False
        self._too_big: int | None = None
        self._fail_sets: list[tuple[int, int]] = []
        self.engine_id = secrets.token_hex(8)
        self.engine_boots = 1
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.address: tuple[str, int] = (LOCALHOST, 0)

    # ----- life cycle ------------------------------------------------------------------------

    def start(self) -> tuple[str, int]:
        """Bind a UDP socket on `127.0.0.1` port 0, start serving, return `(host, port)`."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((LOCALHOST, 0))
        sock.settimeout(0.05)
        self._sock = sock
        self.address = (LOCALHOST, sock.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="snmp-sim", daemon=True)
        self._thread.start()
        return self.address

    def stop(self) -> None:
        """Stop serving and release the port; safe to call twice."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=GUARD_SECONDS)
            self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> "SnmpSim":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ----- device state ----------------------------------------------------------------------

    def set_object(self, oid: str, value: Any) -> None:
        """Set or replace an object, as an out-of-band change on the device."""
        key = parse_oid(oid)
        with self._lock:
            self._objects[key] = coerce(value)
            self._exceptions.pop(key, None)
            self._keys = sorted(self._objects)

    def remove_object(self, oid: str) -> None:
        """Delete an object; later reads of it answer `noSuchObject` or `noSuchInstance`."""
        key = parse_oid(oid)
        with self._lock:
            self._objects.pop(key, None)
            self._exceptions.pop(key, None)
            self._keys = sorted(self._objects)

    def set_exception(self, oid: str, kind: str) -> None:
        """Make a GET of `oid` answer `noSuchObject` or `noSuchInstance`; walks skip the object."""
        if kind not in EXCEPTION_KINDS:
            raise ValueError(f"unknown exception kind: {kind}")
        key = parse_oid(oid)
        with self._lock:
            self._objects.pop(key, None)
            self._exceptions[key] = EXCEPTION_KINDS[kind]
            self._keys = sorted(self._objects)

    def get_object(self, oid: str) -> SnmpValue | None:
        """Return the current value of an object, or None."""
        with self._lock:
            return self._objects.get(parse_oid(oid))

    def objects(self) -> dict[str, SnmpValue]:
        """Return a copy of all objects, keyed by dotted OID."""
        with self._lock:
            return {oid_text(k): v for k, v in self._objects.items()}

    # ----- faults ----------------------------------------------------------------------------

    def set_silent(self, silent: bool) -> None:
        """When true, requests are journalled but never answered."""
        self._silent = silent

    def set_too_big_threshold(self, count: int | None) -> None:
        """Answer `tooBig` to any request whose answer would hold more than `count` varbinds."""
        self._too_big = count

    def fail_next_set(self, error_status: int, error_index: int = 1) -> None:
        """The next SET answers `error_status` at `error_index` and changes nothing."""
        with self._lock:
            self._fail_sets.append((int(error_status), int(error_index)))

    def restart_engine(self) -> None:
        """Simulate a restart of the SNMP engine: boots counter up, new engine time base."""
        with self._lock:
            self.engine_boots += 1

    # ----- journal ---------------------------------------------------------------------------

    def pdu_journal(self) -> list[dict[str, Any]]:
        """Return a copy of the journal: one dict per request received (no secret inside)."""
        with self._lock:
            return [dict(entry) for entry in self._journal]

    def clear_journal(self) -> None:
        """Forget the journal so far."""
        with self._lock:
            self._journal.clear()

    def _record(self, **entry: Any) -> None:
        with self._lock:
            entry["seq"] = len(self._journal) + 1
            self._journal.append(entry)

    # ----- notifications to a manager --------------------------------------------------------

    def send_trap(
        self,
        target: tuple[str, int],
        trap_oid: str,
        varbinds: Iterable[tuple[str, Any]] = (),
        version: str = "v2c",
        community: str | None = None,
    ) -> None:
        """Send one trap (v2c `SNMPv2-Trap`, or a v1 enterprise-specific trap) to `target`."""
        comm = self._community_bytes(community)
        extra = [(parse_oid(o), coerce(v)) for o, v in varbinds]
        if version == "v1":
            enterprise = parse_oid(trap_oid)
            body = _tlv(T_OID, encode_oid(enterprise[:-1] or enterprise))
            body += encode_value(IpAddress(LOCALHOST)) + _tlv(T_INTEGER, _signed(6))
            body += _tlv(T_INTEGER, _signed(enterprise[-1])) + encode_value(TimeTicks(0))
            body += _tlv(T_SEQUENCE, b"".join(encode_varbind(o, v) for o, v in extra))
            pdu = _tlv(P_TRAP_V1, body)
            packet = encode_message(0, comm, pdu)
        else:
            head = [(parse_oid(SYS_UPTIME_OID), TimeTicks(0)), (parse_oid(SNMP_TRAP_OID), ObjectId(trap_oid))]
            pdu = encode_pdu(P_TRAP_V2, secrets.randbelow(1 << 30) + 1, 0, 0, head + extra)
            packet = encode_message(VERSION_NUMBERS[version], comm, pdu)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet, target)

    def send_inform(
        self,
        target: tuple[str, int],
        trap_oid: str,
        varbinds: Iterable[tuple[str, Any]] = (),
        community: str | None = None,
        wait_s: float = GUARD_SECONDS,
    ) -> bool:
        """Send one v2c inform to `target` and wait for its acknowledgement; return True when received."""
        comm = self._community_bytes(community)
        request_id = secrets.randbelow(1 << 30) + 1
        head = [(parse_oid(SYS_UPTIME_OID), TimeTicks(0)), (parse_oid(SNMP_TRAP_OID), ObjectId(trap_oid))]
        extra = [(parse_oid(o), coerce(v)) for o, v in varbinds]
        packet = encode_message(1, comm, encode_pdu(P_INFORM, request_id, 0, 0, head + extra))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(wait_s)
            sock.sendto(packet, target)
            try:
                data, _ = sock.recvfrom(65535)
                _, _, pdu = decode_message(data)
            except (OSError, ValueError):
                return False
        return pdu is not None and pdu.kind == P_RESPONSE and pdu.request_id == request_id

    def _community_bytes(self, community: str | None) -> bytes:
        if community is not None:
            return community.encode("utf-8")
        return next(iter(self._communities), b"public")

    # ----- serving ---------------------------------------------------------------------------

    def _serve(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                reply = self._handle(data)
            except Exception:  # a malformed datagram must never stop the agent
                self._record(version="?", pdu="malformed", answered=False)
                continue
            if reply is not None:
                try:
                    sock.sendto(reply, peer)
                except OSError:
                    pass

    def _handle(self, data: bytes) -> bytes | None:
        try:
            version, community, pdu = decode_message(data)
        except ValueError:
            self._record(version="?", pdu="malformed", answered=False)
            return None
        name = VERSION_NAMES.get(version, "?")
        if pdu is None or community is None:
            self._record(version=name, pdu="unsupported", answered=False)
            return None
        if (version == 0 and not self.v1) or (version == 1 and not self.v2c):
            self._record(version=name, pdu="refused-version", answered=False)
            return None
        access = self._communities.get(community)
        pdu_name = PDU_NAMES.get(pdu.kind, "unknown")
        oids = [oid_text(o) for o, _ in pdu.varbinds]
        entry: dict[str, Any] = {"version": name, "pdu": pdu_name, "request_id": pdu.request_id, "oids": oids}
        if pdu.kind == P_GETBULK:
            entry["non_repeaters"] = pdu.first
            entry["max_repetitions"] = pdu.second
        if access is None:
            self._record(version=name, pdu="bad-community", request_id=pdu.request_id, answered=False)
            return None
        if self._silent:
            entry.update(answered=False, response="silent")
            self._record(**entry)
            return None
        if pdu.kind == P_GETBULK and version == 0:
            entry.update(answered=False, response="getbulk-in-v1")
            self._record(**entry)
            return None
        if pdu.kind in (P_GET, P_GETNEXT, P_GETBULK, P_SET):
            status, index, varbinds = self._execute(version, pdu, access)
        else:
            entry.update(answered=False, response="ignored")
            self._record(**entry)
            return None
        entry.update(answered=True, response=_status_name(status), error_index=index, returned=len(varbinds))
        self._record(**entry)
        return encode_message(version, community, encode_pdu(P_RESPONSE, pdu.request_id, status, index, varbinds))

    def _execute(self, version: int, pdu: Pdu, access: str) -> tuple[int, int, list[tuple[Oid, SnmpValue]]]:
        v2 = version == 1
        with self._lock:
            if pdu.kind == P_SET:
                return self._execute_set(v2, pdu, access)
            if pdu.kind == P_GET:
                status, index, result = self._get(v2, pdu.varbinds)
            elif pdu.kind == P_GETNEXT:
                status, index, result = self._getnext(v2, pdu.varbinds)
            else:
                status, index, result = self._getbulk(pdu)
        if status == NO_ERROR and self._too_big is not None and len(result) > self._too_big:
            return TOO_BIG, 0, []
        if status != NO_ERROR:
            return status, index, pdu.varbinds
        return NO_ERROR, 0, result

    def _get(self, v2: bool, varbinds: list[tuple[Oid, SnmpValue]]) -> tuple[int, int, list[tuple[Oid, SnmpValue]]]:
        result: list[tuple[Oid, SnmpValue]] = []
        for position, (oid, _) in enumerate(varbinds, start=1):
            value = self._objects.get(oid)
            if value is None:
                if not v2:
                    return NO_SUCH_NAME, position, []
                value = self._exceptions.get(oid) or self._missing(oid)
            result.append((oid, value))
        return NO_ERROR, 0, result

    def _missing(self, oid: Oid) -> SnmpValue:
        """`noSuchInstance` when the object (the OID without its last arc) has other instances."""
        parent = oid[:-1]
        index = bisect.bisect_left(self._keys, parent)
        has_sibling = index < len(self._keys) and self._keys[index][: len(parent)] == parent
        return NO_SUCH_INSTANCE if has_sibling else NO_SUCH_OBJECT

    def _next_key(self, oid: Oid) -> Oid | None:
        index = bisect.bisect_right(self._keys, oid)
        return self._keys[index] if index < len(self._keys) else None

    def _getnext(self, v2: bool, varbinds: list[tuple[Oid, SnmpValue]]) -> tuple[int, int, list[tuple[Oid, SnmpValue]]]:
        result: list[tuple[Oid, SnmpValue]] = []
        for position, (oid, _) in enumerate(varbinds, start=1):
            nxt = self._next_key(oid)
            if nxt is None:
                if not v2:
                    return NO_SUCH_NAME, position, []
                result.append((oid, END_OF_MIB_VIEW))
            else:
                result.append((nxt, self._objects[nxt]))
        return NO_ERROR, 0, result

    def _getbulk(self, pdu: Pdu) -> tuple[int, int, list[tuple[Oid, SnmpValue]]]:
        non_repeaters = max(0, min(pdu.first, len(pdu.varbinds)))
        repetitions = max(0, pdu.second)
        _, _, head = self._getnext(True, pdu.varbinds[:non_repeaters])
        result = list(head)
        current = [oid for oid, _ in pdu.varbinds[non_repeaters:]]
        for _ in range(repetitions):
            if not current:
                break
            row: list[tuple[Oid, SnmpValue]] = []
            for oid in current:
                nxt = self._next_key(oid)
                row.append((oid, END_OF_MIB_VIEW) if nxt is None else (nxt, self._objects[nxt]))
            result.extend(row)
            current = [oid for oid, _ in row]
            if all(value is END_OF_MIB_VIEW for _, value in row):
                break
        return NO_ERROR, 0, result

    def _execute_set(self, v2: bool, pdu: Pdu, access: str) -> tuple[int, int, list[tuple[Oid, SnmpValue]]]:
        if self._too_big is not None and len(pdu.varbinds) > self._too_big:
            return TOO_BIG, 0, []
        if self._fail_sets:
            status, index = self._fail_sets.pop(0)
            return status, index, pdu.varbinds
        if access != "read-write":
            return (NOT_WRITABLE if v2 else NO_SUCH_NAME), 1, pdu.varbinds
        for oid, value in pdu.varbinds:
            self._objects[oid] = value
            self._exceptions.pop(oid, None)
        self._keys = sorted(self._objects)
        return NO_ERROR, 0, pdu.varbinds


def _status_name(status: int) -> str:
    return {
        NO_ERROR: "ok",
        TOO_BIG: "tooBig",
        NO_SUCH_NAME: "noSuchName",
        GEN_ERR: "genErr",
        WRONG_VALUE: "wrongValue",
        COMMIT_FAILED: "commitFailed",
        NOT_WRITABLE: "notWritable",
    }.get(status, f"error-{status}")
