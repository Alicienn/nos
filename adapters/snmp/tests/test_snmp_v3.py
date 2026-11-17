"""Locked tests of SNMPv3 with USM (WP1116T): levels, algorithms, engine discovery, time window, secrets.

The tests run the adapter against `UsmSim`, defined below: the v1/v2c agent of `snmp_sim.SnmpSim` with
the SNMPv3 message format and the user-based security model added (RFC 3412 and RFC 3414: header,
engine discovery by a report, HMAC authentication, time window of 150 seconds; RFC 3826 for AES-CFB,
RFC 7860 for the SHA-2 family). It is written in pure Python with `hashlib` and `hmac`. The ciphers
(AES-CFB, DES-CBC) come from `cryptography`, imported only when an encrypted message is handled.
Key localization is checked against the vectors of RFC 3414 appendix A.3 before any agent starts.

Everything stays on the loopback side: UDP on `127.0.0.1` with ports chosen by the system, user names,
passwords and engine identities drawn at run time (the RFC vectors excepted), no external network,
no timing threshold (waits are bounded by large guards only).

Conventions fixed by these tests (the contract leaves them open; WP1116 must follow them):

* The settings are the ones of the contract: `version: "v3"`, `allow_weak_crypto`, `context_name`.
  The settings carry no key and no algorithm. The user name is the credentials `username`.
* `auth_key` and `priv_key` (credential secrets) are the pass phrases of the user, at least 8 bytes
  (RFC 3414); the adapter localizes them to the engine of the device. No `auth_key`: level
  `noAuthNoPriv`; `auth_key` alone: `authNoPriv`; both: `authPriv`; `priv_key` alone is a `VALIDATION` fault.
* Two optional credential secrets name the algorithms, since the settings cannot (the settings schema is
  fixed by the v1/v2c tests): `auth_protocol` (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`;
  default `sha256`) and `priv_protocol` (`des`, `aes128`, `aes192`, `aes256`; default `aes128`).
  The private key is localized with the hash of the authentication protocol.
* `md5`, `sha1` and `des` need `allow_weak_crypto: true`; without it `connect` gives a `VALIDATION` fault
  that names the algorithm and the setting, before any datagram is sent. A pass phrase shorter than
  8 bytes is a `VALIDATION` fault as well, before any datagram.
* The engine is discovered once per device (one report-eliciting request) and cached; a wrong key, an
  unknown user or a security level the agent does not accept give an `AUTH_FAILED` fault; for the level
  the message says "security level". A `notInTimeWindow` report makes the adapter adopt the boots and
  time of the engine and send the request again; the caller never sees it.
* Neither a pass phrase, nor a localized key, nor a key derived from the pass phrase appears in a fault
  message, a log record, the output of the process or the journal of the agent.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import logging
import re
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any

import pytest

from nos_adapter import FaultCode
from nos_adapter.testing import AdapterHarness
from nos_snmp.adapter import SnmpAdapter
from snmp_sim import (
    P_GET,
    P_GETBULK,
    P_GETNEXT,
    P_RESPONSE,
    P_SET,
    PDU_NAMES,
    T_INTEGER,
    T_OCTETS,
    T_SEQUENCE,
    Counter32,
    SnmpSim,
    _signed,
    _status_name,
    _tlv,
    decode_message,
    encode_message,
    encode_pdu,
    oid_text,
    parse_oid,
    read_tlv,
)

BASE = "1.3.6.1.3.99999"
ROOT = "nos-snmp-example:example-objects"
OID_HOST = f"{BASE}.1.1.0"
OID_LOCATION = f"{BASE}.1.2.0"

CODE = {name: int(getattr(FaultCode, name)) for name in ("TIMEOUT", "UNREACHABLE", "VALIDATION", "AUTH_FAILED")}

# ----- USM: algorithms and key localization (RFC 3414, RFC 3826, RFC 7860) ---------------------

AUTH_ALGORITHMS = {  # name: (hash, length of the authentication parameter in bytes)
    "md5": (hashlib.md5, 12),
    "sha1": (hashlib.sha1, 12),
    "sha224": (hashlib.sha224, 16),
    "sha256": (hashlib.sha256, 24),
    "sha384": (hashlib.sha384, 32),
    "sha512": (hashlib.sha512, 48),
}
AES_KEY_BYTES = {"aes128": 16, "aes192": 24, "aes256": 32}
LEVEL_NAMES = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}
TIME_WINDOW_SECONDS = 150
P_REPORT = 0xA8

# Report counters of RFC 3414 (usmStats).
STATS = {
    "unsupported-security-level": "1.3.6.1.6.3.15.1.1.1.0",
    "not-in-time-window": "1.3.6.1.6.3.15.1.1.2.0",
    "unknown-user": "1.3.6.1.6.3.15.1.1.3.0",
    "unknown-engine-id": "1.3.6.1.6.3.15.1.1.4.0",
    "wrong-digest": "1.3.6.1.6.3.15.1.1.5.0",
    "decryption-error": "1.3.6.1.6.3.15.1.1.6.0",
}

# RFC 3414 appendix A.3: password "maplesyrup", engine identity 00..02; (key from password, localized key).
RFC_ENGINE_ID = bytes.fromhex("000000000000000000000002")
RFC_PASSWORD = b"maplesyrup"
RFC_VECTORS = {
    "md5": ("9faf3283884e92834ebc9847d8edd963", "526f5eed9fcce26f8964c2930787d82b"),
    "sha1": ("9fb5cc0381497b3793528939ff788d5d79145211", "6695febc9288e36282235fc7151f128497b38f3f"),
}


def password_to_key(password: bytes, algorithm: str) -> bytes:
    """RFC 3414 A.2: hash one megabyte made of the repeated password."""
    hash_function = AUTH_ALGORITHMS[algorithm][0]
    stream = (password * (1048576 // len(password) + 1))[:1048576]
    return hash_function(stream).digest()


def localize(password: bytes, algorithm: str, engine_id: bytes) -> bytes:
    """RFC 3414 2.6: hash of the key, the engine identity and the key."""
    hash_function = AUTH_ALGORITHMS[algorithm][0]
    ku = password_to_key(password, algorithm)
    return hash_function(ku + engine_id + ku).digest()


def check_rfc_vectors() -> bool:
    """Assert that the key code of this file reproduces the RFC 3414 vectors; return True."""
    for algorithm, (ku, kul) in RFC_VECTORS.items():
        assert password_to_key(RFC_PASSWORD, algorithm).hex() == ku
        assert localize(RFC_PASSWORD, algorithm, RFC_ENGINE_ID).hex() == kul
    return True


def _aes_cfb(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    context = cipher.encryptor() if encrypt else cipher.decryptor()
    return context.update(data) + context.finalize()


def _des_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:  # older releases of the library
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    cipher = Cipher(TripleDES(key * 3), modes.CBC(iv))  # three equal keys: single DES
    context = cipher.encryptor() if encrypt else cipher.decryptor()
    return context.update(data) + context.finalize()


# ----- SNMPv3 message codec (RFC 3412) ---------------------------------------------------------


def _span(data: bytes, pos: int, tag: int | None = None) -> tuple[int, int, int]:
    """Bounds `(tag, start, end)` of the content of the TLV at `pos`; `ValueError` if malformed."""
    try:
        found = data[pos]
        size = data[pos + 1]
    except IndexError as error:
        raise ValueError("truncated") from error
    pos += 2
    if size & 0x80:
        count = size & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad length")
        size = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + size > len(data):
        raise ValueError("truncated")
    if tag is not None and found != tag:
        raise ValueError("unexpected tag")
    return found, pos, pos + size


@dataclass
class V3Message:
    msg_id: int
    flags: int
    engine_id: bytes
    boots: int
    time: int
    user: bytes
    auth: bytes
    priv: bytes
    auth_span: tuple[int, int]
    msg_data: bytes  # the TLV after the security parameters


def parse_v3(data: bytes) -> V3Message:
    _, start, _ = _span(data, 0, T_SEQUENCE)
    _, s, e = _span(data, start, T_INTEGER)
    if int.from_bytes(data[s:e], "big", signed=True) != 3:
        raise ValueError("not v3")
    _, header, header_end = _span(data, e, T_SEQUENCE)
    _, s, e = _span(data, header, T_INTEGER)
    msg_id = int.from_bytes(data[s:e], "big", signed=True)
    _, s, e = _span(data, e, T_INTEGER)
    _, s, e = _span(data, e, T_OCTETS)
    if e - s != 1:
        raise ValueError("bad flags")
    flags = data[s]
    _, s, e = _span(data, e, T_INTEGER)
    if int.from_bytes(data[s:e], "big", signed=True) != 3:
        raise ValueError("not usm")
    _, s, params_end = _span(data, header_end, T_OCTETS)
    _, p, _ = _span(data, s, T_SEQUENCE)
    _, s, e = _span(data, p, T_OCTETS)
    engine_id = data[s:e]
    _, s, e = _span(data, e, T_INTEGER)
    boots = int.from_bytes(data[s:e], "big", signed=True)
    _, s, e = _span(data, e, T_INTEGER)
    etime = int.from_bytes(data[s:e], "big", signed=True)
    _, s, e = _span(data, e, T_OCTETS)
    user = data[s:e]
    _, a_start, a_end = _span(data, e, T_OCTETS)
    _, s, e = _span(data, a_end, T_OCTETS)
    priv = data[s:e]
    _span(data, params_end)
    return V3Message(msg_id, flags, engine_id, boots, etime, user, data[a_start:a_end], priv, (a_start, a_end), data[params_end:])


def build_v3(
    msg_id: int, flags: int, engine_id: bytes, boots: int, etime: int, user: bytes, auth: bytes, priv: bytes, body: bytes
) -> bytes:
    usm = _tlv(
        T_SEQUENCE,
        _tlv(T_OCTETS, engine_id)
        + _tlv(T_INTEGER, _signed(boots))
        + _tlv(T_INTEGER, _signed(etime))
        + _tlv(T_OCTETS, user)
        + _tlv(T_OCTETS, auth)
        + _tlv(T_OCTETS, priv),
    )
    header = _tlv(
        T_SEQUENCE,
        _tlv(T_INTEGER, _signed(msg_id)) + _tlv(T_INTEGER, _signed(65000)) + _tlv(T_OCTETS, bytes([flags])) + _tlv(T_INTEGER, _signed(3)),
    )
    return _tlv(T_SEQUENCE, _tlv(T_INTEGER, _signed(3)) + header + _tlv(T_OCTETS, usm) + body)


@dataclass
class UsmUser:
    """A user of the agent: authentication and privacy algorithms with their pass phrases."""

    auth: str | None = None
    auth_password: str = ""
    priv: str | None = None
    priv_password: str = ""

    @property
    def level(self) -> int:
        return 3 if self.priv else 1 if self.auth else 0


# ----- the agent -------------------------------------------------------------------------------


class UsmSim(SnmpSim):
    """`SnmpSim` that also speaks SNMPv3 with USM. `users` maps a user name to a `UsmUser`.

    The journal gets one entry per v3 datagram: `version`, `pdu` (`get`, ..., or `discovery`), `user`,
    `security_level`, `engine_id`, `boots`, `time` (as received), `context_name`, `response` and
    `answered`. It never holds a pass phrase or a key.
    """

    def __init__(self, users: dict[str, UsmUser] | None = None, **kwargs: Any) -> None:
        check_rfc_vectors()
        super().__init__(users=users, **kwargs)
        self.engine_id_bytes = b"\x80\x00\x00\x00\x05" + secrets.token_bytes(8)
        self.engine_id = self.engine_id_bytes.hex()
        self._epoch = time.monotonic()
        self._salts = itertools.count(secrets.randbelow(1 << 20))
        self._user_keys: dict[bytes, dict[str, Any]] = {}
        for name, user in self.users.items():
            keys: dict[str, Any] = {}
            if user.auth:
                keys["auth"] = localize(user.auth_password.encode(), user.auth, self.engine_id_bytes)
                if user.priv:
                    keys["priv"] = localize(user.priv_password.encode(), user.auth, self.engine_id_bytes)
            self._user_keys[name.encode()] = keys

    def engine_time(self) -> int:
        return int(time.monotonic() - self._epoch)

    def restart_engine(self) -> None:
        """The engine restarts: the boots counter goes up and the engine time starts again from zero."""
        with self._lock:
            self.engine_boots += 1
            self._epoch = time.monotonic()

    # ----- serving -----------------------------------------------------------------------------

    def _handle(self, data: bytes) -> bytes | None:
        try:
            _, body, _ = read_tlv(data, 0)
            _, version, _ = read_tlv(body, 0)
        except ValueError:
            return super()._handle(data)
        if int.from_bytes(version, "big", signed=True) != 3:
            return super()._handle(data)
        if not self.v3:
            self._record(version="v3", pdu="refused-version", answered=False)
            return None
        return self._handle_v3(data)

    def _mac(self, algorithm: str, key: bytes, message: bytes) -> bytes:
        hash_function, size = AUTH_ALGORITHMS[algorithm]
        return hmac.new(key, message, hash_function).digest()[:size]

    def _seal(self, msg_id: int, level: int, name: bytes, scoped: bytes) -> bytes:
        """Build a message of the given level from the plain scoped PDU (`level`: 0, 1 or 3)."""
        user = self.users.get(name.decode("latin-1")) if name else None
        keys = self._user_keys.get(name, {})
        boots, etime = self.engine_boots, self.engine_time()
        body, priv_params = scoped, b""
        if level & 2:
            body, priv_params = self._encrypt(user, keys["priv"], boots, etime, scoped)
            body = _tlv(T_OCTETS, body)
        auth_params = b"\x00" * AUTH_ALGORITHMS[user.auth][1] if level & 1 else b""
        message = build_v3(msg_id, level, self.engine_id_bytes, boots, etime, name, auth_params, priv_params, body)
        if level & 1:
            start, end = parse_v3(message).auth_span
            mac = self._mac(user.auth, keys["auth"], message)
            message = message[:start] + mac + message[end:]
        return message

    def _encrypt(self, user: UsmUser, key: bytes, boots: int, etime: int, plain: bytes) -> tuple[bytes, bytes]:
        if user.priv == "des":
            salt = struct.pack(">II", boots, next(self._salts) & 0xFFFFFFFF)
            iv = bytes(a ^ b for a, b in zip(key[8:16], salt))
            padded = plain + b"\x00" * (-len(plain) % 8)
            return _des_cbc(key[:8], iv, padded, True), salt
        salt = secrets.token_bytes(8)
        return _aes_cfb(key[: AES_KEY_BYTES[user.priv]], struct.pack(">II", boots, etime) + salt, plain, True), salt

    def _decrypt(self, user: UsmUser, key: bytes, msg: V3Message, cipher: bytes) -> bytes:
        if len(msg.priv) != 8:
            raise ValueError("bad salt")
        if user.priv == "des":
            if len(cipher) % 8:
                raise ValueError("bad length")
            iv = bytes(a ^ b for a, b in zip(key[8:16], msg.priv))
            return _des_cbc(key[:8], iv, cipher, False)
        iv = struct.pack(">II", msg.boots & 0xFFFFFFFF, msg.time & 0xFFFFFFFF) + msg.priv
        return _aes_cfb(key[: AES_KEY_BYTES[user.priv]], iv, cipher, False)

    def _scoped(self, context_name: bytes, pdu: bytes) -> bytes:
        return _tlv(T_SEQUENCE, _tlv(T_OCTETS, self.engine_id_bytes) + _tlv(T_OCTETS, context_name) + pdu)

    def _report(self, msg: V3Message, kind: str, level: int, base: dict[str, Any], request_id: int = 0) -> bytes:
        pdu = encode_pdu(P_REPORT, request_id, 0, 0, [(parse_oid(STATS[kind]), Counter32(1))])
        self._record(**base, response=kind, answered=True)
        return self._seal(msg.msg_id, level, msg.user, self._scoped(b"", pdu))

    def _handle_v3(self, data: bytes) -> bytes | None:
        try:
            msg = parse_v3(data)
        except ValueError:
            self._record(version="v3", pdu="malformed", answered=False)
            return None
        level = msg.flags & 3
        base: dict[str, Any] = {
            "version": "v3",
            "pdu": "report-request",
            "user": msg.user.decode("latin-1"),
            "security_level": LEVEL_NAMES.get(level, "invalid"),
            "engine_id": msg.engine_id.hex(),
            "boots": msg.boots,
            "time": msg.time,
        }
        if level not in LEVEL_NAMES:
            self._record(**base, response="malformed", answered=False)
            return None
        if self._silent:
            self._record(**base, response="silent", answered=False)
            return None
        if not msg.engine_id or msg.engine_id != self.engine_id_bytes:
            base["pdu"] = "discovery"
            return self._report(msg, "unknown-engine-id", 0, base, self._peek_request_id(msg))
        user = self.users.get(msg.user.decode("latin-1"))
        if user is None:
            return self._report(msg, "unknown-user", 0, base, self._peek_request_id(msg))
        if level != user.level:
            return self._report(msg, "unsupported-security-level", 0, base, self._peek_request_id(msg))
        keys = self._user_keys[msg.user]
        if level & 1:
            copy = bytearray(data)
            start, end = msg.auth_span
            copy[start:end] = b"\x00" * (end - start)
            expected = self._mac(user.auth, keys["auth"], bytes(copy))
            if not hmac.compare_digest(expected, msg.auth):
                return self._report(msg, "wrong-digest", 0, base, self._peek_request_id(msg))
            with self._lock:
                boots_now, time_now = self.engine_boots, self.engine_time()
            if msg.boots != boots_now or abs(msg.time - time_now) > TIME_WINDOW_SECONDS:
                return self._report(msg, "not-in-time-window", 1, base, self._peek_request_id(msg))
        try:
            plain = msg.msg_data
            if level & 2:
                _, s, e = _span(plain, 0, T_OCTETS)
                plain = self._decrypt(user, keys["priv"], msg, plain[s:e])
            _, s, e = _span(plain, 0, T_SEQUENCE)
            _, cs, ce = _span(plain, s, T_OCTETS)
            _, ns, ne = _span(plain, ce, T_OCTETS)
            context_name = plain[ns:ne]
            _, _, pdu = decode_message(encode_message(1, b"", plain[ne:e]))
            if pdu is None:
                raise ValueError("no pdu")
        except (ValueError, IndexError):
            return self._report(msg, "decryption-error", 0, base)
        base["context_name"] = context_name.decode("latin-1")
        base["request_id"] = pdu.request_id
        base["oids"] = [oid_text(o) for o, _ in pdu.varbinds]
        base["pdu"] = PDU_NAMES.get(pdu.kind, "unknown")
        if pdu.kind not in (P_GET, P_GETNEXT, P_GETBULK, P_SET):
            self._record(**base, response="ignored", answered=False)
            return None
        status, index, varbinds = self._execute(1, pdu, "read-write")
        self._record(**base, response=_status_name(status), answered=True)
        answer = encode_pdu(P_RESPONSE, pdu.request_id, status, index, varbinds if status == 0 else pdu.varbinds)
        return self._seal(msg.msg_id, level, msg.user, self._scoped(context_name, answer))

    def _peek_request_id(self, msg: V3Message) -> int:
        """Request identifier of a request sent in clear text, else 0 (RFC 3412)."""
        try:
            _, s, e = _span(msg.msg_data, 0, T_SEQUENCE)
            _, _, ce = _span(msg.msg_data, s, T_OCTETS)
            _, _, ne = _span(msg.msg_data, ce, T_OCTETS)
            _, _, pdu = decode_message(encode_message(1, b"", msg.msg_data[ne:e]))
            return pdu.request_id if pdu else 0
        except (ValueError, IndexError):
            return 0


# ----- helpers ---------------------------------------------------------------------------------


@pytest.fixture
def usm_sim_factory():
    """Return `make(**kwargs)` giving a started `UsmSim` on loopback; every agent is stopped at teardown."""
    made: list[UsmSim] = []

    def make(**kwargs: Any) -> UsmSim:
        sim = UsmSim(**kwargs)
        sim.start()
        made.append(sim)
        return sim

    yield make
    for sim in made:
        sim.stop()


def objects(host: str, location: str = "lab") -> dict[str, Any]:
    return {OID_HOST: host, OID_LOCATION: location}


def phrase(rand, tag: str = "key") -> str:
    """A fresh random pass phrase of 16 characters or more."""
    return f"{tag}-{rand(6)}"


def new_user(rand, auth: str | None = None, priv: str | None = None) -> UsmUser:
    return UsmUser(
        auth=auth,
        auth_password=phrase(rand, "auth") if auth else "",
        priv=priv,
        priv_password=phrase(rand, "priv") if priv else "",
    )


def credentials_of(user: UsmUser, protocols: bool = True) -> dict[str, bytes]:
    """The credential secrets that go with `user`; `protocols=False` leaves the defaults to the adapter."""
    out: dict[str, bytes] = {}
    if user.auth:
        out["auth_key"] = user.auth_password.encode()
        if protocols:
            out["auth_protocol"] = user.auth.encode()
    if user.priv:
        out["priv_key"] = user.priv_password.encode()
        if protocols:
            out["priv_protocol"] = user.priv.encode()
    return out


def serving() -> AdapterHarness:
    return AdapterHarness(SnmpAdapter())


async def connect_v3(h, sim, name, secret_map, device="dev1", **settings):
    merged = {"version": "v3", "timeout_s": 5, "retries": 0}
    merged.update(settings)
    return await h.connect(device, sim.address[0], sim.address[1], merged, username=name, secrets=secret_map)


def fault_of(*responses):
    """The fault of the first response that has one, or None."""
    for response in responses:
        if response.HasField("fault"):
            return response.fault
    return None


async def read_host(h, device="dev1") -> str:
    """Read the configuration of `device` and return the host name object."""
    answer = await h.get_config(device)
    assert not answer.HasField("fault"), answer.fault.message
    return json.loads(answer.data_json)[ROOT]["example-host-name"]


async def works(h, sim, name, user, host, device="dev1", protocols=True, **settings):
    """Connect `device` with `user`, read it and check the host name."""
    answer = await connect_v3(h, sim, name, credentials_of(user, protocols), device, **settings)
    assert not answer.HasField("fault"), answer.fault.message
    assert await read_host(h, device) == host


def requests(sim, kinds=("get", "getnext", "getbulk")):
    return [e for e in sim.pdu_journal() if e["version"] == "v3" and e["pdu"] in kinds]


def discoveries(sim):
    return [e for e in sim.pdu_journal() if e["pdu"] == "discovery"]


def leaks(haystack: str, passwords: list[str], engine_ids: list[bytes]) -> list[str]:
    """Every pass phrase, derived key and localized key (hexadecimal) found in `haystack`."""
    text = haystack.lower()
    found = []
    for password in passwords:
        raw = password.encode()
        needles = {password.lower(), raw.hex()}
        for algorithm in AUTH_ALGORITHMS:
            needles.add(password_to_key(raw, algorithm).hex())
            for engine_id in engine_ids:
                needles.add(localize(raw, algorithm, engine_id).hex())
        found.extend(n for n in sorted(needles) if n in text)
    return found


# ----- levels and algorithms -------------------------------------------------------------------


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_auth_priv_get_config_works_with_sha_and_aes128(usm_sim_factory, rand, run):
    assert check_rfc_vectors()
    host_a, host_b = "host-" + rand(4), "host-" + rand(4)
    name_a, name_b = "ua" + rand(4), "ub" + rand(4)
    default_user = new_user(rand, "sha256", "aes128")
    sha1_user = new_user(rand, "sha1", "aes128")
    sim_a = usm_sim_factory(users={name_a: default_user}, objects=objects(host_a))
    sim_b = usm_sim_factory(users={name_b: sha1_user}, objects=objects(host_b))

    async def go():
        async with serving() as h:
            # No algorithm named: the strong defaults, no weak-crypto opt-in needed.
            await works(h, sim_a, name_a, default_user, host_a, device="strong", protocols=False)
            # SHA-1 with AES-128 is a weak combination: it works with the explicit opt-in.
            await works(h, sim_b, name_b, sha1_user, host_b, device="weak", allow_weak_crypto=True)

    run(go())
    for sim, name in ((sim_a, name_a), (sim_b, name_b)):
        assert requests(sim)
        assert {e["security_level"] for e in requests(sim)} == {"authPriv"}
        assert {e["user"] for e in requests(sim)} == {name}
        assert all(e["response"] == "ok" for e in requests(sim))


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_auth_no_priv_works(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256")
    sim = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host)
            assert await read_host(h) == host

    run(go())
    assert requests(sim)
    assert {e["security_level"] for e in requests(sim)} == {"authNoPriv"}


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_no_auth_no_priv_works(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand)
    sim = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host)

    run(go())
    assert requests(sim)
    assert {e["security_level"] for e in requests(sim)} == {"noAuthNoPriv"}
    assert {e["user"] for e in requests(sim)} == {name}


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_sha2_family_is_supported(usm_sim_factory, rand, run):
    hosts = {algorithm: "host-" + rand(4) for algorithm in ("sha224", "sha256", "sha384", "sha512")}
    sims = {}
    users = {}
    for algorithm, host in hosts.items():
        users[algorithm] = (f"u{algorithm}{rand(2)}", new_user(rand, algorithm, "aes128"))
        name, user = users[algorithm]
        sims[algorithm] = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            for algorithm, host in hosts.items():
                name, user = users[algorithm]
                await works(h, sims[algorithm], name, user, host, device=algorithm)

    run(go())
    for algorithm, sim in sims.items():
        assert requests(sim), algorithm
        assert {e["security_level"] for e in requests(sim)} == {"authPriv"}, algorithm


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_aes192_and_aes256_are_supported(usm_sim_factory, rand, run):
    cases = {"aes192": "sha256", "aes256": "sha512"}
    sims, users, hosts = {}, {}, {}
    for cipher, auth in cases.items():
        hosts[cipher] = "host-" + rand(4)
        users[cipher] = (f"u{cipher}{rand(2)}", new_user(rand, auth, cipher))
        sims[cipher] = usm_sim_factory(users={users[cipher][0]: users[cipher][1]}, objects=objects(hosts[cipher]))

    async def go():
        async with serving() as h:
            for cipher in cases:
                name, user = users[cipher]
                await works(h, sims[cipher], name, user, hosts[cipher], device=cipher)

    run(go())
    for cipher, sim in sims.items():
        assert requests(sim), cipher
        assert {e["security_level"] for e in requests(sim)} == {"authPriv"}, cipher


# exigence: BRIEF-SEC-1
def test_md5_and_des_are_refused_unless_allow_weak_crypto(usm_sim_factory, rand, run):
    cases = {  # label: (user, pattern of the algorithm in the message)
        "md5": (new_user(rand, "md5", "aes128"), r"md5"),
        "sha1": (new_user(rand, "sha1", "aes128"), r"sha-?1\b"),
        "des": (new_user(rand, "sha256", "des"), r"\bdes\b"),
    }
    host = "host-" + rand(4)
    names = {label: f"u{label}{rand(2)}" for label in cases}
    sim = usm_sim_factory(users={names[label]: case[0] for label, case in cases.items()}, objects=objects(host))

    async def go():
        async with serving() as h:
            for label, (user, pattern) in cases.items():
                refused = await connect_v3(h, sim, names[label], credentials_of(user), device=label)
                assert refused.HasField("fault"), label
                assert refused.fault.code == CODE["VALIDATION"], (label, refused.fault.message)
                lowered = refused.fault.message.lower()
                assert re.search(pattern, lowered), refused.fault.message
                assert "allow_weak_crypto" in lowered, refused.fault.message
                for password in (user.auth_password, user.priv_password):
                    assert password not in refused.fault.message
                still = await connect_v3(h, sim, names[label], credentials_of(user), device=label, allow_weak_crypto=False)
                assert still.fault.code == CODE["VALIDATION"], label
            assert sim.pdu_journal() == [], "a refused algorithm must not reach the network"
            for label, (user, _) in cases.items():
                await works(h, sim, names[label], user, host, device=label, allow_weak_crypto=True)

    run(go())
    assert {e["user"] for e in requests(sim)} == set(names.values())


# ----- failures --------------------------------------------------------------------------------


# exigence: BRIEF-SEC-5
def test_wrong_auth_key_gives_auth_failed_without_leaking_the_key(usm_sim_factory, rand, run, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    wrong = UsmUser("sha256", phrase(rand, "bad"), "aes128", user.priv_password)
    sim = usm_sim_factory(users={name: user}, objects=objects(host))
    messages: list[str] = []

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host, device="good")
            bad = await connect_v3(h, sim, name, credentials_of(wrong), device="bad")
            fault = fault_of(bad, await h.get_config("bad"))
            assert fault is not None
            assert fault.code == CODE["AUTH_FAILED"], fault.message
            assert fault.message
            assert not any(ord(ch) < 32 for ch in fault.message)
            messages.append(fault.message)

    run(go())
    out, err = capfd.readouterr()
    haystack = "\n".join(messages + [caplog.text, out, err, json.dumps(sim.pdu_journal())])
    assert leaks(haystack, [user.auth_password, user.priv_password, wrong.auth_password], [sim.engine_id_bytes]) == []
    assert any(e["response"] == "wrong-digest" for e in sim.pdu_journal())


# exigence: NSO-DEVICE-AUTHGROUP-02
def test_wrong_user_gives_auth_failed(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    stranger = "x" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    sim = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host, device="good")
            bad = await connect_v3(h, sim, stranger, credentials_of(user), device="bad")
            fault = fault_of(bad, await h.get_config("bad"))
            assert fault is not None
            assert fault.code == CODE["AUTH_FAILED"], fault.message
            assert user.auth_password not in fault.message

    run(go())
    assert any(e["response"] == "unknown-user" and e["user"] == stranger for e in sim.pdu_journal())


# ----- engine, time -----------------------------------------------------------------------------


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_engine_id_is_discovered_and_cached_per_device(usm_sim_factory, rand, run):
    host_a, host_b, name = "host-" + rand(4), "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    sim_a = usm_sim_factory(users={name: user}, objects=objects(host_a))
    sim_b = usm_sim_factory(users={name: user}, objects=objects(host_b))
    assert sim_a.engine_id_bytes != sim_b.engine_id_bytes

    async def go():
        async with serving() as h:
            await works(h, sim_a, name, user, host_a, device="a")
            for _ in range(3):
                assert await read_host(h, "a") == host_a
            assert len(discoveries(sim_a)) == 1
            await works(h, sim_b, name, user, host_b, device="b")
            assert await read_host(h, "b") == host_b
            assert await read_host(h, "a") == host_a

    run(go())
    assert len(discoveries(sim_a)) == 1
    assert len(discoveries(sim_b)) == 1
    for sim in (sim_a, sim_b):
        assert len(requests(sim)) >= 4
        assert {e["engine_id"] for e in requests(sim)} == {sim.engine_id_bytes.hex()}


# exigence: BRIEF-TEST-6
def test_time_window_resync_after_the_engine_restarts(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    sim = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host)
            assert sim.engine_boots == 1
            sim.restart_engine()
            assert sim.engine_boots == 2
            sim.clear_journal()
            assert await read_host(h) == host
            assert await read_host(h) == host

    run(go())
    journal = sim.pdu_journal()
    assert any(e["response"] == "not-in-time-window" for e in journal)
    answered = [e for e in requests(sim) if e["response"] == "ok"]
    assert answered and {e["boots"] for e in answered} == {2}
    assert journal[-1]["response"] == "ok"


# ----- secrets ----------------------------------------------------------------------------------


# exigence: BRIEF-SEC-5
def test_keys_come_from_credentials_only_never_from_settings(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    sim = usm_sim_factory(users={name: user}, objects=objects(host))
    inline = phrase(rand, "inline")

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host)
            before = len(sim.pdu_journal())
            for key in ("auth_key", "priv_key", "auth_password", "password"):
                answer = await h.connect(
                    "inline",
                    sim.address[0],
                    sim.address[1],
                    {"version": "v3", key: inline},
                    username=name,
                    secrets=credentials_of(user),
                )
                assert answer.fault.code == CODE["VALIDATION"], key
                assert key in answer.fault.message
                assert inline not in answer.fault.message
            only_priv = credentials_of(user)
            del only_priv["auth_key"]
            answer = await connect_v3(h, sim, name, only_priv, device="half")
            assert answer.fault.code == CODE["VALIDATION"], answer.fault.message
            nameless = await h.connect(
                "nameless", sim.address[0], sim.address[1], {"version": "v3"}, username="", secrets=credentials_of(user)
            )
            assert nameless.fault.code == CODE["AUTH_FAILED"]
            assert len(sim.pdu_journal()) == before, "a refused configuration must not reach the network"

    run(go())


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_security_level_mismatch_is_reported_as_a_clear_fault(usm_sim_factory, rand, run):
    host = "host-" + rand(4)
    strong_name, plain_name = "us" + rand(4), "up" + rand(4)
    strong = new_user(rand, "sha256", "aes128")
    plain = new_user(rand)
    sim = usm_sim_factory(users={strong_name: strong, plain_name: plain}, objects=objects(host))
    wrong_key = UsmUser("sha256", phrase(rand, "bad"), "aes128", strong.priv_password)

    async def go():
        async with serving() as h:
            await works(h, sim, strong_name, strong, host, device="good")
            # The agent user needs authPriv; the manager offers authNoPriv only.
            low = UsmUser("sha256", strong.auth_password)
            first = await connect_v3(h, sim, strong_name, credentials_of(low), device="low")
            fault = fault_of(first, await h.get_config("low"))
            assert fault is not None
            assert fault.code == CODE["AUTH_FAILED"], fault.message
            assert "security level" in fault.message.lower(), fault.message
            # The agent user has no keys; the manager offers authPriv.
            high = new_user(rand, "sha256", "aes128")
            second = await connect_v3(h, sim, plain_name, credentials_of(high), device="high")
            other = fault_of(second, await h.get_config("high"))
            assert other is not None
            assert other.code == CODE["AUTH_FAILED"], other.message
            assert "security level" in other.message.lower(), other.message
            # A wrong key is a different fault, so that the operator is not sent after the wrong thing.
            third = await connect_v3(h, sim, strong_name, credentials_of(wrong_key), device="key")
            wrong = fault_of(third, await h.get_config("key"))
            assert wrong is not None and wrong.code == CODE["AUTH_FAILED"]
            assert "security level" not in wrong.message.lower()
            assert wrong.message != fault.message

    run(go())
    assert {e["response"] for e in sim.pdu_journal() if e["response"] != "ok"} >= {"unsupported-security-level"}


# exigence: BRIEF-SEC-5
def test_localized_keys_and_passwords_never_appear_in_logs(usm_sim_factory, rand, run, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    host, name = "host-" + rand(4), "u" + rand(4)
    user = new_user(rand, "sha256", "aes256")
    bad = UsmUser("sha256", phrase(rand, "bad"), "aes256", phrase(rand, "worse"))
    sim = usm_sim_factory(users={name: user}, objects=objects(host))
    messages: list[str] = []

    async def go():
        async with serving() as h:
            await works(h, sim, name, user, host, device="good")
            assert (await h.fingerprint("good")).value
            sim.restart_engine()
            assert await read_host(h, "good") == host
            failed = await connect_v3(h, sim, name, credentials_of(bad), device="bad")
            fault = fault_of(failed, await h.get_config("bad"))
            assert fault is not None and fault.code == CODE["AUTH_FAILED"]
            messages.append(fault.message)
            refused = await connect_v3(h, sim, name, credentials_of(user), device="weak", allow_weak_crypto="yes")
            messages.append(refused.fault.message)

    run(go())
    out, err = capfd.readouterr()
    haystack = "\n".join(messages + [caplog.text, out, err, json.dumps(sim.pdu_journal())])
    found = leaks(
        haystack,
        [user.auth_password, user.priv_password, bad.auth_password, bad.priv_password],
        [sim.engine_id_bytes],
    )
    assert found == []


# exigence: BRIEF-SEC-1
def test_minimum_password_length_of_eight_is_enforced(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    short_auth = UsmUser("sha256", rand(4)[:7], "aes128", phrase(rand, "priv"))
    short_priv = UsmUser("sha256", phrase(rand, "auth"), "aes128", rand(4)[:7])
    exact = UsmUser("sha256", rand(4), "aes128", rand(4))
    assert len(short_auth.auth_password) == len(short_priv.priv_password) == 7
    assert len(exact.auth_password) == len(exact.priv_password) == 8
    refusing = usm_sim_factory(users={name: short_auth}, objects=objects(host))
    accepting = usm_sim_factory(users={name: exact}, objects=objects(host))

    async def go():
        async with serving() as h:
            for label, user in (("auth", short_auth), ("priv", short_priv)):
                answer = await connect_v3(h, refusing, name, credentials_of(user), device=label)
                assert answer.HasField("fault"), label
                assert answer.fault.code == CODE["VALIDATION"], (label, answer.fault.message)
                assert "8" in answer.fault.message
                assert user.auth_password not in answer.fault.message
                assert user.priv_password not in answer.fault.message
            assert refusing.pdu_journal() == [], "a refused pass phrase must not reach the network"
            await works(h, accepting, name, exact, host, device="exact")

    run(go())


# ----- context, coexistence ---------------------------------------------------------------------


# exigence: NSO-DEVICE-AUTHGROUP-08
def test_context_name_is_sent_when_configured(usm_sim_factory, rand, run):
    host, name = "host-" + rand(4), "u" + rand(4)
    context = "ctx-" + rand(4)
    user = new_user(rand, "sha256", "aes128")
    with_context = usm_sim_factory(users={name: user}, objects=objects(host))
    without = usm_sim_factory(users={name: user}, objects=objects(host))

    async def go():
        async with serving() as h:
            await works(h, with_context, name, user, host, device="named", context_name=context)
            await works(h, without, name, user, host, device="plain")

    run(go())
    assert requests(with_context)
    assert {e["context_name"] for e in requests(with_context)} == {context}
    assert requests(without)
    assert {e["context_name"] for e in requests(without)} == {""}


# exigence: NSO-DEVICE-NEDID-01
def test_v3_and_v2c_devices_coexist_in_one_process(usm_sim_factory, rand, run):
    host_old, host_new, name = "host-" + rand(4), "host-" + rand(4), "u" + rand(4)
    community = "c" + rand(8)
    user = new_user(rand, "sha256", "aes128")
    old = usm_sim_factory(communities=[community], objects=objects(host_old))
    new = usm_sim_factory(users={name: user}, objects=objects(host_new))

    async def go():
        async with serving() as h:
            answer = await h.connect(
                "old",
                old.address[0],
                old.address[1],
                {"version": "v2c", "timeout_s": 5, "retries": 0},
                secrets={"community": community.encode()},
            )
            assert not answer.HasField("fault"), answer.fault.message
            await works(h, new, name, user, host_new, device="new")
            for _ in range(2):
                assert await read_host(h, "old") == host_old
                assert await read_host(h, "new") == host_new

    run(go())
    assert {e["version"] for e in old.pdu_journal()} == {"v2c"}
    assert {e["version"] for e in new.pdu_journal()} == {"v3"}
    assert len(requests(new)) >= 2
    assert {e["security_level"] for e in requests(new)} == {"authPriv"}

