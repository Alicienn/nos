"""SNMPv3 user-based security model (WP1116): RFC 3412 messages, RFC 3414 USM, RFC 3826 AES, RFC 7860 SHA-2.

`build_security` turns the credentials and the settings into an immutable `UsmSecurity` (user, level, algorithms,
pass-phrase keys). `UsmClient` is the per-device state machine used by `SnmpSession`: engine discovery (cached),
key localization, time window synchronization, authentication and privacy of requests, and verification of answers.

Secrets: a pass phrase, the key derived from it and a localized key are held only in `UsmSecurity` and `UsmClient`;
their `repr` hides them, they are never logged, put in a fault message or sent. Everything received from the network
is untrusted: lengths are bounded, a datagram that is not valid or not authentic is dropped (never an exception).
The AES key of a hash that is too short (AES-192 or AES-256 with SHA-1 or SHA-224) is extended by repeatedly
appending the hash of the key so far (the method of Blumenthal, draft-blumenthal-aes-usm).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import time
from dataclasses import dataclass
from nos_adapter import AuthFailed, RejectedByDevice, ValidationFailed
from nos_snmp.config import SnmpCredentials, SnmpSettings
from nos_snmp.snmp_client import (
    T_INTEGER,
    T_OCTETS,
    T_SEQUENCE,
    BerError,
    Reply,
    _expect,
    _integer,
    _tlv,
    decode_pdu,
    oid_text,
)

STRONG_AUTH = ("sha256", "sha384", "sha512")
STRONG_PRIV = ("aes128", "aes192", "aes256")
WEAK_ALGORITHMS = ("md5", "sha1", "des", "3des")

HASHES = {  # name: (hash function, length of the authentication parameter in bytes)
    "md5": (hashlib.md5, 12),
    "sha1": (hashlib.sha1, 12),
    "sha224": (hashlib.sha224, 16),
    "sha256": (hashlib.sha256, 24),
    "sha384": (hashlib.sha384, 32),
    "sha512": (hashlib.sha512, 48),
}
AES_KEY_BYTES = {"aes128": 16, "aes192": 24, "aes256": 32}

FLAG_AUTH, FLAG_PRIV, FLAG_REPORTABLE = 1, 2, 4
USM_MODEL = 3
MSG_MAX_SIZE = 65507
PASSWORD_STREAM_BYTES = 1048576
MAX_ENGINE_ID_BYTES = 32
MAX_USER_BYTES = 32
MAX_SALT_BYTES = 8
PDU_REPORT = 0xA8
TIME_MODULUS = 0x7FFFFFFF

REPORT_KINDS = {  # usmStats and snmpEngine counters of RFC 3414 and RFC 3412
    "1.3.6.1.6.3.15.1.1.1.0": "security-level",
    "1.3.6.1.6.3.15.1.1.2.0": "time-window",
    "1.3.6.1.6.3.15.1.1.3.0": "unknown-user",
    "1.3.6.1.6.3.15.1.1.4.0": "unknown-engine",
    "1.3.6.1.6.3.15.1.1.5.0": "wrong-digest",
    "1.3.6.1.6.3.15.1.1.6.0": "decryption",
}


# ----- algorithm policy ---------------------------------------------------------------------------


# Shown in messages in capitals: the server hides every secret value in a fault, and the protocol names
# arrive as credential secrets.
DISPLAY_NAMES = {"md5": "MD5", "sha1": "SHA-1", "des": "DES", "3des": "3DES"}


def check_algorithms(auth: str, priv: str, allow_weak_crypto: bool) -> None:
    """Raise `ValidationFailed` when a weak algorithm is chosen without the explicit opt-in."""
    if allow_weak_crypto:
        return
    for kind, name in (("authentication", auth), ("privacy", priv)):
        if name in WEAK_ALGORITHMS:
            raise ValidationFailed(
                f"the SNMPv3 {kind} protocol {DISPLAY_NAMES[name]} is weak; set allow_weak_crypto to true to use it"
            )


# ----- keys (RFC 3414 section 2.6 and appendix A.2) ----------------------------------------------


def password_to_key(password: bytes, algorithm: str) -> bytes:
    """Hash one megabyte made of the repeated pass phrase."""
    stream = (password * (PASSWORD_STREAM_BYTES // len(password) + 1))[:PASSWORD_STREAM_BYTES]
    return HASHES[algorithm][0](stream).digest()


def localize_key(key: bytes, algorithm: str, engine_id: bytes) -> bytes:
    """Bind a key derived from a pass phrase to an authoritative engine."""
    return HASHES[algorithm][0](key + engine_id + key).digest()


def _extend(key: bytes, algorithm: str, size: int) -> bytes:
    while len(key) < size:
        key += HASHES[algorithm][0](key).digest()
    return key[:size]


# ----- security parameters ------------------------------------------------------------------------


class UsmSecurity:
    """What the user is and how its messages are protected. Holds the keys derived from the pass phrases."""

    __slots__ = ("user", "auth", "priv", "context_name", "_auth_ku", "_priv_ku")

    def __init__(self, user: bytes, auth: str | None, priv: str | None, auth_key: bytes, priv_key: bytes, context: bytes) -> None:
        self.user = user
        self.auth = auth
        self.priv = priv
        self.context_name = context
        self._auth_ku = password_to_key(auth_key, auth) if auth else b""
        self._priv_ku = password_to_key(priv_key, auth) if priv and auth else b""

    @property
    def flags(self) -> int:
        """The security level as message flags: 0 noAuthNoPriv, 1 authNoPriv, 3 authPriv."""
        return (FLAG_AUTH if self.auth else 0) | (FLAG_PRIV if self.priv else 0)

    def localized(self, engine_id: bytes) -> tuple[bytes, bytes]:
        """The authentication key and the privacy key bound to `engine_id` (empty when not used)."""
        auth_key = localize_key(self._auth_ku, self.auth, engine_id) if self.auth else b""
        priv_key = b""
        if self.priv and self.auth:
            priv_key = localize_key(self._priv_ku, self.auth, engine_id)
            if self.priv in AES_KEY_BYTES:
                priv_key = _extend(priv_key, self.auth, AES_KEY_BYTES[self.priv])
        return auth_key, priv_key

    def __repr__(self) -> str:
        return f"UsmSecurity(user={self.user!r}, auth={self.auth}, priv={self.priv}, keys=***)"


def build_security(credentials: SnmpCredentials, settings: SnmpSettings) -> UsmSecurity:
    """Build the USM parameters of the user; refuse weak algorithms unless `allow_weak_crypto` (before any packet)."""
    auth = credentials.auth_protocol if credentials.auth_key else None
    priv = credentials.priv_protocol if credentials.priv_key else None
    check_algorithms(auth or "", priv or "", settings.allow_weak_crypto)
    return UsmSecurity(
        credentials.user.encode("utf-8"),
        auth,
        priv,
        credentials.auth_key,
        credentials.priv_key,
        settings.context_name.encode("utf-8"),
    )


# ----- ciphers ------------------------------------------------------------------------------------


def _cipher(algorithm: str, key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    """AES-CFB128 (RFC 3826) or single DES-CBC (RFC 3414) with the `cryptography` package."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if algorithm == "des":
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:  # older releases of the library
            from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
        cipher = Cipher(TripleDES(key * 3), modes.CBC(iv))  # three equal keys: single DES
    else:
        try:
            from cryptography.hazmat.decrepit.ciphers.modes import CFB
        except ImportError:  # older releases of the library
            CFB = modes.CFB
        cipher = Cipher(algorithms.AES(key), CFB(iv))
    context = cipher.encryptor() if encrypt else cipher.decryptor()
    return context.update(data) + context.finalize()


# ----- message codec (RFC 3412) -------------------------------------------------------------------


@dataclass
class _Message:
    msg_id: int
    flags: int
    model: int
    engine_id: bytes
    boots: int
    time: int
    user: bytes
    auth: bytes
    auth_span: tuple[int, int]
    priv: bytes
    body: int  # offset of msgData


def _unsigned(data: bytes, start: int, stop: int) -> int:
    if not 0 < stop - start <= 5:
        raise BerError("bad integer")
    value = int.from_bytes(data[start:stop], "big", signed=True)
    if value < 0:
        raise BerError("negative integer")
    return value


def parse_message(data: bytes) -> _Message:
    """Decode the header and the security parameters of an SNMPv3 message; raise `BerError` when malformed."""
    pos, end = _expect(data, 0, len(data), T_SEQUENCE)
    start, stop = _expect(data, pos, end, T_INTEGER)
    if _unsigned(data, start, stop) != 3:
        raise BerError("not SNMPv3")
    header, header_end = _expect(data, stop, end, T_SEQUENCE)
    start, stop = _expect(data, header, header_end, T_INTEGER)
    msg_id = _unsigned(data, start, stop)
    _, stop = _expect(data, stop, header_end, T_INTEGER)
    start, stop = _expect(data, stop, header_end, T_OCTETS)
    if stop - start != 1:
        raise BerError("bad flags")
    flags = data[start]
    start, stop = _expect(data, stop, header_end, T_INTEGER)
    model = _unsigned(data, start, stop)
    start, params_end = _expect(data, header_end, end, T_OCTETS)
    inner, inner_end = _expect(data, start, params_end, T_SEQUENCE)
    start, stop = _expect(data, inner, inner_end, T_OCTETS)
    engine_id = data[start:stop]
    start, stop = _expect(data, stop, inner_end, T_INTEGER)
    boots = _unsigned(data, start, stop)
    start, stop = _expect(data, stop, inner_end, T_INTEGER)
    engine_time = _unsigned(data, start, stop)
    start, stop = _expect(data, stop, inner_end, T_OCTETS)
    user = data[start:stop]
    a_start, a_stop = _expect(data, stop, inner_end, T_OCTETS)
    start, stop = _expect(data, a_stop, inner_end, T_OCTETS)
    priv = data[start:stop]
    if len(engine_id) > MAX_ENGINE_ID_BYTES or len(user) > MAX_USER_BYTES or len(priv) > MAX_SALT_BYTES:
        raise BerError("parameter too long")
    return _Message(msg_id, flags, model, engine_id, boots, engine_time, user, data[a_start:a_stop], (a_start, a_stop), priv, params_end)


def _build_message(
    msg_id: int, flags: int, engine_id: bytes, boots: int, engine_time: int, user: bytes, auth: bytes, priv: bytes, body: bytes
) -> bytes:
    params = _tlv(
        T_SEQUENCE,
        _tlv(T_OCTETS, engine_id)
        + _integer(boots)
        + _integer(engine_time)
        + _tlv(T_OCTETS, user)
        + _tlv(T_OCTETS, auth)
        + _tlv(T_OCTETS, priv),
    )
    header = _tlv(T_SEQUENCE, _integer(msg_id) + _integer(MSG_MAX_SIZE) + _tlv(T_OCTETS, bytes([flags])) + _integer(USM_MODEL))
    return _tlv(T_SEQUENCE, _integer(3) + header + _tlv(T_OCTETS, params) + body)


def _mac(algorithm: str, key: bytes, message: bytes) -> bytes:
    hash_function, size = HASHES[algorithm]
    return hmac.new(key, message, hash_function).digest()[:size]


@dataclass
class Received:
    """A verified answer: a `response` or a `report`, with the engine data of its security parameters."""

    kind: str
    reply: Reply
    authentic: bool
    engine_id: bytes
    boots: int
    time: int


class UsmClient:
    """Per-device USM state: engine identity, boots and time, localized keys. Not safe for concurrent requests."""

    def __init__(self, security: UsmSecurity) -> None:
        self.security = security
        self.engine_id = b""
        self.boots = 0
        self._time = 0
        self._mono = time.monotonic()
        self._auth_key = b""
        self._priv_key = b""
        self._salt = secrets.randbits(64)
        self._msg_id = secrets.randbelow(1 << 30) + 1

    def __repr__(self) -> str:
        return f"UsmClient(security={self.security!r}, engine_known={self.ready})"

    @property
    def ready(self) -> bool:
        """True once the engine of the device is known."""
        return bool(self.engine_id)

    def reset(self) -> None:
        """Forget the engine: the next request discovers it again."""
        self.engine_id = b""
        self._auth_key = self._priv_key = b""

    def _next_msg_id(self) -> int:
        self._msg_id = self._msg_id % TIME_MODULUS + 1
        return self._msg_id

    def _now(self) -> tuple[int, int]:
        elapsed = int(time.monotonic() - self._mono)
        return self.boots, min(self._time + elapsed, TIME_MODULUS)

    def _adopt_time(self, boots: int, engine_time: int) -> None:
        self.boots, self._time, self._mono = boots, engine_time, time.monotonic()

    # ----- sending ---------------------------------------------------------------------------

    def discovery_message(self) -> tuple[int, bytes]:
        """A request that elicits the report with the engine identity: empty engine, empty user, no security."""
        msg_id = self._next_msg_id()
        pdu = encode_discovery_pdu(msg_id)
        scoped = _tlv(T_SEQUENCE, _tlv(T_OCTETS, b"") + _tlv(T_OCTETS, b"") + pdu)
        return msg_id, _build_message(msg_id, FLAG_REPORTABLE, b"", 0, 0, b"", b"", b"", scoped)

    def request_message(self, pdu: bytes) -> tuple[int, bytes]:
        """Authenticate and encrypt `pdu` as the security level requires."""
        security = self.security
        msg_id = self._next_msg_id()
        boots, engine_time = self._now()
        scoped = _tlv(T_SEQUENCE, _tlv(T_OCTETS, self.engine_id) + _tlv(T_OCTETS, security.context_name) + pdu)
        body, priv_params = scoped, b""
        if security.priv:
            self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
            if security.priv == "des":
                priv_params = struct.pack(">II", boots & 0xFFFFFFFF, self._salt & 0xFFFFFFFF)
                iv = bytes(a ^ b for a, b in zip(self._priv_key[8:16], priv_params))
                padded = scoped + b"\x00" * (-len(scoped) % 8)
                cipher = _cipher("des", self._priv_key[:8], iv, padded, True)
            else:
                priv_params = struct.pack(">Q", self._salt)
                iv = struct.pack(">II", boots, engine_time) + priv_params
                cipher = _cipher(security.priv, self._priv_key, iv, scoped, True)
            body = _tlv(T_OCTETS, cipher)
        flags = security.flags | FLAG_REPORTABLE
        placeholder = b"\x00" * HASHES[security.auth][1] if security.auth else b""
        message = _build_message(msg_id, flags, self.engine_id, boots, engine_time, security.user, placeholder, priv_params, body)
        if security.auth:
            start, stop = parse_message(message).auth_span
            message = message[:start] + _mac(security.auth, self._auth_key, message) + message[stop:]
        return msg_id, message

    # ----- receiving -------------------------------------------------------------------------

    def accept(self, data: bytes, msg_id: int, request_id: int | None) -> Received | None:
        """Verify and decode an answer to the message `msg_id`; return `None` (drop it) when it is not valid or authentic."""
        try:
            return self._accept(data, msg_id, request_id)
        except (BerError, ValueError, IndexError, OverflowError, TypeError):
            return None

    def _accept(self, data: bytes, msg_id: int, request_id: int | None) -> Received | None:
        message = parse_message(data)
        if message.msg_id != msg_id or message.model != USM_MODEL or message.flags & FLAG_PRIV and not message.flags & FLAG_AUTH:
            return None
        security = self.security
        level = message.flags & (FLAG_AUTH | FLAG_PRIV)
        if level & FLAG_AUTH:
            if not self.ready or message.engine_id != self.engine_id or message.user != security.user or not security.auth:
                return None
            if len(message.auth) != HASHES[security.auth][1]:
                return None
            copy = bytearray(data)
            copy[message.auth_span[0] : message.auth_span[1]] = b"\x00" * len(message.auth)
            if not hmac.compare_digest(_mac(security.auth, self._auth_key, bytes(copy)), message.auth):
                return None
        plain = self._plain_scoped(data, message, level)
        scoped, scoped_end = _expect(plain, 0, len(plain), T_SEQUENCE)
        _, pos = _expect(plain, scoped, scoped_end, T_OCTETS)
        _, pos = _expect(plain, pos, scoped_end, T_OCTETS)
        reply = decode_pdu(plain, pos, scoped_end, 3)
        if reply.pdu_tag == PDU_REPORT:
            if level > security.flags:
                return None
            return Received("report", reply, bool(level & FLAG_AUTH), message.engine_id, message.boots, message.time)
        if reply.pdu_tag != 0xA2 or level != security.flags or (request_id is not None and reply.request_id != request_id):
            return None
        if level & FLAG_AUTH and (message.boots, message.time) > self._now():
            self._adopt_time(message.boots, message.time)
        return Received("response", reply, bool(level & FLAG_AUTH), message.engine_id, message.boots, message.time)

    def _plain_scoped(self, data: bytes, message: _Message, level: int) -> bytes:
        if not level & FLAG_PRIV:
            return data[message.body :]
        if not self.security.priv or len(message.priv) != MAX_SALT_BYTES:
            raise BerError("bad privacy parameters")
        start, stop = _expect(data, message.body, len(data), T_OCTETS)
        cipher = data[start:stop]
        if self.security.priv == "des":
            if len(cipher) % 8:
                raise BerError("bad length")
            iv = bytes(a ^ b for a, b in zip(self._priv_key[8:16], message.priv))
            return _cipher("des", self._priv_key[:8], iv, cipher, False)
        iv = struct.pack(">II", message.boots, message.time) + message.priv
        return _cipher(self.security.priv, self._priv_key, iv, cipher, False)

    # ----- reports ---------------------------------------------------------------------------

    def adopt_discovery(self, received: Received) -> None:
        """Take the engine identity and time from the report that answered the discovery request."""
        kind = _report_kind(received)
        if kind != "unknown-engine" or not received.engine_id:
            self.handle_report(received)
            raise RejectedByDevice("the device did not answer the SNMPv3 engine discovery")
        self.engine_id = received.engine_id
        self._adopt_time(received.boots, received.time)
        self._auth_key, self._priv_key = self.security.localized(self.engine_id)

    def handle_report(self, received: Received) -> None:
        """Turn a report into a fault, or return when the request should be sent again (time or engine)."""
        kind = _report_kind(received)
        if kind == "time-window":
            if not received.authentic:
                raise AuthFailed("SNMPv3 time synchronization failed: the device report is not authenticated")
            self._adopt_time(received.boots, received.time)
        elif kind == "unknown-engine":
            self.reset()
        elif kind == "unknown-user":
            raise AuthFailed("the device does not know the SNMPv3 user")
        elif kind == "security-level":
            raise AuthFailed("the device does not accept this SNMPv3 security level for the user")
        elif kind == "wrong-digest":
            raise AuthFailed("SNMPv3 authentication failed: wrong user, authentication key or protocol")
        elif kind == "decryption":
            raise AuthFailed("SNMPv3 decryption failed on the device: wrong privacy key or protocol")
        else:
            raise RejectedByDevice("the device sent an unexpected SNMPv3 report")


def _report_kind(received: Received) -> str:
    varbinds = received.reply.varbinds
    return REPORT_KINDS.get(oid_text(varbinds[0][0]), "") if varbinds else ""


def encode_discovery_pdu(request_id: int) -> bytes:
    """An empty GET PDU (no varbind), the usual discovery request."""
    return _tlv(0xA0, _integer(request_id) + _integer(0) + _integer(0) + _tlv(T_SEQUENCE, b""))

