"""Typed `settings` and credentials of the SNMP adapter (WP1115)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from nos_adapter import AuthFailed, Credentials, ValidationFailed

SETTINGS_SCHEMA: dict[str, dict[str, Any]] = {
    "version": {"type": "string", "required": True},
    "timeout_s": {"type": "number", "required": False},
    "retries": {"type": "integer", "required": False},
    "max_repetitions": {"type": "integer", "required": False},
    "max_varbinds_per_pdu": {"type": "integer", "required": False},
    "max_walk_varbinds": {"type": "integer", "required": False},
    "models": {"type": "array", "required": False},
    "change_indicator_oid": {"type": "string", "required": False},
    "row_creation": {"type": "string", "required": False},
    "allow_weak_crypto": {"type": "boolean", "required": False},
    "context_name": {"type": "string", "required": False},
    "trap_listen": {"type": "string", "required": False},
    "trap_sources": {"type": "array", "required": False},
    "trap_kinds": {"type": "array", "required": False},
    "config_change_traps": {"type": "boolean", "required": False},
}

VERSIONS = ("v1", "v2c", "v3")
ROW_CREATIONS = ("create_and_go", "create_and_wait")
MODEL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
OID_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,127}$")
MAX_COMMUNITY_BYTES = 255
AUTH_PROTOCOLS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")
PRIV_PROTOCOLS = ("des", "aes128", "aes192", "aes256")
MIN_PASSPHRASE_BYTES = 8  # RFC 3414 section 11.2
MAX_PASSPHRASE_BYTES = 1024
MAX_USER_BYTES = 32  # RFC 3414: msgUserName is 1..32 octets
MAX_LIST = 256


@dataclass
class SnmpSettings:
    """The `settings` keys of the SNMP adapter, with their defaults."""

    version: str = "v2c"
    timeout_s: float = 5.0
    retries: int = 2
    max_repetitions: int = 25
    max_varbinds_per_pdu: int = 20
    max_walk_varbinds: int = 100000
    models: list[str] = field(default_factory=list)
    change_indicator_oid: str = ""
    row_creation: str = "create_and_go"
    allow_weak_crypto: bool = False
    context_name: str = ""
    trap_listen: str = ""
    trap_sources: list[str] = field(default_factory=list)
    trap_kinds: list[str] = field(default_factory=list)
    config_change_traps: bool = False


@dataclass
class SnmpCredentials:
    """Resolved credential values: `community` (v1, v2c) or `user`, keys and protocols (v3).

    `auth_key` and `priv_key` are the pass phrases; `auth_protocol` and `priv_protocol` name the algorithms.
    """

    community: bytes = b""
    user: str = ""
    auth_key: bytes = b""
    priv_key: bytes = b""
    auth_protocol: str = "sha256"
    priv_protocol: str = "aes128"

    def __repr__(self) -> str:
        return f"SnmpCredentials(user={self.user!r}, secrets=***)"




def _label(key: Any) -> str:
    """A setting name made safe to quote in a message."""
    return re.sub(r"[^A-Za-z0-9_.-]", "?", str(key))[:48]


def _bad(key: str, rule: str) -> ValidationFailed:
    return ValidationFailed(f"setting {key}: {rule}")


def _number(key: str, value: Any, low: float, high: float, integer: bool) -> Any:
    kinds = (int,) if integer else (int, float)
    if isinstance(value, bool) or not isinstance(value, kinds):
        raise _bad(key, "must be " + ("an integer" if integer else "a number"))
    if not low <= value <= high:
        raise _bad(key, f"must be between {low:g} and {high:g}")
    return value


def _text(key: str, value: Any, limit: int = 255) -> str:
    if not isinstance(value, str) or len(value) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise _bad(key, f"must be a text of at most {limit} characters without control characters")
    return value


def _texts(key: str, value: Any, pattern: re.Pattern[str] | None = None) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST:
        raise _bad(key, f"must be a list of at most {MAX_LIST} texts")
    out = [_text(key, item, 255) for item in value]
    if pattern is not None and not all(pattern.match(item) for item in out):
        raise _bad(key, "has an invalid item")
    return out


def parse_settings(raw: dict[str, Any]) -> SnmpSettings:
    """Validate `raw` and return typed settings; raise `ValidationFailed` on a bad value."""
    if not isinstance(raw, dict):
        raise ValidationFailed("settings must be a JSON object")
    for key in raw:
        if key not in SETTINGS_SCHEMA:
            raise ValidationFailed(f"unknown setting: {_label(key)}")
    if "version" not in raw:
        raise _bad("version", "is required")
    out = SnmpSettings()
    version = raw["version"]
    if not isinstance(version, str) or version not in VERSIONS:
        raise _bad("version", "must be one of v1, v2c, v3")
    out.version = version
    for key, low, high, integer in (
        ("timeout_s", 0.001, 600, False),
        ("retries", 0, 10, True),
        ("max_repetitions", 1, 10000, True),
        ("max_varbinds_per_pdu", 1, 1000, True),
        ("max_walk_varbinds", 1, 10_000_000, True),
    ):
        if key in raw:
            setattr(out, key, _number(key, raw[key], low, high, integer))
    if "models" in raw:
        out.models = _texts("models", raw["models"], MODEL_NAME_RE)
    if "change_indicator_oid" in raw:
        oid = _text("change_indicator_oid", raw["change_indicator_oid"], 1024)
        if oid and not OID_RE.match(oid):
            raise _bad("change_indicator_oid", "must be a dotted OID such as 1.3.6.1.2.1.1.3.0")
        out.change_indicator_oid = oid
    if "row_creation" in raw:
        if raw["row_creation"] not in ROW_CREATIONS:
            raise _bad("row_creation", "must be create_and_go or create_and_wait")
        out.row_creation = raw["row_creation"]
    for key in ("allow_weak_crypto", "config_change_traps"):
        if key in raw:
            if not isinstance(raw[key], bool):
                raise _bad(key, "must be true or false")
            setattr(out, key, raw[key])
    for key in ("context_name", "trap_listen"):
        if key in raw:
            setattr(out, key, _text(key, raw[key]))
    for key in ("trap_sources", "trap_kinds"):
        if key in raw:
            setattr(out, key, _texts(key, raw[key]))
    return out


def parse_credentials(creds: Credentials, settings: SnmpSettings) -> SnmpCredentials:
    """Extract the secrets needed for `settings.version`; raise `AuthFailed` when missing."""
    if settings.version in ("v1", "v2c"):
        community = creds.secret("community")
        if not community:
            raise AuthFailed("the SNMP community is missing from the credentials")
        if len(community) > MAX_COMMUNITY_BYTES:
            raise AuthFailed("the SNMP community is too long")
        return SnmpCredentials(community=bytes(community))
    if not creds.username:
        raise AuthFailed("the SNMPv3 user name is missing from the credentials")
    if len(creds.username.encode("utf-8")) > MAX_USER_BYTES:
        raise ValidationFailed(f"the SNMPv3 user name must be at most {MAX_USER_BYTES} bytes")
    auth_key = bytes(creds.secret("auth_key") or b"")
    priv_key = bytes(creds.secret("priv_key") or b"")
    if priv_key and not auth_key:
        raise ValidationFailed("the SNMPv3 privacy key needs an authentication key (no priv without auth)")
    for label, key in (("authentication", auth_key), ("privacy", priv_key)):
        if key and not MIN_PASSPHRASE_BYTES <= len(key) <= MAX_PASSPHRASE_BYTES:
            raise ValidationFailed(
                f"the SNMPv3 {label} key must be between {MIN_PASSPHRASE_BYTES} and {MAX_PASSPHRASE_BYTES} bytes"
            )
    return SnmpCredentials(
        user=creds.username,
        auth_key=auth_key,
        priv_key=priv_key,
        auth_protocol=_protocol(creds, "auth_protocol", AUTH_PROTOCOLS, "sha256"),
        priv_protocol=_protocol(creds, "priv_protocol", PRIV_PROTOCOLS, "aes128"),
    )


def _protocol(creds: Credentials, name: str, allowed: tuple[str, ...], default: str) -> str:
    """The algorithm named by the optional credential secret `name`; the value is never echoed back."""
    raw = creds.secret(name)
    if not raw:
        return default
    value = bytes(raw).decode("ascii", "replace").strip().lower()
    if value not in allowed:
        raise ValidationFailed(f"credential {name} must be one of {', '.join(allowed)}")
    return value
