"""SNMPv3 user-based security: algorithm choice and weak-crypto refusal (WP1116)."""

from __future__ import annotations

from typing import Any

from nos_snmp.config import SnmpCredentials, SnmpSettings

STRONG_AUTH = ("sha256", "sha384", "sha512")
STRONG_PRIV = ("aes128", "aes192", "aes256")
WEAK_ALGORITHMS = ("md5", "sha1", "des", "3des")


def build_usm_user(
    credentials: SnmpCredentials, settings: SnmpSettings, auth: str = "sha256", priv: str = "aes128"
) -> Any:
    """Return the `pysnmp` USM user; refuse `WEAK_ALGORITHMS` unless `allow_weak_crypto`."""
    raise NotImplementedError("WP1116")


def check_algorithms(auth: str, priv: str, allow_weak_crypto: bool) -> None:
    """Raise `ValidationFailed` when a weak algorithm is chosen without the explicit opt-in."""
    raise NotImplementedError("WP1116")
