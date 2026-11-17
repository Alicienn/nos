"""Typed `settings` and credentials of the SNMP adapter (WP1115)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from nos_adapter import Credentials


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
    """Resolved credential values: `community` (v1, v2c) or `user`, `auth_key`, `priv_key` (v3)."""

    community: bytes = b""
    user: str = ""
    auth_key: bytes = b""
    priv_key: bytes = b""

    def __repr__(self) -> str:
        return f"SnmpCredentials(user={self.user!r}, secrets=***)"


def parse_settings(raw: dict[str, Any]) -> SnmpSettings:
    """Validate `raw` and return typed settings; raise `ValidationFailed` on a bad value."""
    raise NotImplementedError("WP1115")


def parse_credentials(creds: Credentials, settings: SnmpSettings) -> SnmpCredentials:
    """Extract the secrets needed for `settings.version`; raise `AuthFailed` when missing."""
    raise NotImplementedError("WP1115")
