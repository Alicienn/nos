"""Thin async SNMP session over `pysnmp` (imported inside functions only) (WP1115)."""

from __future__ import annotations

from typing import Any

from nos_snmp.config import SnmpCredentials, SnmpSettings


class SnmpSession:
    """One session per device: GET, bounded WALK, SET and close."""

    def __init__(
        self, address: str, port: int, settings: SnmpSettings, credentials: SnmpCredentials
    ) -> None:
        self.address = address
        self.port = port
        self.settings = settings
        self.credentials = credentials

    async def get(self, oids: list[str]) -> dict[str, Any]:
        """Read scalar instances; raise `Timeout`, `Unreachable` or `AuthFailed`."""
        raise NotImplementedError("WP1115")

    async def walk(self, root_oid: str) -> list[tuple[str, Any]]:
        """Walk under `root_oid`, at most `max_walk_varbinds` varbinds."""
        raise NotImplementedError("WP1115")

    async def set(self, varbinds: list[tuple[str, str, Any]]) -> None:
        """Write `(oid, smi_type, value)` varbinds in PDUs of at most `max_varbinds_per_pdu`."""
        raise NotImplementedError("WP1117")

    async def close(self) -> None:
        """Release the session."""
        raise NotImplementedError("WP1115")


async def open_session(
    address: str, port: int, settings: SnmpSettings, credentials: SnmpCredentials
) -> SnmpSession:
    """Create a session; for v3 it uses `nos_snmp.usm`."""
    raise NotImplementedError("WP1115")
