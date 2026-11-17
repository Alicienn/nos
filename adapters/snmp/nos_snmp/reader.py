"""Turn SNMP walks into RFC 7951 JSON, following the map file (WP1115)."""

from __future__ import annotations

from typing import Any

from nos_snmp.mapping import MapFile
from nos_snmp.snmp_client import SnmpSession


async def read_config(session: SnmpSession, mapping: MapFile, filter: list[str]) -> dict[str, Any]:
    """Read read-write nodes; sensitive columns are omitted."""
    raise NotImplementedError("WP1115")


async def read_state(session: SnmpSession, mapping: MapFile, paths: list[str]) -> dict[str, Any]:
    """Read read-only (`config false`) nodes."""
    raise NotImplementedError("WP1115")


async def read_change_indicator(session: SnmpSession, oid: str) -> str:
    """Read the change-indicator object of the device, used as fingerprint."""
    raise NotImplementedError("WP1115")
