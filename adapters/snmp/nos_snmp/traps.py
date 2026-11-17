"""Receive SNMP traps and informs and convert them to notifications (WP1118)."""

from __future__ import annotations

from typing import Any, AsyncIterator

from nos_adapter import Notification
from nos_snmp.config import SnmpSettings
from nos_snmp.mapping import MapFile


class TrapListener:
    """Listens on `trap_listen`; accepts only `trap_sources`."""

    def __init__(self, settings: SnmpSettings, mapping: MapFile) -> None:
        self.settings = settings
        self.mapping = mapping

    async def start(self) -> None:
        """Open the UDP listener."""
        raise NotImplementedError("WP1118")

    async def stop(self) -> None:
        """Close the listener."""
        raise NotImplementedError("WP1118")

    def stream(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Yield notifications with increasing sequence numbers."""
        raise NotImplementedError("WP1118")


def trap_to_notification(
    device: str, sequence: int, trap_oid: str, varbinds: dict[str, Any], mapping: MapFile
) -> Notification:
    """Map one trap to a `Notification`."""
    raise NotImplementedError("WP1118")
