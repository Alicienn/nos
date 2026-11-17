"""The SNMP adapter: one process, one session per device."""

from __future__ import annotations

from typing import Any, AsyncIterator

from nos_adapter import (
    Adapter,
    Capabilities,
    Change,
    CommitResult,
    Credentials,
    FingerprintValue,
    Notification,
    Plan,
)


class SnmpAdapter(Adapter):
    """Adapter exposing SNMP-managed devices through the models listed in `settings.models`."""

    async def describe(self) -> Capabilities:
        """Declare `atomic_commit=False`, `INVERSE_COMMANDS` rollback, notifications, state data."""
        raise NotImplementedError("WP1115")

    async def connect(
        self, device: str, address: str, port: int, settings: dict[str, Any], credentials: Credentials
    ) -> None:
        """Open the SNMP session of `device`."""
        raise NotImplementedError("WP1115")

    async def disconnect(self, device: str) -> None:
        """Close the session of `device`."""
        raise NotImplementedError("WP1115")

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        """Read configuration nodes."""
        raise NotImplementedError("WP1115")

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        """Read state nodes."""
        raise NotImplementedError("WP1115")

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[Change],
        desired_config: dict[str, Any] | None,
        dry_run: bool,
    ) -> Plan:
        """Validate the changes and record previous values."""
        raise NotImplementedError("WP1117")

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Send the SETs."""
        raise NotImplementedError("WP1117")

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop the plan."""
        raise NotImplementedError("WP1117")

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Write the previous values back."""
        raise NotImplementedError("WP1117")

    async def fingerprint(self, device: str) -> FingerprintValue:
        """Hash of the configuration, or the change-indicator value."""
        raise NotImplementedError("WP1115")

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        """Actions are not supported."""
        raise NotImplementedError("WP1115")

    def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Traps and informs."""
        raise NotImplementedError("WP1118")
