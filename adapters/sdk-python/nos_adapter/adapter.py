"""Base class of every adapter: the 12 operations of the protocol, in `snake_case`."""

from __future__ import annotations

from typing import Any, AsyncIterator

from nos_adapter.credentials import Credentials
from nos_adapter.errors import NotSupported
from nos_adapter.types import (
    Capabilities,
    Change,
    CommitResult,
    FingerprintValue,
    Notification,
    Plan,
)


class Adapter:
    """Subclass and override. All operations are coroutines.

    Calls for one device are serialized by the server; calls for different devices may overlap.
    Faults are raised as `nos_adapter.errors.AdapterFault` subclasses. Any other exception is
    turned into an `INTERNAL` fault by the server.
    """

    async def describe(self) -> Capabilities:
        """Return the adapter's capabilities."""
        raise NotImplementedError("describe")

    async def connect(
        self,
        device: str,
        address: str,
        port: int,
        settings: dict[str, Any],
        credentials: Credentials,
    ) -> None:
        """Open (or reopen, idempotently) the session for `device`."""
        raise NotImplementedError("connect")

    async def disconnect(self, device: str) -> None:
        """Close the session of `device`; harmless when none is open."""
        raise NotImplementedError("disconnect")

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        """Return the configuration as RFC 7951 JSON (module-qualified names)."""
        raise NotImplementedError("get_config")

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        """Return `config false` data as RFC 7951 JSON."""
        raise NotSupported("get_state is not supported by this adapter")

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[Change],
        desired_config: dict[str, Any] | None,
        dry_run: bool,
    ) -> Plan:
        """Validate and plan the changes without any visible effect on the device."""
        raise NotImplementedError("prepare")

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Apply a prepared plan."""
        raise NotImplementedError("commit")

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop a prepared plan; idempotent."""
        raise NotImplementedError("abort")

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Undo a committed transaction according to the declared rollback strategy."""
        raise NotSupported("revert is not supported by this adapter")

    async def fingerprint(self, device: str) -> FingerprintValue:
        """Return the configuration fingerprint."""
        raise NotSupported("fingerprint is not supported by this adapter")

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        """Run an action and return its output."""
        raise NotSupported("actions are not supported by this adapter")

    def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Return an async iterator of notifications (an async generator function works)."""
        raise NotSupported("notifications are not supported by this adapter")
