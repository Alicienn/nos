"""The REST adapter: a declarative mapping drives HTTP calls for any REST service."""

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


class RestAdapter(Adapter):
    """Adapter whose behaviour comes from the mapping file named in `settings.mapping`."""

    async def describe(self) -> Capabilities:
        """Declare `atomic_commit=False` and the rollback strategy of the mapping."""
        raise NotImplementedError("WP1123")

    async def connect(
        self, device: str, address: str, port: int, settings: dict[str, Any], credentials: Credentials
    ) -> None:
        """Load the mapping, build the client and authenticator of `device`."""
        raise NotImplementedError("WP1123")

    async def disconnect(self, device: str) -> None:
        """Close the client of `device`."""
        raise NotImplementedError("WP1123")

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        """Read configuration resources."""
        raise NotImplementedError("WP1123")

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        """Read state endpoints."""
        raise NotImplementedError("WP1123")

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[Change],
        desired_config: dict[str, Any] | None,
        dry_run: bool,
    ) -> Plan:
        """Build the HTTP plan and read the previous values."""
        raise NotImplementedError("WP1123")

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Send the planned requests."""
        raise NotImplementedError("WP1123")

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop the plan."""
        raise NotImplementedError("WP1123")

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Undo according to the mapping rollback strategy."""
        raise NotImplementedError("WP1123")

    async def fingerprint(self, device: str) -> FingerprintValue:
        """ETag, header, body pointer or hash, as the mapping says."""
        raise NotImplementedError("WP1123")

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        """Run an action declared in the mapping."""
        raise NotImplementedError("WP1123")

    def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Poll or SSE streams only; other styles are reported as not supported."""
        raise NotImplementedError("WP1123")
