"""The SNMP adapter: one process, one session per device (WP1115: reading with SNMP v1 and v2c)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, AsyncIterator

from nos_adapter import (
    Adapter,
    Capabilities,
    Change,
    CommitResult,
    Credentials,
    FingerprintKind,
    FingerprintValue,
    NotConnected,
    Notification,
    NotSupported,
    Plan,
    RollbackStrategy,
    ValidationFailed,
)
from nos_snmp import reader
from nos_snmp.config import SETTINGS_SCHEMA, SnmpSettings, parse_credentials, parse_settings
from nos_snmp.mapping import MapFile, list_models, load_model
from nos_snmp.snmp_client import SnmpSession, open_session

ADAPTER_VERSION = "0.1.0"
SIGNATURE = FingerprintKind.DEVICE_SIGNATURE
CONFIG_HASH = FingerprintKind.HASH_OF_CONFIG


def package_directory() -> str:
    """The adapter package: `NOS_SNMP_PACKAGE_DIR`, else the directory of the launcher, else the parent of `nos_snmp`."""
    own = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    configured = os.environ.get("NOS_SNMP_PACKAGE_DIR")
    if configured and os.path.isdir(os.path.join(configured, "yang")):
        return os.path.realpath(configured)
    try:
        launcher = os.path.dirname(os.path.dirname(os.path.realpath(sys.argv[0])))
    except (IndexError, OSError):
        return own
    if os.path.isfile(os.path.join(launcher, "adapter.yaml")) and os.path.isdir(os.path.join(launcher, "yang")):
        return launcher
    return own


@dataclass
class _Device:
    session: SnmpSession
    settings: SnmpSettings
    models: list[MapFile]


class SnmpAdapter(Adapter):
    """Adapter exposing SNMP-managed devices through the models listed in `settings.models`."""

    def __init__(self, package_dir: str | None = None) -> None:
        self._package_dir = package_dir or package_directory()
        self._devices: dict[str, _Device] = {}

    def _device(self, device: str) -> _Device:
        found = self._devices.get(device)
        if found is None:
            raise NotConnected("no SNMP session is open for this device")
        return found

    def _load_models(self, names: list[str]) -> list[MapFile]:
        available = list_models(self._package_dir)
        for name in names:
            if name not in available:
                raise ValidationFailed(f"setting models: unknown model {name}")
        return [load_model(self._package_dir, name) for name in (names or available)]

    async def describe(self) -> Capabilities:
        """Declare `atomic_commit=False`, `INVERSE_COMMANDS` rollback, notifications, state data."""
        signed = any(d.settings.change_indicator_oid for d in self._devices.values())
        return Capabilities(
            adapter_name="snmp",
            adapter_version=ADAPTER_VERSION,
            protocol_version=1,
            atomic_commit=False,
            rollback=RollbackStrategy.INVERSE_COMMANDS,
            fingerprint=SIGNATURE if signed else CONFIG_HASH,
            fingerprint_cheap=signed,
            notifications=True,
            state_data=True,
            actions=False,
            settings_schema_json=json.dumps(SETTINGS_SCHEMA, sort_keys=True),
        )

    async def connect(
        self, device: str, address: str, port: int, settings: dict[str, Any], credentials: Credentials
    ) -> None:
        """Open the SNMP session of `device`."""
        parsed = parse_settings(settings)
        secrets = parse_credentials(credentials, parsed)
        if not isinstance(port, int) or not 0 < port < 65536:
            raise ValidationFailed("the device port must be between 1 and 65535")
        models = self._load_models(parsed.models)
        session = await open_session(address, port, parsed, secrets)
        try:
            await session.check_reachable()
        except BaseException:
            await session.close()
            raise
        previous = self._devices.pop(device, None)
        if previous is not None:
            await previous.session.close()
        self._devices[device] = _Device(session, parsed, models)

    async def disconnect(self, device: str) -> None:
        """Close the session of `device`."""
        found = self._devices.pop(device, None)
        if found is not None:
            await found.session.close()

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        """Read configuration nodes."""
        found = self._device(device)
        budget = found.session.new_budget()
        data: dict[str, Any] = {}
        for model in found.models:
            data.update(await reader.read_config(found.session, model, filter, budget))
        return data

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        """Read state nodes."""
        found = self._device(device)
        budget = found.session.new_budget()
        data: dict[str, Any] = {}
        for model in found.models:
            data.update(await reader.read_state(found.session, model, paths, budget))
        return data

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[Change],
        desired_config: dict[str, Any] | None,
        dry_run: bool,
    ) -> Plan:
        """Validate the changes and record previous values."""
        raise NotSupported("writing to SNMP devices is not available yet")

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Send the SETs."""
        raise NotSupported("writing to SNMP devices is not available yet")

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop the plan."""
        raise NotSupported("writing to SNMP devices is not available yet")

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Write the previous values back."""
        raise NotSupported("writing to SNMP devices is not available yet")

    async def fingerprint(self, device: str) -> FingerprintValue:
        """Hash of the configuration, or the change-indicator value."""
        found = self._device(device)
        now = int(time.time() * 1000)
        oid = found.settings.change_indicator_oid
        if oid:
            digest = await reader.read_change_indicator(found.session, oid)
            return FingerprintValue(kind=SIGNATURE, value=digest, taken_at_ms=now)
        config = await self.get_config(device, [])
        canonical = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return FingerprintValue(
            kind=CONFIG_HASH, value=hashlib.sha256(canonical.encode("ascii")).hexdigest(), taken_at_ms=now
        )

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        """Actions are not supported."""
        raise NotSupported("actions are not supported by the SNMP adapter")

    def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Traps and informs."""
        raise NotSupported("traps and informs are not available yet")
