"""The SNMP adapter: one process, one session per device (WP1115: reading with SNMP v1 and v2c)."""

from __future__ import annotations

import hashlib
import asyncio
import json
import os
import secrets
import socket
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, AsyncIterator

from nos_adapter import (
    Adapter,
    AdapterFault,
    Capabilities,
    Change,
    CommitResult,
    Credentials,
    FaultEffect,
    FingerprintKind,
    FingerprintValue,
    NotConnected,
    Notification,
    NotSupported,
    Plan,
    RollbackStrategy,
    ValidationFailed,
)
from nos_snmp import reader, traps, usm, writer
from nos_snmp.config import SETTINGS_SCHEMA, SnmpSettings, parse_credentials, parse_settings
from nos_snmp.mapping import MapFile, YangLoader, list_models, load_model
from nos_snmp.snmp_client import SnmpSession, open_session

ADAPTER_VERSION = "0.1.0"
MAX_PREPARED = 1024
MAX_REVERTED = 4096
MAX_TRAP_COMMUNITY_BYTES = 255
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
    loader: YangLoader


class SnmpAdapter(Adapter):
    """Adapter exposing SNMP-managed devices through the models listed in `settings.models`."""

    def __init__(self, package_dir: str | None = None) -> None:
        self._package_dir = package_dir or package_directory()
        self._devices: dict[str, _Device] = {}
        self._prepared: OrderedDict[tuple[str, str], tuple[str, writer.SetPlan]] = OrderedDict()
        self._reverted: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._tx_reverts: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._traps = traps.TrapHub()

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
        listen = self._check_trap_settings(parsed)
        session = await open_session(address, port, parsed, secrets)
        try:
            await session.check_reachable()
        except BaseException:
            await session.close()
            raise
        try:
            if listen:
                self._traps.register(await self._trap_device(device, address, parsed, secrets, credentials, models), parsed.trap_listen)
            else:
                self._traps.unregister(device)
        except BaseException:
            await session.close()
            raise
        previous = self._devices.pop(device, None)
        if previous is not None:
            await previous.session.close()
        self._forget(device)
        self._devices[device] = _Device(session, parsed, models, YangLoader(os.path.join(self._package_dir, "yang")))

    async def disconnect(self, device: str) -> None:
        """Close the session of `device`."""
        found = self._devices.pop(device, None)
        self._forget(device)
        self._traps.unregister(device)
        if found is not None:
            await found.session.close()

    @staticmethod
    def _check_trap_settings(settings: SnmpSettings) -> bool:
        """Validate the trap settings before any packet is sent; True when a listener is wanted."""
        traps.parse_sources(settings.trap_sources)
        traps.parse_kinds(settings.trap_kinds)
        if not settings.trap_listen:
            return False
        traps.parse_listen(settings.trap_listen)
        return True

    @staticmethod
    async def _trap_device(
        device: str, address: str, settings: SnmpSettings, secrets_: Any, credentials: Credentials, models: list[MapFile]
    ) -> traps.TrapDevice:
        """What the trap listener needs to know about `device`."""
        sources = traps.parse_sources(settings.trap_sources)
        if not sources:
            try:
                found = await asyncio.get_running_loop().getaddrinfo(address, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
            except (OSError, UnicodeError):
                found = []
            sources = {item[4][0] for item in found}
        community = credentials.secret("trap_community")
        if community is not None and len(community) > MAX_TRAP_COMMUNITY_BYTES:
            raise ValidationFailed("the trap community is too long")
        security = usm.build_security(secrets_, settings) if settings.version == "v3" else None
        return traps.TrapDevice(
            name=device,
            sources=sources,
            models=models,
            kinds=traps.parse_kinds(settings.trap_kinds),
            config_changes=settings.config_change_traps,
            community=bytes(community) if community else None,
            security=security,
        )

    def trap_address(self, device: str) -> tuple[str, int] | None:
        """The `(host, port)` where the traps of `device` are received, or `None` (diagnostics)."""
        return self._traps.address(device)

    def trap_counters(self) -> dict[str, int]:
        """The counters of the trap listeners (diagnostics)."""
        return dict(self._traps.counters)

    def _forget(self, device: str) -> None:
        """Drop the plans prepared for `device`."""
        for key in [key for key in self._prepared if key[0] == device]:
            del self._prepared[key]
        for key in [key for key in self._tx_reverts if key[0] == device]:
            del self._tx_reverts[key]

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
        """Validate the changes and record previous values; no SET is sent."""
        found = self._device(device)
        self._prepared.pop((device, transaction_id), None)
        plan = await writer.plan_changes(found.session, found.models, changes, found.settings.row_creation, found.loader)
        token = ""
        if plan.varbinds and not dry_run:
            token = secrets.token_hex(16)
            self._prepared[(device, transaction_id)] = (token, plan)
            while len(self._prepared) > MAX_PREPARED:
                self._prepared.popitem(last=False)
        return Plan(token=token, steps=plan.steps, nothing_to_do=not plan.varbinds, warnings=plan.warnings)

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Send the SETs; the plan is single-use."""
        found = self._device(device)
        entry = self._prepared.pop((device, transaction_id), None)
        if entry is None or not token or not secrets.compare_digest(entry[0], token):
            raise ValidationFailed("no prepared plan matches this transaction and token")
        plan = entry[1]
        await writer.check_current(found.session, plan)
        try:
            count, revert_token = await writer.apply_plan(found.session, plan)
        except AdapterFault as exc:
            if exc.effect != FaultEffect.UNCHANGED:
                reached = getattr(exc, "reached_varbinds", [])
                fallback = writer.encode_revert(writer.undo_sequence(list(reached)))
                self._tx_reverts[(device, transaction_id)] = fallback
                while len(self._tx_reverts) > MAX_REVERTED:
                    self._tx_reverts.popitem(last=False)
            raise
        self._tx_reverts.pop((device, transaction_id), None)
        return CommitResult(revert_token=revert_token, steps_applied=count)

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop the plan."""
        entry = self._prepared.get((device, transaction_id))
        if entry is not None and token and secrets.compare_digest(entry[0], token):
            del self._prepared[(device, transaction_id)]

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Write the previous values back; a token already reverted is a success and sends nothing."""
        found = self._device(device)
        if revert_token == "":
            effective_token = self._tx_reverts.get((device, transaction_id), "")
            if not effective_token:
                raise ValidationFailed("the revert token is not valid")
        else:
            effective_token = revert_token
        key = (device, hashlib.sha256(f"{transaction_id}|{effective_token}".encode("utf-8", "replace")).hexdigest())
        if key in self._reverted:
            return
        sequence = writer.decode_revert(effective_token, found.models)
        await writer.undo_plan(found.session, sequence)
        self._reverted[key] = None
        while len(self._reverted) > MAX_REVERTED:
            self._reverted.popitem(last=False)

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
        """Traps and informs of the devices that have a `trap_listen`; the stream ends with their last listener."""
        return self._traps.stream(devices)
