"""Example adapter: serves an invented in-memory system (`example-system` YANG module)."""

from __future__ import annotations

import asyncio
import copy
import itertools
import json
import re
import time
from typing import Any, AsyncIterator

from nos_adapter import (
    Adapter,
    Capabilities,
    Change,
    ChangeOp,
    CommitResult,
    Credentials,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    NotConnected,
    NotSupported,
    Notification,
    NotificationKind,
    Plan,
    RollbackStrategy,
    ValidationFailed,
    Conflict,
)
from nos_adapter.testing import FakeDevice

ROOT = "example-system:system"
STATE_ROOT = "example-system:system-state"
RESET_COUNTERS = "/example-system:system/reset-counters"
COUNTER_NAMES = ("in-packets", "out-packets")
_SEGMENT = re.compile(r"/([^/\[]+)((?:\[[^\]]*\])*)")
_KEY = re.compile(r"\[([^=\]]+)=(?:'([^']*)'|\"([^\"]*)\")\]")
_LEAVES = {"hostname": str, "location": str}
_IFACE_LEAVES = {"name": str, "mtu": int, "enabled": bool}


def _parse(path: str) -> list[tuple[str, dict[str, str]]]:
    """Split an instance identifier into `(node name without module, keys)` segments."""
    parts = _SEGMENT.findall(path)
    if not parts or "/".join(n + k for n, k in parts) != path[1:]:
        raise ValidationFailed(f"cannot parse path {path!r}")
    out: list[tuple[str, dict[str, str]]] = []
    for name, keys in parts:
        parsed = {m.group(1): m.group(2) if m.group(2) is not None else m.group(3) for m in _KEY.finditer(keys)}
        out.append((name, parsed))
    return out


def _check_leaf(table: dict[str, type], name: str, value: Any) -> Any:
    if name not in table:
        raise ValidationFailed(f"unknown node {name!r}")
    want = table[name]
    if want is int and (isinstance(value, bool) or not isinstance(value, int)):
        raise ValidationFailed(f"{name} must be an integer")
    if want is bool and not isinstance(value, bool):
        raise ValidationFailed(f"{name} must be a boolean")
    if want is str and not isinstance(value, str):
        raise ValidationFailed(f"{name} must be a string")
    if name == "mtu" and not 68 <= value <= 9216:
        raise ValidationFailed("mtu out of range 68..9216")
    return value


def apply_change(config: dict[str, Any], change: Change) -> str:
    """Apply `change` to `config` in place and return the native step text."""
    segs = _parse(change.path)
    if not segs or segs[0][0].split(":")[-1] != "system":
        raise ValidationFailed(f"unknown path {change.path!r}")
    system = config.setdefault(ROOT, {})
    value = json.loads(change.value_json) if change.value_json else None
    rest = segs[1:]
    delete = change.op in (ChangeOp.DELETE, ChangeOp.REMOVE)
    if not rest:
        if delete:
            config[ROOT] = {}
            return "delete system"
        if not isinstance(value, dict):
            raise ValidationFailed("system value must be an object")
        for k, v in value.items():
            if k in _LEAVES:
                system[k] = _check_leaf(_LEAVES, k, v)
            elif k == "interface":
                system["interface"] = [_new_iface(i) for i in v]
            else:
                raise ValidationFailed(f"unknown node {k!r}")
        return "merge system"
    name, keys = rest[0]
    if name in _LEAVES and len(rest) == 1:
        if delete:
            if system.pop(name, None) is None and change.op == ChangeOp.DELETE:
                raise ValidationFailed(f"{name} does not exist")
            return f"unset {name}"
        system[name] = _check_leaf(_LEAVES, name, value)
        return f"set {name} {value}"
    if name != "interface" or "name" not in keys:
        raise ValidationFailed(f"unknown path {change.path!r}")
    ifaces: list[dict[str, Any]] = system.setdefault("interface", [])
    found = next((i for i in ifaces if i["name"] == keys["name"]), None)
    if len(rest) == 1:
        if delete:
            if found is None:
                if change.op == ChangeOp.DELETE:
                    raise ValidationFailed(f"interface {keys['name']} does not exist")
            else:
                ifaces.remove(found)
            return f"delete interface {keys['name']}"
        if found is not None and change.op == ChangeOp.CREATE:
            raise ValidationFailed(f"interface {keys['name']} already exists")
        new = _new_iface({"name": keys["name"], **(value or {})})
        if found is None:
            ifaces.append(new)
        elif change.op == ChangeOp.REPLACE:
            found.clear()
            found.update(new)
        else:
            found.update({k: v for k, v in new.items() if k in (value or {}) or k == "name"})
        return f"interface {keys['name']} " + json.dumps(value or {}, sort_keys=True)
    if found is None:
        raise ValidationFailed(f"interface {keys['name']} does not exist")
    leaf = rest[1][0]
    if delete:
        found.pop(leaf, None)
        return f"interface {keys['name']} unset {leaf}"
    found[leaf] = _check_leaf(_IFACE_LEAVES, leaf, value)
    return f"interface {keys['name']} set {leaf} {value}"


def _new_iface(raw: dict[str, Any]) -> dict[str, Any]:
    if "name" not in raw:
        raise ValidationFailed("interface needs a name")
    return {k: _check_leaf(_IFACE_LEAVES, k, v) for k, v in raw.items()}


class _Session:
    def __init__(self, device: FakeDevice) -> None:
        self.device = device
        self.pending: dict[str, tuple[list[Change], dict[str, Any]]] = {}
        self.reverts: dict[str, dict[str, Any]] = {}
        self.counters: dict[str, int] = {name: 0 for name in COUNTER_NAMES}


class ExampleAdapter(Adapter):
    """In-memory system with `hostname`, `location` and an `interface` list."""

    def __init__(self) -> None:
        self._sessions: dict[str, _Session] = {}
        self._devices: dict[str, FakeDevice] = {}
        self._ids = itertools.count(1)
        self._seq = itertools.count(1)
        self._queue: asyncio.Queue[Notification] = asyncio.Queue()
        self._started = time.monotonic()

    async def describe(self) -> Capabilities:
        return Capabilities(
            adapter_name="example-system",
            adapter_version="0.1.0",
            atomic_commit=True,
            rollback=RollbackStrategy.SNAPSHOT_RESTORE,
            fingerprint=FingerprintKind.HASH_OF_CONFIG,
            fingerprint_cheap=True,
            notifications=True,
            state_data=True,
            actions=True,
            native_plan_language="example-cli",
        )

    def _session(self, device: str) -> _Session:
        try:
            return self._sessions[device]
        except KeyError:
            raise NotConnected(f"device {device!r} is not connected") from None

    async def connect(self, device: str, address: str, port: int, settings: dict[str, Any], credentials: Credentials) -> None:
        dev = self._devices.get(device)
        if dev is None:
            hostname = settings.get("initial_hostname") or device
            dev = FakeDevice({ROOT: {"hostname": hostname, "interface": [{"name": "eth0", "mtu": 1500, "enabled": True}]}})
            self._devices[device] = dev
        self._sessions.setdefault(device, _Session(dev))

    async def disconnect(self, device: str) -> None:
        self._sessions.pop(device, None)

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        return self._session(device).device.snapshot()

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        sess = self._session(device)
        for name in COUNTER_NAMES:
            sess.counters[name] += 1  # the invented device counts one packet per read
        return {STATE_ROOT: {"uptime-seconds": int(time.monotonic() - self._started), **sess.counters}}

    async def prepare(self, device: str, transaction_id: str, changes: list[Change], desired_config: dict[str, Any] | None, dry_run: bool) -> Plan:
        sess = self._session(device)
        trial = sess.device.snapshot()
        steps = [NativeStep(apply_change(trial, c)) for c in sorted(changes, key=lambda c: c.order)]
        if trial == sess.device.config:
            return Plan(nothing_to_do=True)
        if dry_run:
            return Plan(steps=steps)
        token = f"plan-{next(self._ids)}"
        sess.pending[transaction_id] = (sorted(changes, key=lambda c: c.order), sess.device.snapshot())
        return Plan(token=token, steps=steps)

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        sess = self._session(device)
        if transaction_id not in sess.pending:
            raise Conflict("no prepared plan for this transaction")
        changes, before = sess.pending.pop(transaction_id)
        if sess.device.snapshot() != before:
            raise Conflict("device changed since prepare")
        for change in changes:
            apply_change(sess.device.config, change)
        revert_token = f"revert-{next(self._ids)}"
        sess.reverts[revert_token] = before
        self._queue.put_nowait(
            Notification(device, next(self._seq), int(time.time() * 1000), NotificationKind.CONFIG_CHANGE,
                         payload_json=json.dumps({"transaction": transaction_id}))
        )
        return CommitResult(revert_token=revert_token, steps_applied=len(changes))

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        self._session(device).pending.pop(transaction_id, None)

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        sess = self._session(device)
        before = sess.reverts.pop(revert_token, None)
        if before is not None:
            sess.device.restore(copy.deepcopy(before))

    def external_change(self, device: str, hostname: str) -> None:
        """Change the hostname without any transaction and queue a `CONFIG_CHANGE` notification."""
        sess = self._session(device)
        sess.device.config.setdefault(ROOT, {})["hostname"] = hostname
        self._queue.put_nowait(
            Notification(device, next(self._seq), int(time.time() * 1000), NotificationKind.CONFIG_CHANGE,
                         payload_json=json.dumps({"origin": "out-of-band"}))
        )

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        sess = self._session(device)
        if path != RESET_COUNTERS:
            raise NotSupported(f"unknown action {path!r}")
        cleared = len(sess.counters)
        sess.counters = {name: 0 for name in COUNTER_NAMES}
        return {"example-system:counters-cleared": cleared}

    async def fingerprint(self, device: str) -> FingerprintValue:
        sess = self._session(device)
        return FingerprintValue(FingerprintKind.HASH_OF_CONFIG, sess.device.signature(), int(time.time() * 1000))

    async def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        while True:
            note = await self._queue.get()
            if not devices or note.device in devices:
                yield note
