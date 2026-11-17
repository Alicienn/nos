"""Conformance kit: checks that any adapter author can run against their own adapter.

Failures are strings that start with the identifier of the check that failed:
`prepare-side-effect`, `revert-not-restored`, `secret-leak`, `fingerprint-constant`,
`notification-sequence`, `rfc7951-names`, `commit-no-effect` and `call-failed`.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from nos_adapter.adapter import Adapter
from nos_adapter.credentials import Credentials
from nos_adapter.errors import AdapterFault, NotSupported
from nos_adapter.types import Change, ChangeOp, FingerprintKind, Notification, RollbackStrategy

PREPARE_SIDE_EFFECT = "prepare-side-effect"
REVERT_NOT_RESTORED = "revert-not-restored"
SECRET_LEAK = "secret-leak"
FINGERPRINT_CONSTANT = "fingerprint-constant"
NOTIFICATION_SEQUENCE = "notification-sequence"
RFC7951_NAMES = "rfc7951-names"
COMMIT_NO_EFFECT = "commit-no-effect"
CALL_FAILED = "call-failed"

_IDENT = r"[A-Za-z_][A-Za-z0-9_.\-]*"
_QUALIFIED = re.compile(rf"^{_IDENT}:{_IDENT}$")
_NAME = re.compile(rf"^(?:{_IDENT}:)?{_IDENT}$")
_MIN_SECRET_LENGTH = 4
_STEP_TIMEOUT = 60.0
_QUIET_SECONDS = 0.3
_MAX_WAIT_SECONDS = 5.0


@dataclass
class Scenario:
    """What the kit needs to exercise an adapter.

    `device`, `address`, `port`, `settings` and `username` go to `connect`; `secrets` are values
    that must never appear in any output; `changes` is a list of `(path, ChangeOp, value_json)`
    that the adapter must accept and that must alter the configuration.
    """

    device: str = "dev1"
    address: str = "127.0.0.1"
    port: int = 0
    settings: dict[str, Any] = field(default_factory=dict)
    username: str = "tester"
    secrets: dict[str, bytes] = field(default_factory=dict)
    changes: list[tuple[str, int, str]] = field(default_factory=list)


class _Report:
    def __init__(self, secrets: dict[str, bytes]) -> None:
        self.failures: list[str] = []
        self._secrets = [
            v.decode("utf-8", "replace") for v in secrets.values() if len(v) >= _MIN_SECRET_LENGTH
        ]

    def add(self, check: str, detail: str) -> None:
        text = f"{check}: {self.mask(detail)}"
        if text not in self.failures:
            self.failures.append(text)

    def mask(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "***")
        return text

    def scan(self, where: str, value: Any) -> None:
        """Report a secret leak when any secret value appears in `value`."""
        shown = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
        if any(secret in shown for secret in self._secrets):
            self.add(SECRET_LEAK, f"a secret value appears in {where}")


def _check_names(report: _Report, where: str, config: Any) -> None:
    if not isinstance(config, dict):
        report.add(RFC7951_NAMES, f"{where} is not a JSON object")
        return
    for key in config:
        if not _QUALIFIED.match(str(key)):
            report.add(RFC7951_NAMES, f"top-level name {str(key)!r} of {where} is not module-qualified")

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if not _NAME.match(str(key)):
                    report.add(RFC7951_NAMES, f"invalid node name {str(key)!r} in {where}")
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(config)


async def _step(report: _Report, what: str, coro: Any) -> Any:
    """Await `coro`; on a fault or any exception record `call-failed` and return a marker."""
    try:
        return await asyncio.wait_for(coro, _STEP_TIMEOUT)
    except NotSupported:
        return _UNSUPPORTED
    except AdapterFault as exc:
        report.add(CALL_FAILED, f"{what} raised {type(exc).__name__}: {exc.message}")
    except asyncio.TimeoutError:
        report.add(CALL_FAILED, f"{what} did not answer in time")
    except Exception as exc:  # noqa: BLE001 - the adapter under test may raise anything
        report.add(CALL_FAILED, f"{what} raised {type(exc).__name__}: {exc}")
    return _FAILED


class _Marker:
    def __init__(self, name: str) -> None:
        self._name = name

    def __repr__(self) -> str:
        return self._name

    def __bool__(self) -> bool:
        return False


_FAILED = _Marker("failed")
_UNSUPPORTED = _Marker("unsupported")


async def _collect(adapter: Adapter, device: str, sink: list[Notification]) -> None:
    stream = adapter.notifications([device])
    try:
        async for note in stream:
            sink.append(Notification(
                note.device, note.sequence, note.time_ms, note.kind, note.severity,
                note.payload_json, note.native_text,
            ))
    except (asyncio.CancelledError, GeneratorExit):
        raise
    except Exception:  # noqa: BLE001 - a failing stream is judged by what it delivered
        pass
    finally:
        close = getattr(stream, "aclose", None)
        if close is not None:
            try:
                await close()
            except Exception:  # noqa: BLE001
                pass


async def _settle(sink: list[Notification]) -> None:
    waited = 0.0
    seen = -1
    while waited < _MAX_WAIT_SECONDS:
        await asyncio.sleep(_QUIET_SECONDS)
        waited += _QUIET_SECONDS
        if len(sink) == seen:
            return
        seen = len(sink)


def _check_sequences(report: _Report, notes: list[Notification]) -> None:
    last: dict[str, int] = {}
    for note in notes:
        previous = last.get(note.device)
        if previous is not None and note.sequence <= previous:
            report.add(
                NOTIFICATION_SEQUENCE,
                f"sequence {note.sequence} follows {previous} for device {note.device!r}",
            )
        last[note.device] = note.sequence


async def _transaction(
    adapter: Adapter, scenario: Scenario, report: _Report, txn: str, before_config: Any, before_fp: Any
) -> tuple[Any, bool]:
    """Prepare, check for side effects, commit; return `(revert_token, changed)`."""
    changes = [Change(p, ChangeOp(op), v, i) for i, (p, op, v) in enumerate(scenario.changes)]
    device = scenario.device

    dry = await _step(report, "prepare(dry_run)", adapter.prepare(device, txn + "-dry", changes, None, True))
    plan = await _step(report, "prepare", adapter.prepare(device, txn, changes, None, False))
    for label, result in (("dry-run plan", dry), ("plan", plan)):
        if isinstance(result, _Marker):
            continue
        report.scan(f"the {label} warnings", list(result.warnings))
        report.scan(f"the {label} steps", [s.text for s in result.steps if not s.sensitive])
    after_prepare = await _step(report, "get_config", adapter.get_config(device, []))
    if not isinstance(after_prepare, _Marker):
        report.scan("get_config after prepare", after_prepare)
        if after_prepare != before_config:
            report.add(PREPARE_SIDE_EFFECT, "the configuration changed between prepare and commit")
    if before_fp is not None:
        fp = await _step(report, "fingerprint", adapter.fingerprint(device))
        if not isinstance(fp, _Marker) and fp.value != before_fp:
            report.add(PREPARE_SIDE_EFFECT, "the fingerprint changed between prepare and commit")
    if isinstance(plan, _Marker):
        return None, False
    if plan.nothing_to_do:
        report.add(COMMIT_NO_EFFECT, "the scenario changes produce an empty plan")
        return None, False
    if plan.token:
        await _step(report, "abort", adapter.abort(device, txn, plan.token))
        again = await _step(
            report, "prepare after abort", adapter.prepare(device, txn, changes, None, False)
        )
        if isinstance(again, _Marker):
            return None, False
        plan = again
    done = await _step(report, "commit", adapter.commit(device, txn, plan.token))
    if isinstance(done, _Marker):
        return None, False
    return done.revert_token, True


async def _run(factory: Callable[[], Adapter], scenario: Scenario, report: _Report) -> None:
    adapter = factory()
    device = scenario.device
    connected = False
    collector: asyncio.Task | None = None
    notes: list[Notification] = []
    try:
        caps = await _step(report, "describe", adapter.describe())
        if isinstance(caps, _Marker):
            return
        credentials = Credentials(scenario.username, scenario.secrets)
        opened = await _step(
            report,
            "connect",
            adapter.connect(device, scenario.address, scenario.port, dict(scenario.settings), credentials),
        )
        if isinstance(opened, _Marker):
            return
        connected = True

        config0 = await _step(report, "get_config", adapter.get_config(device, []))
        if isinstance(config0, _Marker):
            return
        report.scan("get_config", config0)
        _check_names(report, "get_config", config0)
        if caps.state_data:
            state = await _step(report, "get_state", adapter.get_state(device, []))
            if not isinstance(state, _Marker):
                report.scan("get_state", state)

        fp0 = None
        if caps.fingerprint != FingerprintKind.NONE:
            fp = await _step(report, "fingerprint", adapter.fingerprint(device))
            if not isinstance(fp, _Marker):
                fp0 = fp.value
                report.scan("fingerprint", fp.value)

        if caps.notifications:
            collector = asyncio.ensure_future(_collect(adapter, device, notes))
            await asyncio.sleep(_QUIET_SECONDS)

        revert_token, changed = await _transaction(adapter, scenario, report, "conf-1", config0, fp0)
        if changed:
            config1 = await _step(report, "get_config", adapter.get_config(device, []))
            if not isinstance(config1, _Marker):
                report.scan("get_config after commit", config1)
                _check_names(report, "get_config after commit", config1)
                if config1 == config0:
                    report.add(COMMIT_NO_EFFECT, "the configuration is unchanged after commit")
            if fp0 is not None:
                fp1 = await _step(report, "fingerprint", adapter.fingerprint(device))
                if not isinstance(fp1, _Marker) and fp1.value == fp0:
                    report.add(FINGERPRINT_CONSTANT, "the fingerprint did not change after a commit")
            if revert_token and caps.rollback != RollbackStrategy.NONE:
                await _step(report, "revert", adapter.revert(device, "conf-1", revert_token))
                config2 = await _step(report, "get_config", adapter.get_config(device, []))
                if not isinstance(config2, _Marker) and config2 != config0:
                    report.add(REVERT_NOT_RESTORED, "the configuration differs from the one before commit")
                if fp0 is not None:
                    fp2 = await _step(report, "fingerprint", adapter.fingerprint(device))
                    if not isinstance(fp2, _Marker) and fp2.value != fp0:
                        report.add(REVERT_NOT_RESTORED, "the fingerprint differs after revert")
                # A second commit gives the notification check two events to compare.
                if config2 == config0:
                    token2, changed2 = await _transaction(adapter, scenario, report, "conf-2", config0, fp0)
                    if changed2 and token2:
                        await _step(report, "revert", adapter.revert(device, "conf-2", token2))

        if collector is not None:
            await _settle(notes)
            for note in notes:
                report.scan("a notification", [note.payload_json, note.native_text])
            _check_sequences(report, notes)
    finally:
        if collector is not None:
            collector.cancel()
            try:
                await collector
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        if connected:
            try:
                await asyncio.wait_for(adapter.disconnect(device), _STEP_TIMEOUT)
            except Exception:  # noqa: BLE001
                pass


def run(factory: Callable[[], Adapter], scenario: Scenario) -> list[str]:
    """Run all checks against a fresh adapter from `factory`; return the list of failures.

    An empty list means the adapter is conformant. Checks: no visible effect between prepare
    and commit, revert restores the configuration, no secret in any output, the fingerprint
    changes with the configuration, notification sequences strictly increase per device, and
    configuration names follow RFC 7951.
    """
    report = _Report(scenario.secrets)
    asyncio.run(_run(factory, scenario, report))
    return report.failures
