"""Fixtures of the example adapter tests: import paths, async runner, launcher-backed adapter.

Loopback only: Unix sockets in private temporary directories, random tokens and secrets drawn at
run time, no external network.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import grpc
import pytest

HERE = Path(__file__).resolve().parent
EXAMPLE_DIR = HERE.parent
ADAPTERS_DIR = EXAMPLE_DIR.parent
SDK_DIR = ADAPTERS_DIR / "sdk-python"
LAUNCHER = EXAMPLE_DIR / "bin" / "nos-example-adapter"

for _path in (SDK_DIR, EXAMPLE_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter import (  # noqa: E402
    Adapter,
    AdapterFault,
    Capabilities,
    CommitResult,
    FaultCode,
    FaultEffect,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    Notification,
    NotificationKind,
    NotificationSeverity,
    Plan,
    RollbackStrategy,
)
from nos_adapter._proto import nos_adapter_v1_pb2 as pb  # noqa: E402
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc  # noqa: E402

GUARD_SECONDS = 60


def launcher_environment(socket_path: str, token: str) -> dict[str, str]:
    """The environment NOS gives an adapter process: no `PYTHONPATH`, no other adapter variable."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_ADAPTER_")}
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NOS_ADAPTER_SOCKET"] = socket_path
    env["NOS_ADAPTER_TOKEN"] = token
    env["NOS_ADAPTER_NAME"] = "example-system"
    env["NOS_ADAPTER_PROTOCOL"] = "nos.adapter.v1"
    return env


class ProcessAdapter(Adapter):
    """An `Adapter` that forwards every call over gRPC to a launched example adapter process."""

    def __init__(self, launcher: Path) -> None:
        self._launcher = launcher
        self._dir = ""
        self._proc: subprocess.Popen | None = None
        self._channel: grpc.aio.Channel | None = None
        self._stub: pb_grpc.AdapterStub | None = None
        self._metadata: tuple[tuple[str, str], ...] = ()

    def _ensure(self) -> None:
        if self._stub is not None:
            return
        self._dir = tempfile.mkdtemp(prefix="nos-ex-")
        os.chmod(self._dir, 0o700)
        socket_path = os.path.join(self._dir, "adapter.sock")
        token = secrets.token_hex(32)
        self._proc = subprocess.Popen(
            [str(self._launcher)],
            env=launcher_environment(socket_path, token),
            cwd=self._dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._channel = grpc.aio.insecure_channel(f"unix:{socket_path}")
        self._stub = pb_grpc.AdapterStub(self._channel)
        self._metadata = (("nos-adapter-token", token),)

    async def _call(self, rpc: str, request):
        self._ensure()
        response = await getattr(self._stub, rpc)(
            request, metadata=self._metadata, wait_for_ready=True, timeout=GUARD_SECONDS
        )
        if response.HasField("fault"):
            fault = response.fault
            raise AdapterFault(
                fault.message,
                effect=FaultEffect(fault.effect),
                retryable=fault.retryable,
                code=FaultCode(fault.code),
            )
        return response

    def close(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.kill()
            self._proc.wait(timeout=GUARD_SECONDS)
        if self._dir:
            shutil.rmtree(self._dir, ignore_errors=True)

    async def describe(self):
        c = (await self._call("Describe", pb.DescribeRequest())).capabilities
        return Capabilities(
            adapter_name=c.adapter_name,
            adapter_version=c.adapter_version,
            protocol_version=c.protocol_version,
            atomic_commit=c.atomic_commit,
            rollback=RollbackStrategy(c.rollback),
            fingerprint=FingerprintKind(c.fingerprint),
            fingerprint_cheap=c.fingerprint_cheap,
            notifications=c.notifications,
            state_data=c.state_data,
            actions=c.actions,
            needs_full_config=c.needs_full_config,
            max_changes_per_prepare=c.max_changes_per_prepare,
            native_plan_language=c.native_plan_language,
            settings_schema_json=c.settings_schema_json,
        )

    async def connect(self, device, address, port, settings, credentials):
        secrets_map = {name: credentials.secret(name) or b"" for name in credentials.names()}
        await self._call(
            "Connect",
            pb.ConnectRequest(
                device=device,
                address=address,
                port=port,
                settings_json=json.dumps(settings),
                credentials=pb.Credentials(username=credentials.username, secrets=secrets_map),
            ),
        )

    async def disconnect(self, device):
        await self._call("Disconnect", pb.DisconnectRequest(device=device))

    async def get_config(self, device, filter):
        response = await self._call("GetConfig", pb.GetConfigRequest(device=device, filter=filter))
        return json.loads(response.data_json or "{}")

    async def get_state(self, device, paths):
        response = await self._call("GetState", pb.GetStateRequest(device=device, paths=paths))
        return json.loads(response.data_json or "{}")

    async def prepare(self, device, transaction_id, changes, desired_config, dry_run):
        response = await self._call(
            "Prepare",
            pb.PrepareRequest(
                device=device,
                transaction_id=transaction_id,
                changes=[
                    pb.Change(path=c.path, op=int(c.op), value_json=c.value_json, order=c.order)
                    for c in changes
                ],
                desired_config_json=json.dumps(desired_config) if desired_config is not None else "",
                dry_run=dry_run,
            ),
        )
        return Plan(
            token=response.token,
            steps=[NativeStep(s.text, s.sensitive) for s in response.plan],
            nothing_to_do=response.nothing_to_do,
            warnings=list(response.warnings),
        )

    async def commit(self, device, transaction_id, token):
        response = await self._call(
            "Commit", pb.CommitRequest(device=device, transaction_id=transaction_id, token=token)
        )
        return CommitResult(response.revert_token, response.steps_applied)

    async def abort(self, device, transaction_id, token):
        await self._call(
            "Abort", pb.AbortRequest(device=device, transaction_id=transaction_id, token=token)
        )

    async def revert(self, device, transaction_id, revert_token):
        await self._call(
            "Revert",
            pb.RevertRequest(device=device, transaction_id=transaction_id, revert_token=revert_token),
        )

    async def fingerprint(self, device):
        response = await self._call("Fingerprint", pb.FingerprintRequest(device=device))
        return FingerprintValue(FingerprintKind(response.kind), response.value, response.taken_at_ms)

    async def action(self, device, path, input):
        response = await self._call(
            "Action", pb.ActionRequest(device=device, path=path, input_json=json.dumps(input))
        )
        return json.loads(response.output_json or "{}")

    def notifications(self, devices):
        return self._stream(devices)

    async def _stream(self, devices):
        self._ensure()
        call = self._stub.Notifications(
            pb.NotificationsRequest(devices=devices), metadata=self._metadata, wait_for_ready=True
        )
        try:
            async for n in call:
                yield Notification(
                    device=n.device,
                    sequence=n.sequence,
                    time_ms=n.time_ms,
                    kind=NotificationKind(n.kind),
                    severity=NotificationSeverity(n.severity),
                    payload_json=n.payload_json,
                    native_text=n.native_text,
                )
        finally:
            call.cancel()


@pytest.fixture
def run():
    """Run a coroutine to completion with a generous guard (no timing assertion)."""

    def _run(coro, guard: float = 120.0):
        async def guarded():
            return await asyncio.wait_for(coro, guard)

        return asyncio.run(guarded())

    return _run


@pytest.fixture
def rand():
    """Return a function producing fresh random hexadecimal strings."""

    def _rand(nbytes: int = 8) -> str:
        return secrets.token_hex(nbytes)

    return _rand


@pytest.fixture
def process_adapter_factory():
    """Return a factory of adapters served by a freshly launched example process."""
    made: list[ProcessAdapter] = []

    def factory() -> ProcessAdapter:
        adapter = ProcessAdapter(LAUNCHER)
        made.append(adapter)
        return adapter

    yield factory
    for adapter in made:
        adapter.close()
