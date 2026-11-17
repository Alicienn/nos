"""gRPC server for an `Adapter`: Unix socket, token check, per-device serialization."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import signal
import time
import traceback
from collections import defaultdict
from typing import Any

import grpc

from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc
from nos_adapter.adapter import Adapter
from nos_adapter.credentials import Credentials
from nos_adapter.errors import AdapterFault
from nos_adapter.types import Change, ChangeOp, FaultCode, FaultEffect

TOKEN_METADATA = "nos-adapter-token"
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_CHANGES = 100_000
SOCKET_MODE = 0o600

ENV_SOCKET = "NOS_ADAPTER_SOCKET"
ENV_TOKEN = "NOS_ADAPTER_TOKEN"
ENV_NAME = "NOS_ADAPTER_NAME"
ENV_PROTOCOL = "NOS_ADAPTER_PROTOCOL"

_log = logging.getLogger("nos_adapter")


def _now_ms() -> int:
    return int(time.time() * 1000)


class _Servicer(pb_grpc.AdapterServicer):
    """Translates protocol messages to `Adapter` calls and back."""

    def __init__(self, adapter: Adapter, token: str) -> None:
        self._adapter = adapter
        self._token = token.encode("utf-8")
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._connected: set[str] = set()
        self._secrets: set[bytes] = set()

    # -- helpers -------------------------------------------------------------------------

    async def _check_token(self, context: grpc.aio.ServicerContext) -> None:
        given = b""
        for key, value in context.invocation_metadata() or ():
            if key == TOKEN_METADATA:
                given = value.encode("utf-8") if isinstance(value, str) else bytes(value)
                break
        if not hmac.compare_digest(given, self._token):
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, "bad or missing adapter token")

    def _mask(self, text: str) -> str:
        for secret in self._secrets:
            if secret:
                text = text.replace(secret.decode("utf-8", "replace"), "***")
        return text

    def _fault(self, exc: BaseException, op: str, effect: FaultEffect) -> pb.AdapterFault:
        if isinstance(exc, AdapterFault):
            return pb.AdapterFault(
                code=int(exc.code),
                message=exc.message,
                effect=int(exc.effect),
                retryable=exc.retryable,
            )
        trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        _log.error("unexpected error in %s: %s", op, self._mask(trace))
        return pb.AdapterFault(
            code=int(FaultCode.INTERNAL),
            message="internal adapter error",
            effect=int(effect),
            retryable=False,
        )

    async def _call(self, context, op, device, response_cls, fn, effect=FaultEffect.UNCHANGED):
        """Check the token, serialize on `device`, run `fn`, map exceptions to a fault."""
        await self._check_token(context)
        lock = self._locks[device] if device else None
        try:
            if lock is None:
                return await fn(response_cls)
            async with lock:
                return await fn(response_cls)
        except AdapterFault as exc:
            return response_cls(fault=self._fault(exc, op, effect))
        except (asyncio.CancelledError, grpc.aio.AbortError):
            raise
        except Exception as exc:  # noqa: BLE001 - every unexpected error becomes INTERNAL
            return response_cls(fault=self._fault(exc, op, effect))

    async def _bad(self, context, text: str) -> None:
        await context.abort(grpc.StatusCode.INVALID_ARGUMENT, text)

    async def _json_in(self, context, text: str, what: str) -> Any:
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            await self._bad(context, f"{what} is not valid JSON")

    @staticmethod
    def _json_out(value: Any) -> str:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)

    # -- RPC -----------------------------------------------------------------------------

    async def Describe(self, request, context):
        async def run(R):
            caps = await self._adapter.describe()
            return R(capabilities=pb.Capabilities(
                protocol_version=caps.protocol_version,
                adapter_name=caps.adapter_name,
                adapter_version=caps.adapter_version,
                atomic_commit=caps.atomic_commit,
                rollback=int(caps.rollback),
                fingerprint=int(caps.fingerprint),
                fingerprint_cheap=caps.fingerprint_cheap,
                notifications=caps.notifications,
                state_data=caps.state_data,
                actions=caps.actions,
                needs_full_config=caps.needs_full_config,
                max_changes_per_prepare=caps.max_changes_per_prepare,
                native_plan_language=caps.native_plan_language,
                settings_schema_json=caps.settings_schema_json,
            ))
        return await self._call(context, "describe", "", pb.DescribeResponse, run)

    async def Connect(self, request, context):
        await self._check_token(context)
        settings = await self._json_in(context, request.settings_json, "settings_json") or {}
        if not isinstance(settings, dict):
            await self._bad(context, "settings_json must be a JSON object")
        secrets = dict(request.credentials.secrets)
        self._secrets.update(v for v in secrets.values() if v)
        creds = Credentials(request.credentials.username, secrets)

        async def run(R):
            await self._adapter.connect(request.device, request.address, request.port, settings, creds)
            self._connected.add(request.device)
            return R()
        return await self._call(context, "connect", request.device, pb.ConnectResponse, run)

    async def Disconnect(self, request, context):
        async def run(R):
            await self._adapter.disconnect(request.device)
            self._connected.discard(request.device)
            return R()
        return await self._call(context, "disconnect", request.device, pb.DisconnectResponse, run)

    async def GetConfig(self, request, context):
        await self._check_json_paths(context, request.filter)

        async def run(R):
            data = await self._adapter.get_config(request.device, list(request.filter))
            return R(data_json=self._json_out(data))
        return await self._call(context, "get_config", request.device, pb.GetConfigResponse, run)

    async def GetState(self, request, context):
        await self._check_json_paths(context, request.paths)

        async def run(R):
            data = await self._adapter.get_state(request.device, list(request.paths))
            return R(data_json=self._json_out(data))
        return await self._call(context, "get_state", request.device, pb.GetStateResponse, run)

    async def _check_json_paths(self, context, paths) -> None:
        for path in paths:
            if len(path.encode("utf-8")) > MAX_PATH_BYTES:
                await self._bad(context, "path too long")

    async def Prepare(self, request, context):
        await self._check_token(context)
        if len(request.changes) > MAX_CHANGES:
            await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many changes")
        for ch in request.changes:
            if len(ch.path.encode("utf-8")) > MAX_PATH_BYTES:
                await self._bad(context, "path too long")
        changes = [Change(c.path, ChangeOp(c.op), c.value_json, c.order) for c in request.changes]
        desired = await self._json_in(context, request.desired_config_json, "desired_config_json")

        async def run(R):
            plan = await self._adapter.prepare(
                request.device, request.transaction_id, changes, desired, request.dry_run
            )
            return R(
                token=plan.token,
                plan=[pb.NativeStep(text=s.text, sensitive=s.sensitive) for s in plan.steps],
                nothing_to_do=plan.nothing_to_do,
                warnings=list(plan.warnings),
            )
        return await self._call(context, "prepare", request.device, pb.PrepareResponse, run)

    async def Commit(self, request, context):
        async def run(R):
            res = await self._adapter.commit(request.device, request.transaction_id, request.token)
            return R(revert_token=res.revert_token, steps_applied=res.steps_applied)
        return await self._call(
            context, "commit", request.device, pb.CommitResponse, run, FaultEffect.UNCERTAIN
        )

    async def Abort(self, request, context):
        async def run(R):
            await self._adapter.abort(request.device, request.transaction_id, request.token)
            return R()
        return await self._call(context, "abort", request.device, pb.AbortResponse, run)

    async def Revert(self, request, context):
        async def run(R):
            await self._adapter.revert(request.device, request.transaction_id, request.revert_token)
            return R()
        return await self._call(
            context, "revert", request.device, pb.RevertResponse, run, FaultEffect.UNCERTAIN
        )

    async def Fingerprint(self, request, context):
        async def run(R):
            fp = await self._adapter.fingerprint(request.device)
            return R(kind=int(fp.kind), value=fp.value, taken_at_ms=fp.taken_at_ms or _now_ms())
        return await self._call(context, "fingerprint", request.device, pb.FingerprintResponse, run)

    async def Action(self, request, context):
        await self._check_token(context)
        if len(request.path.encode("utf-8")) > MAX_PATH_BYTES:
            await self._bad(context, "path too long")
        payload = await self._json_in(context, request.input_json, "input_json") or {}

        async def run(R):
            out = await self._adapter.action(request.device, request.path, payload)
            return R(output_json=self._json_out(out if out is not None else {}))
        return await self._call(
            context, "action", request.device, pb.ActionResponse, run, FaultEffect.UNCERTAIN
        )

    async def Notifications(self, request, context):
        await self._check_token(context)
        try:
            async for note in self._adapter.notifications(list(request.devices)):
                yield pb.Notification(
                    device=note.device,
                    sequence=note.sequence,
                    time_ms=note.time_ms,
                    kind=int(note.kind),
                    severity=int(note.severity),
                    payload_json=note.payload_json,
                    native_text=note.native_text,
                )
        except AdapterFault as exc:
            code = (
                grpc.StatusCode.UNIMPLEMENTED
                if exc.code == FaultCode.NOT_SUPPORTED
                else grpc.StatusCode.UNAVAILABLE
            )
            await context.abort(code, exc.message)

    async def Ping(self, request, context):
        await self._check_token(context)
        return pb.PingResponse(adapter_time_ms=_now_ms(), devices_connected=len(self._connected))


def build_server(adapter: Adapter, socket_path: str, token: str) -> grpc.aio.Server:
    """Create (not start) a gRPC server for `adapter` listening on the Unix socket `socket_path`."""
    server = grpc.aio.server(
        options=[
            ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
            ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
        ]
    )
    pb_grpc.add_AdapterServicer_to_server(_Servicer(adapter, token), server)
    server.add_insecure_port(f"unix:{socket_path}")
    return server


async def start_server(adapter: Adapter, socket_path: str, token: str) -> grpc.aio.Server:
    """Start a server with the socket created in mode 0600; return it."""
    old_mask = os.umask(0o177)
    try:
        server = build_server(adapter, socket_path, token)
        await server.start()
    finally:
        os.umask(old_mask)
    try:
        os.chmod(socket_path, SOCKET_MODE)
    except OSError:
        pass
    return server


async def _watch_parent(stop: asyncio.Event) -> None:
    parent = os.getppid()
    while not stop.is_set():
        if os.getppid() != parent:
            stop.set()
            return
        try:
            await asyncio.wait_for(stop.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            pass


async def _serve(adapter: Adapter) -> None:
    socket_path = os.environ.get(ENV_SOCKET, "")
    token = os.environ.pop(ENV_TOKEN, "")
    if not socket_path or not token:
        raise SystemExit(f"{ENV_SOCKET} and {ENV_TOKEN} must be set")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    server = await start_server(adapter, socket_path, token)
    watcher = asyncio.create_task(_watch_parent(stop))
    try:
        await stop.wait()
    finally:
        watcher.cancel()
        await server.stop(grace=2)
        try:
            os.unlink(socket_path)
        except OSError:
            pass


def serve(adapter: Adapter) -> None:
    """Run `adapter` as a NOS adapter process until SIGTERM or until the parent process changes.

    Reads `NOS_ADAPTER_SOCKET` and `NOS_ADAPTER_TOKEN` (removed from the environment at once);
    `NOS_ADAPTER_NAME` and `NOS_ADAPTER_PROTOCOL` are informational.
    """
    asyncio.run(_serve(adapter))
