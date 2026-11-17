"""Test helpers: run an adapter in memory and call it over a real Unix socket, as NOS does."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import secrets as _secrets
import shutil
import tempfile
from dataclasses import dataclass
from typing import Any, AsyncIterator

import grpc

from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc
from nos_adapter.adapter import Adapter
from nos_adapter.server import MAX_MESSAGE_BYTES, TOKEN_METADATA, start_server


@dataclass(frozen=True)
class JournalEntry:
    """One call seen by the harness: the RPC name and the device (empty when not device-bound).

    Requests are never stored, so a journal cannot hold a secret.
    """

    rpc: str
    device: str = ""


class AdapterHarness:
    """Start `adapter` on a temporary Unix socket and expose a NOS-like client.

    Use as `async with AdapterHarness(adapter) as h:`. Every method returns the raw protocol
    response (so tests can inspect `fault`). `h.token` is the valid token.
    """

    def __init__(self, adapter: Adapter) -> None:
        self.adapter = adapter
        self.token = _secrets.token_hex(32)
        self._dir = ""
        self._server: grpc.aio.Server | None = None
        self._channel: grpc.aio.Channel | None = None
        self._stub: pb_grpc.AdapterStub | None = None
        self.socket_path = ""
        self.journal: list[JournalEntry] = []

    async def __aenter__(self) -> "AdapterHarness":
        self._dir = tempfile.mkdtemp(prefix="nos-adapter-")
        os.chmod(self._dir, 0o700)
        self.socket_path = os.path.join(self._dir, "adapter.sock")
        self._server = await start_server(self.adapter, self.socket_path, self.token)
        self._channel = grpc.aio.insecure_channel(
            f"unix:{self.socket_path}",
            options=[
                ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
                ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
            ],
        )
        self._stub = pb_grpc.AdapterStub(self._channel)
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._channel is not None:
            await self._channel.close()
        if self._server is not None:
            await self._server.stop(grace=0)
        shutil.rmtree(self._dir, ignore_errors=True)

    def _meta(self, token: str | None) -> tuple[tuple[str, str], ...]:
        return ((TOKEN_METADATA, self.token if token is None else token),)

    async def call(self, rpc: str, request: Any, token: str | None = None) -> Any:
        """Call a unary RPC by name (`"Describe"`, ...); `token` overrides the valid token."""
        assert self._stub is not None
        self.journal.append(JournalEntry(rpc, str(getattr(request, "device", ""))))
        return await getattr(self._stub, rpc)(request, metadata=self._meta(token))

    async def describe(self) -> pb.DescribeResponse:
        return await self.call("Describe", pb.DescribeRequest())

    async def connect(
        self,
        device: str,
        address: str = "127.0.0.1",
        port: int = 0,
        settings: dict[str, Any] | None = None,
        username: str = "",
        secrets: dict[str, bytes] | None = None,
    ) -> pb.ConnectResponse:
        return await self.call(
            "Connect",
            pb.ConnectRequest(
                device=device,
                address=address,
                port=port,
                settings_json=json.dumps(settings or {}),
                credentials=pb.Credentials(username=username, secrets=secrets or {}),
            ),
        )

    async def disconnect(self, device: str) -> pb.DisconnectResponse:
        return await self.call("Disconnect", pb.DisconnectRequest(device=device))

    async def get_config(self, device: str, filter: list[str] | None = None) -> pb.GetConfigResponse:
        return await self.call("GetConfig", pb.GetConfigRequest(device=device, filter=filter or []))

    async def get_state(self, device: str, paths: list[str] | None = None) -> pb.GetStateResponse:
        return await self.call("GetState", pb.GetStateRequest(device=device, paths=paths or []))

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[tuple[str, int, str]],
        desired_config: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> pb.PrepareResponse:
        """`changes` is a list of `(path, ChangeOp, value_json)`; order follows the list."""
        return await self.call(
            "Prepare",
            pb.PrepareRequest(
                device=device,
                transaction_id=transaction_id,
                changes=[
                    pb.Change(path=p, op=int(op), value_json=v, order=i)
                    for i, (p, op, v) in enumerate(changes)
                ],
                desired_config_json=json.dumps(desired_config) if desired_config is not None else "",
                dry_run=dry_run,
            ),
        )

    async def commit(self, device: str, transaction_id: str, token: str) -> pb.CommitResponse:
        return await self.call(
            "Commit", pb.CommitRequest(device=device, transaction_id=transaction_id, token=token)
        )

    async def abort(self, device: str, transaction_id: str, token: str) -> pb.AbortResponse:
        return await self.call(
            "Abort", pb.AbortRequest(device=device, transaction_id=transaction_id, token=token)
        )

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> pb.RevertResponse:
        return await self.call(
            "Revert",
            pb.RevertRequest(device=device, transaction_id=transaction_id, revert_token=revert_token),
        )

    async def fingerprint(self, device: str) -> pb.FingerprintResponse:
        return await self.call("Fingerprint", pb.FingerprintRequest(device=device))

    async def action(self, device: str, path: str, input: dict[str, Any] | None = None) -> pb.ActionResponse:
        return await self.call(
            "Action", pb.ActionRequest(device=device, path=path, input_json=json.dumps(input or {}))
        )

    async def ping(self) -> pb.PingResponse:
        return await self.call("Ping", pb.PingRequest())

    async def notifications(self, devices: list[str] | None = None) -> AsyncIterator[pb.Notification]:
        """Stream notifications; stop iterating (or break) to cancel."""
        assert self._stub is not None
        self.journal.append(JournalEntry("Notifications", ""))
        call = self._stub.Notifications(
            pb.NotificationsRequest(devices=devices or []), metadata=self._meta(None)
        )
        try:
            async for note in call:
                yield note
        finally:
            call.cancel()


class FakeDevice:
    """A tiny in-memory device holding a JSON configuration, for adapter tests."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config: dict[str, Any] = copy.deepcopy(config or {})
        self.reachable = True

    def snapshot(self) -> dict[str, Any]:
        """Return a deep copy of the configuration."""
        return copy.deepcopy(self.config)

    def restore(self, snapshot: dict[str, Any]) -> None:
        """Replace the configuration with a deep copy of `snapshot`."""
        self.config = copy.deepcopy(snapshot)

    def signature(self) -> str:
        """Return a stable hash of the configuration."""
        raw = json.dumps(self.config, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()
