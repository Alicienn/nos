"""Locked tests of the `nos_adapter` server: security, mapping, serialization, limits, lifecycle."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections import defaultdict
from pathlib import Path

import grpc
import pytest

from nos_adapter import (
    Adapter,
    AdapterFault,
    AuthFailed,
    Capabilities,
    Change,
    ChangeOp,
    CommitResult,
    Conflict,
    Credentials,
    FaultCode,
    FaultEffect,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    NotConnected,
    NotSupported,
    Notification,
    NotificationKind,
    NotificationSeverity,
    Plan,
    RejectedByDevice,
    RollbackStrategy,
    Timeout,
    Unreachable,
    ValidationFailed,
    types,
)
from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc
from nos_adapter.server import MAX_MESSAGE_BYTES, TOKEN_METADATA
from nos_adapter.testing import AdapterHarness

GUARD_SECONDS = 60
REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_FILE = REPO_ROOT / "crates" / "nos-adapter" / "proto" / "nos_adapter_v1.proto"


class Probe(Adapter):
    """Adapter that records every call and can be told to raise or to return fixed values."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, tuple]] = []
        self.raises: dict[str, BaseException] = {}
        self.results: dict[str, object] = {}
        self.credentials: Credentials | None = None

    async def _hit(self, name: str, device: str, args: tuple) -> None:
        self.calls.append((name, device, args))
        exc = self.raises.get(name)
        if exc is not None:
            raise exc

    async def describe(self):
        await self._hit("describe", "", ())
        return self.results.get("describe", Capabilities(adapter_name="probe", adapter_version="1"))

    async def connect(self, device, address, port, settings, credentials):
        self.credentials = credentials
        await self._hit("connect", device, (address, port, settings))

    async def disconnect(self, device):
        await self._hit("disconnect", device, ())

    async def get_config(self, device, filter):
        await self._hit("get_config", device, (list(filter),))
        return self.results.get("get_config", {})

    async def get_state(self, device, paths):
        await self._hit("get_state", device, (list(paths),))
        return self.results.get("get_state", {})

    async def prepare(self, device, transaction_id, changes, desired_config, dry_run):
        await self._hit("prepare", device, (transaction_id, list(changes), desired_config, dry_run))
        return self.results.get("prepare", Plan(token="p"))

    async def commit(self, device, transaction_id, token):
        await self._hit("commit", device, (transaction_id, token))
        return self.results.get("commit", CommitResult(revert_token="r", steps_applied=1))

    async def abort(self, device, transaction_id, token):
        await self._hit("abort", device, (transaction_id, token))

    async def revert(self, device, transaction_id, revert_token):
        await self._hit("revert", device, (transaction_id, revert_token))

    async def fingerprint(self, device):
        await self._hit("fingerprint", device, ())
        return self.results.get(
            "fingerprint", FingerprintValue(FingerprintKind.HASH_OF_CONFIG, "f", 1)
        )

    async def action(self, device, path, input):
        await self._hit("action", device, (path, input))
        return self.results.get("action", {})


class BareAdapter(Adapter):
    """Only the mandatory operations; every optional one keeps its default."""

    async def describe(self):
        return Capabilities(adapter_name="bare", adapter_version="1")

    async def connect(self, device, address, port, settings, credentials):
        return None


def all_requests() -> dict[str, object]:
    """One empty request per unary RPC."""
    return {
        "Describe": pb.DescribeRequest(),
        "Connect": pb.ConnectRequest(device="d"),
        "Disconnect": pb.DisconnectRequest(device="d"),
        "GetConfig": pb.GetConfigRequest(device="d"),
        "GetState": pb.GetStateRequest(device="d"),
        "Prepare": pb.PrepareRequest(device="d", transaction_id="t"),
        "Commit": pb.CommitRequest(device="d", transaction_id="t", token="x"),
        "Abort": pb.AbortRequest(device="d", transaction_id="t", token="x"),
        "Revert": pb.RevertRequest(device="d", transaction_id="t", revert_token="x"),
        "Fingerprint": pb.FingerprintRequest(device="d"),
        "Action": pb.ActionRequest(device="d", path="/m:a"),
        "Ping": pb.PingRequest(),
    }


# exigence: BRIEF-SEC-1
def test_rejects_calls_without_the_token(run, rand):
    probe = Probe()

    async def go():
        async with AdapterHarness(probe) as h:
            last = "0" if h.token[-1] != "0" else "1"
            bad_tokens = [None, "", rand(32), h.token[:-1] + last, h.token + "0"]
            channel = grpc.aio.insecure_channel(f"unix:{h.socket_path}")
            stub = pb_grpc.AdapterStub(channel)
            try:
                for rpc, request in all_requests().items():
                    for tok in bad_tokens:
                        md = None if tok is None else ((TOKEN_METADATA, tok),)
                        with pytest.raises(grpc.aio.AioRpcError) as caught:
                            await getattr(stub, rpc)(request, metadata=md)
                        assert caught.value.code() == grpc.StatusCode.UNAUTHENTICATED, (rpc, tok)
                for tok in bad_tokens:
                    md = None if tok is None else ((TOKEN_METADATA, tok),)
                    call = stub.Notifications(pb.NotificationsRequest(), metadata=md)
                    with pytest.raises(grpc.aio.AioRpcError) as caught:
                        async for _ in call:
                            pass
                    assert caught.value.code() == grpc.StatusCode.UNAUTHENTICATED
            finally:
                await channel.close()
            assert probe.calls == []
            answer = await h.ping()
            assert answer.devices_connected == 0

    run(go())


# exigence: BRIEF-SEC-5
def test_token_is_removed_from_the_environment_after_reading(child_factory):
    child = child_factory().start()
    child.wait_ready()
    answer = child.call("Describe", pb.DescribeRequest())
    assert answer.capabilities.adapter_name == "child"
    assert answer.capabilities.adapter_version == "clean"
    leaked = child.call("Describe", pb.DescribeRequest(), token=child.token)
    assert leaked.capabilities.adapter_version != "leaked"


# exigence: BRIEF-PROD-1
def test_missing_environment_variable_exits_with_code_2_and_names_it(child_factory):
    for name in ("NOS_ADAPTER_TOKEN", "NOS_ADAPTER_SOCKET"):
        child = child_factory(omit=(name,)).start()
        code = child.wait_exit()
        assert code == 2, (name, code)
        assert name in child.stderr_text(), name
        assert "Traceback" not in child.stderr_text()


# exigence: BRIEF-SEC-1
def test_socket_has_mode_0600_and_is_removed_at_exit(child_factory):
    child = child_factory().start()
    child.wait_ready()
    mode = stat.S_IMODE(os.stat(child.socket_path).st_mode)
    assert mode == 0o600
    assert stat.S_ISSOCK(os.stat(child.socket_path).st_mode)
    child.proc.send_signal(signal.SIGTERM)
    assert child.wait_exit() == 0
    assert not os.path.exists(child.socket_path)


# exigence: NSO-DEVICE-NEDID-01
def test_describe_maps_the_capabilities_to_the_protocol(run, rand):
    probe = Probe()
    schema = json.dumps({"timeout_s": {"type": "int", "note": rand()}}, sort_keys=True)
    full = Capabilities(
        adapter_name="name-" + rand(4),
        adapter_version="9." + rand(2),
        protocol_version=1,
        atomic_commit=True,
        rollback=RollbackStrategy.INVERSE_COMMANDS,
        fingerprint=FingerprintKind.DEVICE_SIGNATURE,
        fingerprint_cheap=True,
        notifications=True,
        state_data=True,
        actions=True,
        needs_full_config=True,
        max_changes_per_prepare=1234,
        native_plan_language="cli",
        settings_schema_json=schema,
    )
    empty = Capabilities(adapter_name="n", adapter_version="v")

    async def go():
        async with AdapterHarness(probe) as h:
            probe.results["describe"] = full
            got = (await h.describe()).capabilities
            assert not (await h.describe()).HasField("fault")
            assert got.adapter_name == full.adapter_name
            assert got.adapter_version == full.adapter_version
            assert got.protocol_version == 1
            assert got.atomic_commit is True
            assert got.rollback == int(RollbackStrategy.INVERSE_COMMANDS)
            assert got.fingerprint == int(FingerprintKind.DEVICE_SIGNATURE)
            assert got.fingerprint_cheap is True
            assert got.notifications is True
            assert got.state_data is True
            assert got.actions is True
            assert got.needs_full_config is True
            assert got.max_changes_per_prepare == 1234
            assert got.native_plan_language == "cli"
            assert json.loads(got.settings_schema_json) == json.loads(schema)
            for strategy in RollbackStrategy:
                for kind in FingerprintKind:
                    probe.results["describe"] = Capabilities(
                        adapter_name="n", adapter_version="v", rollback=strategy, fingerprint=kind
                    )
                    caps = (await h.describe()).capabilities
                    assert caps.rollback == int(strategy)
                    assert caps.fingerprint == int(kind)
            probe.results["describe"] = empty
            caps = (await h.describe()).capabilities
            assert caps.atomic_commit is False
            assert caps.notifications is False
            assert caps.state_data is False
            assert caps.actions is False
            assert caps.needs_full_config is False
            assert caps.rollback == int(RollbackStrategy.NONE)
            assert caps.fingerprint == int(FingerprintKind.NONE)

    run(go())


# exigence: BRIEF-SEC-5
def test_connect_passes_credentials_only_to_connect(run, rand):
    probe = Probe()
    password = rand(16)
    community = rand(16)
    device = "dev-" + rand(3)

    async def go():
        async with AdapterHarness(probe) as h:
            responses = []
            responses.append(
                await h.connect(
                    device,
                    address="127.0.0.1",
                    port=4161,
                    settings={"retries": 2},
                    username="user-" + rand(3),
                    secrets={"password": password.encode(), "community": community.encode()},
                )
            )
            assert probe.credentials is not None
            assert probe.credentials.secret_text("password") == password
            assert probe.credentials.secret("community") == community.encode()
            assert probe.credentials.names() == ["community", "password"]
            assert probe.calls[0][0] == "connect"
            assert probe.calls[0][2] == ("127.0.0.1", 4161, {"retries": 2})
            responses.append(await h.describe())
            responses.append(await h.get_config(device, ["/m:x"]))
            responses.append(await h.get_state(device, ["/m:y"]))
            plan = await h.prepare(device, "t1", [("/m:x", ChangeOp.MERGE, "1")])
            responses.append(plan)
            responses.append(await h.commit(device, "t1", plan.token))
            responses.append(await h.abort(device, "t1", plan.token))
            responses.append(await h.revert(device, "t1", "r"))
            responses.append(await h.fingerprint(device))
            responses.append(await h.action(device, "/m:a", {"k": "v"}))
            responses.append(await h.ping())
            responses.append(await h.disconnect(device))
            for response in responses:
                blob = response.SerializeToString()
                assert password.encode() not in blob
                assert community.encode() not in blob
            for name, _device, args in probe.calls[1:]:
                text = repr(args)
                assert password not in text, name
                assert community not in text, name

    run(go())


# exigence: BRIEF-SEC-5
def test_credentials_repr_and_logs_never_show_values(run, rand, caplog):
    password = rand(16)
    token = rand(16)
    creds = Credentials("alice", {"password": password.encode(), "auth_key": token.encode()})
    for shown in (repr(creds), str(creds), f"{creds}", "%s %r" % (creds, creds), repr([creds])):
        assert password not in shown
        assert token not in shown
        assert "***" in shown
    assert creds.username == "alice"
    assert creds.secret_text("password") == password
    assert creds.secret("missing") is None
    probe = Probe()
    probe.raises["get_config"] = RuntimeError(f"cannot log in with {password} / {token}")

    async def go():
        async with AdapterHarness(probe) as h:
            await h.connect("d", secrets={"password": password.encode(), "auth_key": token.encode()})
            answer = await h.get_config("d")
            assert answer.fault.code == int(FaultCode.INTERNAL)
            assert password not in answer.fault.message
            assert token not in answer.fault.message
            assert password.encode() not in answer.SerializeToString()

    with caplog.at_level(logging.DEBUG):
        run(go())
    assert password not in caplog.text
    assert token not in caplog.text


# exigence: NSO-TXN-ATOMIQUE-03
def test_fault_exceptions_map_to_fault_messages(run, rand):
    expected = {
        Unreachable: FaultCode.UNREACHABLE,
        AuthFailed: FaultCode.AUTH_FAILED,
        Timeout: FaultCode.TIMEOUT,
        RejectedByDevice: FaultCode.REJECTED_BY_DEVICE,
        ValidationFailed: FaultCode.VALIDATION,
        Conflict: FaultCode.CONFLICT,
        NotSupported: FaultCode.NOT_SUPPORTED,
        NotConnected: FaultCode.NOT_CONNECTED,
    }
    probe = Probe()

    async def go():
        async with AdapterHarness(probe) as h:
            for cls, code in expected.items():
                text = "msg-" + rand(4)
                for effect in FaultEffect:
                    for retryable in (True, False):
                        probe.raises["get_config"] = cls(text, effect=effect, retryable=retryable)
                        fault = (await h.get_config("d")).fault
                        assert fault.code == int(code), cls.__name__
                        assert fault.message == text
                        assert fault.effect == int(effect)
                        assert fault.retryable is retryable
                probe.raises["get_config"] = cls("defaults")
                fault = (await h.get_config("d")).fault
                assert fault.code == int(code)
                assert fault.effect == int(FaultEffect.UNCHANGED)
            probe.raises["get_config"] = AdapterFault(
                "plain", code=FaultCode.REJECTED_BY_DEVICE, effect=FaultEffect.MODIFIED
            )
            fault = (await h.get_config("d")).fault
            assert fault.code == int(FaultCode.REJECTED_BY_DEVICE)
            assert fault.effect == int(FaultEffect.MODIFIED)
            probe.raises.clear()
            ok = await h.get_config("d")
            assert not ok.HasField("fault")

    run(go())


# exigence: BRIEF-SEC-1
def test_unexpected_exception_becomes_an_internal_fault_without_traceback(run, rand):
    probe = Probe()
    marker = "marker-" + rand(6)

    async def go():
        async with AdapterHarness(probe) as h:
            probe.raises["get_config"] = RuntimeError(marker)
            fault = (await h.get_config("d")).fault
            assert fault.code == int(FaultCode.INTERNAL)
            assert fault.retryable is False
            assert marker not in fault.message
            assert "Traceback" not in fault.message
            assert "RuntimeError" not in fault.message
            assert ".py" not in fault.message
            assert 0 < len(fault.message) < 200
            probe.raises["commit"] = KeyError(marker)
            fault = (await h.commit("d", "t", "x")).fault
            assert fault.code == int(FaultCode.INTERNAL)
            assert marker not in fault.message
            assert fault.effect == int(FaultEffect.UNCERTAIN)
            probe.raises.clear()
            assert not (await h.get_config("d")).HasField("fault")

    run(go())


class Gate(Probe):
    """`get_config` that tracks overlapping calls and can block on events."""

    def __init__(self) -> None:
        super().__init__()
        self.inflight: dict[str, int] = defaultdict(int)
        self.max_inflight: dict[str, int] = defaultdict(int)
        self.total_inflight = 0
        self.max_total = 0
        self.entered: list[tuple[str, str]] = []
        self.first_entered = asyncio.Event()
        self.release = asyncio.Event()
        self.arrived: set[str] = set()
        self.both = asyncio.Event()

    async def get_config(self, device, filter):
        tag = filter[0] if filter else ""
        self.entered.append((device, tag))
        self.inflight[device] += 1
        self.total_inflight += 1
        self.max_inflight[device] = max(self.max_inflight[device], self.inflight[device])
        self.max_total = max(self.max_total, self.total_inflight)
        try:
            if tag == "first":
                self.first_entered.set()
                await asyncio.wait_for(self.release.wait(), 30)
            elif tag == "rendezvous":
                self.arrived.add(device)
                if len(self.arrived) == 2:
                    self.both.set()
                await asyncio.wait_for(self.both.wait(), 20)
            return {}
        finally:
            self.inflight[device] -= 1
            self.total_inflight -= 1


# exigence: NSO-DEVICE-NEDID-01
def test_calls_for_one_device_are_serialized_and_several_devices_run_in_parallel(run):
    async def go():
        gate = Gate()
        async with AdapterHarness(gate) as h:
            # Same device: the second call must wait until the first one is finished.
            first = asyncio.ensure_future(h.get_config("A", ["first"]))
            await asyncio.wait_for(gate.first_entered.wait(), 30)
            second = asyncio.ensure_future(h.get_config("A", ["second"]))
            other = await h.get_config("B", ["other"])
            assert not other.HasField("fault")
            for _ in range(100):
                await asyncio.sleep(0)
            assert [t for d, t in gate.entered if d == "A"] == ["first"]
            gate.release.set()
            assert not (await first).HasField("fault")
            assert not (await second).HasField("fault")
            assert [t for d, t in gate.entered if d == "A"] == ["first", "second"]
            assert gate.max_inflight["A"] == 1
            # Different devices: both calls are inside the adapter at the same time.
            one = asyncio.ensure_future(h.get_config("C", ["rendezvous"]))
            two = asyncio.ensure_future(h.get_config("D", ["rendezvous"]))
            for answer in await asyncio.gather(one, two):
                assert not answer.HasField("fault"), answer.fault.message
            assert gate.max_total >= 2

    run(go())


# exigence: NSO-DEVICE-NEDID-04
def test_default_operations_raise_not_supported(run):
    for call in (
        lambda a: a.get_state("d", []),
        lambda a: a.revert("d", "t", "r"),
        lambda a: a.fingerprint("d"),
        lambda a: a.action("d", "/m:a", {}),
    ):
        with pytest.raises(NotSupported):
            asyncio.run(call(BareAdapter()))
    with pytest.raises(NotSupported):
        BareAdapter().notifications(["d"])

    async def go():
        async with AdapterHarness(BareAdapter()) as h:
            await h.connect("d")
            for answer in (
                await h.get_state("d"),
                await h.revert("d", "t", "r"),
                await h.fingerprint("d"),
                await h.action("d", "/m:a"),
            ):
                assert answer.fault.code == int(FaultCode.NOT_SUPPORTED)
                assert answer.fault.message
            stream = h.notifications(["d"])
            with pytest.raises(grpc.aio.AioRpcError) as caught:
                async for _ in stream:
                    pass
            assert caught.value.code() == grpc.StatusCode.UNIMPLEMENTED

    run(go())


def has_bad_chars(text: str, allowed: str = "") -> bool:
    return any(
        unicodedata.category(ch) in ("Cc", "Cf") and ch not in allowed for ch in text
    )


# exigence: BRIEF-SEC-1
def test_outgoing_text_is_sanitized_and_truncated(run):
    probe = Probe()
    dirty_step = "line1\nline2\tend\x00\x07\x1b[31m​" + "s" * 10_000
    dirty_warning = "warn\x00\x1b‮" + "w" * 5_000
    dirty_fault = "fault\x00\x1b[0m⁦" + "f" * 5_000
    probe.results["prepare"] = Plan(
        token="tok",
        steps=[NativeStep(dirty_step), NativeStep("plain step")],
        warnings=[dirty_warning],
    )

    async def go():
        async with AdapterHarness(probe) as h:
            answer = await h.prepare("d", "t", [("/m:x", ChangeOp.MERGE, "1")])
            assert not answer.HasField("fault")
            step = answer.plan[0].text
            assert not has_bad_chars(step, "\n\t")
            assert "line1\nline2\tend" in step
            assert len(step.encode("utf-8")) <= 4096
            assert step.endswith("…")
            assert answer.plan[1].text == "plain step"
            warning = answer.warnings[0]
            assert not has_bad_chars(warning)
            assert warning.startswith("warn")
            assert len(warning.encode("utf-8")) <= 1024
            assert warning.endswith("…")
            probe.raises["get_config"] = RejectedByDevice(dirty_fault)
            message = (await h.get_config("d")).fault.message
            assert not has_bad_chars(message)
            assert message.startswith("fault")
            assert len(message.encode("utf-8")) <= 1024
            assert message.endswith("…")

    run(go())


# exigence: BRIEF-SEC-1
def test_oversized_request_is_refused_with_resource_exhausted(run):
    probe = Probe()

    async def go():
        async with AdapterHarness(probe) as h:
            channel = grpc.aio.insecure_channel(
                f"unix:{h.socket_path}",
                options=[("grpc.max_send_message_length", MAX_MESSAGE_BYTES * 4)],
            )
            stub = pb_grpc.AdapterStub(channel)
            try:
                huge = pb.PrepareRequest(
                    device="d",
                    transaction_id="t",
                    changes=[pb.Change(path="/m:x", op=2, value_json="a" * (MAX_MESSAGE_BYTES + 4096))],
                )
                with pytest.raises(grpc.aio.AioRpcError) as caught:
                    await stub.Prepare(huge, metadata=((TOKEN_METADATA, h.token),))
                assert caught.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
            finally:
                await channel.close()
            assert [c for c in probe.calls if c[0] == "prepare"] == []
            assert (await h.ping()).devices_connected == 0

    run(go())


# exigence: NSO-TXN-ROLLBACK-01
def test_prepare_commit_revert_tokens_round_trip(run, rand):
    probe = Probe()
    plan_token = "plan-" + rand(8)
    revert_token = "revert-" + rand(8)
    txn = "txn-" + rand(4)
    probe.results["prepare"] = Plan(token=plan_token, steps=[NativeStep("do it")])
    probe.results["commit"] = CommitResult(revert_token=revert_token, steps_applied=3)
    changes = [
        ("/m:b", ChangeOp.DELETE, ""),
        ("/m:a", ChangeOp.CREATE, json.dumps({"k": rand()})),
        ("/m:c", ChangeOp.REPLACE, "7"),
    ]

    async def go():
        async with AdapterHarness(probe) as h:
            plan = await h.prepare("d", txn, changes, desired_config={"m:a": 1}, dry_run=True)
            assert plan.token == plan_token
            assert plan.plan[0].text == "do it"
            done = await h.commit("d", txn, plan.token)
            assert done.revert_token == revert_token
            assert done.steps_applied == 3
            assert not (await h.abort("d", txn, plan.token)).HasField("fault")
            assert not (await h.revert("d", txn, done.revert_token)).HasField("fault")

    run(go())
    seen = {name: (device, args) for name, device, args in probe.calls}
    device, (got_txn, got_changes, desired, dry_run) = seen["prepare"]
    assert got_txn == txn
    assert desired == {"m:a": 1}
    assert dry_run is True
    assert [(c.path, c.op, c.value_json, c.order) for c in got_changes] == [
        (p, ChangeOp(op), v, i) for i, (p, op, v) in enumerate(changes)
    ]
    assert all(isinstance(c, Change) for c in got_changes)
    assert seen["commit"][1] == (txn, plan_token)
    assert seen["abort"][1] == (txn, plan_token)
    assert seen["revert"][1] == (txn, revert_token)


class Streamer(Probe):
    """Adapter whose `notifications` sends a fixed list, then holds the stream open."""

    def __init__(self, to_send: list[Notification]) -> None:
        super().__init__()
        self.to_send = to_send
        self.hold = asyncio.Event()
        self.closed = asyncio.Event()
        self.devices: list[str] | None = None

    def notifications(self, devices):
        return self._generate(devices)

    async def _generate(self, devices):
        self.devices = list(devices)
        try:
            for note in self.to_send:
                yield note
            await self.hold.wait()
        finally:
            self.closed.set()


# exigence: NSO-DEVICE-NOTIF-02
def test_notifications_stream_delivers_in_order_and_ends_on_cancel(run, rand):
    device = "dev-" + rand(3)
    base = 1000 + int.from_bytes(os.urandom(2), "big")
    kinds = [NotificationKind.EVENT, NotificationKind.ALARM, NotificationKind.CONFIG_CHANGE,
             NotificationKind.STATE]
    notes = [
        Notification(
            device=device,
            sequence=base + i,
            time_ms=1_700_000_000_000 + i,
            kind=kinds[i % len(kinds)],
            severity=NotificationSeverity.MAJOR,
            payload_json=json.dumps({"i": i}),
            native_text=f"text {i}",
        )
        for i in range(6)
    ]

    async def go():
        streamer = Streamer(notes)
        async with AdapterHarness(streamer) as h:
            stream = h.notifications([device])
            got = []
            async for note in stream:
                got.append(note)
                if len(got) == len(notes):
                    break
            await stream.aclose()
            await asyncio.wait_for(streamer.closed.wait(), 30)
            assert streamer.devices == [device]
            assert [n.sequence for n in got] == [n.sequence for n in notes]
            assert [n.device for n in got] == [device] * len(notes)
            assert [n.kind for n in got] == [int(n.kind) for n in notes]
            assert [json.loads(n.payload_json) for n in got] == [{"i": i} for i in range(6)]
            assert got[0].native_text == "text 0"
            assert got[0].severity == int(NotificationSeverity.MAJOR)
            assert (await h.ping()).devices_connected == 0

    run(go())


class FakeContext:
    """The little of `grpc.aio.ServicerContext` the notification stream may use."""

    def __init__(self, token: str) -> None:
        self._metadata = ((TOKEN_METADATA, token),)

    def invocation_metadata(self):
        return self._metadata

    async def abort(self, code, details=""):
        raise AssertionError(f"unexpected abort {code} {details}")

    def add_done_callback(self, callback):
        return None

    def done(self):
        return False

    def cancelled(self):
        return False


# exigence: BRIEF-TEST-6
def test_notification_queue_is_bounded_and_counts_drops(run, rand):
    from nos_adapter.server import Servicer  # public name of the protocol servicer

    total = 20
    size = 4
    token = rand(32)

    class Burst(Probe):
        def __init__(self) -> None:
            super().__init__()
            self.all_yielded = asyncio.Event()

        def notifications(self, devices):
            return self._generate()

        async def _generate(self):
            for i in range(1, total + 1):
                yield Notification(device="d", sequence=i, time_ms=i)
            self.all_yielded.set()

    async def go():
        burst = Burst()
        servicer = Servicer(burst, token, notification_queue_size=size)
        stream = servicer.Notifications(pb.NotificationsRequest(), FakeContext(token))
        received: list[int] = []
        first = asyncio.ensure_future(stream.__anext__())
        await asyncio.wait_for(burst.all_yielded.wait(), 30)
        received.append((await asyncio.wait_for(first, 30)).sequence)
        async for note in stream:
            received.append(note.sequence)
        dropped = servicer.dropped_notifications
        assert received == sorted(set(received))
        assert received[-1] == total
        assert len(received) <= size + 1
        assert len(received) + dropped == total
        assert dropped >= total - size - 1 > 0

    run(go())


# exigence: BRIEF-PROD-1
def test_ping_reports_connected_devices(run, rand):
    probe = Probe()

    async def go():
        async with AdapterHarness(probe) as h:
            before = int(time.time() * 1000)
            answer = await h.ping()
            assert answer.devices_connected == 0
            assert abs(answer.adapter_time_ms - before) < 3_600_000
            await h.connect("a")
            await h.connect("b")
            await h.connect("a")
            assert (await h.ping()).devices_connected == 2
            probe.raises["connect"] = Unreachable("down")
            failed = await h.connect("c")
            assert failed.fault.code == int(FaultCode.UNREACHABLE)
            probe.raises.clear()
            assert (await h.ping()).devices_connected == 2
            await h.disconnect("a")
            assert (await h.ping()).devices_connected == 1
            await h.disconnect("b")
            assert (await h.ping()).devices_connected == 0

    run(go())


# exigence: BRIEF-PROD-1
def test_process_exits_when_the_parent_changes(child_factory, terminate_pid):
    child = child_factory()
    launcher = (
        "import os, subprocess, sys, time\n"
        "env = dict(os.environ)\n"
        "proc = subprocess.Popen([sys.executable, sys.argv[1]], env=env,\n"
        "                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "deadline = time.monotonic() + 60\n"
        "while not os.path.exists(env['NOS_ADAPTER_SOCKET']):\n"
        "    if proc.poll() is not None or time.monotonic() > deadline:\n"
        "        sys.exit(3)\n"
        "    time.sleep(0.02)\n"
        "print(proc.pid, flush=True)\n"
        "os._exit(0)\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", launcher, child.script],
        env=child.env,
        capture_output=True,
        text=True,
        timeout=GUARD_SECONDS,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    pid = int(out.stdout.strip())
    terminate_pid(pid)
    deadline = time.monotonic() + GUARD_SECONDS
    while process_alive(pid):
        assert time.monotonic() < deadline, "adapter process outlived its parent"
        time.sleep(0.05)


# exigence: BRIEF-PROD-1
def test_sigterm_closes_devices_then_exits(child_factory, rand):
    child = child_factory().start()
    child.wait_ready()
    devices = ["dev-" + rand(3), "dev-" + rand(3), "dev-" + rand(3)]
    for name in devices:
        answer = child.call("Connect", pb.ConnectRequest(device=name, address="127.0.0.1"))
        assert not answer.HasField("fault")
    gone = child.call("Disconnect", pb.DisconnectRequest(device=devices[0]))
    assert not gone.HasField("fault")
    assert child.call("Ping", pb.PingRequest()).devices_connected == 2
    with open(child.marker, encoding="utf-8") as handle:
        assert handle.read().split() == [devices[0]]
    child.proc.send_signal(signal.SIGTERM)
    assert child.wait_exit() == 0
    with open(child.marker, encoding="utf-8") as handle:
        closed = handle.read().split()
    assert sorted(closed[1:]) == sorted(devices[1:])
    assert not os.path.exists(child.socket_path)


def process_alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def parse_proto(text: str):
    text = re.sub(r"//[^\n]*", "", text)
    package = re.search(r"package\s+([\w.]+)\s*;", text).group(1)
    rpcs = re.findall(r"rpc\s+(\w+)\s*\(\s*(\w+)\s*\)\s*returns\s*\(\s*(stream\s+)?(\w+)\s*\)", text)
    messages = {}
    for name, body in re.findall(r"message\s+(\w+)\s*\{([^}]*)\}", text):
        messages[name] = {
            m.group(1): int(m.group(2))
            for m in re.finditer(
                r"^\s*(?:repeated\s+)?(?:map\s*<[^>]+>|[\w.]+)\s+(\w+)\s*=\s*(\d+)\s*;", body, re.M
            )
        }
    enums = {}
    for name, body in re.findall(r"enum\s+(\w+)\s*\{([^}]*)\}", text):
        enums[name] = {
            m.group(1): int(m.group(2)) for m in re.finditer(r"(\w+)\s*=\s*(\d+)\s*;", body)
        }
    return package, rpcs, messages, enums


# exigence: BRIEF-TRACE-1
def test_rpc_names_and_request_fields_match_the_rust_proto():
    package, rpcs, messages, enums = parse_proto(PROTO_FILE.read_text(encoding="utf-8"))
    assert package == pb.DESCRIPTOR.package == "nos.adapter.v1"
    assert len(rpcs) == 13
    service = pb.DESCRIPTOR.services_by_name["Adapter"]
    assert [m.name for m in service.methods] == [r[0] for r in rpcs]
    stub = pb_grpc.AdapterStub(grpc.insecure_channel("unix:/nonexistent/nos-test.sock"))
    for name, request, streaming, response in rpcs:
        method = service.methods_by_name[name]
        assert method.input_type.name == request
        assert method.output_type.name == response
        assert method.server_streaming == bool(streaming)
        assert hasattr(pb_grpc.AdapterServicer, name)
        assert callable(getattr(stub, name))
    for name, fields in messages.items():
        descriptor = pb.DESCRIPTOR.message_types_by_name[name]
        assert {f.name: f.number for f in descriptor.fields} == fields, name
    for name, values in enums.items():
        descriptor = pb.DESCRIPTOR.enum_types_by_name[name]
        assert {v.name: v.number for v in descriptor.values} == values, name
        prefix = re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper() + "_"
        sdk = getattr(types, name)
        assert {m.name: m.value for m in sdk} == {k[len(prefix):]: v for k, v in values.items()}, name
    snake = [re.sub(r"(?<!^)(?=[A-Z])", "_", r[0]).lower() for r in rpcs if r[0] != "Ping"]
    assert len(snake) == 12
    for method in snake:
        assert callable(getattr(Adapter, method)), method
