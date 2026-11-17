"""Locked tests of the SDK test harness and of the conformance kit.

Conformance failures are reported as strings that contain the identifier of the check:
`prepare-side-effect`, `revert-not-restored`, `secret-leak`, `fingerprint-constant`,
`notification-sequence` and `rfc7951-names`.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat

import grpc
import pytest

from nos_adapter import (
    ChangeOp,
    FingerprintKind,
    FingerprintValue,
    NotificationKind,
    conformance,
)
from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter.testing import AdapterHarness
from nos_example.adapter import ExampleAdapter, apply_change

PREPARE_SIDE_EFFECT = "prepare-side-effect"
REVERT_NOT_RESTORED = "revert-not-restored"
SECRET_LEAK = "secret-leak"
FINGERPRINT_CONSTANT = "fingerprint-constant"
NOTIFICATION_SEQUENCE = "notification-sequence"
RFC7951_NAMES = "rfc7951-names"

HOSTNAME_PATH = "/example-system:system/hostname"


def example_scenario(rand) -> conformance.Scenario:
    return conformance.Scenario(
        device="dev-" + rand(3),
        address="127.0.0.1",
        port=0,
        settings={},
        username="user-" + rand(3),
        secrets={"password": rand(16).encode()},
        changes=[(HOSTNAME_PATH, ChangeOp.MERGE, json.dumps("host-" + rand(4)))],
    )


def naming(failures: list[str], check: str) -> list[str]:
    assert isinstance(failures, list)
    assert all(isinstance(f, str) and f for f in failures)
    return [f for f in failures if check in f]


# exigence: BRIEF-PROD-1
def test_harness_runs_an_adapter_over_a_unix_socket_like_nos(run, rand):
    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            assert len(h.token) == 64
            assert h.token == h.token.lower()
            int(h.token, 16)
            mode = os.stat(h.socket_path).st_mode
            assert stat.S_ISSOCK(mode)
            assert stat.S_IMODE(mode) == 0o600
            assert stat.S_IMODE(os.stat(os.path.dirname(h.socket_path)).st_mode) == 0o700
            caps = (await h.describe()).capabilities
            assert caps.adapter_name == "example-system"
            with pytest.raises(grpc.aio.AioRpcError) as caught:
                await h.call("Describe", pb.DescribeRequest(), token=rand(32))
            assert caught.value.code() == grpc.StatusCode.UNAUTHENTICATED
            with pytest.raises(grpc.aio.AioRpcError) as caught:
                await h.call("Ping", pb.PingRequest(), token="")
            assert caught.value.code() == grpc.StatusCode.UNAUTHENTICATED
        async with AdapterHarness(ExampleAdapter()) as other:
            assert other.token != h.token
            assert other.socket_path != h.socket_path

    run(go())


# exigence: NSO-DEVICE-NEDID-01
def test_harness_client_covers_every_rpc(run, rand):
    names = ["describe", "connect", "disconnect", "get_config", "get_state", "prepare", "commit",
             "abort", "revert", "fingerprint", "action", "notifications", "ping"]
    for name in names:
        assert callable(getattr(AdapterHarness, name)), name
    assert callable(AdapterHarness.call)
    device = "dev-" + rand(3)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            assert isinstance(await h.describe(), pb.DescribeResponse)
            assert isinstance(await h.connect(device), pb.ConnectResponse)
            config = await h.get_config(device)
            assert isinstance(config, pb.GetConfigResponse)
            assert not config.HasField("fault")
            state = await h.get_state(device)
            assert isinstance(state, pb.GetStateResponse)
            assert not state.HasField("fault")
            plan = await h.prepare(device, "t1", [(HOSTNAME_PATH, ChangeOp.MERGE, '"x-' + rand(3) + '"')])
            assert isinstance(plan, pb.PrepareResponse)
            assert not plan.HasField("fault")
            done = await h.commit(device, "t1", plan.token)
            assert isinstance(done, pb.CommitResponse)
            assert not done.HasField("fault")
            assert isinstance(await h.abort(device, "t1", plan.token), pb.AbortResponse)
            reverted = await h.revert(device, "t1", done.revert_token)
            assert isinstance(reverted, pb.RevertResponse)
            assert not reverted.HasField("fault")
            fp = await h.fingerprint(device)
            assert isinstance(fp, pb.FingerprintResponse)
            assert not fp.HasField("fault")
            assert isinstance(await h.action(device, "/example-system:system/reset-counters"),
                              pb.ActionResponse)
            pong = await h.ping()
            assert isinstance(pong, pb.PingResponse)
            assert pong.devices_connected == 1
            stream = h.notifications([device])
            note = await asyncio.wait_for(stream.__anext__(), 30)
            assert isinstance(note, pb.Notification)
            await stream.aclose()
            assert isinstance(await h.disconnect(device), pb.DisconnectResponse)
            assert isinstance(await h.call("Ping", pb.PingRequest()), pb.PingResponse)

    run(go())


# exigence: BRIEF-SEC-5
def test_harness_exposes_the_journal_of_calls_without_secrets(run, rand):
    device = "dev-" + rand(3)
    password = rand(16)
    community = rand(16)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            await h.connect(device, secrets={"password": password.encode(), "community": community.encode()},
                            username="user-" + rand(2))
            await h.get_config(device)
            await h.ping()
            await h.disconnect(device)
            journal = list(h.journal)
            assert [e.rpc for e in journal] == ["Connect", "GetConfig", "Ping", "Disconnect"]
            assert [e.device for e in journal] == [device, device, "", device]
            for entry in journal:
                for shown in (repr(entry), str(entry), repr(vars(entry))):
                    assert password not in shown
                    assert community not in shown
                    assert password.encode() not in shown.encode()

    run(go())


# exigence: BRIEF-PROD-1
def test_harness_cleans_up_socket_and_tasks(run):
    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            socket_path = h.socket_path
            directory = os.path.dirname(socket_path)
            assert os.path.exists(socket_path)
            await h.connect("d")
            stream = h.notifications(["d"])
            pending = asyncio.ensure_future(stream.__anext__())
            await h.ping()
        assert not os.path.exists(socket_path)
        assert not os.path.exists(directory)
        with pytest.raises((grpc.aio.AioRpcError, asyncio.CancelledError, StopAsyncIteration)):
            await asyncio.wait_for(pending, 30)
        for _ in range(20):
            await asyncio.sleep(0)
        leftovers = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
        assert leftovers == []

    run(go())


# exigence: BRIEF-TEST-4
def test_conformance_accepts_the_example_adapter(rand):
    failures = conformance.run(ExampleAdapter, example_scenario(rand))
    assert failures == []


class PrepareWithSideEffect(ExampleAdapter):
    async def prepare(self, device, transaction_id, changes, desired_config, dry_run):
        plan = await super().prepare(device, transaction_id, changes, desired_config, dry_run)
        for change in changes:
            apply_change(self._session(device).device.config, change)
        return plan


# exigence: NSO-TXN-ATOMIQUE-02
def test_conformance_reports_a_prepare_that_has_side_effects(rand):
    failures = conformance.run(PrepareWithSideEffect, example_scenario(rand))
    assert naming(failures, PREPARE_SIDE_EFFECT)


class RevertThatDoesNothing(ExampleAdapter):
    async def revert(self, device, transaction_id, revert_token):
        return None


# exigence: NSO-TXN-ROLLBACK-01
def test_conformance_reports_a_revert_that_does_not_restore(rand):
    failures = conformance.run(RevertThatDoesNothing, example_scenario(rand))
    assert naming(failures, REVERT_NOT_RESTORED)


class PasswordLeaker(ExampleAdapter):
    async def connect(self, device, address, port, settings, credentials):
        await super().connect(device, address, port, settings, credentials)
        self._leaked = credentials.secret_text("password") or ""

    async def get_config(self, device, filter):
        config = await super().get_config(device, filter)
        config["example-system:system"]["location"] = self._leaked
        return config

    async def prepare(self, device, transaction_id, changes, desired_config, dry_run):
        plan = await super().prepare(device, transaction_id, changes, desired_config, dry_run)
        plan.warnings.append(f"login used {self._leaked}")
        return plan


# exigence: BRIEF-SEC-5
def test_conformance_reports_a_secret_leak(rand):
    failures = conformance.run(PasswordLeaker, example_scenario(rand))
    assert naming(failures, SECRET_LEAK)


class ConstantFingerprint(ExampleAdapter):
    async def fingerprint(self, device):
        return FingerprintValue(FingerprintKind.HASH_OF_CONFIG, "constant", 0)


# exigence: NSO-DEVICE-CHECKSYNC-01
def test_conformance_reports_a_fingerprint_that_never_changes(rand):
    failures = conformance.run(ConstantFingerprint, example_scenario(rand))
    assert naming(failures, FINGERPRINT_CONSTANT)


class RepeatedSequences(ExampleAdapter):
    async def notifications(self, devices):
        async for note in super().notifications(devices):
            note.sequence = 5
            note.kind = NotificationKind.CONFIG_CHANGE
            yield note
            yield note


# exigence: NSO-DEVICE-NOTIF-02
def test_conformance_reports_non_increasing_notification_sequences(rand):
    failures = conformance.run(RepeatedSequences, example_scenario(rand))
    assert naming(failures, NOTIFICATION_SEQUENCE)


class UnqualifiedNames(ExampleAdapter):
    async def get_config(self, device, filter):
        config = await super().get_config(device, filter)
        return {key.split(":", 1)[-1]: value for key, value in config.items()}


# exigence: NSO-DEVICE-ARBRE-09
def test_conformance_reports_invalid_rfc7951_names(rand):
    failures = conformance.run(UnqualifiedNames, example_scenario(rand))
    assert naming(failures, RFC7951_NAMES)
