"""Locked tests of the example adapter: package, behaviour over the harness, launcher process.

The example adapter must also offer `ExampleAdapter.external_change(device, hostname)`, which
changes the hostname of a connected device without any transaction (an out-of-band change) and
queues a `CONFIG_CHANGE` notification for it, and the action `reset-counters` of the YANG module
(path `/example-system:system/reset-counters`, output leaf `counters-cleared`).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

import grpc
import pytest
import yaml

from nos_adapter import ChangeOp, FaultCode, FingerprintKind, NotificationKind, RollbackStrategy, conformance
from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc
from nos_adapter.testing import AdapterHarness
from nos_example.adapter import ExampleAdapter

EXAMPLE_DIR = Path(__file__).resolve().parent.parent
LAUNCHER = EXAMPLE_DIR / "bin" / "nos-example-adapter"
GUARD_SECONDS = 60
HOSTNAME = "/example-system:system/hostname"
ETH0_MTU = "/example-system:system/interface[name='eth0']/mtu"
RESET_COUNTERS = "/example-system:system/reset-counters"


async def connected(h: AdapterHarness, device: str, **settings):
    answer = await h.connect(device, settings=settings or None)
    assert not answer.HasField("fault"), answer.fault.message
    return json.loads((await h.get_config(device)).data_json)


async def prepared_commit(h: AdapterHarness, device: str, txn: str, changes):
    plan = await h.prepare(device, txn, changes)
    assert not plan.HasField("fault"), plan.fault.message
    done = await h.commit(device, txn, plan.token)
    assert not done.HasField("fault"), done.fault.message
    return plan, done


# exigence: NSO-DEVICE-NEDID-02
def test_example_package_manifest_is_valid():
    manifest = yaml.safe_load((EXAMPLE_DIR / "adapter.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "example-system"
    assert re.fullmatch(r"\d+\.\d+\.\d+", str(manifest["version"]))
    assert manifest["protocol"] == "nos.adapter.v1"
    assert manifest["runtime"]["type"] == "process"
    executable = EXAMPLE_DIR / manifest["runtime"]["executable"]
    assert executable == LAUNCHER
    assert executable.is_file()
    assert os.access(executable, os.X_OK)
    assert executable.read_text(encoding="utf-8").startswith("#!")
    yang_dir = EXAMPLE_DIR / manifest["yang_dir"]
    modules = sorted(yang_dir.glob("*.yang"))
    assert modules
    names = [re.search(r"^module\s+([\w.-]+)", p.read_text(encoding="utf-8"), re.M).group(1) for p in modules]
    assert "example-system" in names
    readme = EXAMPLE_DIR / "README.md"
    assert readme.is_file()
    assert len(readme.read_text(encoding="utf-8").strip()) > 200
    assert "example-system" in readme.read_text(encoding="utf-8")


# exigence: NSO-TXN-ATOMIQUE-01
def test_example_declares_atomic_commit_with_snapshot_rollback(run):
    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            caps = (await h.describe()).capabilities
            assert caps.adapter_name == "example-system"
            assert caps.adapter_version
            assert caps.protocol_version == 1
            assert caps.atomic_commit is True
            assert caps.rollback == int(RollbackStrategy.SNAPSHOT_RESTORE)
            assert caps.fingerprint == int(FingerprintKind.HASH_OF_CONFIG)
            assert caps.fingerprint_cheap is True
            assert caps.notifications is True
            assert caps.state_data is True
            assert caps.native_plan_language

    run(go())


# exigence: NSO-DEVICE-ARBRE-09
def test_example_get_config_returns_rfc7951_json(run, rand):
    device = "dev-" + rand(3)
    initial = "start-" + rand(3)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            missing = await h.get_config(device)
            assert missing.fault.code == int(FaultCode.NOT_CONNECTED)
            config = await connected(h, device, initial_hostname=initial)
            assert list(config) == ["example-system:system"]
            system = config["example-system:system"]
            assert system["hostname"] == initial
            assert all(":" not in key for key in system)
            interfaces = system["interface"]
            assert isinstance(interfaces, list) and interfaces
            assert interfaces[0]["name"] == "eth0"
            assert isinstance(interfaces[0]["mtu"], int)
            assert isinstance(interfaces[0]["enabled"], bool)
            state = json.loads((await h.get_state(device)).data_json)
            assert list(state) == ["example-system:system-state"]
            assert isinstance(state["example-system:system-state"]["uptime-seconds"], int)
            other = "dev-" + rand(3)
            assert (await connected(h, other))["example-system:system"]["hostname"] == other

    run(go())


# exigence: NSO-TXN-ATOMIQUE-01
def test_example_prepare_commit_changes_the_device(run, rand):
    device = "dev-" + rand(3)
    new_name = "host-" + rand(4)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            before = await connected(h, device)
            changes = [(HOSTNAME, ChangeOp.MERGE, json.dumps(new_name)), (ETH0_MTU, ChangeOp.MERGE, "9000")]
            plan = await h.prepare(device, "t1", changes)
            assert not plan.HasField("fault"), plan.fault.message
            assert plan.token
            assert len(plan.plan) == 2
            assert all(step.text for step in plan.plan)
            assert plan.nothing_to_do is False
            assert json.loads((await h.get_config(device)).data_json) == before
            done = await h.commit(device, "t1", plan.token)
            assert not done.HasField("fault"), done.fault.message
            assert done.steps_applied == 2
            assert done.revert_token
            after = json.loads((await h.get_config(device)).data_json)
            assert after["example-system:system"]["hostname"] == new_name
            assert after["example-system:system"]["interface"][0]["mtu"] == 9000
            nothing = await h.prepare(device, "t2", [(HOSTNAME, ChangeOp.MERGE, json.dumps(new_name))])
            assert nothing.nothing_to_do is True
            invalid = await h.prepare(device, "t3", [(ETH0_MTU, ChangeOp.MERGE, "10")])
            assert invalid.fault.code == int(FaultCode.VALIDATION)
            assert json.loads((await h.get_config(device)).data_json) == after

    run(go())


# exigence: NSO-TXN-ROLLBACK-01
def test_example_abort_and_revert_restore_the_previous_state(run, rand):
    device = "dev-" + rand(3)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            before = await connected(h, device)
            change = [(HOSTNAME, ChangeOp.MERGE, json.dumps("host-" + rand(4)))]
            plan = await h.prepare(device, "t1", change)
            assert not (await h.abort(device, "t1", plan.token)).HasField("fault")
            assert not (await h.abort(device, "t1", plan.token)).HasField("fault")
            assert json.loads((await h.get_config(device)).data_json) == before
            late = await h.commit(device, "t1", plan.token)
            assert late.fault.code == int(FaultCode.CONFLICT)
            assert json.loads((await h.get_config(device)).data_json) == before
            plan2, done = await prepared_commit(h, device, "t2", change)
            assert json.loads((await h.get_config(device)).data_json) != before
            assert not (await h.revert(device, "t2", done.revert_token)).HasField("fault")
            assert json.loads((await h.get_config(device)).data_json) == before
            assert not (await h.revert(device, "t2", done.revert_token)).HasField("fault")
            assert json.loads((await h.get_config(device)).data_json) == before
            assert plan2.token

    run(go())


# exigence: NSO-DEVICE-CHECKSYNC-01
def test_example_fingerprint_changes_with_the_config(run, rand):
    device = "dev-" + rand(3)

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            await connected(h, device)
            first = await h.fingerprint(device)
            assert not first.HasField("fault")
            assert first.kind == int(FingerprintKind.HASH_OF_CONFIG)
            assert first.value
            assert (await h.fingerprint(device)).value == first.value
            _, done = await prepared_commit(
                h, device, "t1", [(HOSTNAME, ChangeOp.MERGE, json.dumps("host-" + rand(4)))]
            )
            changed = await h.fingerprint(device)
            assert changed.value and changed.value != first.value
            await h.revert(device, "t1", done.revert_token)
            assert (await h.fingerprint(device)).value == first.value

    run(go())


# exigence: NSO-DEVICE-NOTIF-02
def test_example_emits_a_notification_when_the_device_changes_out_of_band(run, rand):
    device = "dev-" + rand(3)
    new_name = "outside-" + rand(4)

    async def go():
        adapter = ExampleAdapter()
        async with AdapterHarness(adapter) as h:
            await connected(h, device)
            before = (await h.fingerprint(device)).value
            stream = h.notifications([device])
            first = asyncio.ensure_future(stream.__anext__())
            await h.ping()
            adapter.external_change(device, new_name)
            note = await asyncio.wait_for(first, 30)
            assert note.device == device
            assert note.kind == int(NotificationKind.CONFIG_CHANGE)
            assert note.sequence >= 1
            assert isinstance(json.loads(note.payload_json), dict)
            config = json.loads((await h.get_config(device)).data_json)
            assert config["example-system:system"]["hostname"] == new_name
            assert (await h.fingerprint(device)).value != before
            adapter.external_change(device, new_name + "-2")
            second = await asyncio.wait_for(stream.__anext__(), 30)
            assert second.sequence > note.sequence
            await stream.aclose()

    run(go())


# exigence: NSO-DEVICE-ACTION-03
def test_example_action_reboot_is_declared_in_yang_and_works(run, rand):
    device = "dev-" + rand(3)
    yang = (EXAMPLE_DIR / "yang" / "example-system.yang").read_text(encoding="utf-8")
    assert re.search(r"\baction\s+reset-counters\s*\{", yang)
    assert "counters-cleared" in yang

    async def go():
        async with AdapterHarness(ExampleAdapter()) as h:
            assert (await h.describe()).capabilities.actions is True
            assert (await h.action(device, RESET_COUNTERS)).fault.code == int(FaultCode.NOT_CONNECTED)
            await connected(h, device)
            answer = await h.action(device, RESET_COUNTERS, {})
            assert not answer.HasField("fault"), answer.fault.message
            output = json.loads(answer.output_json)
            assert isinstance(output["example-system:counters-cleared"], int)
            unknown = await h.action(device, "/example-system:system/no-such-action", {})
            assert unknown.HasField("fault")
            assert unknown.fault.code in (int(FaultCode.NOT_SUPPORTED), int(FaultCode.VALIDATION))

    run(go())


def start_launcher():
    workdir = tempfile.mkdtemp(prefix="nos-ex-")
    os.chmod(workdir, 0o700)
    socket_path = os.path.join(workdir, "adapter.sock")
    token = secrets.token_hex(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_ADAPTER_")}
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(
        NOS_ADAPTER_SOCKET=socket_path,
        NOS_ADAPTER_TOKEN=token,
        NOS_ADAPTER_NAME="example-system",
        NOS_ADAPTER_PROTOCOL="nos.adapter.v1",
    )
    proc = subprocess.Popen(
        [str(LAUNCHER)], env=env, cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return workdir, socket_path, token, proc


# exigence: BRIEF-PROD-1
def test_example_launcher_serves_the_protocol_as_a_process():
    workdir, socket_path, token, proc = start_launcher()
    channel = grpc.insecure_channel(f"unix:{socket_path}")
    try:
        stub = pb_grpc.AdapterStub(channel)
        good = (("nos-adapter-token", token),)
        answer = stub.Describe(
            pb.DescribeRequest(), metadata=good, wait_for_ready=True, timeout=GUARD_SECONDS
        )
        assert answer.capabilities.adapter_name == "example-system"
        assert answer.capabilities.atomic_commit is True
        with pytest.raises(grpc.RpcError) as caught:
            stub.Describe(
                pb.DescribeRequest(),
                metadata=(("nos-adapter-token", secrets.token_hex(32)),),
                timeout=GUARD_SECONDS,
            )
        assert caught.value.code() == grpc.StatusCode.UNAUTHENTICATED
        assert stub.Ping(pb.PingRequest(), metadata=good, timeout=GUARD_SECONDS).devices_connected == 0
        assert os.stat(socket_path).st_mode & 0o777 == 0o600
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=GUARD_SECONDS) == 0
        assert not os.path.exists(socket_path)
    finally:
        channel.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=GUARD_SECONDS)
        shutil.rmtree(workdir, ignore_errors=True)


# exigence: BRIEF-TEST-4
def test_example_passes_the_conformance_kit_through_the_launcher(process_adapter_factory, rand):
    scenario = conformance.Scenario(
        device="dev-" + rand(3),
        address="127.0.0.1",
        port=0,
        settings={},
        username="user-" + rand(3),
        secrets={"password": rand(16).encode()},
        changes=[(HOSTNAME, ChangeOp.MERGE, json.dumps("host-" + rand(4)))],
    )
    failures = conformance.run(process_adapter_factory, scenario)
    assert failures == []
