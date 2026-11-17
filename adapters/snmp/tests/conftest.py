"""Fixtures of the SNMP adapter tests: import paths, async runner, simulator, package copy, launcher.

Everything stays on the loopback side: UDP on `127.0.0.1` with ports chosen by the system, Unix
sockets in private temporary directories, communities and tokens drawn at run time, no external
network, no timing threshold (waits are bounded by large guards only).
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import grpc
import pytest

HERE = Path(__file__).resolve().parent
SNMP_DIR = HERE.parent
ADAPTERS_DIR = SNMP_DIR.parent
SDK_DIR = ADAPTERS_DIR / "sdk-python"
LAUNCHER = SNMP_DIR / "bin" / "nos-snmp-adapter"
GUARD_SECONDS = 60

for _path in (HERE, SDK_DIR, SNMP_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter._proto import nos_adapter_v1_pb2 as pb  # noqa: E402
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc  # noqa: E402
from snmp_sim import SnmpSim  # noqa: E402

# An invented MIB with two textual conventions that carry a DISPLAY-HINT (hardware address, label).
HINT_MIB = """\
NOS-HINT-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, experimental
        FROM SNMPv2-SMI
    TEXTUAL-CONVENTION
        FROM SNMPv2-TC;

nosHint MODULE-IDENTITY
    LAST-UPDATED "202611170000Z"
    ORGANIZATION "NOS project (test)"
    CONTACT-INFO "none"
    DESCRIPTION  "Invented module for the SNMP adapter tests."
    ::= { experimental 99996 }

NosHwAddr ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "1x:"
    STATUS       current
    DESCRIPTION  "A hardware address."
    SYNTAX       OCTET STRING (SIZE (0..6))

NosLabel ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "32a"
    STATUS       current
    DESCRIPTION  "A short label."
    SYNTAX       OCTET STRING (SIZE (0..32))

hintObjects OBJECT IDENTIFIER ::= { nosHint 1 }

hintHwAddr OBJECT-TYPE
    SYNTAX      NosHwAddr
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "Hardware address."
    ::= { hintObjects 1 }

hintLabel OBJECT-TYPE
    SYNTAX      NosLabel
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "Label."
    ::= { hintObjects 2 }

END
"""


def launcher_environment(socket_path: str, token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment NOS gives an adapter process: no other adapter variable, no Python path."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_ADAPTER_")}
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NOS_ADAPTER_SOCKET"] = socket_path
    env["NOS_ADAPTER_TOKEN"] = token
    env["NOS_ADAPTER_NAME"] = "snmp"
    env["NOS_ADAPTER_PROTOCOL"] = "nos.adapter.v1"
    env.update(extra or {})
    return env


class AdapterProcess:
    """A launched adapter process and a synchronous gRPC client that calls it like NOS does."""

    def __init__(self, launcher: Path, extra_env: dict[str, str] | None = None) -> None:
        self.launcher = launcher
        self.workdir = tempfile.mkdtemp(prefix="nos-snmp-")
        os.chmod(self.workdir, 0o700)
        self.socket_path = os.path.join(self.workdir, "adapter.sock")
        self.token = secrets.token_hex(32)
        self.stderr_path = os.path.join(self.workdir, "stderr.txt")
        self.extra_env = extra_env or {}
        self.proc: subprocess.Popen | None = None
        self._channel: grpc.Channel | None = None

    def start(self) -> "AdapterProcess":
        with open(self.stderr_path, "wb") as err:
            self.proc = subprocess.Popen(
                [str(self.launcher)],
                env=launcher_environment(self.socket_path, self.token, self.extra_env),
                cwd=self.workdir,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        deadline = time.monotonic() + GUARD_SECONDS
        while not os.path.exists(self.socket_path):
            assert self.proc.poll() is None, f"adapter exited early: {self.stderr_text()}"
            assert time.monotonic() < deadline, "adapter socket never appeared"
            time.sleep(0.02)
        self._channel = grpc.insecure_channel(f"unix:{self.socket_path}")
        return self

    def stderr_text(self) -> str:
        try:
            with open(self.stderr_path, encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def call(self, rpc: str, request: Any, token: str | None = None) -> Any:
        assert self._channel is not None
        stub = pb_grpc.AdapterStub(self._channel)
        metadata = (("nos-adapter-token", self.token if token is None else token),)
        return getattr(stub, rpc)(request, metadata=metadata, wait_for_ready=True, timeout=GUARD_SECONDS)

    def connect(self, device: str, address: tuple[str, int], settings: dict[str, Any], community: str) -> Any:
        return self.call(
            "Connect",
            pb.ConnectRequest(
                device=device,
                address=address[0],
                port=address[1],
                settings_json=json.dumps(settings),
                credentials=pb.Credentials(secrets={"community": community.encode("utf-8")}),
            ),
        )

    def get_config(self, device: str) -> Any:
        return self.call("GetConfig", pb.GetConfigRequest(device=device))

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=GUARD_SECONDS)
        shutil.rmtree(self.workdir, ignore_errors=True)


def copy_package(destination: Path) -> Path:
    """Copy the SNMP adapter package (without tests and caches) to `destination`."""
    shutil.copytree(
        SNMP_DIR,
        destination,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "mibs"),
    )
    return destination


@pytest.fixture(scope="session")
def hint_package(tmp_path_factory) -> Path:
    """A copy of the package with one more module, converted from `HINT_MIB` by the real converter."""
    from nos_snmp import mib2yang

    root = tmp_path_factory.mktemp("snmp-package") / "snmp"
    copy_package(root)
    mib_dir = root.parent / "hint-mib"
    mib_dir.mkdir()
    mib_path = mib_dir / "NOS-HINT-MIB.mib"
    mib_path.write_text(HINT_MIB, encoding="utf-8")
    mib2yang.convert_mib(str(mib_path), str(root / "yang"), str(root / "mappings" / "nos-hint-mib.map.json"))
    return root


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
def sim_factory():
    """Return `make(**kwargs)` giving a started `SnmpSim` on loopback; all agents are stopped at teardown."""
    made: list[SnmpSim] = []

    def make(**kwargs: Any) -> SnmpSim:
        sim = SnmpSim(**kwargs)
        sim.start()
        made.append(sim)
        return sim

    yield make
    for sim in made:
        sim.stop()


@pytest.fixture
def process_factory():
    """Return `make(launcher, extra_env=None)` giving a started `AdapterProcess`; cleaned up at teardown."""
    made: list[AdapterProcess] = []

    def make(launcher: Path = LAUNCHER, extra_env: dict[str, str] | None = None) -> AdapterProcess:
        proc = AdapterProcess(launcher, extra_env).start()
        made.append(proc)
        return proc

    yield make
    for proc in made:
        proc.close()


@pytest.fixture
def closed_udp_port() -> int:
    """A loopback UDP port on which nothing listens."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
