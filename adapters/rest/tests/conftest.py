"""Fixtures of the REST adapter tests: import paths, async runner, simulator, TLS files, launcher process.

Everything stays on the loopback side: TCP on `127.0.0.1` with ports chosen by the system, Unix sockets
in private temporary directories, passwords and tokens drawn at run time, no external network, no timing
threshold (waits are bounded by large guards only).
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
import time
from pathlib import Path
from typing import Any

import grpc
import pytest

HERE = Path(__file__).resolve().parent
REST_DIR = HERE.parent
ADAPTERS_DIR = REST_DIR.parent
SDK_DIR = ADAPTERS_DIR / "sdk-python"
LAUNCHER = REST_DIR / "bin" / "nos-rest-adapter"
GUARD_SECONDS = 60

for _path in (HERE, SDK_DIR, REST_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter._proto import nos_adapter_v1_pb2 as pb  # noqa: E402
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc  # noqa: E402
from rest_sim import RestSim  # noqa: E402


def launcher_environment(socket_path: str, token: str) -> dict[str, str]:
    """The environment NOS gives an adapter process: no other adapter variable, no Python path."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_ADAPTER_")}
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NOS_ADAPTER_SOCKET"] = socket_path
    env["NOS_ADAPTER_TOKEN"] = token
    env["NOS_ADAPTER_NAME"] = "rest"
    env["NOS_ADAPTER_PROTOCOL"] = "nos.adapter.v1"
    return env


class AdapterProcess:
    """A launched adapter process and a synchronous gRPC client that calls it like NOS does."""

    def __init__(self, launcher: Path) -> None:
        self.launcher = launcher
        self.workdir = tempfile.mkdtemp(prefix="nos-rest-")
        os.chmod(self.workdir, 0o700)
        self.socket_path = os.path.join(self.workdir, "adapter.sock")
        self.token = secrets.token_hex(32)
        self.stderr_path = os.path.join(self.workdir, "stderr.txt")
        self.proc: subprocess.Popen | None = None
        self._channel: grpc.Channel | None = None

    def start(self) -> "AdapterProcess":
        with open(self.stderr_path, "wb") as err:
            self.proc = subprocess.Popen(
                [str(self.launcher)],
                env=launcher_environment(self.socket_path, self.token),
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

    def connect(self, device: str, address: tuple[str, int], settings: dict[str, Any], secrets_: dict[str, bytes]) -> Any:
        return self.call(
            "Connect",
            pb.ConnectRequest(
                device=device,
                address=address[0],
                port=address[1],
                settings_json=json.dumps(settings),
                credentials=pb.Credentials(secrets=secrets_),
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
    """Return `make(**kwargs)` giving a started `RestSim` on loopback; all services are stopped at teardown."""
    made: list[RestSim] = []

    def make(**kwargs: Any) -> RestSim:
        sim = RestSim(**kwargs).start()
        made.append(sim)
        return sim

    yield make
    for sim in made:
        sim.stop()


@pytest.fixture(scope="session")
def tls_files(tmp_path_factory) -> tuple[str, str]:
    """A self-signed certificate (valid for 127.0.0.1) and its private key, made with the `openssl` tool."""
    directory = tmp_path_factory.mktemp("rest-tls")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        timeout=GUARD_SECONDS,
    )
    return str(cert), str(key)


@pytest.fixture
def process_factory():
    """Return `make(launcher)` giving a started `AdapterProcess`; cleaned up at teardown."""
    made: list[AdapterProcess] = []

    def make(launcher: Path = LAUNCHER) -> AdapterProcess:
        proc = AdapterProcess(launcher).start()
        made.append(proc)
        return proc

    yield make
    for proc in made:
        proc.close()
