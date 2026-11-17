"""Shared fixtures of the SDK tests: import paths, async runner, adapter child processes.

Everything stays on the loopback side: Unix sockets in private temporary directories, random
tokens and secrets drawn at run time, no external network.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import grpc
import pytest

HERE = Path(__file__).resolve().parent
SDK_DIR = HERE.parent
ADAPTERS_DIR = SDK_DIR.parent
REPO_ROOT = ADAPTERS_DIR.parent
EXAMPLE_DIR = ADAPTERS_DIR / "example"

for _path in (SDK_DIR, EXAMPLE_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter._proto import nos_adapter_v1_pb2 as pb  # noqa: E402
from nos_adapter._proto import nos_adapter_v1_pb2_grpc as pb_grpc  # noqa: E402

GUARD_SECONDS = 60

CHILD_SOURCE = textwrap.dedent(
    """
    import os
    import sys

    sys.path.insert(0, {sdk!r})

    from nos_adapter import Adapter, Capabilities
    from nos_adapter.server import serve


    class ChildAdapter(Adapter):
        async def describe(self):
            leaked = "NOS_ADAPTER_TOKEN" in os.environ
            return Capabilities(
                adapter_name="child",
                adapter_version="leaked" if leaked else "clean",
            )

        async def connect(self, device, address, port, settings, credentials):
            return None

        async def disconnect(self, device):
            with open(os.environ["CHILD_MARKER"], "a", encoding="utf-8") as marker:
                marker.write(device + "\\n")


    serve(ChildAdapter())
    """
)


def _clean_environment() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_ADAPTER_")}
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def process_alive(pid: int) -> bool:
    """True when `pid` exists and is not a zombie (Linux `/proc`)."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


class Child:
    """A minimal adapter running in its own process, launched the way NOS launches adapters."""

    def __init__(self, workdir: str, omit: tuple[str, ...] = ()) -> None:
        self.workdir = workdir
        self.script = os.path.join(workdir, "child_adapter.py")
        self.socket_path = os.path.join(workdir, "adapter.sock")
        self.marker = os.path.join(workdir, "disconnected.txt")
        self.stderr_path = os.path.join(workdir, "stderr.txt")
        self.token = secrets.token_hex(32)
        with open(self.script, "w", encoding="utf-8") as handle:
            handle.write(CHILD_SOURCE.format(sdk=str(SDK_DIR)))
        self.env = _clean_environment()
        self.env["NOS_ADAPTER_SOCKET"] = self.socket_path
        self.env["NOS_ADAPTER_TOKEN"] = self.token
        self.env["CHILD_MARKER"] = self.marker
        for name in omit:
            self.env.pop(name, None)
        self.proc: subprocess.Popen | None = None
        self._channel: grpc.Channel | None = None

    def start(self) -> "Child":
        with open(self.stderr_path, "wb") as err:
            self.proc = subprocess.Popen(
                [sys.executable, self.script],
                env=self.env,
                cwd=self.workdir,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        return self

    def stderr_text(self) -> str:
        with open(self.stderr_path, encoding="utf-8", errors="replace") as handle:
            return handle.read()

    def wait_ready(self) -> None:
        """Wait until the socket exists, then until a `Ping` with the right token is answered."""
        assert self.proc is not None
        deadline = time.monotonic() + GUARD_SECONDS
        while not os.path.exists(self.socket_path):
            assert self.proc.poll() is None, f"child exited early: {self.stderr_text()}"
            assert time.monotonic() < deadline, "socket never appeared"
            time.sleep(0.02)
        self.call("Ping", pb.PingRequest(), wait_for_ready=True)

    def call(self, rpc: str, request, token: str | None = None, wait_for_ready: bool = False):
        if self._channel is None:
            self._channel = grpc.insecure_channel(f"unix:{self.socket_path}")
        stub = pb_grpc.AdapterStub(self._channel)
        metadata = (("nos-adapter-token", self.token if token is None else token),)
        return getattr(stub, rpc)(
            request, metadata=metadata, wait_for_ready=wait_for_ready, timeout=GUARD_SECONDS
        )

    def wait_exit(self) -> int:
        assert self.proc is not None
        return self.proc.wait(timeout=GUARD_SECONDS)

    def stop(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=GUARD_SECONDS)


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
def child_factory():
    """Return `make(omit=())` giving a not-yet-started `Child`; all children are cleaned up."""
    made: list[Child] = []
    dirs: list[str] = []

    def make(omit: tuple[str, ...] = ()) -> Child:
        workdir = tempfile.mkdtemp(prefix="nos-child-")
        os.chmod(workdir, 0o700)
        dirs.append(workdir)
        child = Child(workdir, omit)
        made.append(child)
        return child

    yield make
    for child in made:
        child.stop()
    for workdir in dirs:
        shutil.rmtree(workdir, ignore_errors=True)


@pytest.fixture
def terminate_pid():
    """Return a function killing a leftover pid at teardown."""
    pids: list[int] = []

    def register(pid: int) -> None:
        pids.append(pid)

    yield register
    for pid in pids:
        if process_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
