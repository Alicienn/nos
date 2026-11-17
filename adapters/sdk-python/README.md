# nos_adapter: Python SDK for NOS adapters

`nos_adapter` lets you write a southbound adapter for NOS in Python. NOS starts your adapter as
a process and talks to it over gRPC (protocol `nos.adapter.v1`) on a private Unix socket. The
SDK handles the protocol, authentication, serialization and error mapping; you implement the
operations.

## Quick start

```python
from nos_adapter import Adapter, Capabilities, Credentials
from nos_adapter.server import serve


class MyAdapter(Adapter):
    async def describe(self) -> Capabilities:
        return Capabilities(adapter_name="my-system", adapter_version="0.1.0")

    async def connect(self, device, address, port, settings, credentials: Credentials) -> None:
        ...  # open a session; credentials.secret("password") returns bytes

    async def disconnect(self, device) -> None:
        ...

    async def get_config(self, device, filter):
        return {"my-system:system": {"hostname": "example"}}


serve(MyAdapter())
```

A complete adapter is in `adapters/example`.

## API

- `Adapter`: base class with the 12 operations `describe`, `connect`, `disconnect`,
  `get_config`, `get_state`, `prepare`, `commit`, `abort`, `revert`, `fingerprint`, `action`
  and `notifications`. Operations you do not override raise `NotSupported`.
- Types (`nos_adapter.types`): `Capabilities`, `Change`, `Plan`, `NativeStep`, `CommitResult`,
  `FingerprintValue`, `Notification` and the enums that mirror the protocol.
- Faults (`nos_adapter.errors`): raise `Unreachable`, `AuthFailed`, `Timeout`,
  `RejectedByDevice`, `ValidationFailed`, `Conflict`, `NotConnected` or `NotSupported`. Any
  other exception becomes an `INTERNAL` fault with a generic message.
- `Credentials`: user name and named secrets; secrets never show in `repr` or `str`.
- `nos_adapter.server.serve(adapter)`: runs the process (see below).

## Process contract

`serve` reads `NOS_ADAPTER_SOCKET` and `NOS_ADAPTER_TOKEN`; a missing one is reported on
stderr and the exit code is 2. The token is removed from the environment at once. The process
stops on SIGTERM (after calling `disconnect` for each connected device) or when its parent
process changes.

## Security

- The socket is created with mode `0600`; every call must carry the token, compared in
  constant time.
- Calls for one device are serialized; different devices may overlap.
- Messages are limited to 16 MiB, paths to 4096 bytes, one `prepare` to 100000 changes.
- Texts sent to NOS (plan steps, warnings, fault messages) lose control characters and are
  cut to 4096 / 1024 / 1024 bytes with a final ellipsis; known secrets are masked.
- The notification stream is bounded; when NOS reads too slowly the oldest notifications are
  dropped and counted (`Servicer.dropped_notifications`).

## Tests

- `nos_adapter.testing.AdapterHarness` starts an adapter on a temporary Unix socket and offers
  a NOS-like client for each RPC, plus a `journal` of calls (never holding secrets).
  `FakeDevice` is a small in-memory configuration with snapshot and restore.
- `nos_adapter.conformance.run(factory, Scenario(...))` returns a list of failures. Checks:
  no side effect in `prepare`, `revert` restores the configuration, no secret in outputs, the
  fingerprint changes with the configuration, notification sequences increase, and
  RFC 7951 names.

Run the SDK tests with `python3 -m pytest -q adapters/sdk-python/tests`.
