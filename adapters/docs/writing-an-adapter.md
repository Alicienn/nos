# Writing an adapter

This guide is for someone who has never read the NOS code and wants NOS to manage a device it does
not know: a radio unit, an optical transport shelf, an access node, a power controller, an old box
with a text interface, or a controller with its own API. Follow it from top to bottom and you will
have a working adapter, tested, plugged into a profile and used in a transaction.

Related pages:

- [protocol-v1.md](protocol-v1.md): the wire protocol, for adapters in other languages.
- [declarative-formats.md](declarative-formats.md): CLI, TL1, REST and SNMP files that need no code.
- [transactions.md](transactions.md): what NOS does with your adapter inside a transaction.
- [security.md](security.md): the rules you must follow.

## 1. What an adapter is

An adapter is the piece that translates between NOS and one family of devices. NOS speaks a fixed
protocol, `nos.adapter.v1`. Your adapter answers it and talks to the device in the device's own
language.

- NOS keeps the YANG model, the stored copy of the configuration, the transactions and the secrets.
- Your adapter reads the device, plans changes, applies them and, if asked, undoes them.
- Data crosses the boundary as JSON in the RFC 7951 form (names are qualified by the module name).
  NOS validates everything an adapter returns against the YANG model of the adapter.

## 2. Choose the kind of adapter

| You have | Use | Code to write |
|---|---|---|
| A device with a text command line (SSH, Telnet) | The built-in `cli` adapter and a CLI declaration | None: one YAML file and one YANG model |
| A device with TL1 (TCP or SSH) | The built-in `tl1` adapter and a TL1 mapping | None: one YAML file and one YANG model |
| A device with a JSON REST interface | The `rest` package (`adapters/rest`) and a mapping file | None: one YAML file and one YANG model |
| A device that speaks RESTCONF (RFC 8040) | The built-in `restconf` adapter | None: settings only |
| A device managed with SNMP | The `snmp` package (`adapters/snmp`) and `nos-snmp-mib2yang` | None if a MIB exists |
| Anything else (proprietary controller, binary protocol) | A process adapter in Python with the SDK | Python, about 100 lines |
| Anything else, and you prefer another language | A process adapter that implements the `.proto` | See [protocol-v1.md](protocol-v1.md) |

The no-code kinds are described in [declarative-formats.md](declarative-formats.md). The rest of this
guide builds a Python process adapter, because it shows every operation. The package, the profile,
the credentials and the tests work the same way for all kinds.

Two runtimes exist (`runtime.type` in `adapter.yaml`):

- `process`: your executable, started by NOS without a shell, talking over a private Unix socket.
  Any language. One process can serve many devices.
- `builtin`: code compiled into NOS. Only `cli`, `tl1` and `restconf` exist. There is no process
  isolation. You cannot add your own built-in kind without changing NOS.

## 3. The package

An adapter is a directory:

```text
hello-system/
  adapter.yaml          manifest (required)
  README.md             required: NOS refuses a package without it
  yang/                 at least one .yang file (required)
    hello-system.yang
  bin/
    nos-hello-adapter   launcher, executable (process adapters only)
  nos_hello/            your Python code
    __init__.py
    adapter.py
```

The manifest of a process adapter:

```yaml
name: hello-system
version: 0.1.0
protocol: nos.adapter.v1
runtime:
  type: process
  executable: bin/nos-hello-adapter
yang_dir: yang
settings_schema:
  initial_hostname:
    type: string
    required: false
```

Rules checked when NOS loads the package (an error names the field):

- Only these keys exist: `name`, `version`, `protocol`, `runtime`, `yang_dir`, `readme`,
  `settings_schema`. An unknown key is refused.
- `name`: 1 to 64 characters among `a-z`, `0-9`, `_`, `-`. Names are unique in the catalog.
- `protocol` must be exactly `nos.adapter.v1`.
- `runtime.type` is `process` or `builtin`. A `process` runtime needs `executable`, a relative path
  that stays inside the package, to an existing executable file. It may also have `args` (a list,
  passed without a shell) and `env`. A `builtin` runtime needs `kind` (`cli`, `tl1` or `restconf`)
  and forbids `executable`, `args` and `env`.
- `runtime.env` values are literals. Only `$PACKAGE_DIR` is expanded. Names containing `PASS`,
  `SECRET`, `TOKEN` or `KEY`, names starting with `NOS_ADAPTER_`, and `LD_PRELOAD`,
  `LD_LIBRARY_PATH` and `PYTHONPATH` are refused.
- `settings_schema` maps a setting name to `type` (`string`, `integer`, `number`, `boolean`,
  `array` or `object`) and `required`. A profile with an unknown setting, a wrong type or a missing
  required setting is refused.
- `yang_dir` is a relative path with at least one `.yang` file; the total is at most 16 MiB.
  `adapter.yaml` is at most 64 KiB.

NOS also needs `README.md` (or the file named by `readme`).

## 4. Write the YANG model

The model says what NOS may read and change. Write it yourself for your device. Do not copy a
vendor model into the repository.

```yang
module hello-system {
  yang-version 1.1;
  namespace "urn:example:hello-system";
  prefix hs;

  container system {
    leaf hostname {
      type string {
        length "1..64";
      }
    }
  }
}
```

Tips:

- Configuration is `config true` (the default). Read-only data, such as counters, must be `config
  false`: it is returned by `get_state`, never by `get_config`.
- `get_config` must return names qualified by the module on the top-level nodes
  (`"hello-system:system"`), as RFC 7951 says. The conformance kit checks this.
- Actions are YANG `action` statements. See `adapters/example/yang/example-system.yang`.

## 5. The operations, in the order to write them

The SDK class `nos_adapter.Adapter` has twelve operations. A thirteenth RPC, `Ping`, is answered by
the SDK server for you. Write the operations in this order and test after each step.

| Step | Operations | What they do |
|---|---|---|
| 1. Session | `describe`, `connect`, `disconnect` | Say what you can do; open and close the session for one device |
| 2. Read | `get_config`, `get_state` | Return configuration; return `config false` data |
| 3. Write | `prepare`, `commit`, `abort`, `revert` | Plan, apply, drop a plan, undo |
| 4. Fingerprint | `fingerprint` | A short value that changes when the device configuration changes |
| 5. Notifications | `notifications` | An asynchronous stream of events and alarms |
| 6. Actions | `action` | Run a YANG action |

Calls for one device are never concurrent: the SDK serializes them. Different devices may overlap.
Operations you do not override behave as follows:

- `get_state`, `revert`, `fingerprint`, `action` and `notifications` raise `NotSupported`, which
  NOS understands as "this adapter does not do that".
- `describe`, `connect`, `disconnect`, `get_config`, `prepare`, `commit` and `abort` raise
  `NotImplementedError`, which the server turns into an `INTERNAL` fault. You must write them.

Here is a complete adapter. It manages an invented in-memory system with one `hostname` leaf. It is
the same code that was run against the conformance kit and the test harness for this guide.

```python
import itertools
from typing import Any

from nos_adapter import (
    Adapter,
    Capabilities,
    Change,
    ChangeOp,
    CommitResult,
    Conflict,
    Credentials,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    NotConnected,
    Plan,
    RollbackStrategy,
    ValidationFailed,
)
from nos_adapter.testing import FakeDevice

ROOT = "hello-system:system"
HOSTNAME = "/hello-system:system/hostname"


def apply_change(config: dict[str, Any], change: Change) -> str:
    """Apply one change to `config` and return the native step that describes it."""
    if change.path != HOSTNAME:
        raise ValidationFailed(f"unknown path {change.path!r}")
    system = config.setdefault(ROOT, {})
    if change.op in (ChangeOp.DELETE, ChangeOp.REMOVE):
        system.pop("hostname", None)
        return "unset hostname"
    name = change.value_json.strip('"')
    if not name:
        raise ValidationFailed("hostname must not be empty")
    system["hostname"] = name
    return f"set hostname {name}"


class HelloAdapter(Adapter):
    def __init__(self) -> None:
        self._devices: dict[str, FakeDevice] = {}
        self._open: set[str] = set()
        self._pending: dict[str, tuple[list[Change], dict[str, Any]]] = {}
        self._reverts: dict[str, dict[str, Any]] = {}
        self._ids = itertools.count(1)

    def _device(self, device: str) -> FakeDevice:
        if device not in self._open:
            raise NotConnected(f"device {device!r} is not connected")
        return self._devices[device]

    async def describe(self) -> Capabilities:
        return Capabilities(
            adapter_name="hello-system",
            adapter_version="0.1.0",
            rollback=RollbackStrategy.SNAPSHOT_RESTORE,
            fingerprint=FingerprintKind.HASH_OF_CONFIG,
            fingerprint_cheap=True,
        )

    async def connect(self, device: str, address: str, port: int,
                      settings: dict[str, Any], credentials: Credentials) -> None:
        initial = settings.get("initial_hostname", device)
        self._devices.setdefault(device, FakeDevice({ROOT: {"hostname": initial}}))
        self._open.add(device)

    async def disconnect(self, device: str) -> None:
        self._open.discard(device)

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        return self._device(device).snapshot()

    async def prepare(self, device: str, transaction_id: str, changes: list[Change],
                      desired_config: dict[str, Any] | None, dry_run: bool) -> Plan:
        dev = self._device(device)
        ordered = sorted(changes, key=lambda c: c.order)
        trial = dev.snapshot()
        steps = [NativeStep(apply_change(trial, c)) for c in ordered]
        if trial == dev.config:
            return Plan(nothing_to_do=True)
        if dry_run:
            return Plan(steps=steps)
        self._pending[transaction_id] = (ordered, dev.snapshot())
        return Plan(token=f"plan-{next(self._ids)}", steps=steps)

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        dev = self._device(device)
        if transaction_id not in self._pending:
            raise Conflict("no prepared plan for this transaction")
        changes, before = self._pending.pop(transaction_id)
        if dev.snapshot() != before:
            raise Conflict("the device changed since prepare")
        for change in changes:
            apply_change(dev.config, change)
        revert_token = f"revert-{next(self._ids)}"
        self._reverts[revert_token] = before
        return CommitResult(revert_token=revert_token, steps_applied=len(changes))

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        self._pending.pop(transaction_id, None)

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        before = self._reverts.pop(revert_token, None)
        if before is not None:
            self._device(device).restore(before)

    async def fingerprint(self, device: str) -> FingerprintValue:
        return FingerprintValue(FingerprintKind.HASH_OF_CONFIG, self._device(device).signature())
```

`FakeDevice` (from `nos_adapter.testing`) is a small in-memory configuration with `snapshot`,
`restore` and `signature`. In a real adapter you replace it with a client of your device.

### 5.1 Session: `describe`, `connect`, `disconnect`

`describe` returns a `Capabilities` object. The fields that matter most:

| Field | Meaning |
|---|---|
| `adapter_name`, `adapter_version` | Text, at most 64 bytes each |
| `protocol_version` | Always `1` (the default) |
| `atomic_commit` | `True` only if your device applies a prepared plan atomically and can drop it |
| `rollback` | `RollbackStrategy.NONE`, `NATIVE`, `INVERSE_COMMANDS` or `SNAPSHOT_RESTORE` |
| `fingerprint` | `FingerprintKind.NONE`, `HASH_OF_CONFIG` or `DEVICE_SIGNATURE` |
| `fingerprint_cheap` | `True` if `fingerprint` is fast and does not read the whole configuration |
| `notifications`, `state_data`, `actions` | Which optional operations you implement |
| `needs_full_config` | `True` if `prepare` needs the whole desired configuration (`desired_config`) and not only changes |
| `max_changes_per_prepare` | Default 10000. NOS never sends more than 100000 |
| `native_plan_language` | A short label for plan steps, at most 32 bytes (for example `cli`) |
| `settings_schema_json` | A JSON text describing your settings (see section 8) |

`atomic_commit`, `rollback` and `fingerprint` decide the transactional guarantee; read section 6
before you fill them.

`connect(device, address, port, settings, credentials)` opens the session of one device. It may be
called again for a device that is already connected, so make it idempotent. `settings` is the JSON
object of the profile. `credentials.username` and `credentials.secret("password")` (bytes) or
`credentials.secret_text("password")` (text) give the identifiers. Raise `AuthFailed` for refused
credentials and `Unreachable` for a device that does not answer. `disconnect` must be harmless when
no session is open.

If a call arrives for a device without a session, raise `NotConnected`. For `get_config`,
`get_state`, `fingerprint` and `prepare`, NOS then calls `connect` again once and repeats the call
once. It never does this for `commit`, `abort`, `revert` or `action`.

### 5.2 Read: `get_config`, `get_state`

`get_config(device, filter)` returns a dictionary in the RFC 7951 form. `filter` is a list of paths
(possibly empty); you may ignore it and return everything. `get_state(device, paths)` returns only
`config false` data. Set `state_data=True` in `describe` if you implement it.

### 5.3 Write: `prepare`, `commit`, `abort`, `revert`

This is the most important contract.

- `prepare(device, transaction_id, changes, desired_config, dry_run)` validates and plans. It must
  not change the device in any visible way. It returns a `Plan`:
  - `steps`: the list of `NativeStep(text, sensitive=False)` that `commit` will apply. Set
    `sensitive=True` on a step that holds a secret; NOS shows `***` for it.
  - `token`: an opaque text (at most 4096 bytes) that identifies the plan. Required when
    `dry_run` is false and `nothing_to_do` is false.
  - `nothing_to_do=True` when the device already has the wanted values.
  - `warnings`: short texts.
  - With `dry_run=True` store nothing. NOS shows these steps to the operator, and `commit` must
    apply exactly the steps of the real `prepare`.
- Each `Change` has `path` (an instance identifier such as
  `/hello-system:system/hostname`), `op` (`ChangeOp.CREATE`, `MERGE`, `REPLACE`, `DELETE` or
  `REMOVE`), `value_json` (empty for deletions) and `order` (apply in ascending order).
  `DELETE` of something absent is an error; `REMOVE` of something absent is not.
- `commit(device, transaction_id, token)` applies the plan and returns
  `CommitResult(revert_token, steps_applied)`. If your device changed since `prepare`, raise
  `Conflict`. If something fails after the device was touched, set the effect on the fault (see
  section 9).
- `abort` drops a prepared plan. It must be idempotent: a second call succeeds and does nothing.
- `revert(device, transaction_id, revert_token)` undoes a committed transaction. It must be
  idempotent too. If you cannot undo, declare `RollbackStrategy.NONE` and do not implement it.

### 5.4 Fingerprint

`fingerprint(device)` returns `FingerprintValue(kind, value, taken_at_ms)`. The value is at most 256
bytes and must change when the device configuration changes. `HASH_OF_CONFIG` is a hash that you
compute from the configuration. `DEVICE_SIGNATURE` is a value that the device gives (a change
counter, a version tag). NOS uses it to tell whether the device changed outside NOS and to reconcile
after a crash.

### 5.5 Notifications

`notifications(devices)` is an async generator that yields `Notification` objects. `sequence` must
increase for each device. `kind` is `EVENT`, `ALARM`, `CONFIG_CHANGE` or `STATE`. `severity` is
`INDETERMINATE`, `WARNING`, `MINOR`, `MAJOR`, `CRITICAL` or `CLEARED`. `payload_json` must be JSON
that fits your YANG model when it is not empty: either a data document, or the body of a YANG
`notification` of the model, `{"<module>:<name>": {...}}`, checked against the definition of the
notification (the way NSO forwards the notifications of a device). Anything else is dropped. Set `notifications=True` in `describe`. A
`CONFIG_CHANGE` notification tells NOS that someone changed the device outside NOS.

### 5.6 Actions

`action(device, path, input)` runs a YANG action and returns its output as a dictionary. Set
`actions=True` in `describe`. Raise `NotSupported` for a path you do not know.

## 6. Choose your transactional guarantee

You do not name a guarantee. NOS computes it from `describe`:

| `atomic_commit` | `rollback` | Guarantee in the report |
|---|---|---|
| `True` | any | `transactional` |
| `False` | `NATIVE` | `revertible (native)` |
| `False` | `SNAPSHOT_RESTORE` | `revertible (snapshot_restore)` |
| `False` | `INVERSE_COMMANDS` | `revertible (inverse_commands)` |
| `False` | `NONE` | `best-effort` |

Be honest. A guarantee you cannot keep is worse than a weaker one. A `best-effort` device is refused
in a transaction unless the server configuration sets `adapters.allow_best_effort: true`. Read
[transactions.md](transactions.md) for the full behavior.

Capabilities belong to the adapter process, not to one device. If one process serves devices with
different abilities, declare the weakest.

## 7. Identifiers: `credential_refs`

Never put a password, a community string, a token or a key in `adapter.yaml`, in a profile, in the
settings or in a log. The profile names the environment variables that hold them, with
`credential_refs`. NOS reads those variables only when it calls `connect`, and passes the values in
`ConnectRequest.credentials` only.

```yaml
name: hello-device
brand: example
model: box-a1
family: box
support_level: simulateur
transport:
  type: adapter
  package: hello-system
  settings:
    initial_hostname: edge-1
  credential_refs:
    username: HELLO_EDGE1_USER
    password: HELLO_EDGE1_PASS
modules:
  source: adapter
```

How it works:

- `credential_refs` maps a name to the name of an environment variable (letters, digits and `_`,
  not starting with a digit). The key `user` or `username` becomes `credentials.username`. Every
  other key becomes a named secret: `credentials.secret("password")`.
- If a variable is missing or empty, NOS stops before the call and the error names the variable.
- A `settings` key that looks like a secret (`password`, `passwd`, `passphrase`, `community`,
  `secret`, `token`, `private_key`, `api_key`) is refused. Use `credential_refs`.
- The adapter must not keep secrets longer than the session needs and must never print them.

## 8. Settings

The profile `settings` is a JSON object (at most 64 KiB and 16 levels deep). NOS validates it
against the `settings_schema` of `adapter.yaml` before it connects. Your `connect` should also check
the values it uses and raise `ValidationFailed` with a message that names the setting.

`Capabilities.settings_schema_json` is optional text, at most 64 KiB. NOS only checks that it is
valid JSON; it does not use it to validate the settings. Use it to describe your settings to
tools. The REST adapter puts the same table as the manifest there.

## 9. Faults

Raise a subclass of `AdapterFault` from `nos_adapter` (all are imported from `nos_adapter`):

| Class | Use when |
|---|---|
| `Unreachable` | The device does not answer (retryable by default) |
| `AuthFailed` | The device refused the credentials |
| `Timeout` | The device answered too late (retryable by default) |
| `RejectedByDevice` | The device refused the request |
| `ValidationFailed` | The request does not fit your model or your rules |
| `Conflict` | The device changed under the transaction |
| `NotSupported` | You do not implement this |
| `NotConnected` | No session for this device |

Every fault has an `effect`, the state of the device after the failure:

- `FaultEffect.UNCHANGED` (the default): nothing changed.
- `FaultEffect.MODIFIED`: the device was changed.
- `FaultEffect.UNCERTAIN`: you do not know (a timeout while writing).

Pass it as `raise Timeout("no answer", effect=FaultEffect.UNCERTAIN)`. NOS uses the effect to decide
whether to undo other devices and whether the device needs a `sync-from`. Any other exception is
turned into an `INTERNAL` fault with the text `internal adapter error` and the effect `UNCHANGED`;
for `commit`, `revert` and `action` the effect is `UNCERTAIN`. The SDK masks secrets it saw in
`connect` before it sends any text.

## 10. The launcher

NOS starts your executable with an empty environment, only `PATH=/usr/bin:/bin`,
`LANG=C.UTF-8`, the four `NOS_ADAPTER_*` variables and what `runtime.env` declares. You cannot set
`PYTHONPATH`. So the launcher adds the SDK to the path by itself:

```python
#!/usr/bin/env python3
"""Launcher of the hello-system adapter: finds the SDK, then serves."""

import importlib.util
import os
import sys

here = os.path.dirname(os.path.realpath(__file__))
home = os.environ.get("NOS_ADAPTERS_HOME", "/opt/nos/adapters")
if importlib.util.find_spec("nos_adapter") is None:
    sys.path.insert(0, os.path.join(home, "sdk-python"))
sys.path.insert(0, os.path.join(here, ".."))

from nos_adapter.server import serve  # noqa: E402
from nos_hello.adapter import HelloAdapter  # noqa: E402

if __name__ == "__main__":
    serve(HelloAdapter())
```

Make it executable (`chmod +x bin/nos-hello-adapter`). Set `NOS_ADAPTERS_HOME` with
`runtime.env` in the manifest, or edit the default path. The interpreter named by `python3` must have
`grpcio`, `protobuf` and `PyYAML` installed (see `adapters/requirements.txt`).

`serve` needs `NOS_ADAPTER_SOCKET` and `NOS_ADAPTER_TOKEN`. If one is missing, it writes the
name of the variable on stderr and exits with code 2. It stops on SIGTERM, after it called
`disconnect` for every connected device, and when its parent process changes. To try it by hand:

```sh
D=$(mktemp -d); chmod 700 "$D"
NOS_ADAPTER_SOCKET="$D/a.sock" NOS_ADAPTER_TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(32))') \
  bin/nos-hello-adapter
```

## 11. Test it

There are three levels.

**Unit tests with the harness.** `nos_adapter.testing.AdapterHarness` starts your adapter on a
temporary Unix socket and calls it as NOS does, through gRPC, with the token and the limits.

```python
import asyncio
import json

from nos_adapter import ChangeOp
from nos_adapter.testing import AdapterHarness
from nos_hello.adapter import HelloAdapter

HOSTNAME = "/hello-system:system/hostname"


def test_change_and_revert():
    async def go():
        async with AdapterHarness(HelloAdapter()) as h:
            assert not (await h.connect("edge-1")).HasField("fault")
            before = json.loads((await h.get_config("edge-1")).data_json)
            plan = await h.prepare("edge-1", "t1", [(HOSTNAME, ChangeOp.MERGE, '"edge-2"')])
            assert [s.text for s in plan.plan] == ["set hostname edge-2"]
            done = await h.commit("edge-1", "t1", plan.token)
            assert done.steps_applied == 1
            await h.revert("edge-1", "t1", done.revert_token)
            assert json.loads((await h.get_config("edge-1")).data_json) == before

    asyncio.run(go())
```

Every harness method returns the raw protocol response, so you can look at `response.fault`.
`h.journal` lists the calls it made and never holds a secret.

**The conformance kit.** `nos_adapter.conformance.run(factory, scenario)` returns a list of
failures. Empty means conformant.

```python
from nos_adapter import ChangeOp, conformance

scenario = conformance.Scenario(
    device="edge-1",
    settings={"initial_hostname": "edge-1"},
    username="admin",
    secrets={"password": b"a-test-value-not-a-real-password"},
    changes=[("/hello-system:system/hostname", ChangeOp.MERGE, '"edge-2"')],
)
assert conformance.run(HelloAdapter, scenario) == []
```

The checks, and the start of the failure text for each:

| Failure | Meaning |
|---|---|
| `prepare-side-effect` | The configuration or fingerprint changed between `prepare` and `commit` |
| `revert-not-restored` | After `revert`, the configuration or fingerprint is not the original |
| `secret-leak` | A secret value appears in an output (configuration, plan, warning, notification) |
| `fingerprint-constant` | The fingerprint did not change after a commit |
| `notification-sequence` | `sequence` did not increase for a device |
| `rfc7951-names` | A top-level name is not qualified by its module, or a name is invalid |
| `commit-no-effect` | The scenario changes produce an empty plan or no change |
| `call-failed` | An operation raised an unexpected error |

The kit talks to your adapter object directly. The `secrets` you give are the values it looks
for in every output. Use random test values, never real ones.

**A simulator.** For a declared device, the repository has simulators in `nos-testkit`:
`sim_cli`, `sim_tl1` and `sim_restconf`. The Python adapters use small simulators in their tests
(`adapters/rest/tests/rest_sim.py`, `adapters/snmp/tests/snmp_sim.py`). Write a simulator for your
device protocol too: it is the independent check that your adapter really sends what you think.

Run the repository tests with:

```sh
python3 -m pip install -r adapters/requirements.txt
python3 -m pytest -q adapters/sdk-python/tests
python3 -m pytest -q adapters/example/tests
```

## 12. Plug it into NOS

1. Put the package directory in the adapters directory that the server reads. The server
   configuration has an `adapters` section:

   ```yaml
   adapters:
     directory: /var/lib/nos/adapter-packages
     state_directory: /var/lib/nos/adapters-state
     allow_best_effort: false
   ```

   `directory` is required and holds one sub-directory per package. The other keys are optional:
   `startup_timeout_s`, `health_interval_s`, `restart` (`initial_s`, `max_s`, `start_failures`),
   `rpc_deadlines`, `max_message_bytes` and `allow_best_effort`. Unknown keys are refused. Without
   the section, a device that uses an adapter is refused and the error names the section.
2. Write the profile shown in section 7 and declare the device in the inventory with that profile.
   The profile must have `transport.type: adapter` as its only transport and `modules.source:
   adapter`. The models come from the `yang/` directory of the package.
3. Set the environment variables named in `credential_refs` for the NOS server process.
4. Read the device once so NOS has a stored copy and a fingerprint:
   `equipement <id> sync-from`. Then `equipement <id> check-sync` and
   `equipement <id> compare-config` tell you whether the device and the stored copy agree.
5. Use the device in a transaction. `transaction plan` shows the guarantee and the native steps of
   your `prepare(dry_run=True)`.

The first use of a package starts its process; NOS then calls `describe` and refuses a protocol
version other than 1.

## 13. Troubleshooting

| Message or symptom | Meaning and fix |
|---|---|
| `adapter package <name>: invalid: ...` | The manifest or layout is wrong; the reason names the field (`yang_dir`, `readme`, `runtime.executable`, `name`...) |
| `unknown adapter package: <name>` | The profile names a package that is not in the adapters directory |
| `adapter package <name>: invalid settings field <f>: ...` | The profile `settings` does not fit `settings_schema` (unknown setting, wrong type, missing required setting) |
| `missing or empty credential environment variable: <VAR>` | The variable named in `credential_refs` is not set for the server process |
| `adapter <name>: start failed: ...` | The process did not create its socket and answer `describe` within the start timeout (30 s by default). Run the launcher by hand; check the interpreter, imports and the `#!` line |
| The adapter is `Failed` | It failed to start 5 times in a row. Fix the cause, then use it again after a stop |
| `unsupported adapter protocol version` | `describe` returned a `protocol_version` other than 1 |
| `adapter authentication rejected` | The adapter did not accept the launch token. Use the SDK `serve`; do not remove the token check |
| `internal adapter error` | Your code raised an unexpected exception or called an operation you did not write. The traceback is in the adapter output (masked); NOS logs it, line by line |
| `operation not supported by adapter: ...` | NOS called an optional operation you did not implement. Check `describe` flags |
| `device <d>: not connected in adapter` | The call reached the adapter before `connect`, or after `disconnect` |
| `device <d>: conflict: ...` | `commit` found the device changed since `prepare` |
| `device <d>: rejected by device: ...` | Your adapter raised `RejectedByDevice` |
| `limit exceeded for ...` | A message, path, text or count is above the limits of [protocol-v1.md](protocol-v1.md) |
| `invalid adapter data: ...` | What the adapter returned does not fit its YANG model. Compare your JSON with the model, and check the module-qualified names |
| `ExternalOutOfSync` before a transaction | The device changed outside NOS. Run `check-sync`, then `sync-from` if you accept the device state |
| A transaction is refused with `BestEffortRefused` | Your guarantee is `best-effort`; implement a rollback or set `adapters.allow_best_effort: true` knowingly |
| A device stays `ToResolve` after a server crash | The fingerprint differs from the stored one. Read the device with `sync-from` |

The adapter process writes `stdout` and `stderr` to the NOS log. Lines are cut at 8 KiB, limited to
1000 lines per second, stripped of control characters, and the launch token is replaced by `***`.

## 14. Known limits you must know about

These are real limits of the current release. Plan around them.

- **TL1 over plain TCP sends the password in clear.** Use `transport: ssh` (the default) whenever
  the device allows it. `allow_cleartext: false` refuses plain TCP; `allow_cleartext: true` accepts
  it on purpose; without the key TCP is accepted with a warning in the log (so older profiles keep
  working). Plain TCP is for isolated labs. See [security.md](security.md).
- **TL1 reconnects by itself, with a growing wait.** After a timeout, a cut or a bad frame the
  session is dropped. While a keepalive is set or a notification stream is open, the adapter logs
  in again (`reconnect_initial_ms`, doubled after each failure up to `reconnect_max_ms`), so the
  alarms resume. Without either, the next call logs in again. A command that timed out is never
  sent again.
- **A write-only leaf must be marked sensitive in the model.** After a commit NOS reads the
  configuration back and compares it with the wanted tree. A leaf that the device never shows (a
  secret with no `show` rule, for example) is ignored only when the model marks it as sensitive
  (type `crypt-hash`, or the extension `nacm:default-deny-all`). An unmarked leaf makes the
  comparison fail, and the transaction ends with the effect `Modified` and the stored copy
  unchanged. The `sensitive` flag of a mapping only masks the plan display; it does not tell NOS to
  skip the read-back.
- **Recovery after a server crash is conservative.** When a transaction was interrupted, NOS reads
  the fingerprint of each adapter device and compares it with the stored one. If it is equal the
  device is closed as already copied. If it differs, or cannot be read, the device is left
  `ToResolve` with its marker open and nothing is guessed. It does not recognize a device that
  already holds the new target, because that target fingerprint is not recorded.
- **The built-in `cli` and `tl1` adapters over SSH need the host key fingerprint.** The server
  passes the fingerprint recorded in the device inventory (the one NETCONF uses; record it with
  `ssh fetch-host-keys`). Without a matching fingerprint the adapter refuses the SSH connection.
- In the built-in adapters a prepared plan and its revert record live in the memory of the adapter
  only. If NOS restarts the adapter between `prepare` and `commit`, the commit fails and nothing is
  applied. A process adapter that keeps plans in memory, like the example in this guide, behaves the
  same way.
