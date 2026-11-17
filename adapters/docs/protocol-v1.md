# Protocol `nos.adapter.v1`

This is the reference for the protocol between NOS and an adapter. Read it if you write an adapter
in a language other than Python, or if you need an exact rule. The source of truth is the file
`crates/nos-adapter/proto/nos_adapter_v1.proto`. If this page and the `.proto` ever disagree, the
`.proto` wins. For a first adapter in Python, start with [writing-an-adapter.md](writing-an-adapter.md).

## 1. Model

- NOS is the gRPC **client**. The adapter is the gRPC **server**.
- The transport is a local Unix socket. No TCP port is opened or accepted.
- One adapter process may serve several devices. Every device call carries a `device` field.
- Package name: `nos.adapter.v1`. Service name: `Adapter`. Protocol version: `1`.
- Business and device errors travel in the `fault` field (number 15) of the response. gRPC status
  codes are for protocol and transport faults only.
- Data is JSON in the RFC 7951 form, inside string fields (`data_json`, `value_json`, and so on).

## 2. Process, socket and environment

NOS starts a `process` adapter directly (no shell), in its own process group, with the package
directory as the current directory and an **empty environment** plus:

| Variable | Value |
|---|---|
| `NOS_ADAPTER_SOCKET` | Absolute path of the Unix socket to listen on (at most 107 bytes) |
| `NOS_ADAPTER_TOKEN` | Random 256-bit token, 64 lowercase hexadecimal characters, new at each launch |
| `NOS_ADAPTER_NAME` | The package name |
| `NOS_ADAPTER_PROTOCOL` | `nos.adapter.v1` |
| `LANG` | `C.UTF-8` |
| `PATH` | `/usr/bin:/bin` |
| keys of `runtime.env` | Literal values from `adapter.yaml` (`$PACKAGE_DIR` is expanded) |

The socket lives in a directory created by NOS with mode `0700`, named
`<state_directory>/adapters/<package>.sock`. Create the socket with mode `0600`. Remove stale files
yourself only if you created them. An optional memory limit (`memory_limit_mib`, at least 512)
may be applied to the process.

Exit code convention of the Python SDK: `2` when a required variable is missing. On `SIGTERM`,
call `Disconnect` for each device you still hold, remove the socket and exit.

## 3. Authentication

Every call, including `Describe`, `Ping` and `Notifications`, carries the metadata key
`nos-adapter-token` with the token. The adapter compares it in **constant time**. A missing or wrong
token gives the gRPC status `UNAUTHENTICATED`. Remove the token from the environment after reading
it, and never log it. Every call also carries the W3C `traceparent` metadata; you may use it to
correlate your logs.

Device credentials travel only in `ConnectRequest.credentials`. No other message holds them.

## 4. Supervision

NOS supervises the process:

1. It launches the process and waits up to 30 s for the socket and a successful `Describe` with
   `protocol_version == 1`.
2. It sends `Ping` every 10 s with a 5 s deadline. After 3 failures in a row it kills the process
   group and restarts it.
3. Restart delays are 1, 2, 4, 8, 16, 32 s, then 60 s at most. After 5 consecutive failed starts
   the adapter is `Failed` and is not started again until it is stopped. A process that ran for
   less than 60 s before it died counts as a failure.
4. Stop: `Disconnect` for each device, `SIGTERM` to the group, wait 1 s, then `SIGKILL` to the
   group, then the socket is removed.
5. `stdout` and `stderr` are read line by line (8 KiB per line, 1000 lines per second), stripped of
   control characters, and the token is replaced by `***`.

Most of these values can be changed in the `adapters` section of the server configuration
(`startup_timeout_s`, `health_interval_s`, `restart`, `rpc_deadlines`, `max_message_bytes`).

## 5. The 13 RPCs

| RPC | Request | Response | Purpose |
|---|---|---|---|
| `Describe` | `DescribeRequest {}` | `DescribeResponse { capabilities, fault }` | Capabilities of the adapter |
| `Connect` | `ConnectRequest` | `ConnectResponse { fault }` | Open the session of a device |
| `Disconnect` | `DisconnectRequest { device }` | `DisconnectResponse { fault }` | Close it |
| `GetConfig` | `GetConfigRequest { device, filter[] }` | `GetConfigResponse { data_json, fault }` | Read configuration |
| `GetState` | `GetStateRequest { device, paths[] }` | `GetStateResponse { data_json, fault }` | Read `config false` data |
| `Prepare` | `PrepareRequest` | `PrepareResponse` | Validate and plan, no visible effect |
| `Commit` | `CommitRequest { device, transaction_id, token }` | `CommitResponse { revert_token, steps_applied, fault }` | Apply a prepared plan |
| `Abort` | `AbortRequest { device, transaction_id, token }` | `AbortResponse { fault }` | Drop a prepared plan (idempotent) |
| `Revert` | `RevertRequest { device, transaction_id, revert_token }` | `RevertResponse { fault }` | Undo a committed transaction (idempotent) |
| `Fingerprint` | `FingerprintRequest { device }` | `FingerprintResponse { kind, value, taken_at_ms, fault }` | Configuration fingerprint |
| `Action` | `ActionRequest { device, path, input_json }` | `ActionResponse { output_json, fault }` | Run a YANG action |
| `Notifications` | `NotificationsRequest { devices[] }` | stream of `Notification` | Events and alarms |
| `Ping` | `PingRequest {}` | `PingResponse { adapter_time_ms, devices_connected }` | Health check |

Twelve of them are plain calls; `Notifications` is a server stream. The Python SDK gives you twelve
methods (every RPC except `Ping`, with `Notifications` as an async iterator); the SDK server
answers `Ping` itself.

### 5.1 Messages

`Capabilities`:

| Field | Type | Meaning |
|---|---|---|
| `protocol_version` | uint32 | Must be `1` |
| `adapter_name`, `adapter_version` | string | At most 64 bytes each |
| `atomic_commit` | bool | The adapter applies a prepared plan atomically |
| `rollback` | `RollbackStrategy` | `NONE`, `NATIVE`, `INVERSE_COMMANDS`, `SNAPSHOT_RESTORE` |
| `fingerprint` | `FingerprintKind` | `NONE`, `HASH_OF_CONFIG`, `DEVICE_SIGNATURE` |
| `fingerprint_cheap` | bool | `Fingerprint` does not read the whole configuration |
| `notifications`, `state_data`, `actions` | bool | Optional operations that exist |
| `needs_full_config` | bool | `PrepareRequest.desired_config_json` must be filled |
| `max_changes_per_prepare` | uint32 | The limit used is the minimum of this value and 100000; `0` gives 100000 |
| `native_plan_language` | string | Label of the plan steps, at most 32 bytes |
| `settings_schema_json` | string | JSON text, at most 64 KiB (only checked to be valid JSON) |

`ConnectRequest`: `device`, `address`, `port`, `settings_json` (a JSON object), `credentials`.
`Credentials`: `username` and `secrets` (map of name to bytes). Usual secret names: `password`,
`community`, `auth_key`, `priv_key`, `private_key`, `enable_password`, `token`, `client_secret`.

`Change`: `path` (RFC 7951 instance identifier), `op` (`CHANGE_OP_CREATE`, `MERGE`, `REPLACE`,
`DELETE`, `REMOVE`; `UNSPECIFIED` is `0`), `value_json` (empty for `DELETE` and `REMOVE`), `order`.

`PrepareRequest`: `device`, `transaction_id`, `changes[]`, `desired_config_json` (filled only when
`needs_full_config` is true), `dry_run`.
`PrepareResponse`: `token`, `plan[]` of `NativeStep { text, sensitive }`, `nothing_to_do`,
`warnings[]`, `fault`.

`Notification`: `device`, `sequence`, `time_ms`, `kind`, `severity`, `payload_json`, `native_text`.
Kinds: `EVENT`, `ALARM`, `CONFIG_CHANGE`, `STATE`. Severities: `INDETERMINATE`, `WARNING`, `MINOR`,
`MAJOR`, `CRITICAL`, `CLEARED`.

### 5.2 Rules by RPC

- `Describe` is called once after launch and must work before any device is connected.
- `Connect` must be idempotent: a second call for the same device reopens the session.
- `GetConfig` returns the configuration of the adapter YANG model. `GetState` returns `config false`
  nodes only; NOS refuses to call it for configuration paths.
- `Prepare` with `dry_run = true` stores nothing and returns the steps that the real `Prepare` and
  `Commit` will apply. Without `dry_run`, return a `token` unless `nothing_to_do` is true.
  The plan shown to the operator is the plan applied.
- `Commit` returns a `revert_token` if the adapter can undo the commit.
- `Abort` and `Revert` are idempotent: the same call a second time succeeds and does nothing more.
- `Fingerprint.kind` is the same enumeration as in `Capabilities`; the value is at most 256 bytes.
- `Notifications`: `sequence` strictly increases per device. NOS removes duplicates, limits the
  rate to 100 notifications per second per device, keeps a queue of 1024, validates each payload
  against the YANG model, and asks for a resynchronization (debounced by 500 ms) after a
  `CONFIG_CHANGE`, a lost sequence or a reconnection. The stream is permanent; NOS reconnects it
  with a delay after a failure.
- `Ping` returns the adapter time and the number of connected devices.

## 6. Faults

`AdapterFault { code, message, effect, retryable }`.

| Code | Meaning |
|---|---|
| `FAULT_CODE_UNREACHABLE` | The device cannot be reached |
| `FAULT_CODE_AUTH_FAILED` | The device refused the credentials |
| `FAULT_CODE_TIMEOUT` | The device did not answer in time |
| `FAULT_CODE_REJECTED_BY_DEVICE` | The device refused the request |
| `FAULT_CODE_VALIDATION` | The request or data is invalid for this adapter |
| `FAULT_CODE_CONFLICT` | The device changed under the transaction |
| `FAULT_CODE_NOT_SUPPORTED` | The operation is not implemented |
| `FAULT_CODE_NOT_CONNECTED` | No session for the device |
| `FAULT_CODE_INTERNAL` | Anything else |
| `FAULT_CODE_UNSPECIFIED` | `0`, do not use |

`effect` tells what happened to the device: `FAULT_EFFECT_UNCHANGED` (the default, `0`),
`FAULT_EFFECT_MODIFIED`, `FAULT_EFFECT_UNCERTAIN`. A timeout of `Commit` is always treated by NOS as
`UNCERTAIN`. Set `effect` honestly: NOS undoes other devices or marks this one according to it.

gRPC statuses used for transport and protocol faults: `UNAUTHENTICATED` (token),
`INVALID_ARGUMENT` (bad JSON, path too long), `RESOURCE_EXHAUSTED` (too large or too many changes),
`PERMISSION_DENIED`, `UNAVAILABLE`, `DEADLINE_EXCEEDED`. In the Python SDK, a `Notifications` stream
that fails ends with `UNIMPLEMENTED` for `NOT_SUPPORTED`, `UNAVAILABLE` for other adapter faults and
`INTERNAL` otherwise.

### Automatic reconnection

On `FAULT_CODE_NOT_CONNECTED`, NOS resolves the credentials again, calls `Connect` once and repeats
the call once, but only for calls without effect on the device: `GetConfig`, `GetState`,
`Fingerprint` and `Prepare`. It never does so for `Commit`, `Abort`, `Revert` or `Action`.

## 7. Limits

All adapter data is untrusted and bounded before it is allocated.

| What | Limit |
|---|---|
| gRPC message | 16 MiB (16 777 216 bytes), both directions |
| `path`, `filter` entries | 4096 UTF-8 bytes |
| Changes in one `Prepare` | the minimum of `max_changes_per_prepare` and 100 000 |
| Steps in `PrepareResponse.plan` | 100 000 |
| `PrepareResponse.warnings` | 1000 entries, 1024 bytes each |
| `AdapterFault.message` | 1024 bytes |
| `NativeStep.text`, `Notification.native_text` | 4096 bytes |
| `Notification.payload_json`, `settings_schema_json` | 65 536 bytes |
| `adapter_name`, `adapter_version` | 64 bytes |
| `native_plan_language` | 32 bytes |
| `FingerprintResponse.value` | 256 bytes |
| Prepare token, revert token | 4096 bytes |
| `adapter.yaml` | 64 KiB |
| YANG files of a package | 16 MiB in total |

A value above its limit is cut (texts) or refused (sizes and counts) on the NOS side.

### Sanitization

NOS sanitizes every text that comes from an adapter or a device before it logs, shows or stores it:
control characters (`Cc`) and format characters (`Cf`) are replaced by a space (a newline and a tab
are kept in `NativeStep.text` and `native_text`), then the text is cut at its limit, counted in UTF-8
bytes and never inside a character, with a final `…`. Known secrets and the launch token are
replaced by `***`. Do the same in your adapter, so that what you send is already clean.

## 8. Default deadlines

| RPC | Deadline |
|---|---|
| `Describe` | 10 s |
| `Connect` | 30 s |
| `Disconnect` | 10 s |
| `GetConfig` | 60 s |
| `GetState` | 60 s |
| `Prepare` | 60 s |
| `Commit` | 120 s |
| `Abort` | 30 s |
| `Revert` | 120 s |
| `Fingerprint` | 15 s |
| `Action` | 240 s |
| `Notifications` | 10 s to open the stream, then permanent |
| `Ping` | 5 s |

A `Commit` that exceeds its deadline is `UNCERTAIN`. Keep your own device timeouts shorter than the
deadline, so that you can answer with a precise fault.

## 9. Writing an adapter in another language

1. Generate the server stubs from `nos_adapter_v1.proto` with the gRPC tools of your language.
2. Listen on `NOS_ADAPTER_SOCKET` (Unix), with socket mode `0600`.
3. Check `nos-adapter-token` on every call, in constant time.
4. Set the maximum send and receive message size to 16 MiB.
5. Implement the thirteen RPCs. For an operation you do not support, return a response with a
   `FAULT_CODE_NOT_SUPPORTED` fault (for `Notifications`, end the stream with `UNIMPLEMENTED`).
6. Serialize the calls for one device.
7. Write a `adapter.yaml` and a `yang/` directory as described in
   [writing-an-adapter.md](writing-an-adapter.md), with `runtime.type: process`.
8. Test with the conformance rules of the Python kit as a checklist: no visible effect in `Prepare`,
   `Revert` restores the configuration, no secret in any output, a fingerprint that follows the
   configuration, increasing notification sequences and RFC 7951 names.

Rust adapters have no separate SDK in this release; use the generated stubs of the `.proto`.
