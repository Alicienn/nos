# Entry points

The `nos-server serve` daemon opens four entry points, plus an optional read-only MCP endpoint for AI assistants. They all go through the same core: the same request
gives the same result whichever entry point is used (scenario `05_quatre_portes_meme_resultat`).

| Entry point | Transport | Default port | Code |
|---|---|---|---|
| RESTCONF | HTTPS | 8888 | `crates/nos-north/src/restconf/` |
| JSON-RPC | HTTPS, path `/jsonrpc` | 8888 | `crates/nos-north/src/jsonrpc.rs` |
| NETCONF | SSH | 830 | `crates/nos-north/src/netconf_server/` |
| Interactive CLI | SSH | 2024 | `crates/nos-north/src/cli_interactive/` |
| MCP (AI assistants, off by default) | HTTPS, path `/mcp` | 8888 | `crates/nos-north/src/mcp/` |

## Authentication

- **Password**: users are created with `nos-server user add`. HTTPS uses `Basic` authentication (RESTCONF) or the
  `login` method (JSON-RPC).
- **SSH key**: `nos-server user add-key <name> --file <public-key>`.
- **TLS client certificate**: `listeners.restconf.client_certificate: require` (or `accept`), with
  `client_authority` and `certificate_rules` that map a certificate to a user.

The rights of each user are set by NACM (see [Operations](operations.md#access-rights-nacm-rfc-8341)). NACM
applies to the commands and to the data on every entry point.

## RESTCONF (RFC 8040)

### Discovery

| Resource | Content |
|---|---|
| `GET /.well-known/host-meta` | The link to the RESTCONF root. Public |
| `GET /restconf` | The root of the API |
| `GET /restconf/yang-library-version` | The version of the YANG library |
| `GET /restconf/data/ietf-yang-library:yang-library` | The loaded modules |
| `GET /restconf/yang/<module>[@<revision>]` | The text of a YANG module |
| `GET /restconf/data/ietf-restconf-monitoring:restconf-state` | The capabilities of the server |

### Data and operations

| Resource | Use |
|---|---|
| `/restconf/data/...` | Read and write the data (`GET`, `PUT`, `POST`, `PATCH`, `DELETE`) |
| `/restconf/operations/...` | Invoke a YANG RPC or server operation (`POST`) |

The configuration of a device is under `ncs:devices/device=<id>/config/`.

A read of `ncs:devices` (running or candidate) returns the inventory: for each device the `name`, `address`, `port`
and `device-type/netconf`, an `authgroup` leaf (always the implicit group `default`: the inventory has no
authentication group) and, when the served schema models it, the `config` of the kept copy of the device. A read
of one `device=<id>` loads only that device. Other reads, the root included, are unchanged.

```sh
# Read an interface of the sros device
curl --cacert ca.pem -u admin \
  "https://127.0.0.1:8888/restconf/data/ncs:devices/device=sros/config/nokia-conf:configure/router=Base/interface=lo1"

# Create or replace it
curl --cacert ca.pem -u admin -X PUT \
  -H "Content-Type: application/yang-data+json" \
  --data @lo1.json \
  "https://127.0.0.1:8888/restconf/data/ncs:devices/device=sros/config/nokia-conf:configure/router=Base/interface=lo1"
```

- A creation answers `201` with the `Location` header. A change by `PATCH` answers `204`.
- Every write returns the **`Nos-Transaction-Id`** header. That identifier is found again in the history and in
  the traces.
- If a plan is blocked by declarative safety rules, RESTCONF returns HTTP `409 Conflict` (`resource-denied`,
  `error-app-tag: blocked-by-rules`) naming the blocking rules.
- The `with-defaults` parameter is supported (`report-all`, for example).
- All the YANG modules that the server loaded (project, packages, compatibility) are served at
  `/restconf/yang/<module>`, as well as the `ietf-*` modules. The text of a vendor model is never served unless
  the server loaded it.

### Dry-run preview modes (`?dry-run`)

`POST`, `PUT`, `PATCH` and `DELETE` on `/restconf/data` accept `?dry-run` to compute and validate the transaction
plan without modifying storage or contacting devices (`200 OK` with `dry-run-result`, sensitive values masked as
`********`):

| Query parameter | Returned `dry-run-result` payload |
|---|---|
| `?dry-run` or `?dry-run=cli` | `cli`: human-readable text diff of the planned changes (sensitive leaves masked) |
| `?dry-run=native` | `native`: per-device masked native payload (`device` list with `name` and `data`) |
| `?dry-run=xml` | `xml`: per-device masked NETCONF `<config>` XML payload (`device` list with `name` and `data`) |

The response is encoded as `application/yang-data+json` by default, or `application/yang-data+xml` (`<dry-run-result>`) when requested via the `Accept` header.

Any other `dry-run` value is rejected (`400 Bad Request`). A single RESTCONF request that mixes deletions and
updates, or carries contradictory replacements, is refused.

### Day-2 service operations (`/restconf/operations/nos-server:service-*`)

In addition to YANG actions modelled by loaded packages, RESTCONF exposes four built-in Day-2 RPCs for service
instances:

| Operation URI (`POST`) | Input fields | Purpose |
|---|---|---|
| `/restconf/operations/nos-server:service-check-sync` | `point`, `key` | Check whether touched devices still hold the configuration created by the service instance (`in-sync` boolean and `output` report) |
| `/restconf/operations/nos-server:service-redeploy` | `point`, `key`, optional `dry-run` (`bool`) | Recompute and reapply the service instance (or preview the plan when `dry-run` is `true`) |
| `/restconf/operations/nos-server:service-undeploy` | `point`, `key`, optional `dry-run` (`bool`) | Remove the device configuration owned by the service instance (or preview the removal plan when `dry-run` is `true`) |
| `/restconf/operations/nos-server:service-get-modifications` | `point`, `key` | Return the masked configuration modifications owned by the service instance |
| `/restconf/operations/nos-server:commit-queue-list` | *(none)* | List active commit-queue items |
| `/restconf/operations/nos-server:commit-queue-action` | `action` (`lock`\|`unlock`\|`delete`\|`prune`\|`purge`\|`clear`\|`wait-until-completed`\|`wait-until-empty`), optional `id`, `device`, `timeout-s` | Manage commit-queue items directly over RESTCONF |

```sh
curl --cacert ca.pem -u admin -X POST \
  -H "Content-Type: application/yang-data+json" \
  --data '{"nos-server:input":{"point":"l3vpn","key":"VPN-1"}}' \
  "https://127.0.0.1:8888/restconf/operations/nos-server:service-check-sync"
```

## JSON-RPC 2.0 (`/jsonrpc`)

The JSON-RPC 2.0 endpoint is `POST /jsonrpc` on the HTTPS listener (`Content-Type: application/json` required;
other media types return `415 Unsupported Media Type`). Both single requests and JSON-RPC batch arrays (`[...]`)
are accepted.

### Session cookie and error envelope

1. Call `login` with `{"user": "<name>", "passwd": "<password>"}`. On success, the server opens a session and
   returns `Set-Cookie: sessionid=<64-hex-token>; HttpOnly; Secure; SameSite=Strict; Path=/`.
2. Send `Cookie: sessionid=<token>` on every subsequent call. An idle session expires after
   `listeners.restconf.jsonrpc_session_timeout_s` seconds (default `1800`).
3. Standard protocol errors use codes `-32700` to `-32603`. Application errors always use code `-32000` and carry a
   stable string in `error.type` (`rpc.method.failed`, `rpc.method.access_denied`, `session.missing_sessionid`,
   `session.invalid_sessionid`, `session.overload`, `data.not_found`, `data.already_exists`,
   `trans.validation_failed`, `trans.conflict`, `rpc.request.too_big`).

### Main JSON-RPC methods

| Category | Method | Parameters (`params`) | Result (`result`) |
|---|---|---|---|
| Session | `login` | `{"user": "<str>", "passwd": "<str>"}` | `{}` + `Set-Cookie: sessionid=...` |
| Session | `logout` | `{}` | `{}` (invalidates cookie and abandons open transactions) |
| Session | `kick_user` | `{"user": "<name>" \| <session_id>}` | `{}` (requires `admins` or `nos:session-logout` for other users) |
| Transaction | `new_trans` | `{"db": "running", "mode": "read" \| "read_write", "conf_mode": "private" \| "shared" \| "exclusive", "tag": "<opt>"}` | `{"th": <u64>}` |
| Transaction | `get_trans` | `{}` to list open transactions, or `{"th": <u64>}` to list accumulated edits | `{"trans": [...]}` or `{"changes": [{"op": ..., "keypath": ..., "value": ...}]}` |
| Transaction | `set_trans_comment` / `set_trans_label` | `{"th": <u64>, "comment": "<str>"}` / `{"th": <u64>, "label": "<str>"}` | `{}` |
| Transaction | `delete_trans` | `{"th": <u64>}` | `{}` (discards uncommitted edits and releases lock if held) |
| Transaction | `validate_commit` | `{"th": <u64>, "no_networking": <bool opt>}` | `{"valid": true, "plan": "<fingerprint>"}` |
| Transaction | `clear_validate_lock` | `{"th": <u64>}` | `{}` |
| Transaction | `commit` | `{"th": <u64>, "dryrun": <bool opt>, "no_networking": <bool opt>, "timeout": <secs opt>, "commit_queue": {...}}` | `{"transaction_id": "<id>", "commit_queue_id": <u64\|null>}` (or masked `plan` when `dryrun: true`) |
| Transaction | `confirm_commit` / `abort_commit` | `{}` | `{}` |
| Read | `get_value` | `{"th": <u64>, "path": "<keypath>"}` | `{"value": "<canonical>"}` |
| Read | `get_values` | `{"th": <u64>, "path": "<keypath>", "leafs": ["<leaf>", ...]}` | `{"values": [{"value": ...}, ...]}` |
| Read | `exists` | `{"th": <u64>, "path": "<keypath>"}` | `{"exists": true \| false}` |
| Read | `get_list_keys` / `count_list_keys` | `{"th": <u64>, "path": "<list-path>"}` | `{"keys": [[...], ...], "total_count": <n>}` / `{"count": <n>}` |
| Read | `show_config` | `{"th": <u64>, "path": "<keypath>"}` | `{"config": "<json-string>"}` |
| Query | `query` | `{"th": <u64>, "xpath_expr": "<expr>", "selection": [...], "limit": <n opt>}` | `{"results": [...], "truncated": <bool>}` |
| Query | `start_query` / `run_query` / `reset_query` / `stop_query` | `start_query`: `{"th": <u64>, "xpath_expr": "<expr>", "chunk_size": <n>}`; others: `{"qh": <u64>}` | `{"qh": <u64>}` / `{"results": [...], "truncated": <bool>}` / `{}` |
| Edit | `create` | `{"th": <u64>, "path": "<keypath>", "dryrun": <bool opt>}` | `{}` |
| Edit | `set_value` | `{"th": <u64>, "path": "<keypath>", "value": <json>, "dryrun": <bool opt>}` | `{}` |
| Edit | `delete` | `{"th": <u64>, "path": "<keypath>", "dryrun": <bool opt>}` | `{}` |
| Schema | `get_schema` | `{"path": "<keypath>"}` or `{"namespace": "<module-or-uri>"}` | `{"meta": {...}, "data": [...]}` |
| Action | `run_action` | `{"path": "<action-keypath>", "params": {...}}` | `{"result": {...}}` |
| System | `get_system_setting` | `{"operation": "all" \| "user" \| "models" \| "version" \| "capabilities"}` | Requested setting object |

### End-to-end `curl` example

```sh
# 1. Authenticate and save the session cookie
curl -sS --cacert ca.pem -c cookies.txt \
  -H "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","id":1,"method":"login","params":{"user":"admin","passwd":"secret"}}' \
  "https://127.0.0.1:8888/jsonrpc"

# 2. Open a read-write transaction (returns {"jsonrpc":"2.0","id":2,"result":{"th":1}})
curl -sS --cacert ca.pem -b cookies.txt \
  -H "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","id":2,"method":"new_trans","params":{"db":"running","mode":"read_write"}}' \
  "https://127.0.0.1:8888/jsonrpc"

# 3. Edit a device leaf, inspect accumulated changes, validate, and commit
curl -sS --cacert ca.pem -b cookies.txt \
  -H "Content-Type: application/json" \
  --data '[
    {"jsonrpc":"2.0","id":3,"method":"set_value","params":{"th":1,"path":"/ncs:devices/device{sros}/config/nokia-conf:configure/system/name","value":"edge-1"}},
    {"jsonrpc":"2.0","id":4,"method":"get_trans","params":{"th":1}},
    {"jsonrpc":"2.0","id":5,"method":"validate_commit","params":{"th":1}},
    {"jsonrpc":"2.0","id":6,"method":"commit","params":{"th":1}}
  ]' \
  "https://127.0.0.1:8888/jsonrpc"

# 4. Close the session
curl -sS --cacert ca.pem -b cookies.txt \
  -H "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","id":7,"method":"logout","params":{}}' \
  "https://127.0.0.1:8888/jsonrpc"
```

## NETCONF server (RFC 6241)

```sh
ssh -s -p 830 admin@127.0.0.1 netconf
```

Operations: `get`, `get-config`, `edit-config`, `copy-config`, `delete-config`, `lock`, `unlock`, `validate`,
`commit`, `cancel-commit`, `discard-changes`, `get-schema`, `close-session`, `kill-session`. The `subtree` and
`xpath` filters are accepted. `kill-session` of another user's session needs the right `nos:session-logout` or
the `admins` group.

Announced capabilities: `candidate`, `confirmed-commit`, `rollback-on-error`, `validate`, `with-defaults`,
`writable-running`, `xpath`, `yang-library`.

The server announces `candidate` and `confirmed-commit` even where some compatible implementations do not: being
compatible means doing at least as much, never less. Each deliberate difference of this kind is noted in
`agentwork/state/DECISIONS.md`.

A node that runs with `lsa.role: lower` also serves the `nos-lsa` module over NETCONF, which its top node uses
(see [Layered architecture](lsa.md)).

## Interactive CLI

```sh
ssh -p 2024 admin@127.0.0.1
```

The CLI has two modes.

| Mode | Commands |
|---|---|
| Operational | `show`, `services` (`check-sync`, `re-deploy`, `get-modifications`), `configure`, `logout`, `help`, `exit`, `quit` |
| Configuration | edit by path (`devices device <id> config ...`) or curly-brace blocks, `no ...` to delete, `load merge\|replace terminal`, `show`, `do show`, `top`, `validate`, `commit`, `abort`, `revert`, `rollback configuration <n>`, `end`, `exit` |

The prompt shows the configured `listeners.cli.host_name` (default `nos`) and the node being edited:
`nos(config-<last node name>)# `.

`commit` accepts `dry-run` (`cli`, `native`, or `xml`) to see the plan without applying it, and `confirmed` for a
confirmed commit. A direct edit of several devices in one candidate gives one plan and one transaction over all of
them. Two edits of the same device, or a mix of a server-tree edit and device edits, are refused. A single edit of
the server tree outside services has no device to apply to: the error says to address `/devices/device=<name>/config`.

`logout session <id>` closes a session. A user may close their own sessions; closing another session needs the
`admins` group or the right `nos:session-logout`.

`show commit list [<n>]` prints the latest commits of the store, newest first, with their number, date (UTC), author,
label and comment (the label and the comment come from `commit label <label> comment <text>`). It reads the
history of the store, not the history of the session (`show history`).

`devices device <lower node> check-sync deep` and `compare-config deep` read the devices below a lower node of a
layered deployment (see [Layered architecture](lsa.md)).

```text
nos# configure
nos(config)# devices device r1 config ...
nos(config)# commit dry-run
nos(config)# commit
```

The CLI also manages the device inventory: `devices device <id> address|port|profile|identifiers ...` (applied
at `commit`), `no devices device <id>`, and the immediate actions
`devices device <id> ssh fetch-host-keys|sync-from|check-sync|compare-config`. Credentials are given as the
**names** of environment variables, never as values. `show devices list` (also `do show devices list` in
configuration mode) writes the inventory as a table: name, address, port and profile; the synchronisation
column shows `-` because the state is only known after a connection (use `check-sync`).

Output pipes can be chained after `show ...` (and `commit dry-run`): `| include <text>`, `| include -c <n> <text>`,
`| exclude <text>`, `| match <regex>`, `| begin <text>`, `| until <text>`, `| head <n>`, `| tail <n>`,
`| linnum`, `| count`, `| compare [running | rollback <n>]`, `| display <json|xml|keypath|xpath|curly-braces>`,
`| more`, and `| nomore`.

## MCP (AI assistants)

`POST /mcp` serves the Model Context Protocol (revision `2026-07-28`) to AI assistants: read tools and plan previews,
never a change. It accepts only OAuth Bearer tokens issued for its own URL, and its mode can be changed at runtime.
See [MCP endpoint](mcp.md).

## Notifications

The RESTCONF event streams and the NETCONF notifications are in `crates/nos-north/src/restconf/events.rs` and
`crates/nos-north/src/notifications.rs` (milestone J7).

## Limits

The limits shared by the entry points (message size, number of sessions, requests per session) are set in the
`limits` section of the [configuration](configuration.md) file.
