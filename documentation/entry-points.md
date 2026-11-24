# Entry points

The `nos-server serve` daemon opens four entry points. They all go through the same core: the same request
gives the same result whichever entry point is used (scenario `05_quatre_portes_meme_resultat`).

| Entry point | Transport | Default port | Code |
|---|---|---|---|
| RESTCONF | HTTPS | 8888 | `crates/nos-north/src/restconf/` |
| JSON-RPC | HTTPS, path `/jsonrpc` | 8888 | `crates/nos-north/src/jsonrpc.rs` |
| NETCONF | SSH | 830 | `crates/nos-north/src/netconf_server/` |
| Interactive CLI | SSH | 2024 | `crates/nos-north/src/cli_interactive/` |

> These entry points are integrated (v0.5) and tested locally. Their validation on the testbed, against the
> More device and service combinations can be added to the project scenarios.

## Authentication

- **Password**: users are created with `nos-server user add`. HTTPS uses `Basic` authentication.
- **SSH key**: `nos-server user add-key <name> --file <public-key>`.
- **TLS client certificate**: `listeners.restconf.client_certificate: exiger` (or `accepter`), with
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
| `/restconf/operations/...` | Call an operation |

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
- The `with-defaults` parameter is supported (`report-all`, for example).
- `?dry-run`, `?dry-run=native`, `?dry-run=cli` and `?dry-run=xml` are accepted on `POST`, `PUT`, `PATCH` and
  `DELETE` of `/restconf/data`. The plan is computed and validated, nothing is applied, and the answer is `200`
  with a `dry-run-result` (`native` lists the data of each device; `cli` gives the changes as text). Secret values
  are masked. Any other format is refused. A request that mixes deletions and updates, or several replacements,
  is refused: one RESTCONF request cannot carry them.
- All the YANG modules that the server loaded (project, packages, compatibility) are served at
  `/restconf/yang/<module>`, as well as the `ietf-*` modules. The text of a vendor model is never served unless
  the server loaded it.

## JSON-RPC

The entry point is `POST /jsonrpc`, on the same HTTPS listener as RESTCONF. Work happens inside a session and a
transaction:

1. `login`, then `new_trans` to open a read or write transaction;
2. `get_value`, `get_values`, `exists`, `show_config`, `get_schema` to read;
3. `set_value` and the other edit methods to change;
4. `validate_commit`, then `commit`;
5. `delete_trans`, then `logout`.

The query methods (`query`, `start_query`, `run_query`, `stop_query`) and `run_action` exist too. The exact
list is in `crates/nos-north/src/jsonrpc.rs`. An idle session is closed after `jsonrpc_session_timeout_s`
seconds. The dry-run of a commit shows the plan with secret values masked.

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

The server announces `candidate` and `confirmed-commit` even where some compatible implementations do not: being compatible means doing at
least as much, never less. Each deliberate difference of this kind is noted in `agentwork/state/DECISIONS.md`.

A node that runs with `lsa.role: lower` also serves the `nos-lsa` module over NETCONF, which its top node uses
(see [Layered architecture](lsa.md)).

## Interactive CLI

```sh
ssh -p 2024 admin@127.0.0.1
```

The CLI has two modes.

| Mode | Commands |
|---|---|
| Operational | `show`, `configure`, `help`, `exit`, `quit` |
| Configuration | edit by path (`devices device <id> config ...`), `no ...` to delete, `show`, `do show`, `top`, `validate`, `commit`, `abort`, `revert`, `rollback configuration <n>`, `end`, `exit` |

The prompt shows the node being edited: `nos(config-<last node name>)# `.

`commit` accepts `dry-run` to see the plan without applying it, and `confirmed` for a confirmed commit. A direct
edit of several devices in one candidate gives one plan and one transaction over all of them. Two edits of the
same device, or a mix of a server-tree edit and device edits, are refused. A single edit of the server tree
outside services has no device to apply to: the error says to address `/devices/device=<name>/config`.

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

## Notifications

The RESTCONF event streams and the NETCONF notifications are in `crates/nos-north/src/restconf/events.rs` and
`crates/nos-north/src/notifications.rs` (milestone J7).

## Limits

The limits shared by the entry points (message size, number of sessions, requests per session) are set in the
`limits` section of the [configuration](configuration.md) file.
