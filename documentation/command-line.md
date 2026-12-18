# Command line

```text
nos-server [global options] <command> [arguments]
```

The help of the binary is authoritative: `nos-server --help`. This page repeats it and explains it. The command
words (`device`, `apply`, `serve`, `history`, ...) are written here exactly as the binary reads them.

## Common rules

- Results go to standard output. Errors and warnings go to standard error, preceded by `erreur : ` or
  `avertissement : `.
- **No option takes a secret.** Passwords come from environment variables, from standard input or from a file.
- An error never copies the value of an option.
- An `<instant>` is written in ISO 8601 with a time zone, for example `2026-03-03T14:00:00Z`.

## Interactive configuration CLI

In configuration mode, the interactive CLI accepts both the existing one-line C-style assignments and
hierarchical blocks. Indentation is optional; braces define the scope. A completed block is submitted as one
candidate edit. For example:

```text
configure {
    system {
        name edge-1
    }
}
```

Use `devices device <id> config` to enter the device configuration position. `exit` moves up one position,
`top` returns to the configuration root, and `end` leaves configuration mode. The prompt shows the current
node, for example `nos(config-config)# `.

`load merge terminal` reads a block, C-style assignments, or XML until Ctrl-D on an empty line. Ctrl-C cancels
the input. `load replace terminal` uses the same input format and replaces the current subtree. After a
successful edit, review it with `show configuration commit changes`, then use `commit` to publish it.
`show configuration ... | display curly-braces` prints hierarchical blocks that can be pasted back into the
CLI.

## Global options

They go **before** the command.

| Option | Role |
|---|---|
| `--config <file>` | Server configuration file (also used by CLI commands to talk to a running daemon via `server.control_socket`) |
| `--data <folder>` | Data folder (store) |
| `--schema-cache <folder>` | Cache folder of the YANG schemas |
| `--profiles <folder>` | Folder of the device profiles |
| `--packages <folder>` | Load the service packages at start |
| `--service-substitute <file>` | Load the declarative service substitute |
| `--prepare-timeout <s>`, `--decision-timeout <s>`, `--confirm-timeout <s>` | Transaction delays |
| `--parallelism <n>` | Number of devices handled at the same time |
| `--lock-timeout <s>` | Maximum wait for a lock |
| `--metrics-file <path>` | Write the metrics to a file at the end of the command |
| `--otlp <destination>` | Send the OpenTelemetry traces |

When `nos-server serve --config <file.yaml>` is running, passing `--config <file.yaml>` to a CLI command (for
example `nos-server --config /etc/nos/config.yaml packages list`, `packages reload`, `python state`, `devices`, or
`service list`) reads the paths and `server.control_socket` from `<file.yaml>` and routes live daemon operations
automatically over that Unix control socket instead of opening a competing handle on the store.

## General commands

| Command | Role |
|---|---|
| `nos-server help`, `--help`, `-h` | Show the help |
| `nos-server --version`, `-V` | Show the version |
| `nos-server --verify-config <file.yaml>` | Check a configuration file without starting |
| `nos-server serve --config <file.yaml>` | Start RESTCONF, JSON-RPC, NETCONF and the CLI |

`serve` also accepts `--data`, `--schema-cache` and `--profiles`. The options `--with-package-reload`,
`--with-package-reload-force` and `--with-reload-packages` are accepted for script compatibility and have no
effect: packages are read again at each start. The `SIGHUP` signal reloads the packages; `SIGINT` and `SIGTERM`
stop the server cleanly.

## Changes

The `plan` and `apply` commands take one or several changes:

```text
<change> := --set <path>=<value> | --delete <path> | --file <edit.xml>
```

- `--set`: the path ends at the first `=` placed outside a `[...]` predicate and outside quotes. The value is
  parsed with the YANG type of the leaf.
- `--delete`: the node must exist.
- `--file`: an XML edit in the `edit-config` format.

## Devices

| Command | Role |
|---|---|
| `devices` | List the inventory: `<id>  <host>:<port>  <profile>` |
| `device <id> add --host <address> [--port <n>] --profile <name> --host-fingerprint <sha256> --var-user <VAR> --var-password <VAR>` | Add a device |
| `device <id> modify [--host <address>] [--port <n>] [--profile <p>] [--host-fingerprint <e>] [--author <name>]` | Change its record |
| `device <id> credentials --var-user <VAR> --var-password <VAR> [--author <name>]` | Change its credentials |
| `device <id> remove` | Remove it from the inventory |
| `device <id> load-models` | Download its YANG models |
| `device <id> sync-from` | Read its configuration and update the copy |
| `device <id> check-sync` | Tell whether the device is in step with the copy (code 0) or not (code 1) |
| `device <id> compare-config` | Show the differences: `-` in the copy only, `+` on the device only |
| `device <id> show-config [<path>] [--to <instant>] [--version <n>]` | Show the copy, now or in the past. No connection |
| `device <id> plan <change>... [--format text\|xml]` | Compute and show the plan. No connection |
| `device <id> apply <change>... [--fingerprint <hex>] [--message <text>] [--author <name>]` | Recompute the plan, show it, then apply it |
| `device <id> acknowledge [--reason <text>] [--confirm] [--author <name>]` | Close by hand a transaction whose effect is uncertain |

`--fingerprint` (the fingerprint of the plan) protects against a change between the plan you read and the plan
that is applied: if the recomputed plan has another fingerprint, nothing is sent (code 5).

## Transactions on several devices

```text
<block> := --device <id> <change>...
```

| Command | Role |
|---|---|
| `transaction plan <block>... [--format text\|xml]` | Plan on several devices |
| `transaction apply <block>... [--fingerprint <hex>] [--message <text>] [--author <name>] [--confirmed [<seconds>]] [--persist <token>]` | All-or-nothing application |
| `transaction confirm [<id>] [--persist-id <token>] [--message <text>] [--author <name>]` | Confirm a confirmed commit |
| `transaction cancel [<id>] [--persist-id <token>] [--author <name>]` | Cancel a confirmed commit |
| `transaction state [<id>]` | List the pending or expired confirmations |
| `transaction resume [--author <name>] [--overwrite]` | Conclude an interrupted transaction |

With `--confirmed`, the devices go back to their previous state if the transaction is not confirmed before the
delay ends.

```sh
nos-server transaction plan \
  --device r1 --set /ex-conf:conf/description=new \
  --device r2 --set /ex-conf:conf/description=new
```

## History and rollback

| Command | Role |
|---|---|
| `history [--device <id>] [--since <instant>] [--until <instant>] [--author <name>] [--path <path>] [--limit <n>] [--markers]` | List the changes |
| `history <number> [--device <id>]` | Detail of one change |
| `rollback <commit-id> [--device <id>]... [--plan] [--message <text>] [--author <name>]` | Restore an earlier commit by its commit number (`Number` in `history`). `--plan` shows without applying |

In the interactive SSH CLI (`configure` mode), `show configuration commit list` displays both the relative `Index` (`0` = latest, `1` = previous, …) and the commit `Number`: use `rollback configuration <index>` for a relative rollback (NSO-compatible) or `rollback configuration id <commit-id>` to target a specific commit number directly.

## Services

| Command | Role |
|---|---|
| `service list` | List the loaded service points |
| `service create <point> --file <data.xml>` | Create an instance |
| `service modify <point> <key> --file <data.xml>` | Change an instance |
| `service delete <point> <key>` | Delete an instance and everything it created |
| `service re-deploy <point> <key>` | Restore what the service must have configured |
| `service check-sync <point> <key>` | Tell whether the devices still hold what the service created |
| `service get-modifications <point> <key> [--inverse] [--format cli\|xml]` | Show what the service created |

`create`, `modify`, `delete` and `re-deploy` accept `--plan [--format native|xml|diff]` (preview without
sending anything), `--meta-data`, `--message` and `--author`. `create`, `modify` and `delete` also accept
`--fingerprint <hex>`.

## Users

| Command | Role |
|---|---|
| `user list` | List the users |
| `user add <name> (--password-stdin \| --password-file <file>)` | Create a user |
| `user password <name> (--password-stdin \| --password-file <file>)` | Change a password |
| `user delete <name>` | Delete a user |
| `user add-key <name> --file <public-key>` | Add a public SSH key |
| `user delete-key <name> --fingerprint <SHA256:...>` | Remove a key |
| `user list-keys <name>` | List its keys |

## Packages and Python

| Command | Role |
|---|---|
| `packages list` | List the loaded packages and their state |
| `packages reload [--force]` | Reload the packages |
| `python state [--components]` | State of the Python VMs |

## Commit queue, cluster & hot Day-2 administration

When `nos-server serve` is running, local `nos-server` administrative commands (`user`, `packages`, `python`,
`history`, `service`, `device`, `authgroup`, `cluster`, `commit-queue` / `queue`, `mcp`) automatically route over the
daemon's Unix control socket (`server.control_socket`, defaulting to `<data>/nos-control.sock`) without stopping
the server or conflicting with the exclusive `store.redb` lock. Pass `--config <config.yaml>` or `--data <dir>`
so the CLI locates the running daemon's socket.

| Command | Role |
|---|---|
| `commit-queue list [--device <id>] [--state waiting\|in-progress\|locked]` (alias: `queue list`, `show commit-queue`) | List active commit-queue items |
| `commit-queue detail <id>` | Show detailed status of a queue item |
| `commit-queue completed [--limit <n>]` | Show recently completed queue items |
| `commit-queue lock\|unlock\|delete\|retry\|rollback <id>` | Manage an individual queue item |
| `commit-queue clear` / `commit-queue purge <device...>` | Clear the queue or purge specific devices |
| `commit-queue wait [<id>] [--timeout <duration>]` | Wait for an item (or the whole queue) to drain |
| `cluster status \| add <id> <addr> \| remove <id> \| transfer [<id>]` | Inspect and manage the Raft HA cluster |
| `mcp status` | Show the MCP mode: configured ceiling, operator override, effective mode |
| `mcp mode disabled\|read\|propose [--reason <text>]` | Lower the MCP mode at once on every cluster node (never above the configured `mcp.mode`); recorded in `history` |
| `mcp mode --clear [--reason <text>]` | Remove the override: the configured `mcp.mode` applies again |

## Layered architecture and adapters

The layered architecture (J10) and the southbound adapters (J11) add configuration sections and profile
settings rather than new `nos-server` command families: see [Layered architecture](lsa.md) and
[Southbound adapters](adapters.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or device in step |
| 1 | Drift detected |
| 2 | Usage error, or general program error |
| 3 | Connection or device error. Its configuration in service is unchanged |
| 4 | Check failed after applying: the device was modified |
| 5 | Stale plan, different fingerprint, or transaction to resolve |
| 6 | Storage error |
| 7 | Validation refused |
| 8 | YANG model error |
| 9 | Unknown device, duplicate, unknown profile, device without a copy |
| 10 | Unknown effect on the device (commit with no answer): run `check-sync` |
| 11 | Package or Python VM error |
| 20 | Write refused on a cluster follower |
| 21 | Cluster unavailable or action refused |
| 22 | Action error on a queue item |
| 23 | Wait time of an item exceeded |
| 130 | Stop requested during a command. If the effect is uncertain, run `transaction resume` |

The exact grammar and the output of each command are in `contrats/nos-north/commandes.md`.
