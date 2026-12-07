# Interactive SSH CLI — Multi-Operator Operations

The interactive CLI (`listeners.cli`, default SSH port `2024`) supports simultaneous engineering and NOC sessions with explicit candidate isolation, dry-run payload inspection, bounded regular-expression filtering, historical configuration comparison, and persistent pagination control.

```sh
ssh -p 2024 admin@127.0.0.1
```

## Configuration Modes (`configure`, `configure private`, `configure exclusive`)

Three configuration modes are available from operational mode (`nos# `):

| Command | Prompt | Candidate Scope | Uncommitted Edits on `exit` / `end` / `Ctrl-Z` / SSH Drop |
|---|---|---|---|
| `configure` | `nos(config)# ` | Shared global `candidate` | Preserved in shared `candidate` (discarded only on `abort` / `revert`) |
| `configure private` | `nos(config-priv)# ` | Isolated per-session sandbox (`MAX_PRIVATE_SESSIONS = 128`) | Discarded automatically; never leaks into other sessions |
| `configure exclusive` | `nos(config-excl)# ` | Shared `candidate` under exclusive lock | Discarded automatically and lock released immediately |

Sub-mode prompts carry the active mode tag (`nos(config-priv-device-r1)# `, `nos(config-excl-interface)# `).

### Parallel Provisioning with `configure private`

When two or more engineers work in `configure private` at the same time:

1. Each session lazily snapshots only the domains it edits (devices, server configuration, FASTMAP services, or inventory `ned-id`).
2. On `commit`, if `running` has advanced since the session opened:
   - **Disjoint edits** (for example two different interfaces or VLANs on the same router) are automatically 3-way merged onto current `running` and revalidated against the compiled YANG schema (`must`, `when`, `unique`, `leafref`) before applying the transaction.
   - **Overlapping edits** (same leaf, ancestor/descendant deletion vs modification, or concurrent reordering of an `ordered-by user` list) are refused without mutating `running` or the private sandbox. Any sensitive leaf (`nacm:default-deny-all`, `tailf:suppress-echo`, encrypted types) is masked as `********` in conflict reports.

### Resolving Conflicts with `compare`, `revert`, and `rebase`

```text
nos# configure private
nos(config-priv)# devices device r1 config vlans vlan 100 name edge-pe1
nos(config-priv)# devices device r1 config vlans vlan 200 name core-pe1
nos(config-priv)# commit
Error: private candidate conflict with newer running configuration:
  [device r1] /example-device-vlan:vlans/vlan[vlan-id='100']/name (base: initial, running: noc-override, private: edge-pe1)
hint: inspect with 'show configuration | compare running', discard conflicting paths with 'revert <path>', then run 'rebase' or 'commit'

nos(config-priv)# show configuration | compare running
nos(config-priv)# revert devices device r1 config vlans vlan 100 name
nos(config-priv)# rebase
Rebased 1 target(s) onto running (commit 14).
nos(config-priv)# commit and-quit
Commit finished.
nos#
```

### Maintenance Windows with `configure exclusive`

`configure exclusive` acquires an exclusive lock on the candidate datastore and blocks concurrent configuration sessions, reporting the lock holder's username and session identifier (`Error: configuration is locked by alice (session 4)`).

Leaving `configure exclusive` via `exit` (at the root), `end`, `abort`, `Ctrl-Z`, or an unexpected SSH disconnect discards uncommitted edits before releasing the lock. `commit and-quit` commits the candidate and releases the lock in one step.

## Structured Dry-Run Previews (`commit dry-run outformat`)

Before pushing changes to network devices, inspect the exact masked payload in any of three output formats (available in shared, exclusive, and private modes):

- `commit dry-run outformat cli` — hierarchical `+/-` C-style CLI diff per touched target.
- `commit dry-run outformat native` — native south-bound payload per touched device.
- `commit dry-run outformat xml` — NETCONF `<config>` XML payload per touched device.

All sensitive leaves (`nacm:default-deny-all`, `tailf:suppress-echo`, service secrets) are scrubbed to `********` across all three formats, and no transaction or resource allocation is persisted to storage. Output pipes can be chained directly after `commit dry-run outformat`:

```text
nos(config-priv)# commit dry-run outformat native | match "vlan (100|200)" | nomore
```

## Output Pipes (`| match`, `| compare`) and Terminal Pagination

### Bounded Regular-Expression Filtering (`| match <regex>`)

`| match <regex>` filters output lines using a linear-time finite automaton (immune to catastrophic backtracking ReDoS) with strict bounds:

- Maximum pattern length: `1024` bytes.
- Compiled NFA and lazy-DFA budgets: `256 KiB` each.

`| match` chains freely with `| exclude`, `| include`, `| count`, `| more`, and `| nomore`:

```text
nos# show running-config | match "mtu (1500|9000)$" | exclude 1500 | count
```

### Configuration Diffs (`| compare [running | rollback <n>]`)

- `show configuration | compare` (or `| compare running`) — displays a contextual `+/-` diff between the session's candidate (shared or private) and current `running`.
- `show running-config | compare rollback <n>` — displays a `+/-` diff between current `running` and the commit `<n>` steps back in the commit history, enforcing the caller's NACM read rules and secret masking on both snapshots.

### Persistent Session Pagination (`terminal length <0..512>`)

- `terminal length 0` disables `--More--` pagination for the entire duration of the SSH session, including across PTY window-resize events (`window-change`).
- `terminal length <1..512>` sets a fixed page height in lines.
- Per-command `| nomore` and `| more` still override the session setting for a single command, and `show cli` displays the active screen length, pagination state, and configuration mode.
