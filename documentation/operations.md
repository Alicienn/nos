# Operations

This page covers the functions of milestones J7 (operations) and J8 (scale).

> **State.** The J7 functions are integrated and tested locally; their validation on the testbed is still to be
> done. Milestone J8 is in progress. Configuration examples come from `testbed/config/j7.yaml` and
> `testbed/config/j8.yaml`. The rule files that `j7.yaml` names (`nacm-j7.yaml`, `rules-j7.yaml`) are not in the
> repository (`rules-j7.yaml` is now provided). The daemon reads the sections `nacm`, `audit`, `alarms`, `git`,
> `rules` and `direct_drifts` at start-up (see [Configuration](configuration.md#operations-sections-j7)). The `waves`
> section is accepted and not read yet (no server command launches a wave deployment). The `alarms.deduplication_s`
> key is accepted and ignored too.

## Access rights (NACM, RFC 8341)

The `nacm` section sets who may run the device management commands (`devices device <id>` with `declare`,
`remove`, `fetch-host-keys`, `sync-from`, `check-sync` and `compare-config`) and who may read or write the data
of the server tree. It is validated when the daemon starts, and an unknown key is refused.

```yaml
nacm:
  enable_nacm: true
  cmd_read_default: permit        # permit | deny
  cmd_exec_default: permit        # permit | deny
  groups:
    admins: [alice]
    readers: [bob]
  rules:
    - name: readers-cannot-sync
      groups: [readers]
      command: [devices, device, "*", sync-from]
      access: exec                # read | exec | "*"
      action: deny                # permit | deny
```

A user of the `admins` group may run every device command. A refusal answers `access-denied` without revealing
the identity. A refusal is counted by the metric `nos_nacm_denials_total`. The NACM engine is in
`crates/nos-north/src/nacm.rs`; the policy of the `nacm` section is read by
`crates/nos-server/src/nacm_equipements.rs`.

### Rules on data

The same `rules` list can hold data rules. A data rule has a `path` instead of a `command`, an optional `module`,
and an `access` of `read`, `create`, `update`, `delete`, `write`, `exec` or `*`. Three more keys set the defaults:
`data_read_default`, `data_write_default` and `data_exec_default` (`permit` or `deny`, `permit` when absent, so a
configuration written before these keys behaves as before).

```yaml
nacm:
  data_write_default: deny
  groups:
    admins: [alice]
    ops: [bob]
  rules:
    - name: ops-edit-interfaces
      groups: [ops]
      path: "/tailf-ncs:devices/device[name='r1']/config/**"
      access: write
      action: permit
```

- The gates of the entry points ask for `write`, which needs `create`, `update` and `delete` together.
- A write of the whole tree is allowed only when no data default is `deny`, or for `admins`.
- A read is filtered: the leaves that the user may not read are left out of the answer (RFC 8341, 3.2.4), in
  RESTCONF, NETCONF, JSON-RPC and the CLI.
- Without a `nacm` section, or with `enable_nacm: false`, every data access is permitted.
- A device node is matched as `/tailf-ncs:devices/device[name='<id>']/config/...`.

### Sensitive leaves

A leaf is sensitive when its type is `crypt-hash` or an NSO encrypted or digest string, or when its model has
`tailf:suppress-echo` or `nacm:default-deny-all`. Such a leaf is left out of every read, and the plans shown to the
user (dry-run, `commit dry-run`, service previews) show `********` in place of its value. Code:
`crates/nos-north/src/sensitive.rs`.

### Rights

A right is an `exec` rule on the command `rules right <right>`. It is held only by an explicit `permit` rule for a
group of the user: `cmd_exec_default: permit` and the `admins` group do not grant it. Two rights exist:

| Right | Effect |
|---|---|
| `nos:session-logout` | The user may close the sessions of other users (CLI `logout session`, NETCONF `kill-session`) |
| The name set in `exemption_right` of a rule | The user may commit a plan that this rule blocks (see [Safety rules](#safety-rules)) |

Without this right, only the user's own sessions and, for `admins`, any session may be closed. Without a `nacm`
section, only the user's own sessions.

## Audit log

The server opens an audit log that keeps who did what, when, and through which entry point. Every commit is
written together with its audit line: if the audit fails, the commit is refused. Code:
`crates/nos-store/src/audit.rs`. The metric `nos_audit_lag_seconds` follows its delay.

```yaml
audit:
  record_values: true     # false: no value of the touched leaves is kept
  page_max: 1000              # largest page of a listing (1 to 1000)
  quota_bytes: 67108864      # size limit of the audit attachments; reached: writes are refused
```

Values of sensitive leaves are always masked. The chain of the log is checked with `AuditLog::verify_chain`.

## History

Each change is a commit of the store, with its author, its message and its transaction identifier.

```sh
nos-server history --device r1 --since 2026-03-01T00:00:00Z
nos-server device r1 show-config --to 2026-03-03T14:00:00Z
nos-server rollback 12 --plan    # see what the restoration would change
nos-server rollback 12           # restore
```

## Configuration in Git

The module exports the configuration to a local Git repository, one commit per change. The `git` section
enables it:

```yaml
git:
  repository: ./nos-config-git       # required; created when missing
  branch: nos-config           # default nos-config
  flush_interval_ms: 1000     # how often the daemon looks for new commits (10 to 60000)
```

At start-up the export catches up with the commits already in the store, then follows the new ones. One file per
device is written under `equipements/`. Sensitive values are masked; a leaf that cannot be masked stops the
export of that commit. The data of the service instances is exported too: one file per instance under
`services/<list name>/<keys>.xml` (keys joined by a comma, special characters percent-encoded). A file is removed
in the next commit when its device or instance is deleted, and a folder that becomes empty disappears. The export
never pushes: it has no network operation. The metric `nos_git_lag_commits` counts the commits not yet written. Code:
`crates/nos-store/src/git_export.rs`.

Limits: when an old store is caught up, an instance changed several times appears once, at its last commit, so
its intermediate versions are not in the Git history. An instance whose model is not loaded, or whose data cannot
be decoded, is skipped (and logged); its file is not deleted.

## Alarms

Alarms follow the alarm model compatible with the one of NSO. They are recorded on disk and survive a restart.
Code: `crates/nos-devices/src/alarms.rs`. The metric `nos_alarms_active` counts the active alarms.

```yaml
alarms:
  history_max: 32          # changes kept per alarm (1 to 32)
  deduplication_s: 60         # accepted and ignored: a warning is logged at start-up
```

The table already deduplicates by alarm key: a signal with the same key, severity and text as the active alarm is
not recorded again, with no time limit. A time window is not implemented, because it would drop real changes of
state from the history.

## Live drift detection

When `direct_drifts:` is configured in `config.yaml` (enabled by default whenever the section is present, with
`poll_interval_s: 300` by default and an optional `devices:` filter), `nos-server serve` runs a background drift
monitor that periodically compares live devices against the store, raises `out-of-sync` alarms in the alarm table
on out-of-band changes, and clears them once devices return in sync. Subscription-based YANG-Push / gNMI fallback
building blocks live in `crates/nos-devices/src/direct_drifts.rs`.

## Safety rules

A rule blocks a dangerous plan, for example "never shut down the management interface". Rules are
**declarative**: path patterns and conditions, never code. They are evaluated on the **real plan**, not on the
request of the user.

A pattern follows the shape of a path (`/module:node/list[key='v']/leaf`), with `*` (any step or any key), `**`
(zero or more steps) and `$variable` (a value bound by the context, such as `$management`). On a list step, key
predicates may be omitted: `/interfaces/interface/enabled` (or `/*:interfaces/interface/enabled`) matches every
entry of `interface`, whereas `/interfaces/interface[name='mgmt']/enabled` or
`/interfaces/interface[name='$management']/enabled` targets only matching keys. Code:
`crates/nos-txn/src/rules.rs`.

The `rules` section turns the rules on. The standard rules (`management-intouchable`, `route-management`,
`aaa-protege`, `mass-deletion` above 30 %, and `fleet-without-waves` above 50 devices) are included by default;
`file` adds custom rules and can selectively disable built-in standard rules via `disabled:`. A blocked plan is
refused before any message is sent to a device, and the refusal names the blocking rules (never configuration
values). Over RESTCONF, a blocked plan returns HTTP `409 Conflict` with YANG error-tag `resource-denied` and
`error-app-tag` `blocked-by-rules`, listing the blocking rule names in `error-message`.

```yaml
rules:
  file: ./testbed/config/rules-j7.yaml   # optional
  active: true                           # false: no rule is checked
```

The file is a UTF-8 document of 1 MiB at most:

```yaml
version: 1
disabled:
  - mass-deletion                  # optional: selectively disable built-in standard rules by name
rules:
  - name: no-vlan-1                # a-z, 0-9 and '-'; unique, also against the remaining standard rules
    description: VLAN 1 is reserved
    severity: block                # warn | block
    condition:                     # type: touch | forbidden_value | mass_deletion | fleet_without_waves
      type: touch
      pattern: "/*:vlans/vlan[vlan-id='1']/**"
      operations: [create, modify, delete]
    exemption_right: nos:exemption # optional
    derogation_right: nos:derogation # optional
```

A creation or a deletion matches a `touch` pattern when its path is inside the protected subtree, or when it is
an ancestor of it (deleting `/system` covers `/system/interface[name='mgmt']`). A `**` alone does not cover a path
that is already used up, and an unrelated path such as `/vlans/...` does not match.

`exemption_right` names a right (see [Rights](#rights)). A user who holds it may commit a plan that the rule blocks.
`derogation_right` names the right required to attach a waiver to a change proposal (`nos-server proposal waive`).

### Four-eyes proposals (`nos-server proposal`)

Change proposals (`crates/nos-txn/src/proposals.rs`) let an operator stage a device configuration change, compute its
plan and fingerprint, attach peer review comments or rule waivers, and require approval from a distinct reviewer
(`validator != author`, holding `nos:valider-proposition` when NACM is enabled) before deployment:

```sh
nos-server proposal create --title "Update pe-1" --device pe-1 --file pe1.xml --author alice
nos-server proposal plan <id> --actor alice
nos-server proposal submit <id> --actor alice
nos-server proposal comment <id> --text "Checked BGP peers" --author bob
nos-server proposal waive <id> --rule <rule-name> --reason "Approved maintenance" --actor bob
nos-server proposal approve <id> --fingerprint <hex> --validator bob
nos-server proposal deploy <id> --actor bob
nos-server proposal list [--status <status>] [--json]
nos-server proposal show <id> [--json]
nos-server proposal reject <id> --reason "Window closed" --actor bob
```

`touch` takes `pattern` and `operations`; `forbidden_value` takes `pattern` and `values`;
`mass_deletion` takes `threshold` (percent, 1 to 100); `fleet_without_waves` takes `threshold` (devices). Any other
key is refused.

## Wave deployments

A deployment is cut into waves. Each wave is a transaction applied as a confirmed commit, then checked. It is
confirmed only if the health checks pass. No wave starts before the previous one is confirmed. On failure, the
current wave is cancelled, then the waves already confirmed are undone, from the most recent to the oldest. Code:
`crates/nos-txn/src/waves.rs`.

The `waves` section (`strategy`: `canary`, `fixed:<N>`, or `percent:<1..100>`; `automatic_rollback`: `true`/`false`)
sets the default policy for wave deployments and `nos-server wave ...` commands:

```sh
nos-server wave plan [--strategy canary|fixed:5|percent:25] [--devices pe-1,pe-2,...] [--json]
nos-server wave list [--json]
nos-server wave status <id> [--json]
nos-server wave pause <id>
nos-server wave resume <id>
nos-server wave cancel <id>
```

## AI assistants (MCP)

The MCP endpoint (`/mcp`, off by default) gives AI assistants the rights of the token's user, cut down by the mode
and the OAuth scopes: reading, and plans computed by a dry-run, never applied. The operator controls it without a
restart:

- **Kill switch**: `nos-server mcp mode disabled --reason "<why>"` turns the endpoint off on every cluster node at
  once (it then answers `404`); `nos-server mcp mode --clear` gives back the configured mode. The change is a commit
  of the history, with its reason.
- **Ceiling**: `mcp.mode` in the configuration is the highest mode; it is reloaded on `SIGHUP`, and the override
  can only lower it.
- **Audit**: every tool call is logged under the `nos::mcp` target (user, tool, outcome, duration), and mode changes
  as a warning. The metrics are listed under [Prometheus metrics](#prometheus-metrics).

See [MCP endpoint](mcp.md) for the tools, the configuration and the identity provider setup.

## Monitoring

### Logs

`NOS_LOG` sets the log level (default `info`).

### Traces

`--otlp <destination>` or `NOS_OTLP_ENDPOINT` sends the OpenTelemetry traces. Each transaction is followed from
end to end: prepare, decision, apply, check.

### Prometheus metrics

The exporter answers on `GET /metrics`, at the address of the `metrics` section (loopback by default; non-loopback
addresses require `metrics.tls: true` or `metrics.allow_non_loopback: true`). The metric names are written as the
binary exports them.

| Family | Metrics |
|---|---|
| Transactions | `nos_transactions_total`, `nos_transaction_duration_seconds`, `nos_step_duration_seconds`, `nos_lock_wait_seconds` |
| Devices | `nos_device_transactions_total`, `nos_device_response_duration_seconds`, `nos_device_network_errors_total`, `nos_drifts_detected_total` |
| Entry points | `nos_requests_total`, `nos_request_duration_seconds`, `nos_sessions_open`, `nos_errors_total`, `nos_nacm_denials_total` |
| Services | `nos_services_active_instances`, `nos_services_devices_touched_total`, `nos_services_template_evaluation_seconds` |
| Packages and Python | `nos_packages_state`, `nos_python_vm_restarts_total`, `nos_python_callback_duration_seconds` |
| Operations | `nos_alarms_active`, `nos_subscriptions_active`, `nos_audit_lag_seconds`, `nos_git_lag_commits`, `nos_waves_in_progress` |
| Scale | `nos_cluster_role`, `nos_cluster_term`, `nos_cluster_quorum`, `nos_cluster_peers_up`, `nos_cluster_lag_entries`, `nos_cluster_replication_lag`, `nos_cluster_elections_total`, `nos_commit_queue_items`, `nos_fleet_connections`, `nos_fleet_memory_bytes` |
| Adapters | `nos_adapter_restarts_total`, `nos_adapter_lost_streams_total`, `nos_adapter_dropped_notifications_total` |
| MCP | `nos_mcp_requests_total`, `nos_mcp_request_duration_seconds`, `nos_mcp_mode`, `nos_mcp_throttled_total` |
| Process | `nos_startup_seconds`, `nos_memory_resident_bytes` |

## Recovery after a hard stop

At start, the daemon concludes the transactions left open. For an interrupted one-shot command:

```sh
nos-server transaction state
nos-server transaction resume
```

If the effect of a transaction on a device is uncertain (code 10), run `device <id> check-sync`, then
`sync-from`, or close it by hand with `device <id> acknowledge --reason <text> --confirm`.

## High-Availability Raft Cluster (J8 / F5)

```yaml
cluster:
  name: nos-cluster
  node_id: 1
  address: "10.0.0.1:9333"
  create: true
  redirect_writes: false
  advertise_restconf: "https://10.0.0.1:8888"
  certificate: /etc/nos/tls/node.crt
  key: /etc/nos/tls/node.sec
  authority: /etc/nos/tls/ca.crt
  timeouts:
    heartbeat_ms: 500
    election_min_ms: 1500
    election_max_ms: 3000
    write_s: 10
  pairs:
    - id: 2
      address: "10.0.0.2:9333"
      advertise_restconf: "https://10.0.0.2:8888"
    - id: 3
      address: "10.0.0.3:9333"
      advertise_restconf: "https://10.0.0.3:8888"
```

### Architecture & Replication Guarantees

- **Consensus & Transport**: Replication runs multi-process Raft (`openraft` v0.9 `storage-v2`) over
  bidirectional mutual-TLS gRPC (`AppendEntries`, `Vote`, `InstallSnapshotChunk`, `TransferLeadership`,
  `Hello`). Both server and client verify X.509 peer certificates, SANs, and `cluster.name`.
- **Replicated State**: Every committed store transaction (`NewCommit`, device configurations,
  device YANG schema bundles, FASTMAP `ServiceMemory`, `server_configuration`, `CommitQueue` items,
  audit chain entries, and the `"aaa/users_v1"` Argon2id/SSH-pubkey user database) is replicated to
  a majority before acknowledgment and hydrated into in-memory caches on Followers.
- **Southbound Fencing**: Only the elected Leader with an active quorum lease and completed journal
  recovery (`ready_for_writes`) executes southbound device sessions, `CommitQueue` workers, or LSA
  top dispatch. Every mutating southbound RPC (`open`, `lock`, `edit-config`, `validate`, `commit`,
  `confirm-commit`) re-verifies the leader's Raft `term` and quorum lease so a deposed leader aborts
  immediately before sending `<commit/>`.

### Northbound Follower Behavior

- **Reads**: Followers serve operational and configuration reads (`GET /restconf/data/...`, NETCONF
  `<get>` / `<get-config>`, JSON-RPC read methods, CLI `show ...`), including
  `/nos-cluster:cluster-state`.
- **Writes & Mutating RPCs**:
  - **RESTCONF**: By default (`redirect_writes: false`), Followers return `503 Service Unavailable`
    with `Retry-After: 1`, `X-Nos-Leader: <leader>` (when known), and RFC 8040
    `error-app-tag: "not-leader"`. When `redirect_writes: true` and the active leader has an
    `advertise_restconf` HTTPS base URL, Followers return `307 Temporary Redirect` with
    `Location: <leader_advertise_restconf><request_uri>` and `X-Nos-Leader`.
  - **NETCONF**: Followers return `<rpc-error>` with `<error-tag>operation-failed</error-tag>`,
    `<error-app-tag>step-leader</error-app-tag>`, and `<error-info><leader>...</leader></error-info>`.
  - **JSON-RPC**: Followers return error code `-32010` (`cluster.not_leader`) with
    `data: {"leader": "..."}`.

### Cluster Administration (Daemon CLI, Interactive SSH CLI, YANG / RESTCONF)

- **One-shot CLI** (routed over `server.control_socket` when the daemon is running):
  ```sh
  nos-server --config /etc/nos/config.yaml cluster status
  nos-server --config /etc/nos/config.yaml cluster transfer [<node_id>]
  nos-server --config /etc/nos/config.yaml cluster read-only <yes|no>
  nos-server --config /etc/nos/config.yaml cluster add <node_id> <ip:port>
  nos-server --config /etc/nos/config.yaml cluster remove <node_id>
  ```
- **Interactive SSH CLI** (operational mode, or prefixed with `do ` in configuration mode):
  - `show cluster status`
  - `cluster transfer-leadership [<node_id>]`
  - `cluster read-only <true|false>`
  - `cluster add-node <node_id> <ip:port>`
  - `cluster remove-node <node_id>`
- **YANG Module `nos-cluster` (`urn:nos:cluster`)**:
  - Operational state container: `/nos-cluster:cluster-state`
  - Administrative RPCs: `/nos-cluster:cluster-transfer-leadership`,
    `/nos-cluster:cluster-set-read-only`, `/nos-cluster:cluster-add-node`,
    `/nos-cluster:cluster-remove-node`.

### Cluster Alarms & Prometheus Metrics

- Live metrics updated continuously from Raft state transitions: `nos_cluster_role{node,role}`,
  `nos_cluster_term`, `nos_cluster_quorum` (`1`/`0`), `nos_cluster_peers_up`,
  `nos_cluster_lag_entries{pair}`, `nos_cluster_replication_lag{pair}`, and
  `nos_cluster_elections_total`.
- Cluster health events (`nos-grappe-quorum-perdu`, `nos-grappe-noeud-perdu`,
  `nos-grappe-noeud-en-retard`, `nos-grappe-noeud-refuse`) are raised and cleared in the persistent
  J7 `AlarmTable` under device `nos-cluster`.

### Docker 3-Node HA Validation

`deploy/docker/docker-compose.cluster-ha.yml`, `deploy/docker/gen-cluster-certs.sh`, and
`deploy/docker/test-cluster-failover.sh` automate a 3-node mTLS cluster bootstrap, Follower
`503` verification, `SIGKILL` leader failover (`< 5 s`), AAA user replication check, and old-leader
catch-up.

### Commit queue

The `commit_queue` section sets a durable queue: a commit is deposited there, then sent to the devices, with new
attempts after a temporary failure. Code: `crates/nos-txn/src/commit_queue.rs`. In a layered deployment the top
node adds a second stage on top of it: see [Layered architecture](lsa.md).

### Update without downtime

`crates/nos-server/src/update.rs` orchestrates an update node by node, without interrupting the cluster. The
restart command of a node is set with `update.restart_command`.

## Backup

All the data is in the data folder (`data`). To update a single server: back up that folder, replace the binary,
check the configuration with `--verify-config`, then restart.
