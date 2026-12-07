# Operations

This page covers the functions of milestones J7 (operations) and J8 (scale).

> **State.** The J7 functions are integrated and tested locally; their validation on the testbed is still to be
> done. Milestone J8 is in progress. Configuration examples come from `testbed/config/j7.yaml` and
> `testbed/config/j8.yaml`. The rule files that `j7.yaml` names (`nacm-j7.yaml`, `rules-j7.yaml`) are not in the
> repository (`rules-j7.yaml` is now provided). The daemon reads the sections `nacm`, `audit`, `alarms`, `git`
> and `rules` at start-up (see [Configuration](configuration.md#operations-sections-j7)). The `waves` and
> `direct_drifts` sections are accepted and not read: no server command launches a wave deployment, and the
> daemon does not start the drift detection from the configuration. The `alarms.deduplication_s` key is accepted
> and ignored too.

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

The module subscribes to the changes of the device (YANG-Push over NETCONF, subscriptions over gNMI). If the
device cannot do it, it falls back to periodic polling. Code: `crates/nos-devices/src/direct_drifts.rs`.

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
`derogation_right` is read but has no effect yet: a waiver needs the proposal workflow, which no server command
runs.

`touch` takes `pattern` and `operations`; `forbidden_value` takes `pattern` and `values`;
`mass_deletion` takes `threshold` (percent, 1 to 100); `fleet_without_waves` takes `threshold` (devices). Any other
key is refused.

## Wave deployments

A deployment is cut into waves. Each wave is a transaction applied as a confirmed commit, then checked. It is
confirmed only if the health checks pass. No wave starts before the previous one is confirmed. On failure, the
current wave is cancelled, then the waves already confirmed are undone, from the most recent to the oldest. Code:
`crates/nos-txn/src/waves.rs`.

The `waves` section (`strategy`, `automatic_rollback`) is accepted and ignored for now: the daemon has no
command that launches a wave deployment, so nothing reads the default policy. A warning is logged at start-up.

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
| Scale | `nos_cluster_role`, `nos_cluster_lag_entries`, `nos_cluster_elections_total`, `nos_commit_queue_items`, `nos_fleet_connections`, `nos_fleet_memory_bytes` |
| Adapters | `nos_adapter_restarts_total`, `nos_adapter_lost_streams_total`, `nos_adapter_dropped_notifications_total` |
| Process | `nos_startup_seconds`, `nos_memory_resident_bytes` |

## Recovery after a hard stop

At start, the daemon concludes the transactions left open. For an interrupted one-shot command:

```sh
nos-server transaction state
nos-server transaction resume
```

If the effect of a transaction on a device is uncertain (code 10), run `device <id> check-sync`, then
`sync-from`, or close it by hand with `device <id> acknowledge --reason <text> --confirm`.

## Several servers (J8)

```yaml
cluster:
  name: nos-cluster
  node_id: 1
  address: 10.0.0.1:4570
  pairs:
    - {id: 2, address: "10.0.0.2:4570"}
    - {id: 3, address: "10.0.0.3:4570"}
  create: true
  certificate: /etc/nos/tls/node.pem
  key: /etc/nos/tls/node.key
  authority: /etc/nos/tls/ca.pem
```

- Replication follows the Raft protocol (`openraft`). One node is the **leader**, the others are **followers**.
- Writes go through the leader. A write on a follower is refused (code 20).
- Nodes talk over mutual TLS: `certificate`, `key` and `authority` are required.
- `create: true` creates the cluster at first start, when its log does not exist yet.
- The Raft log is in the `raft` sub-folder of the data folder.

`deploiement/docker/compose-grappe.yaml` describes three processes on a private network. The availability
scenarios of J8 are not validated on the testbed yet: do not rely on the cluster in production.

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
