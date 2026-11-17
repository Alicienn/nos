# Operations

This page covers the functions of milestones J7 (operations) and J8 (scale).

> **State.** The J7 functions are integrated and tested locally; their validation on the testbed is still to be
> done. Milestone J8 is in progress. Configuration examples come from `testbed/config/j7.yaml` and
> `testbed/config/j8.yaml`. The rule files that `j7.yaml` names (`nacm-j7.yaml`, `regles-j7.yaml`) are not in the
> repository (`regles-j7.yaml` is now provided). The daemon reads the sections `nacm`, `audit`, `alarms`, `git`
> and `rules` at start-up (see [Configuration](configuration.md#operations-sections-j7)). The `waves` and
> `direct_drifts` sections are accepted and not read: no server command launches a wave deployment, and the
> daemon does not start the drift detection from the configuration.

## Access rights (NACM, RFC 8341)

The `nacm` section sets who may run the device management commands (`devices device <id>` with `declare`,
`remove`, `fetch-host-keys`, `sync-from`, `check-sync` and `compare-config`). It is validated when the daemon
starts, and an unknown key is refused.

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
the identity. A refusal is counted by the metric `nos_nacm_refus_total`. The NACM engine is in
`crates/nos-north/src/nacm.rs`; the policy of the `nacm` section is read by
`crates/nos-server/src/nacm_equipements.rs`.

## Audit log

The server opens an audit log that keeps who did what, when, and through which entry point. Every commit is
written together with its audit line: if the audit fails, the commit is refused. Code:
`crates/nos-store/src/audit.rs`. The metric `nos_audit_retard_secondes` follows its delay.

```yaml
audit:
  consigner_valeurs: true     # false: no value of the touched leaves is kept
  page_max: 1000              # largest page of a listing (1 to 1000)
  quota_octets: 67108864      # size limit of the audit attachments; reached: writes are refused
```

Values of sensitive leaves are always masked. The chain of the log is checked with `AuditLog::verify_chain`.

## History

Each change is a commit of the store, with its author, its message and its transaction identifier.

```sh
nos-server historique --equipement r1 --depuis 2026-03-01T00:00:00Z
nos-server equipement r1 show-config --a 2026-03-03T14:00:00Z
nos-server retour 12 --plan      # see what the restoration would change
nos-server retour 12             # restore
```

## Configuration in Git

The module exports the configuration to a local Git repository, one commit per change. The `git` section
enables it:

```yaml
git:
  depot: ./nos-config-git       # required; created when missing
  branche: nos-config           # default nos-config
  intervalle_flush_ms: 1000     # how often the daemon looks for new commits (10 to 60000)
```

At start-up the export catches up with the commits already in the store, then follows the new ones. One file per
device is written under `equipements/`. Sensitive values are masked; a leaf that cannot be masked stops the
export of that commit. Service instances are not exported yet. The export never pushes: it has no network
operation. The metric `nos_git_retard_commits` counts the commits not yet written. Code:
`crates/nos-store/src/git_export.rs`.

## Alarms

Alarms follow the alarm model compatible with the one of NSO. They are recorded on disk and survive a restart.
Code: `crates/nos-devices/src/alarms.rs`. The metric `nos_alarmes_actives` counts the active alarms.

```yaml
alarms:
  historique_max: 32          # changes kept per alarm (1 to 32)
  deduplication_s: 60         # accepted and ignored: a warning is logged at start-up
```

## Live drift detection

The module subscribes to the changes of the device (YANG-Push over NETCONF, subscriptions over gNMI). If the
device cannot do it, it falls back to periodic polling. Code: `crates/nos-devices/src/direct_drifts.rs`.

## Safety rules

A rule blocks a dangerous plan, for example "never shut down the management interface". Rules are
**declarative**: path patterns and conditions, never code. They are evaluated on the **real plan**, not on the
request of the user.

A pattern follows the shape of a path (`/module:node/list[key='v']/leaf`), with `*` (any step or any key), `**`
(zero or more steps) and `$variable` (a value bound by the context, such as `$management`). Code:
`crates/nos-txn/src/rules.rs`.

The `rules` section turns the rules on. The standard rules (management interface, default route, AAA, mass
deletion above 30 %, more than 50 devices without waves) are always part of the set; `fichier` adds the rules of
a file to them. A blocked plan is refused before any message is sent to a device, and the refusal names the rules.

```yaml
rules:
  fichier: ./testbed/config/regles-j7.yaml   # optional
  actives: true                           # false: no rule is checked
```

The file is a UTF-8 document of 1 MiB at most:

```yaml
version: 1
regles:
  - nom: no-vlan-1                 # a-z, 0-9 and '-'; unique, also against the standard rules
    description: VLAN 1 is reserved
    gravite: bloque                # avertit | bloque
    condition:                     # type: toucher | valeur_interdite | suppression_massive | flotte_sans_vagues
      type: toucher
      motif: "/*:vlans/vlan[vlan-id='1']/**"
      operations: [creation, modification, suppression]
    droit_exemption: nos:exemption # optional
    droit_derogation: nos:derogation # optional
```

`toucher` takes `motif` and `operations`; `valeur_interdite` takes `motif` and `valeurs`;
`suppression_massive` takes `seuil` (percent, 1 to 100); `flotte_sans_vagues` takes `seuil` (devices). Any other
key is refused.

## Wave deployments

A deployment is cut into waves. Each wave is a transaction applied as a confirmed commit, then checked. It is
confirmed only if the health checks pass. No wave starts before the previous one is confirmed. On failure, the
current wave is cancelled, then the waves already confirmed are undone, from the most recent to the oldest. Code:
`crates/nos-txn/src/waves.rs`.

The `waves` section (`strategie`, `rollback_automatique`) is accepted and ignored for now: the daemon has no
command that launches a wave deployment, so nothing reads the default policy. A warning is logged at start-up.

## Monitoring

### Logs

`NOS_LOG` sets the log level (default `info`).

### Traces

`--otlp <destination>` or `NOS_OTLP_ENDPOINT` sends the OpenTelemetry traces. Each transaction is followed from
end to end: prepare, decision, apply, check.

### Prometheus metrics

The exporter answers on `GET /metrics`, at the address of the `metrics` section (loopback only in this
binary). The metric names are written as the binary exports them.

| Family | Metrics |
|---|---|
| Transactions | `nos_transactions_total`, `nos_transaction_duree_secondes`, `nos_etape_duree_secondes`, `nos_attente_verrou_secondes` |
| Devices | `nos_equipement_transactions_total`, `nos_equipement_reponse_duree_secondes`, `nos_equipement_erreurs_reseau_total`, `nos_ecarts_detectes_total` |
| Entry points | `nos_requetes_total`, `nos_requete_duree_secondes`, `nos_sessions_ouvertes`, `nos_erreurs_total`, `nos_nacm_refus_total` |
| Services | `nos_services_instances_actives`, `nos_services_equipements_touches_total`, `nos_services_evaluation_template_secondes` |
| Packages and Python | `nos_paquets_etat`, `nos_python_vm_relances_total`, `nos_python_rappel_duree_secondes` |
| Operations | `nos_alarmes_actives`, `nos_abonnements_actifs`, `nos_audit_retard_secondes`, `nos_git_retard_commits`, `nos_vagues_en_cours` |
| Scale | `nos_grappe_role`, `nos_grappe_retard_entrees`, `nos_grappe_elections_total`, `nos_file_commits_elements`, `nos_flotte_connexions`, `nos_flotte_memoire_octets` |
| Adapters | `nos_adapter_restarts_total`, `nos_adapter_lost_streams_total`, `nos_adapter_dropped_notifications_total` |
| Process | `nos_demarrage_secondes`, `nos_memoire_residente_octets` |

## Recovery after a hard stop

At start, the daemon concludes the transactions left open. For an interrupted one-shot command:

```sh
nos-server transaction etat
nos-server transaction reprendre
```

If the effect of a transaction on a device is uncertain (code 10), run `equipement <id> check-sync`, then
`sync-from`, or close it by hand with `equipement <id> acquitter --raison <text> --confirmer`.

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
