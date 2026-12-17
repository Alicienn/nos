# Layered architecture (LSA)

> **State.** Milestone J10 is integrated and tested locally. Its end-to-end scenarios need Docker and are run by
> a human on the J10 testbed: their validation is still to be done. The contract is in
> `agentwork/propositions/contrats/WP1001-lsa-contract.md`, and the report of each work package is in
> `agentwork/reports/` (`wp1001.md` to `wp1020.md`).

## What it is

The layered service architecture (LSA, *Layered Service Architecture*) lets one NOS drive other NOS nodes across
**two or more independent levels** (`top` → `middle` → … → `lower`):

- **Top node** (customer-facing services): an ordinary `nos-server` started with `lsa.role: top` and an `lsa.map`.
  Its inventory holds **only child NOS nodes** (`nos-lower` profile), never a network device directly. It carries the
  top-level service models and instances, the placement map, the service dispatcher, the multi-stage commit queue and
  the synchronisation across stages.
- **Middle node** (optional, any depth — domain or regional orchestration): an ordinary `nos-server` started with
  `lsa.role: middle` and its own `lsa.map`. It acts as **both** a lower node for the layer above it (serving the
  `nos-lsa` NETCONF RPCs `commit-queued`, `queue-item-status`, `queue-item-rollback` and `lsa-devices-action`) and an
  upper dispatcher for its own child nodes (`middle` or `lower`). Its inventory holds only child `nos-lower` nodes.
- **Lower node** (resource-facing services): an ordinary `nos-server` started with `lsa.role: lower` and no `lsa.map`.
  It has its own service models, its own inventory of network devices and its own cluster.

Any number of `middle` layers can be chained between `top` and `lower` (for example, a 3-layer
`Global CFS → Domain/Regional CFS → RFS/Devices` hierarchy). Each stage forms its own independent cluster, and the
only link between stages is NETCONF over SSH.

A child node (`middle` or `lower`) is declared in the inventory of its parent node like any NETCONF device, with the
`nos-lower` profile (`profiles/nos-lower/profil.yaml`). That profile recognises a node that announces the `nos-lsa`
capability, keeps only the **service models** of the child node as implemented modules, and downloads them with
`get-schema`.

## Configuration

Add the `lsa` section to the server configuration (see [Configuration](configuration.md#layered-architecture-j10-lsa)):

```yaml
lsa:
  role: top
  map: /etc/nos/lsa.yaml
  connect_timeout_s: 10
  request_timeout_s: 60
  poll_interval_ms: 500
  deep_by_default: false
```

A `middle` node uses `role: middle` with its own `map` pointing to its child nodes; a leaf `lower` node uses
`role: lower` and no `map`. In multi-layer topologies, size `request_timeout_s` at upper layers larger than the
layers below so deep cascades have time to settle. Without an `lsa` section the server is unchanged. Complete
examples: `testbed/config/j10-top.yaml`, `testbed/config/j10-lower-1.yaml` and `testbed/config/j10-lower-2.yaml`.

The credentials used to reach the lower nodes are never in this file nor in the map. They are in the inventory of
the top node, as names of environment variables or as encrypted records. Register the SSH host key fingerprint
of each lower node first (CLI line `devices device <id> ssh fetch-host-keys`).

At start, a top node checks that its inventory holds lower nodes only. If it runs in a cluster, it also checks
that its cluster name differs from the cluster name expected for each lower node.

## The placement map

The placement map says which lower node serves which device. It is a YAML file named by `lsa.map`:

```yaml
lower_nodes:
  - name: nos-low-1               # required, 1 to 64 characters among A-Z a-z 0-9 . _ -
    address: 172.31.252.3         # optional, informative
    cluster: nos-j10-lower-1      # required, expected cluster name of the lower node
    service_models:               # optional, overrides the include patterns of the profile
      - "example-rfs-*"
    devices:                      # placement rules
      - prefix: "sim-a"           # also: exact: "pe1" and pattern: "core-?" (glob with * and ?)
  - name: nos-low-2
    cluster: nos-j10-lower-2
    devices:
      - prefix: "sim-b"
```

Rules:

- An unknown key is refused, and so is a key that can hold a secret (`password`, `secret`, `token`, `key`,
  `private_key`, `passphrase`).
- Lower node names are unique. For each requested device exactly one lower node must match: no node, or
  several, is an error and nothing is evaluated.
- The map is reloaded with `SIGHUP`. It is fully validated first; if it is invalid, the previous map stays in
  force.
- Changing the node of a device in the map does not move its state or its service memory by itself.

## Services across the stages

A service of the top node is evaluated once per lower node. The template of the top service writes under
`/devices/device[name={$LOWER_NODE}]/config/<lower service model>`, and it is validated against the schema
imported from the lower node. The dispatcher binds three variables:

| Variable | Value |
|---|---|
| `LOWER_NODE` | The name of the lower node |
| `LOWER_DEVICES` | The names of the devices placed on that node, separated by commas |
| `LOWER_INSTANCE_KEY` | A deterministic key derived from the instance of the top service |

Create, change and delete follow the same rules as an ordinary service ([Services and
packages](services-and-packages.md)): a change sends only what changed, to the lower nodes concerned; a delete
removes exactly what was created. The preview (`dry-run`) is available per lower node.

Several service instances written in one northbound commit (`edit-config` then `commit`) are planned and applied
as **one** service transaction: if one of them fails, none is written, and the FASTMAP memory is left untouched.
The data of one transaction has one schema, so instances of service points that belong to **different packages**
cannot share a transaction. They are applied package by package; each package is atomic, and if a later one
fails, the earlier ones are undone with the inverse request (best effort: if the undo itself fails, the error
says how many instances stay applied).

## The multi-stage commit queue and recursive deep sync

The upper node (`top` or `middle`) deposits a durable queue item, submits one sub-transaction to each child node
touched, and follows their progress. Every `middle` and `lower` node serves, in the `nos-lsa` NETCONF module, the
RPCs `commit-queued`, `queue-item-status`, `queue-item-rollback` and `lsa-devices-action`. On a `middle` node, these
RPCs forward recursively through its own `lsa.map` and `LsaQueue` to its child nodes, aggregating status, rollbacks
and `check-sync` / `compare-config` / `sync-from` results all the way down to the leaf devices. The module is
announced in the NETCONF `<hello>` and served by `get-schema`.

- Two items that touch different lower nodes progress in parallel. An item waits for an older item that touches
  one of its nodes.
- The error option is `continue`, `rollback` or `stop`. With `rollback`, the lower nodes that had finished are
  brought back. With `stop`, the item is locked, an alarm is raised and the later items on the same nodes wait.
- A temporary failure raises an alarm and the node is tried again later; it does not fail the item.
- The top node records the result in its own store only for the nodes that succeeded.
- After a restart, a node already given an item is **asked for its status, never sent the item twice**. If the
  lower node lost the item, the top item is locked with an alarm instead of guessing.
- Only the leader of a cluster runs the queue. A write received by a follower is refused.
- `commit-queued` is idempotent on `(user, label)`: a repeated request with the same label returns the item of the
  first one, and another user gets an item of its own. This holds on a top node and on a lower node, and the
  table is kept in the store, so it survives a restart.
- `queue-item-rollback` on a lower node restores the configuration each device had before the item, and the
  service memory and the instance data that it wrote. On a top node it asks each lower node that finished the item
  to roll back its own item, records a new element and returns its number; its status is `completed`, or `failed`
  when a lower node refused (the error then names each one). The top node also puts back its own service memory
  and instance data, in one commit, once every lower node is back; a node that refuses leaves them as they are.
  If a later item changed the same service, rolling back the earlier one overwrites that later change: roll back
  in order, as in NSO.
- A queued service commit must stay within one service package. A commit that changes service points of several
  packages is refused with an error that names them; queue the packages one by one, or use the ordinary commit.

### What survives a restart

On a lower node the queue is durable. Next to the J8 queue items, the store keeps, for each item, the wanted
configuration of its devices (so that the item can run after a restart), the configuration each device had before
the item (written before the device is changed), and, once the item has ended, its result. After a restart:

- an item that was waiting runs as usual;
- an item that was executing when the process died is run again, not locked: the executor plans again from the
  wanted configuration, so a second run is safe, and the stored starting configuration keeps its rollback right;
- an item that finished before the restart still answers `queue-item-status`, and `queue-item-rollback` of it works;
- an item whose stored data is missing stays locked, with a reason, for the operator.

Only the results of the latest 100 items are kept (each one holds a full configuration per device), so the
rollback of an older item answers `data-missing`. On a top node, the record of a completed element (needed for
its rollback) is still held in memory only: it does not survive a restart.

### Confirmed commits of service data

A confirmed commit of service data is written to the store when it starts to wait, with its token, its deadline
and the undo requests, and removed when it ends. At start the daemon settles the ones left by the previous
process: a commit without `persist` is undone (its session is gone); a `persist` commit with time left waits
again for the rest of its delay and can still be confirmed by its token; one whose delay ended while the node was
down is undone. Limits: a crash between the apply and the write of the record still leaves the commit confirmed;
on a follower node the undo is refused (logged), and the record stays for the next start of the leader.

A plain `commit` of the top node, without the queue, treats each lower node as an ordinary NETCONF device:
`edit-config`, confirmed commit, rollback.

## Synchronisation between stages

`sync-from`, `check-sync` and `compare-config` work on a lower node in two modes:

- **shallow** (default): only the service configuration kept by the top node is compared with the lower node;
- **deep** (`lsa.deep_by_default: true`, or `devices device <lower node> check-sync deep` and
  `devices device <lower node> compare-config deep` whatever the configuration says): the devices under the lower
  node are checked too, and their differences are reported as `<lower node>/<device>`. The state of a lower device
  never changes the state of the lower node itself. The J10 testbed configures the top node with
  `deep_by_default: true`.

A lower node that cannot be reached is reported as unknown, without stopping the others. A locked node is
skipped by a global selection.

## Bench and scenarios

| What | Where |
|---|---|
| Topology: one top node, two lower nodes, two simulators under each | `testbed/topologies/j10-lsa.clab.yml` |
| Server configurations | `testbed/config/j10-top.yaml`, `j10-lower-1.yaml`, `j10-lower-2.yaml` |
| Placement maps and invented service packages | `testbed/configs/lsa/` |
| Environment start, stop and health operations | supplied by the scenario operator |
| Nine end-to-end scenarios (cases L1 to L9) | `tests/end-to-end/j10_lsa/` |

Starting Docker and Containerlab, and exporting the host key fingerprints (`NOS_J10_*`), are human actions. The
README of `tests/end-to-end/j10_lsa/` lists the variables and the gestures. Without Docker, only the static
check runs:

```sh
cargo run -p nos-testkit --bin nos-scenario -- --verify tests/end-to-end/j10_lsa
```

## Limits of the first version

- One level of stages only.
- No automatic move of a device between two lower nodes.
- A compatible lower stage can serve the standard synchronous NETCONF operations (`get-schema`,
  `edit-config`, `commit`), not for the multi-stage queue: the `nos-lsa` module belongs to NOS.
- The interactive CLI commands `use-lsa`, `no-lsa` and `show lsa` are not part of J10.
