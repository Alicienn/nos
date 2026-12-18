# Architecture

The repository is a Cargo workspace. Each module is a crate. The result is a single binary: `nos-server`.

## The modules

| # | Crate | Role |
|---|---|---|
| M1 | `nos-yang` | Load, compile and query the YANG models (libyang 3 through the `yang3` crate) |
| M2 | `nos-data` | Typed data tree, paths, merge, difference, validation, XPath, XML and JSON codecs |
| M3 | `nos-store` | Storage on disk (`redb`), history, fingerprints, audit, Git export, Raft replication |
| M4 | `nos-txn` | Transactions on several devices: plan, apply, locks, confirmed commit, waves, rules, commit queues |
| M5 | `nos-devices` | Inventory, encrypted credentials, synchronisation, drift detection, alarms, fleet, placement of devices on lower nodes |
| M6 | `nos-connect` | NETCONF and gNMI connectors, device profiles, OpenConfig, CLI plugin interface |
| M7 | `nos-services` | XML templates, service memory, life cycle, partial recomputation, preview, dispatch across stages |
| M8 | `nos-north` | Entry points: RESTCONF, NETCONF server (with the `nos-lsa` module), JSON-RPC, interactive CLI, MCP endpoint for AI assistants, NACM, TLS |
| M9 | `nos-compat` | Loading of NSO packages, compatibility models, bridge to the Python API |
| — | `nos-adapter` | Southbound adapters: the `nos.adapter.v1` protocol, packages, supervisor, built-in `cli`, `tl1` and `restconf` adapters |
| — | `nos-server` | The binary: assembly, configuration, observability, cluster, update, wiring of the layered architecture |
| — | `nos-testkit` | Device simulator, scenarios, comparison, conformance kit, measurements |

The core, the part on which the project is judged, is **M2, M4 and M7**. Its quality thresholds are higher.

## The layers

```text
        RESTCONF      JSON-RPC      NETCONF      CLI SSH      commands
            \            |             |            |            /
             +-----------+------ nos-north (M8) ----+-----------+
                                    |
                              nos-server (assembly)
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
  nos-services (M7)           nos-txn (M4)               nos-compat (M9)
  templates, memory           plan, apply                packages, Python
        |                           |                           |
        +-------------+-------------+                           |
                      |                                         |
               nos-devices (M5) ---------- nos-connect (M6) ----+--> devices
               inventory, drifts           NETCONF, gNMI, profiles
                      |                    nos-adapter -------------> devices
        +-------------+-------------+      (CLI, TL1, REST, SNMP, ...)
        |             |             |
  nos-store (M3)  nos-data (M2)  nos-yang (M1)
  disk, Raft      tree, diff     YANG models
```

In a layered deployment, a top node reaches a lower node through the same NETCONF connector as any other
device; see [Layered architecture](lsa.md).

## The contracts

A module uses another module **only through its contract**. The contracts are in `contrats/`: Rust traits and
the expected behaviour, edge cases included. Only a human may change them. The contracts of J10 and J11 are
still proposals in `agentwork/propositions/contrats/`.

This rule has two effects:

- an external library stays hidden behind a contract. `libyang` is visible only in `nos-yang`, `redb` only in
  `nos-store`;
- an agent can work on a module by reading only the contracts of its neighbours.

## The path of a transaction

Take `nos-server device r1 apply --set /ex-conf:conf/description=new`.

1. **Parsing** (`nos-north`): the command line becomes a typed change. The path is checked against the YANG
   model.
2. **Plan** (`nos-txn`, with `nos-data`): the change is applied to the copy of the configuration. The difference
   between the old and the new copy gives the plan, with its fingerprint. This step is a pure function: no
   connection.
3. **Checks** (`nos-txn`): YANG validation (`must`, `when`, `leafref`), safety rules, NACM rights.
4. **Locks** (`nos-txn`): only the devices touched are locked. Two transactions on different devices never
   block each other.
5. **Intent** (`nos-store`): the transaction is noted on disk **before** anything is sent. After a hard stop,
   the server therefore knows what was in progress.
6. **Send** (`nos-connect`, or `nos-adapter` for an adapter device): on each device, `lock`, `edit-config`,
   `validate`, `commit`, depending on the profile settings. If one device refuses, the others are restored.
7. **Check** (`nos-devices`): the configuration is read back and compared with the wanted configuration.
8. **Close** (`nos-store`): the new copy becomes a commit of the history, with the author, the message and the
   transaction identifier.

The central commitment of the project sits in step 2: **the plan shown is exactly what is sent**.

## Storage

- The store is transactional and pure Rust (`redb`), hidden behind the contract of M3.
- It keeps the whole history: the configuration of a device can be read at any instant.
- Each branch of the tree carries a fingerprint. Comparing two configurations often means comparing two
  fingerprints, which makes drift detection fast.
- The format was designed from J1 for the Raft replication of J8.

## Python services and adapters

The Python code of a package runs in a separate process, linked to the server by gRPC (`tonic`). The server
watches these processes and restarts them. A crash of the Python code does not bring the server down.

Southbound adapters follow the same idea: each process adapter is a separate process that speaks the
`nos.adapter.v1` gRPC protocol over a private Unix socket, under the supervision of the server
([Southbound adapters](adapters.md)).

## Technical choices

| Subject | Choice |
|---|---|
| Language | Stable Rust, edition 2024, `unsafe` forbidden in the workspace |
| Asynchronous | `tokio` |
| YANG | libyang 3 through `yang3` |
| SSH and NETCONF | `russh`, XML with `quick-xml` |
| HTTP and TLS | `axum`, `rustls` |
| gRPC | `tonic`, `prost` |
| Storage | `redb` |
| Replication | `openraft` |
| Tracking | `tracing`, OpenTelemetry, Prometheus |
| Security | `aes-gcm` (credentials), `argon2` (passwords), `x509-parser` |
| Formats and hashing | `serde`, `yaml_serde`, `sha2`, `regex` |
| Git | `gix` |

The lint rules of the workspace forbid `unwrap()` and `expect()` in the code, and warn about every public item
without documentation (a warning fails the Clippy check).

## Roadmap

| Milestone | Content |
|---|---|
| J0 | Testbed and tooling |
| J1 | Thin slice: one device, plan, apply, check, drift |
| J2 | All or nothing: several devices, locks, rollback, confirmed commit |
| J3 | Services: templates, service memory, preview, redeploy |
| J4 | Entry points: RESTCONF, NETCONF, JSON-RPC, CLI |
| J5 | Multi-vendor: Juniper, Arista, OpenConfig, gNMI, conformance kit |
| J6 | Compatibility with NSO packages, Python API |
| J7 | Operations: NACM, audit, alarms, notifications, waves, rules, Git |
| J8 | Scale: 10,000 simulated devices, several servers, updates without downtime |
| J9 | The code base and the public formats move to English |
| J10 | Layered architecture: a top node drives lower nodes |
| J11 | Generic southbound adapters: contract, supervisor, Python SDK, SNMP, REST, RESTCONF, CLI and TL1 adapters |
| v1.0 | Milestones finished and validated |

A milestone is finished when all its end-to-end scenarios pass **and** a human has validated it. The details are
in [BRIEF-AGENTS.md](../BRIEF-AGENTS.md).
