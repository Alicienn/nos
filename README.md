# NOS (`nos`)

An **open source** network configuration orchestrator (Apache 2.0), written in **Rust**. It drives devices from
several vendors with NETCONF, RESTCONF, gNMI and YANG, and it is compatible with NSO package formats and APIs: an existing
service package (YANG, XML templates, Python) must run without change.

> **Project state: under development, before v1.0.** Milestones J1 to J7 are integrated and their automated
> tests pass locally. Milestone J8 (scale) is in progress. Milestone J9 (code base in English) is validated,
> J10 (layered architecture) is accepted, and J11 (generic southbound adapters) is integrated. Compatibility support for the documented package formats and APIs is implemented in the project. The detail is in [CHANGELOG.md](CHANGELOG.md).

## What the server does

- **Plan, then apply.** Each change first produces a plan: the exact list of what will be sent to each device.
  The plan shown is the one that is applied.
- **All-or-nothing transactions** across several devices, with fine-grained locks, confirmed commit and
  rollback.
- **Full history.** You can read the configuration of a device at a given date, know who changed it, and
  restore an earlier version.
- **Drift detection** between the copy held by the server and the device (`check-sync`, `compare-config`).
- **Services.** XML templates in the NSO format, service memory, preview, redeploy, nano-services.
- **Four entry points**: RESTCONF and JSON-RPC over HTTPS, NETCONF server and interactive CLI over SSH.
  The CLI accepts configuration pasted in blocks (`{ ... }`, e.g. the output of a router's `info`),
  `load merge terminal` / `load replace terminal`, a device sub-mode (`devices device X config`) and
  `show configuration ... | display curly-braces`.
- **Operations**: NACM access rights, audit log, alarms, notifications, wave deployments, safety rules,
  configuration export to Git.
- **Monitoring**: OpenTelemetry traces and Prometheus metrics.
- **Layered architecture.** A top NOS node drives lower NOS nodes: placement of devices, a two-stage commit
  queue and synchronization between stages ([documentation](documentation/lsa.md)). The targets of a
  top-node service are the lower nodes its output actually writes to (for example through a `dispatch-map`).
- **Devices open to the community.** A declarative profile (YAML) is enough for a NETCONF or gNMI device.
  Present profiles: Nokia SR OS, Juniper Junos, Arista EOS.
- **Southbound adapters.** Devices that speak neither NETCONF nor gNMI (command line, TL1, REST, RESTCONF,
  SNMP, or your own protocol) are reached through adapters, with a Python SDK and built-in adapters
  ([documentation](documentation/adapters.md)).

## NSO compatibility

The goal is that an existing NSO 6.x package runs without change. What is in place today:

- project-authored minimal compatibility models for the module names imported by existing packages, embedded in the
  binary and limited to the interface declarations needed for interoperability;
- services anywhere in the tree (including `augment /ncs:services`) and the server data of packages
  (for example a `dispatch-map`), stored, versioned and rolled back with the rest;
- XML templates and XPath with compatible format semantics (`tags`, `child-tags`, `foreach`/`when`
  attributes, `insert`/`guard`, `for`, `copy-tree`, macros, `if-ned-id`, NSO XPath functions);
- the Python `ncs` API (maagic, MAAPI with `shared_*`, templates, actions, validations, nano-services);
- NETCONF NED packages loaded as they are and bound to devices by `ned-id`, side by side in several versions;
- nano-services (plan, states, back-tracking, reactive re-deploy, post-actions);
- mixed commits: services, nano-services, server data and direct device configuration in one atomic commit;
- a package that fails to load is set aside with its error; the server still starts.

Not covered: CLI and generic NEDs (Java code), `migrate` between NED versions, CDB subscribers, and commit-queue
interoperability between NSO and NOS stages.

## Quick start

The project builds on **Linux** or **WSL2**. Native Windows is not supported.

```sh
# System dependencies (Debian / Ubuntu)
sudo apt-get install -y cmake clang protobuf-compiler libprotobuf-dev libpcre2-dev pkg-config

# The Rust version is pinned by rust-toolchain.toml (1.99.1)
rustup toolchain install

# Build the server
cargo build --release -p nos-server

# Show the help
./target/release/nos-server --help
```

First steps with a device already declared under the name `r1`:

```sh
nos-server device r1 sync-from        # read the configuration of the device
nos-server device r1 plan --set "/ex-conf:conf/description=new"       # see the plan
nos-server device r1 apply --set "/ex-conf:conf/description=new"  # apply it
nos-server device r1 check-sync       # check that the device has not drifted
nos-server history --device r1     # who changed what, and when
```

The command words (`device`, `apply`, `history`, `serve`, ...) are written as the binary reads
them today; `nos-server --help` is authoritative.

Start the server with its RESTCONF, JSON-RPC, NETCONF and CLI entry points:

```sh
nos-server serve --config config.yaml
```

The complete guide is in [documentation/installation.md](documentation/installation.md).

Docker images are published in the project's GitHub registry on each version tag (`v*`) or on demand
(workflow *Déployer l'image*): `ghcr.io/<owner>/nos-server` (the server, with Python for NSO packages) and
`ghcr.io/<owner>/nos-demo` (an all-in-one demo with three simulated routers).

## Documentation

| Page | Content |
|---|---|
| [Installation](documentation/installation.md) | Requirements, build, Docker image, first start |
| [Configuration](documentation/configuration.md) | The server YAML file, environment variables |
| [Command line](documentation/command-line.md) | All the `nos-server` commands and their exit codes |
| [Entry points](documentation/entry-points.md) | RESTCONF, JSON-RPC, NETCONF, interactive CLI |
| [Devices and profiles](documentation/devices-and-profiles.md) | Inventory, credentials, writing a profile |
| [Services and packages](documentation/services-and-packages.md) | Services, templates, NSO packages, Python API |
| [Operations](documentation/operations.md) | Rights, audit, alarms, metrics, cluster, updates |
| [Layered architecture](documentation/lsa.md) | Top and lower nodes, placement, two-stage queue, synchronization |
| [Southbound adapters](documentation/adapters.md) | Adapter kinds, packages, supervisor, profile and configuration; guide for adapter authors in [`adapters/docs/`](adapters/docs/writing-an-adapter.md) |
| [Architecture](documentation/architecture.md) | The modules, their contracts, the path of a transaction |
| [Testing and quality](documentation/testing-and-quality.md) | Running the tests, thresholds, the testbed, measures |
| [Contributing](documentation/contributing.md) | Repository rules, working with agents, publication checks |

## Repository layout

| Folder | Content |
|---|---|
| `crates/` | The Rust code: one crate per module (see [Architecture](documentation/architecture.md)) |
| `adapters/` | Southbound adapters in Python: SDK, example, SNMP and REST adapters, author documentation |
| `contrats/` | The contracts between modules. Only a human can change them |
| `profils/` | The device profiles and their registry |
| `tests/end-to-end/` | The end-to-end scenarios, one folder per milestone |
| `testbed/` | The Containerlab test bench (topologies, scripts, example configurations) |
| `bench/` | The performance objectives, the measurement scenarios and their results |
| `fuzz/` | The fuzzing targets |
| `deploiement/docker/` | The Docker image of the server |
| `demo/` | A local demo with simulated routers |
| `outils/` | The check scripts: CI, traceability, publication checks, hooks |
| `connaissances/` | The versioned knowledge base: split RFCs and requirements |
| `docs/rfc/` | The text of the reference RFCs |
| `agentwork/` | How the agents' work is organised: work packages, reports, decisions |
| `documentation/` | The project documentation |

## Checking your work

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash outils/verif-rouge/tests_complets.sh --workspace
```

## How the project is built

The code and the specifications are written by AI agents. The human team validates the specifications, the
contracts between modules and the end of each milestone. Something is "done" only if a test proves it, and if
the mutation test proves that the test is worth anything. The rules are in
[BRIEF-AGENTS.md](BRIEF-AGENTS.md) and [AGENTS.md](AGENTS.md).

## Licence and trademarks

The project is distributed under the [Apache License 2.0](LICENSE).

NOS is an independent project. It is not affiliated with, sponsored by, endorsed by, or certified by Cisco Systems,
Inc. **Cisco** and **NSO** are trademarks or registered trademarks of their respective owner. Those names are used
only to identify the third-party product and the intended interoperability of independently developed software.
Compatibility statements do not imply identical behaviour in every version or configuration.

Repository content is independently authored for NOS or drawn from identified redistributable public standards. The
compatibility declarations in `crates/nos-compat/yang/ncs/` provide the interface identifiers required for
interoperability; their implementations and descriptions are project-authored. Automated publication checks live in
`outils/juridique/`.

Public comparative claims require a documented, reproducible and reviewable methodology.
