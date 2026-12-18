# NOS documentation

This documentation describes the repository as it is. When a feature exists in the code but has not yet been
validated on the testbed, the page says so.

The command names, configuration keys, file names and environment variables quoted in these pages are the ones
in the repository today. Where a name is still in French (for example the `device` command or the
`NOS_DONNEES` variable), the page quotes it as it is. When in doubt, `nos-server --help` is authoritative.

## To use the server

1. [Installation](installation.md): requirements, build, Docker image, first start.
2. [Configuration](configuration.md): the server YAML file and the environment variables.
3. [Command line](command-line.md): the `nos-server` commands and their exit codes.
4. [Entry points](entry-points.md): RESTCONF, JSON-RPC, NETCONF and the interactive CLI.
5. [Devices and profiles](devices-and-profiles.md): inventory, credentials, writing a profile.
6. [Services and packages](services-and-packages.md): services, templates, NSO packages, Python API.
7. [Operations](operations.md): access rights, audit, alarms, metrics, cluster, updates.

## Larger deployments and new device types

- [Layered architecture (LSA)](lsa.md): a top node that drives lower nodes (milestone J10).
- [MCP endpoint](mcp.md): read access and plan previews for AI assistants, with OAuth and a runtime kill switch.
- [Southbound adapters](adapters.md): managing devices that NETCONF and gNMI profiles cannot reach
  (milestone J11). The guide for adapter authors is in [`adapters/docs/`](../adapters/docs/writing-an-adapter.md).

## To understand and change the code

- [Architecture](architecture.md): the modules, their contracts, the path of a transaction.
- [Testing and quality](testing-and-quality.md): running the tests, thresholds, the testbed, measurements.
- [Contributing](contributing.md): the repository rules, working with agents, publication checks.

## Other sources in the repository

| File or folder | Content |
|---|---|
| [BRIEF-AGENTS.md](../BRIEF-AGENTS.md) | The project decisions, the roadmap, the test and code rules |
| [CHANGELOG.md](../CHANGELOG.md) | What each milestone brought, and its known limits |
| `contrats/` | The contract of each module (Rust traits and expected behaviour) |
| `agentwork/state/DECISIONS.md` | The decision log |
| `agentwork/reports/jalons/` | The report of each milestone, with the real output of the checks |
| `agentwork/reports/` | The report of each work package (`wp<NN>.md`) |
| `connaissances/exigences/` | The traced requirements (RFCs, brief, reference behaviours) |
| `docs/rfc/index.md` | The list of reference RFCs |

## Vocabulary

| Term | Meaning |
|---|---|
| **YANG** | The language that describes the shape of a configuration (RFC 7950) |
| **NETCONF** | The protocol to read and write the configuration of a device (RFC 6241) |
| **RESTCONF** | The same over HTTP and JSON (RFC 8040) |
| **gNMI** | A gRPC protocol to read, write and subscribe to the data of a device |
| **Datastore** | One version of the configuration: in service (`running`), draft (`candidate`) |
| **Transaction** | A set of changes on one or several devices: everything goes through, or nothing |
| **Plan** | The exact list of what will be sent to each device, shown before applying |
| **Copy** | The configuration of a device as the server keeps it |
| **Drift** | A difference between the copy and the external target |
| **Service** | A simple request ("create a VPN") that the server turns into device configuration |
| **Service memory** | What each service created, kept to change it or undo it cleanly |
| **Device profile** | The declarative description of a device: models, settings, tests. No code |
| **Adapter** | A piece that translates between NOS and a family of devices that do not speak NETCONF or gNMI |
| **Top node, lower node** | In the layered architecture, a NOS that drives other NOS nodes, and a NOS that is driven |
| **Milestone (J0 to J11)** | A step of the roadmap |
| **Work package (WP)** | A unit of work given to an agent |
