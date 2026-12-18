# Change log

## MCP — accès des assistants IA

- Ajout d'un point d'entrée MCP (`POST /mcp`, révision `2026-07-28`, clients `initialize` acceptés) : outils de lecture et prévisualisation de plans, jamais d'application.
- Jetons OAuth liés à l'URL du point d'entrée (RFC 8707, RFC 9728), scopes `nos:read` / `nos:propose`, NACM appliqué.
- Mode `disabled` / `read` / `propose` modifiable à chaud : section `mcp:` rechargée par `SIGHUP`, et `nos-server mcp mode` répliqué dans le cluster.

## J7 — operations

- Added operational controls for access policy, audit, alarms, notifications, live drift detection, staged deployments, security rules and Git export.
- The scenarios describe project behavior on configured devices and simulators.

## J6 — package and Python compatibility

- Added package loading and a separate Python service process with the project’s compatibility API.
- Added package lifecycle, service callback, reload and recovery scenarios using project-authored packages and expectations.
- Current limits include Java components, vendor NEDs, Python actions and data schema upgrades.

## J5 — multi-vendor integration

- Added Nokia SR OS, Juniper Junos and Arista EOS device profiles and multi-vendor scenarios.

## v0.5 — RESTCONF, NETCONF, JSON-RPC and CLI

- Added HTTPS RESTCONF, NETCONF and SSH CLI interfaces, JSON-RPC commands and authentication.
- Added configuration, confirmed commit, concurrency, recovery and security scenarios.

## J2 — transactions

- Added multi-device transaction planning and application, fine-grained locks, validation, restoration and shared history.
- Added confirmed commits, inventory management, encrypted device identifiers, historical queries and YANG validation.

## v0.1 — J1 device management

- Added NETCONF model loading and configuration reads, plans, application, drift reporting, synchronization history and basic server commands.
