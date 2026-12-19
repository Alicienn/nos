# Configuration

The daemon (`nos-server serve`) reads a YAML file. One-shot commands are tuned with options and environment
variables.

Complete files serve as examples in `testbed/config/`: `j4.yaml` (entry points), `j6.yaml` (packages and Python),
`j7.yaml` (operations), `j8.yaml` (cluster and commit queue), `j10-top.yaml`, `j10-lower-1.yaml` and
`j10-lower-2.yaml` (layered architecture).

## General rules

- **An unknown key is an error.** The server refuses to start rather than ignore a typo. (The sections `nacm`,
  `audit`, `alarms`, `direct_drifts`, `git`, `rules` and `waves` are the exception: see
  [Operations sections](#operations-sections-j7).)
- **`${VARIABLE}`** is replaced by the value of the environment variable.
- **No secret in the file.** Certificates and keys are named by their path.
- To check a file without starting the server:

```sh
nos-server --verify-config config.yaml
```

## Minimal example

```yaml
version: 1
listeners:
  restconf:
    address: 127.0.0.1
    port: 8888
    certificate: /etc/nos/tls/server.pem
    key: /etc/nos/tls/server.key
    client_certificate: none
  netconf:
    address: 127.0.0.1
    port: 830
    host_key: /etc/nos/ssh/host.key
  cli:
    address: 127.0.0.1
    port: 2024
    host_key: /etc/nos/ssh/host.key
metrics:
  address: 127.0.0.1:9464
```

The three entry points (`restconf`, `netconf`, `cli`) are required by `serve`.

## Sections

### Paths

| Key | Role | Default |
|---|---|---|
| `data` | Folder of the store and of the history | `./nos-donnees` |
| `cache_schemas` | Cache of the downloaded YANG models. Refused if inside the repository | outside the repository |
| `profiles` | Folder of the device profiles | `./profils` |
| `profile_registry` | File of the profile registry | `registre.yaml` in the profiles folder |
| `admit_community_profiles` | Accept the profiles of the `communautaire` level | `true` |

The `--data`, `--schema-cache` and `--profiles` options of `serve` come before the file.

### `listeners.restconf` (RESTCONF and JSON-RPC, HTTPS)

| Key | Role | Default |
|---|---|---|
| `address` | Listen address | required |
| `port` | Port | `8888` |
| `certificate`, `key` | TLS certificate and private key of the server | required |
| `client_certificate` | Client certificate policy: `none`, `accept`, or `require` (French aliases `non`, `accepter`, and `exiger` are also accepted) | `none` |
| `client_authority` | Authority that signs the client certificates. Required when client certificates are enabled | none |
| `certificate_rules` | Rules that map a certificate to a user (`fingerprint`, `user`, `common_name`, `san`) | empty |
| `jsonrpc_session_timeout_s` | Idle time before a JSON-RPC session is closed | `1800` |

### `listeners.netconf` and `listeners.cli` (SSH)

| Key | Role | Default |
|---|---|---|
| `address` | Listen address | required |
| `port` | Port | `830` (NETCONF), `2024` (CLI) |
| `host_key` | SSH host key (ed25519). The file must exist | required |
| `host_name` | Prompt host name shown by the interactive CLI (`cli` only; alias: `nom_hote`) | none |

### `limits`

| Key | Role | Default |
|---|---|---|
| `max_size_mib` | Maximum size of a message, in MiB | `16` |
| `sessions_max` | Maximum number of open sessions | `1000` |
| `jsonrpc_requests_per_session` | Maximum number of requests per JSON-RPC session | `10000` |

### `authentication`

| Key | Role | Default |
|---|---|---|
| `cache_duration_s` | Duration of the authentication cache, in seconds | `300` |

Users are managed with the `nos-server user` command and kept in `utilisateurs.json` in the data folder.
Passwords are hashed with Argon2.

### `metrics`

| Key | Role | Default |
|---|---|---|
| `address` | `IP:port` address of the Prometheus exporter | none |
| `tls` | Serve `/metrics` over HTTPS using the `listeners.restconf` certificate and private key | `false` |
| `allow_non_loopback` | Allow plaintext HTTP on a non-loopback address (for isolated container networks) | `false` |

By default, the exporter listens on loopback (`127.0.0.1` or `::1`). Binding to a non-loopback address (such as
`0.0.0.0:9464` in a container) is refused unless you set either `metrics.tls: true` (HTTPS) or
`metrics.allow_non_loopback: true` (plaintext HTTP restricted to an isolated network).

### `compat` (NSO packages and Python services)

| Key | Role | Default |
|---|---|---|
| `package_paths` | Folders where packages are searched. Each path must exist | required |
| `state_directory` | State folder of the loader and of the Python bridge | required |
| `emulated_ncs_version` | Version announced to packages, for example `"6.1.21"` | required |
| `yang_file_max_mib` | Maximum size of one YANG source file under `src/yang`; values from 1 to 256 MiB | `256` |
| `ned_id_profiles` | Mapping between a NED identifier and a device profile | empty |
| `python.command` | Python interpreter | `python3` |
| `python.library_path` | Folder containing `ncs/` (`ncs/__init__.py` required) | automatic search |
| `python.timeouts_s` | `connection` (10), `new_session` (30), `request` (120), `action` (240), `stopping` (1) | in brackets |
| `python.memory_limit_mib` | Maximum memory of a Python VM | `1024` |
| `python.simultaneous_callbacks` | Number of callbacks handled at the same time | `8` |
| `python.relaunch` | `initial_s` (1), `cap_s` (60), `failures_before_failed` (5) | in brackets |

For Python packages, the library search checks `python.library_path`, `NOS_PYTHON_LIB`,
`<executable directory>/../share/nos/python`, `/opt/nos/python`, then the development source tree.
Invalid paths are skipped; startup reports all tried paths if no library is found.

See [Services and packages](services-and-packages.md).

### Operations sections (J7)

The sections `nacm`, `audit`, `alarms`, `git`, `rules` and `waves` are read and validated when the daemon
starts. An unknown key, or a value out of range, stops the start with a message that names the section and the
key (never the value). Reference example: `testbed/config/j7.yaml`. The functions are described in
[Operations](operations.md).

| Section | Keys | Effect |
|---|---|---|
| `nacm` | `enable_nacm`, `cmd_read_default`, `cmd_exec_default`, `data_read_default`, `data_write_default`, `data_exec_default`, `groups`, `rules` (command rules and data rules): see [Operations](operations.md#access-rights-nacm-rfc-8341) | Who may run the device commands, who may read and write the data, and which rights (rule exemption, session close) a group holds |
| `audit` | `record_values` (bool, `true`), `page_max` (1 to 1000, `1000`), `quota_bytes` (> 0, no limit) | Audit log: values kept or not, largest page, size limit of the attachments |
| `alarms` | `history_max` (1 to 32, `32`), `deduplication_s` | Changes kept per alarm. `deduplication_s` is accepted and ignored (a warning is logged): the table deduplicates by alarm key without a time window |
| `git` | `repository` (required), `branch` (`nos-config`), `flush_interval_ms` (10 to 60000, `1000`) | Asynchronous export of the device configurations and of the service instances to a local Git repository (woken immediately after every committed transaction, with periodic catch-up fallback). The section enables the export |
| `rules` | `file`, `active` (`true`) | Security rules checked before every application. The section enables the standard rules; `file` adds custom rules and may list `disabled: [mass-deletion, ...]` to selectively turn off standard rules (see [Operations](operations.md#safety-rules)); `active: false` disables all rules. In a rule, `exemption_right` is checked against the `nacm` section; `derogation_right` has no effect yet |
| `waves` | `strategy` (`canary`, `fixed:<N>`, `percent:<1..100>`), `automatic_rollback` (bool, `true`) | Default splitting strategy and rollback policy (`WholeDeployment` vs `WaveCurrent`) for `nos-server wave ...` deployments |
| `direct_drifts` | `active` / `enabled` (bool, `true`), `poll_interval_s` / `period_s` (1 to 86400, `300`), `poll_interval_ms` (100 to 86400000), `devices` (list, all by default), `preferred_source` | Periodic live out-of-band drift detection in `nos-server serve`: raises `out-of-sync` alarms in the alarm table on drift and clears them once devices return in sync |

Without a section, the module keeps its defaults: the audit log and the alarm table are always open with their
default settings, and no Git export and no security rule is active.

### Scale (J8)

| Section | Keys | Defaults |
|---|---|---|
| `cluster` | `name`, `node_id`, `address`, `pairs` (`id`, `address`), `create`, `certificate`, `key`, `authority`, `timeouts` | `timeouts`: `heartbeat_ms` 500, `election_min_ms` 1500, `election_max_ms` 3000, `write_s` 10 |
| `commit_queue` | `activated_by_default`, `retry_delay_s`, `parallelism`, `default_mode`, `default_error_option` | `false`, 30, 16, `atomic`, `continue` |
| `fleet` | `max_memory_mib`, `max_connections`, `max_parallelism` | 512, 256, 64 |
| `update` | `restart_command` | empty |
| `server` | `control_socket` | `./nos-controle.sock` |

`default_mode` is `atomic` or `non-atomic`. `default_error_option` is `continue`, `rollback`, or `stop` (French
aliases `atomique`/`non-atomique` and `continuer`/`arret` are also accepted).

Without a `cluster` section the server runs alone. With it, mutual TLS between nodes is required.

### Layered architecture (J10): `lsa`

| Key | Role | Default |
|---|---|---|
| `role` | `top`, `middle`, or `lower` | required |
| `map` | Path of the placement map. Required with `top` and `middle`, refused with `lower` | none |
| `connect_timeout_s` | Connection timeout to a lower node, 1 to 600 | `10` |
| `request_timeout_s` | Request timeout to a lower node, 1 to 3600 | `60` |
| `poll_interval_ms` | How often the top node polls the status of a queue item, 10 to 60000 | `500` |
| `deep_by_default` | Use the deep mode of `sync-from`, `check-sync` and `compare-config` by default | `false` |

No key that can hold a secret is allowed in this section: the credentials of the lower nodes are in the
inventory. Without an `lsa` section, the server behaves as a stand-alone node. See
[Layered architecture](lsa.md).

### Southbound adapters (J11): `adapters`

| Key | Role | Default |
|---|---|---|
| `directory` | Folder that holds the adapter packages | required |
| `state_directory` | Folder where the supervisor creates its private socket folder | `adapters-state` in the data folder |
| `startup_timeout_s` | Time an adapter has to start | `30` |
| `health_interval_s` | Delay between two health checks | `10` |
| `restart` | `initial_s` (1), `max_s` (60), `start_failures` (5) | in brackets |
| `rpc_deadlines` | One deadline in seconds per call: `describe_s`, `connect_s`, `disconnect_s`, `get_config_s`, `get_state_s`, `prepare_s`, `commit_s`, `abort_s`, `revert_s`, `fingerprint_s`, `action_s`, `notifications_open_s`, `ping_s` | none (protocol defaults) |
| `max_message_bytes` | Maximum size of a message with an adapter | 16 MiB |
| `allow_best_effort` | Allow, in transactions, devices whose adapter cannot undo a change (`best-effort` guarantee) | `false` |

Delays are between 1 second and one day. Without an `adapters` section, no external adapter is started. See
[Southbound adapters](adapters.md).

### AI assistants: `mcp`

| Key | Role | Default |
|---|---|---|
| `mode` | `disabled`, `read` or `propose`: the highest mode allowed (the ceiling) | section absent: `disabled` |
| `resource` | Public `https` URL of the endpoint, ending in `/mcp`; tokens must carry it in `aud` | required when enabled |
| `authorization_servers` | Authorization servers advertised to clients | the `authentication.oidc.issuer` |
| `scopes` | `read` and `propose` scope names | `nos:read`, `nos:propose` |
| `allowed_origins` | Origins accepted when a request carries `Origin` | none |
| `rate_limit` | `requests_per_minute` (120) and `burst` (30), per user | in brackets |
| `max_concurrent_calls` | Tool calls in progress, all users together | `32` |
| `max_result_bytes` | Largest tool result | `262144` |

An enabled mode needs `listeners.restconf` and `authentication.oidc` (`enabled: true`). `SIGHUP` reloads the section without a
restart. `nos-server mcp mode` lowers the mode at runtime on the whole cluster. See [MCP endpoint](mcp.md).

## Environment variables

### Server

| Variable | Role |
|---|---|
| `NOS_DONNEES`, `NOS_PROFILS`, `NOS_CACHE_SCHEMAS` | Folders (see above) |
| `NOS_CLE_MAITRESSE` | Master key for credential encryption (32 bytes in base64) |
| `NOS_CLE_MAITRESSE_FICHIER` | File, outside the repository, that holds the master key |
| `NOS_PAQUETS` | Folder of the service packages (same as `--packages`) |
| `NOS_SUBSTITUT` | File of the declarative service substitute (same as `--service-substitute`) |
| `NOS_MODELES_NCS` | Folder of the compatibility YANG models, provided outside the repository |
| `NOS_METRIQUES` | `IP:port` address of the Prometheus exporter for a one-shot command |
| `NOS_METRIQUES_FICHIER` | File where to write the metrics at the end of a command |
| `NOS_OTLP_ENDPOINT` | Destination of the OpenTelemetry traces (same as `--otlp`) |
| `NOS_LOG` | Log level (default `info`) |

### Transactions

| Variable | Option | Role |
|---|---|---|
| `NOS_DELAI_PREPARATION` | `--prepare-timeout` | Delay of the prepare phase, in seconds |
| `NOS_DELAI_DECISION` | `--decision-timeout` | Delay of the decision phase |
| `NOS_DELAI_CONFIRMATION` | `--confirm-timeout` | Default delay of a confirmed commit |
| `NOS_PARALLELISME` | `--parallelism` | Number of devices handled at the same time |
| `NOS_DELAI_VERROU` | `--lock-timeout` | Maximum wait for a lock |

The command-line option wins over the variable, which wins over the default.

### Compatibility

`NCS_RELOAD_PACKAGES` (`true`, `force`, `false`) is accepted so that existing scripts do not break. It has no
effect: package paths are read again at each start.
