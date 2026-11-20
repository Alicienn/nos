# Southbound adapters

> **State.** Milestone J11 is integrated and tested locally. Validation status is reported per adapter and profile. The
> contract is in `agentwork/propositions/contrats/WP1101-contrat-j11-adaptateurs.md` and
> `agentwork/propositions/contrats/WP1112-contrat-j11-python.md`, and the report of each work package is in
> `agentwork/reports/` (`wp1101.md` to `wp1130.md`).

## What an adapter is

NETCONF and gNMI devices are handled by a [profile](devices-and-profiles.md) and the generic connectors. Some
devices speak neither: a text command line, TL1, a REST interface, SNMP, a proprietary controller. An
**adapter** translates between NOS and one such family of devices.

NOS keeps the YANG model, the stored copy of the configuration, the transactions and the secrets. The adapter
reads the device, plans changes, applies them and, when asked, undoes them. Adapter devices and NETCONF devices
can be changed together in one all-or-nothing transaction.

The guide for the people who write adapters is in the repository, in English, and is not repeated here:

| Page | Content |
|---|---|
| [Writing an adapter](../adapters/docs/writing-an-adapter.md) | From zero to a working, tested adapter plugged into a profile |
| [Protocol `nos.adapter.v1`](../adapters/docs/protocol-v1.md) | The wire protocol, for adapters in other languages |
| [Declarative formats](../adapters/docs/declarative-formats.md) | The CLI, TL1, REST and SNMP files that need no code |
| [Transactions](../adapters/docs/transactions.md) | The guarantees of an adapter and what NOS does in a mixed transaction |
| [Security](../adapters/docs/security.md) | The rules an adapter must follow and what an operator checks |

## Kinds of adapters

| Device | Adapter | Code to write |
|---|---|---|
| Text command line (SSH, Telnet) | Built-in `cli` adapter and a CLI declaration | None: one YAML file and one YANG model |
| TL1 (TCP or SSH) | Built-in `tl1` adapter and a TL1 mapping | None: one YAML file and one YANG model |
| RESTCONF (RFC 8040) | Built-in `restconf` adapter | None: settings only |
| gNMI | Built-in `gnmi` adapter (`adapters/gnmi`) | None: settings from the profile, and the YANG modules |
| JSON REST interface | The Python `rest` package (`adapters/rest`) and a mapping file | None: one YAML file and one YANG model |
| SNMP v1, v2c, v3 | The Python `snmp` package (`adapters/snmp`) | None if a MIB exists |
| Anything else | A process adapter written with the Python SDK (`adapters/sdk-python`) | Python |
| Anything else, another language | A process that implements the protocol | See the protocol page |

The built-in adapters are part of the server (`crates/nos-adapter/src/builtin/`). The Python adapters and the SDK
are in `adapters/`; its `README.md` explains the layout, the way to run an adapter by hand and the tests.
`adapters/example/` is a complete example for an invented device.

## The built-in gNMI adapter

A profile with `transport: type: gnmi` (for example `arista-eos`) is routed to the package named `gnmi` of the
`adapters` section. The port, origin, read paths and required models come from the profile; the user and password
come from the environment variables named in the inventory entry. Without a `gnmi` package in the `adapters`
folder, such a device is refused with an explicit error: it is never handled as a NETCONF device.

- TLS is mandatory: `tls.pinned_sha256` or `tls.ca_file`, or the certificate fingerprint of the inventory entry.
- One gNMI `Set` per transaction, so it is atomic on the device. `prepare` reads the current values and skips the
  unchanged ones. `commit` reads the touched values again and refuses to write if they changed. `revert` sends the
  inverse `Set`.
- Not offered: `Subscribe` (notifications) and actions. The encoding is JSON_IETF only.
- Not supported: insertion in an `ordered-by user` list, and several entries of an array on one keyed path
  (a clear validation error).
- The package holds a placeholder YANG folder. The OpenConfig and vendor modules are not in the repository: the
  operator puts them in `yang/`.
- Tested against the gNMI simulator and the routing is tested apart; the external-target path is covered by routing tests.

## Packages

An adapter is delivered as a package: a folder with an `adapter.yaml`, a `yang/` folder with the YANG model of
the device and, for a process adapter, an executable in `bin/`.

```yaml
# adapters/example/adapter.yaml
name: example-system
version: 0.1.0
protocol: nos.adapter.v1
runtime:
  type: process
  executable: bin/nos-example-adapter
yang_dir: yang
settings_schema:
  initial_hostname:
    type: string
    required: false
```

NOS starts and watches the adapter processes (the **supervisor**). It starts each one with the environment
variables `NOS_ADAPTER_SOCKET`, `NOS_ADAPTER_TOKEN`, `NOS_ADAPTER_NAME` and `NOS_ADAPTER_PROTOCOL`, restarts it
if it is lost, and gives it up after too many failed starts. The restart metrics are listed in
[Operations](operations.md).

## Configuring the server

The `adapters` section of the [configuration](configuration.md#southbound-adapters-j11-adapters) file names the
folder that holds the adapter packages and tunes the supervisor:

```yaml
adapters:
  directory: /opt/nos/adapters
  startup_timeout_s: 30
  health_interval_s: 10
  restart:
    initial_s: 1
    max_s: 60
    start_failures: 5
```

Without this section, no external adapter is started.

## Using an adapter for a device

A device profile hands a device to an adapter with `transport: type: adapter`:

```yaml
# excerpt of a device profile
transport:
  type: adapter
  package: example-system       # the adapter package
  port: 161                     # when the adapter needs one
  settings: {}                  # free settings for the adapter, no secret
  credential_refs: {}           # credential name -> NAME of an environment variable
```

An adapter profile must have this transport and no other. `settings` is a mapping of at most 64 KiB and 16
levels; a first-level key that looks like a secret (`password`, `community`, `token`, `api_key`, ...) is
refused. Credentials are given only as the **names** of environment variables in `credential_refs`; the
inventory of the device keeps the names, never the values.

## Transactions

An adapter declares a guarantee from its `describe` answer:

| Guarantee | Meaning |
|---|---|
| `transactional` | `prepare` leaves a plan that `commit` applies atomically, or that `abort` drops |
| `revertible` | `commit` is not atomic, but the adapter can undo it with `revert` |
| `best-effort` | No atomic commit and no way back |

A transaction that includes a `best-effort` device is refused, unless `adapters.allow_best_effort: true` is
set. The hardest device to undo is committed last. The details are in
[Transactions](../adapters/docs/transactions.md).

## Checking the documentation

The five pages of `adapters/docs/` are checked by `outils/adapters/check_docs.py` (links, YAML blocks, forbidden
names, English prose):

```sh
python3 outils/adapters/check_docs.py
```

The adapters have their own tests; see `adapters/README.md`.
