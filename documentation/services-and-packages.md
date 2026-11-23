# Services and packages

## What a service is

A service turns a simple request ("create this VPN between these two sites") into configuration on one or
several devices. The server keeps in **service memory** everything that each instance created. It can therefore:

- **change** an instance by sending only the difference, and only to the devices concerned;
- **delete** an instance and put the devices back exactly as they were;
- **share** a node between two instances: it stays as long as one instance needs it;
- **detect** that a device no longer holds what the service created, and **restore** it.

## The commands

```sh
nos-server --packages ./packages service list

# Preview: nothing is sent
nos-server --packages ./packages service create <point> --file vpn1.xml --plan

# Create
nos-server --packages ./packages service create <point> --file vpn1.xml --message "VPN customer A"

# Change, check, restore, delete
nos-server --packages ./packages service modify <point> <key> --file vpn1-v2.xml
nos-server --packages ./packages service check-sync <point> <key>
nos-server --packages ./packages service re-deploy <point> <key>
nos-server --packages ./packages service get-modifications <point> <key>
nos-server --packages ./packages service supprimer <point> <key>
```

`<point>` is the service point declared by the package. `<key>` is the key of the instance.

The preview (`--plan`) has three formats: `natif`, `xml` and `diff`. The plan shown is exactly what would be
sent.

## Packages

A service package follows the format of compatibility target packages:

```text
my-package/
├── package-meta-data.xml     # name, version, components
├── src/yang/                 # the YANG model of the service
├── templates/                # the XML templates
└── python/                   # the Python code of the service (optional)
```

Two trial packages, without Python, are in `tests/end-to-end/j3_services/paquets/`.

### Templates

The native template format is the XML template format of NSO: variables, loops, conditions and XPath functions.
The evaluator is in `crates/nos-services/src/template/`.

### Testing a service without a device

The sandbox (`crates/nos-services/src/sandbox.rs`) computes the plan of a service without any connection. This is
one of the commitments of the project: write and test a service in a few minutes, without a device. The scenario
`tests/end-to-end/j3_services/bac_a_sable.yaml` checks it.

## Loading packages in the daemon

The `compat` section of the [configuration](configuration.md) file says where to look for packages:

```yaml
compat:
  package_paths:
    - /var/lib/nos/paquets
  state_directory: /var/lib/nos/compat
  emulated_ncs_version: "6.1.21"
  ned_id_profiles: {}
  python:
    library_path: /opt/nos/python
```

`compat.python.library_path` is optional. It names the directory containing `ncs/`; NOS checks for
`ncs/__init__.py`. If it is absent or invalid, NOS tries `NOS_PYTHON_LIB`, then
`<executable directory>/../share/nos/python`, `/opt/nos/python`, and finally the source tree used
for development. This lookup is required only when a loaded package has a Python application.

- `packages list` shows the loaded packages and their state.
- `packages reload` (or the `SIGHUP` signal) reads the folders again.
- `ned_id_profiles` maps the NED identifier that a package expects to a device profile of the server. The
  server loads no NED: the generic connector and a profile are enough.

Project-authored compatibility YANG declarations are included in the repository. An additional model folder can be named by the `NOS_MODELES_NCS`
variable.

## Services in the layered architecture

In a layered deployment, a service on the top node is turned into configuration of the lower nodes, and the
lower nodes own the services that reach the devices. The placement rules and the template variables
(`LOWER_NODE`, `LOWER_DEVICES`, `LOWER_INSTANCE_KEY`) are described in [Layered architecture](lsa.md).

## Python services

The Python code of a package runs in a **separate process**, linked to the server by gRPC. If the Python code
crashes, the server does not: it restarts the VM, with a growing wait, then marks it failed after several
attempts (`compat.python.relaunch`).

The library `crates/nos-compat/python/ncs/` follows the way of writing a service of the NSO Python API:

| Module | Role |
|---|---|
| `ncs.application` | Declare an application and its service callbacks |
| `ncs.maapi` | Open sessions and transactions |
| `ncs.maagic` | Navigate the data like Python objects |
| `ncs.template` | Apply a template from code |
| `ncs.cdb`, `ncs.dp`, `ncs.log` | Data access, callbacks, logs |

Requirements: Python 3.12, `grpcio` and `protobuf`.

```sh
nos-server python etat --components     # state of the Python VMs
```

## Reload, properties and restarts

- `packages reload` starts the new Python VMs first while the old ones keep serving. If a start fails, the VMs
  started by this reload are stopped and the old ones stay. A VM with the same name is replaced at the last
  moment, and if the replacement fails the previous definition is started again. Limit: the package set itself
  cannot be rolled back, and the swap of a same-name VM has a short window without a VM for that service point.
- A Python callback sees only its own transaction: the state of a `Service` is kept per thread, so the callbacks
  that run in parallel do not mix.
- Service properties (`proplist`) are kept only when the transaction is applied. A preview or a re-run does not
  change them. They are stored with the service instance (annex `service_proprietes/<instance>`, written in the
  same commit) and read back after a restart. Limit: a modification with empty properties leaves the stored ones
  as they were.
- A service plan sees the current configuration of the devices on create as on modify. A device that has no kept
  copy is treated as empty.
- NSO key paths such as `/device{pe0}/config/ex:iface{eth0}/mtu` are accepted, as well as `[k='v']`.
- A general rollback of the candidate (`rollback`) also puts back the service memory and the service data written
  after the target, in the same commit as the devices. A confirmed commit of such a rollback is refused.

## Known limits

- No Java, no Cisco NED, no nano-services, no Python actions, no data schema upgrade (see `CHANGELOG.md`, J6).
- The comparison scenarios with NSO need the testbed. They have not been validated yet: no equality with NSO is
  claimed.
- The server never reads a file generated by NSO (`ncsc-out`, `.fxs`, `.jar`).
