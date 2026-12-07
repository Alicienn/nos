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
nos-server --packages ./packages service delete <point> <key>
```

`<point>` is the service point declared by the package. `<key>` is the key of the instance (`v` or `k1=v1,k2=v2`).

The preview (`--plan`) has three formats: `native`, `xml` and `diff`. The plan shown is exactly what would be
sent.

### Live Day-2 operations (`serve` mode)

When the `nos-server serve` daemon is running, Day-2 service checks, modification inspection and redeployment are
available without stopping the server:

- **Interactive SSH CLI** (operational mode):
  - `services check-sync <point> <key>`
  - `services re-deploy <point> <key> [dry-run]`
  - `services get-modifications <point> <key>`
- **RESTCONF operations** (`POST /restconf/operations/...`):
  - `/restconf/operations/nos-server:service-check-sync`
  - `/restconf/operations/nos-server:service-redeploy`
  - `/restconf/operations/nos-server:service-get-modifications`
- **One-shot CLI via control socket**:
  - `nos-server --config /etc/nos/config.yaml service check-sync <point> <key>`
  - `nos-server --config /etc/nos/config.yaml service re-deploy <point> <key>`
  - `nos-server --config /etc/nos/config.yaml service get-modifications <point> <key>`

## Packages

A service package follows the format defined by the project's compatibility contract:

```text
my-package/
├── package-meta-data.xml     # name, version, components
├── src/yang/                 # the YANG model of the service
├── templates/                # the XML templates
└── python/                   # the Python code of the service (optional)
```

End-to-end service scenarios and sample XML payloads are provided in `tests/end-to-end/j10_lsa/` (for example
`tests/end-to-end/j10_lsa/02_service_dispatch.yaml` and `tests/end-to-end/j10_lsa/fichiers/vlan_cfs_creer.xml`).

### Templates

The native template format is the XML template format of NSO: variables, loops (`foreach`, `for`), conditions
(`when`, `if-ned-id`), `tags` (`merge`, `replace`, `nocreate`, `delete`), `copy-tree`, macros and XPath functions.
The evaluator is in `crates/nos-services/src/template/`.

> **XPath context on list keys.** In an XML template, populating a target list key from a node-set XPath expression on
> a descendant or sibling branch shifts the template's XPath context to that matched entry (`list-key` context switch),
> so subsequent relative expressions resolve from there rather than from the current `foreach` item or service root.
> When populating a key or leaf from a value outside the current list (such as a root service identifier), prefer
> `{string(/vpn-id)}`: `string(...)` returns a scalar value without shifting the XPath context, and anchoring at `/`
> unambiguously targets the service instance root:
>
> ```xml
> <config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="l3vpn">
>   <devices xmlns="http://tail-f.com/ns/ncs">
>     <device foreach="{/endpoint}">
>       <name>{device}</name>
>       <config>
>         <vrfs xmlns="urn:example:net">
>           <vrf>
>             <name>{string(/vpn-id)}</name>
>             <interface>{interface}</interface>
>           </vrf>
>         </vrfs>
>       </config>
>     </device>
>   </devices>
> </config-template>
> ```

### Testing a service without a device

The sandbox (`crates/nos-services/src/sandbox.rs`) and `service create ... --plan` compute the plan of a service
without opening any network connection to a device. You can author a YANG model and an XML template in a local
package folder and verify its exact per-device output in seconds before declaring real equipment.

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
- `ned_id_profiles` maps the NED identifier that a package expects to a device profile of the server; NETCONF NED
  packages can also be loaded directly from `package_paths` and bound to devices by `ned-id`.

Project-authored compatibility YANG declarations are included in the repository. An additional model folder can be
named by the `NOS_MODELES_NCS` variable.

## Services in the layered architecture

In a layered deployment, a service on the top node is turned into configuration of the lower nodes, and the
lower nodes own the services that reach the devices. The placement rules and the template variables
(`LOWER_NODE`, `LOWER_DEVICES`, `LOWER_INSTANCE_KEY`) are described in [Layered architecture](lsa.md).

## Python services, actions, and nano-services

The Python code of a package runs in a **separate process**, linked to the server by gRPC. If the Python code
crashes, the server does not: it restarts the VM, with a growing wait, then marks it failed after several
attempts (`compat.python.relaunch`).

The library `crates/nos-compat/python/ncs/` implements the NSO Python API for services, nano-services, actions and
validations:

| Module | Role |
|---|---|
| `ncs.application` | Declare an application, its `Service` callbacks and `NanoService` callbacks |
| `ncs.maapi` | Open sessions and transactions (`apply_template`, `shared_create`, `shared_set_elem`, ...) |
| `ncs.maagic` | Navigate the data tree as Python objects |
| `ncs.template` | Apply XML templates with `Variables` from Python code |
| `ncs.cdb`, `ncs.dp`, `ncs.log` | CDB reads, `Action` / validation callbacks, structured logs |

Declarative and Python nano-services (component plans, states, back-tracking, kickers for reactive `re-deploy`, and
post-actions) are supported alongside standard `fastmap` services.

Requirements: Python 3.12, `grpcio` and `protobuf`.

```sh
nos-server python state --components    # state of the Python VMs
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

- Not covered: Java service packages, CLI and generic NEDs (Java code), `migrate` / data schema upgrades between
  package or NED versions, CDB subscribers, and commit-queue interoperability between NSO and NOS stages.
- The server never reads files generated by NSO (`ncsc-out`, `.fxs`, `.jar`); it compiles `.yang` sources directly.
