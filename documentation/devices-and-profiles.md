# Devices and profiles

## The inventory

The inventory lists the devices that the server manages. Each record carries an identifier, an address, a port,
a profile, the fingerprint of the SSH host key and the **name** of the environment variables that hold the
credentials.

```sh
nos-server device r1 add \
  --host 192.0.2.10 --port 830 --profile nokia-sros \
  --host-fingerprint <sha256> \
  --var-user NOS_R1_UTILISATEUR --var-password NOS_R1_MOT_DE_PASSE

nos-server devices
nos-server device r1 modify --host 192.0.2.11
nos-server device r1 remove
```

### Credentials

- No password goes through the command line.
- Credentials are encrypted on disk (AES-GCM) with the master key: `NOS_CLE_MAITRESSE` or
  `NOS_CLE_MAITRESSE_FICHIER`. The key is used on every path that connects to a device: `sync-from`, `check-sync`,
  fleet commands, confirmed commits, and the resumption of a transaction after a crash. If the credentials of a
  device cannot be read during that resumption, the device stays unresolved and a warning names it (never a secret).
- If a variable is missing at connection time, the error names the variable (code 3), never its value.

### Host key

The fingerprint given to `--host-fingerprint` is checked at every connection. A device that presents another key
is refused.

## The life cycle of a device

| Step | Command | What happens |
|---|---|---|
| 1. Models | `load-models` | The server downloads the YANG models from the device (`get-schema`) and caches them |
| 2. Read | `sync-from` | It reads the configuration and stores it as the copy |
| 3. Plan | `plan` | It computes what would be sent. No connection |
| 4. Apply | `apply` | It locks, writes, validates, commits, then reads back to check |
| 5. Watch | `check-sync`, `compare-config` | It detects what changed on the device outside of it |

If the device was changed by hand, `apply` refuses to send anything: run `sync-from` again first, then
recompute the plan.

## Profiles

A profile is a YAML file that describes a family of devices: how to recognise it, which models to load, how to
write its configuration. **It is not code**, and it holds no secret and no YANG model.

### Present profiles

| Profile | Device | Transport | Level in the registry |
|---|---|---|---|
| `nokia-sros` | Nokia SR OS (SR OS 25.10.R2) | NETCONF | `communautaire` |
| `nokia-srlinux` | Nokia SR Linux (24.10+, 25.3+) | NETCONF | `communautaire` |
| `juniper-junos` | Juniper Junos router (23.2R1) | NETCONF | `communautaire` |
| `arista-eos` | Arista EOS (EOS 4.30 and later) | gNMI over TLS, OpenConfig | `communautaire` |
| `cisco-ios-xr` | Cisco IOS-XR (7.9+, 24.x) | NETCONF | `communautaire` |
| `cisco-ios-xe` | Cisco IOS-XE (17.9+) | NETCONF | `communautaire` |
| `nos-lower` | A NOS node seen as a device by a top or middle node | NETCONF | `communautaire` |

The `profiles/openconfig/` folder holds the catalogue of the OpenConfig layer (interfaces, BGP, VLAN, static
routing).

The three support levels are `certifie` (hardware-validated), `simulateur` (tested on a simulator) and
`communautaire` (not verified). The registry `profiles/registre.yaml` keeps all the profiles at the
`communautaire` level until the hardware validation is completed and recorded. The `nos-lower` profile is
explained in [Layered architecture](lsa.md).

### Format

A profile is stored in `profiles/<name>/profil.yaml`. The folder carries the name of the profile.

```yaml
# Invented device, no real brand
name: example-router
brand: example
model: router-x1000
family: router-x
software_versions: ["1.2", "1.3"]
support_level: communautaire          # certifie | simulateur | communautaire
recognition:
  - "urn:example:conf*"
modules:
  source: get-schema
  departure: ["example-conf"]
  include: ["example-*"]
  exclude: ["example-debug"]
target_datastore: candidate           # running | candidate
acquire_lock: true
validate_before_commit: true
deletion: delete                      # delete | remove
default_operation: merge              # merge | replace | none
read_filters:
  - '<conf xmlns="urn:example:conf"/>'
timeouts:
  connection_s: 10
  response_s: 60
```

| Field | Role | Required |
|---|---|---|
| `name`, `brand`, `model`, `family` | Identity of the profile | yes |
| `support_level` | Announced level | yes |
| `recognition` | Patterns that the capabilities announced by the device must all satisfy (`*` = any string) | yes |
| `modules.departure` | YANG modules to load | yes |
| `modules.include`, `modules.exclude` | Refine the module selection | no |
| `modules.source` | Where the models come from: `get-schema` (default), `depot-git` or `capacites-gnmi` | no |
| `target_datastore` | Where to write: `candidate` or `running` | yes (NETCONF) |
| `read_filters` | Filters sent to read the configuration | yes (NETCONF) |
| `acquire_lock` | Lock the datastore while writing (default `true`) | no |
| `validate_before_commit` | Ask for a validation before the commit (default `true`) | no |
| `deletion` | Operation used to delete (default `delete`) | no |
| `default_operation` | Default operation of an edit (default `merge`) | no |
| `defaults_mode` | Force the `with-defaults` mode; absent = the one announced by the device | no |
| `features` | Replace the feature list of a module | no |
| `timeouts` | Connection and response delays (defaults 10 s and 60 s) | no |

Newer profiles add `transport` (type and port), `write_strategy`, `quirks`, `openconfig` and
`conformance_kit.fragments`: see `profiles/juniper-junos/profil.yaml` and `profiles/arista-eos/profil.yaml`.
The `transport` type is `netconf`, `gnmi`, `cli` or `adapter`. A profile with `type: adapter` hands the device
to an external adapter: see [Southbound adapters](adapters.md). A profile with `type: gnmi` is served by the
built-in `gnmi` adapter, which must be present in the `adapters` folder: without it the device is refused (see
[The built-in gNMI adapter](adapters.md#the-built-in-gnmi-adapter)). For a device whose transport is not NETCONF,
the offline settings (used by `plan`) come from the profile.

Rules:

- an unknown field is refused;
- a missing required field is never guessed;
- if no profile recognises a device, or if several recognise it, it is an error: the server never takes "the
  first one".

The full contract is in `contrats/nos-connect/connect.md`, section 6.

## Adding a device from a new brand

1. Create `profiles/<name>/profil.yaml` and a `README.md` that says how to prepare the device.
2. Add configuration fragments in `profiles/<name>/fragments/` for the conformance kit.
3. Register the profile in `profiles/registre.yaml`, at the `communautaire` level.
4. Pass the **conformance kit**: every profile must pass it to be accepted.

```sh
cargo run -p nos-testkit --bin nos-conformance -- --help
```

If the device speaks neither NETCONF nor gNMI, use an adapter instead of a profile alone
([Southbound adapters](adapters.md)).

Never copy a vendor YANG model into the repository. Models are downloaded from the device, or from the vendor's
official repository, at test time.

For a device that only understands a command line, the plugin interface is in
`crates/nos-connect/src/plugin_cli.rs`. Since milestone J11, a declarative CLI file and the built-in `cli`
adapter cover this case without code: see [Southbound adapters](adapters.md).

## Hot-reloading profiles (`SIGHUP`)

Sending `SIGHUP` to a running `nos-server serve` daemon re-reads the configured YAML profiles directory in place
(`Server::reload_profiles`) so behavioral updates take effect immediately for existing devices without restarting
the daemon or recreating inventory entries. If any profile file is invalid, the reload is refused and the previous
profile registry remains active.
