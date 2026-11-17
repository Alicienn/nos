# Declarative formats

Some devices need no code. You describe them in a file, and a ready-made adapter does the work.
This page is the reference for those files:

| Kind | Adapter | Files you write |
|---|---|---|
| Command line (SSH or Telnet) | built-in `cli` | CLI declaration (YAML) and a YANG model |
| TL1 (SSH or TCP) | built-in `tl1` | TL1 mapping (YAML) and a YANG model |
| JSON REST | package `rest` (`adapters/rest`) | REST mapping (YAML) and a YANG model |
| RESTCONF | built-in `restconf` | Settings only |
| SNMP | package `snmp` (`adapters/snmp`) | A map file (`.map.json`) made by `nos-snmp-mib2yang` |

Read [writing-an-adapter.md](writing-an-adapter.md) first for the package layout, the profile and
the credentials. All models used below are invented. Write the model of your own device; never copy
a manufacturer's model into the repository.

## 1. A package for a built-in adapter

The built-in adapters are compiled into NOS. Their package only says which one to use:

```yaml
name: example-cli
version: 0.1.0
protocol: nos.adapter.v1
runtime:
  type: builtin
  kind: cli
yang_dir: yang
```

`kind` is `cli`, `tl1` or `restconf`. The directory also needs a `README.md` and a `yang/` directory
with at least one `.yang` file. The adapter reads the device files from the **absolute** paths given
in the profile `settings`.

## 2. Built-in CLI adapter

### 2.1 Profile

```yaml
name: example-cli-device
brand: example
model: box-a1
family: box
support_level: simulateur
transport:
  type: adapter
  package: example-cli
  port: 22
  settings:
    declaration_file: /etc/nos/devices/example-cli.yaml
    yang_dir: /etc/nos/devices/yang
    transport: ssh
  credential_refs:
    username: BOX_A1_USER
    password: BOX_A1_PASS
    enable_password: BOX_A1_ENABLE
modules:
  source: adapter
```

| Setting | Meaning |
|---|---|
| `declaration_file` | Required. Absolute path of the CLI declaration (YAML) |
| `yang_dir` | Required. Absolute path of the directory with the `.yang` model |
| `transport` | `ssh` (default) or `telnet` |
| `allow_telnet` | Must be `true` for `telnet`. Telnet is clear text (see [security.md](security.md)) |
| `actions` | Optional. Actions (section 2.3) |

Credentials: the user name, the secret `password` and, optionally, `enable_password`. At the start of
each session the adapter sends `enable` and answers a password prompt with `enable_password` if one
is asked. Over SSH the adapter checks the host key fingerprint of the device (see the limit in
[writing-an-adapter.md](writing-an-adapter.md), section 14).

### 2.2 The declaration

This is a complete declaration for an invented device, with a native `validate`/`commit`. Unknown
keys are refused and the error names the place (for example `show[1].parser.pattern`).

```yaml
name: example-cli
prompts: { user: '^\S+>\s?$', privileged: '^\S+#\s?$', config: '^\S+\(config[^)]*\)#\s?$' }
modes: { enter_config: ["configure terminal"], exit_config: ["end"], validate: ["validate"], commit: ["commit"], abort: ["abort"] }
errors: ['^% Invalid', '^ERROR:']
ignore: ['^! Last configuration change.*$', '^Uptime: \d+ days$']
command_timeout_ms: 20000
show:
  - path: /example-cli-device:system/hostname
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required HOSTNAME (\S+)

        Start
          ^hostname ${HOSTNAME} -> Record Start
  - path: /example-cli-device:routes/route
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required PREFIX (\S+)
        Value Required VIA (\S+)

        Start
          ^ip route ${PREFIX} ${VIA} -> Record Start
  - path: /example-cli-device:system-state
    command: "show system-state"
    parser: { type: regex_lines, pattern: '^uptime (?P<uptime>\d+)$' }
config:
  - path: /example-cli-device:routes/route
    key: prefix
    create: ["ip route {prefix} {via}"]
    delete: ["no ip route {prefix}"]
    depends_on: []
  - path: /example-cli-device:system/hostname
    create: ["hostname {value}"]
    delete: ["no hostname"]
    depends_on: ["/example-cli-device:routes/route"]
```

The model that goes with it (`yang/example-cli-device.yang`):

```yang
module example-cli-device {
  yang-version 1.1;
  namespace "urn:example:cli-device";
  prefix ecd;
  container system {
    leaf hostname { type string; }
  }
  container routes {
    list route {
      key prefix;
      leaf prefix { type string; }
      leaf via { type string; }
    }
  }
  container system-state {
    config false;
    leaf uptime { type uint32; }
  }
}
```

Top-level keys:

| Key | Meaning |
|---|---|
| `name` | Required. 1 to 64 characters among `a-z`, `0-9`, `_`, `-` |
| `prompts` | Required. Regular expressions `user`, `privileged`, `config`; at least one |
| `paging` | Optional: `prompt` (for example a "more" marker) and `send` (default one space) |
| `modes` | `enter_config`, `exit_config`, `validate`, `commit`, `abort`: lists of lines |
| `errors` | Regular expressions that mark a device error line |
| `ignore` | Regular expressions of lines to skip (clocks, counters) and to leave out of the fingerprint |
| `show` | How to read configuration and state (below) |
| `config` | How to write (below) |
| `leaves` | `sensitive: true` for leaves whose values are secrets |
| `command_timeout_ms` | Time limit of one command |

**`show` rules.** One rule per YANG path, no predicate in the path. Each has `path`, `command` and a
`parser`, which is one of:

- `regex_lines`: `pattern` with named groups (`(?P<name>...)`) or one group plus `leaf`. Each line
  that matches gives one row. Group names map to leaf names (underscores become hyphens).
- `table`: `columns` maps a column title to a leaf name. Columns are split with the offsets of the
  header line.
- `fsm`: a `template` in the line-by-line state machine style: `Value [Required,Filldown] NAME
  (regex)` lines, then states. A state `Start` is required. A rule is `^pattern ${NAME} ->
  action [NextState]`. Actions: `Next`, `Continue`, `Error`, `Record`, `NoRecord`, `Clear`,
  `Clearall`, or a pair such as `Next.Record`. A `Value` name becomes a leaf name in lower case with
  underscores turned into hyphens (`HOSTNAME` gives `hostname`).

**`config` rules.** One rule per YANG path: `key` (for a list), `create`, `delete`, `modify` (a map
from leaf name to lines) and `depends_on` (paths whose rules must run first). Lines are templates.
`{leaf}` is replaced by the value of a leaf of the entry or by a list key; `{value}` is the value of
the node itself; `{{` and `}}` give literal braces. A line whose placeholder has no value is left
out. A value with a control character is refused.

**Rollback** follows from the declaration:

- `modes.commit` not empty: native commit. `modes.validate` lines are sent first, then the `commit`
  lines. The adapter declares `atomic_commit`, so the guarantee is `transactional`. `modes.abort`
  is sent to drop a candidate.
- No `commit`, but some rule has an `inverse`: inverse commands. Guarantee `revertible
  (inverse_commands)`.
- Neither: no rollback. Guarantee `best-effort`.

An inverse is written per rule:

```yaml
config:
  - path: /example-cli-device:routes/route
    key: prefix
    create: ["ip route {prefix} {via}"]
    delete: ["no ip route {prefix}"]
    inverse: { create: ["no ip route {prefix}"], delete: ["ip route {prefix} {via}"] }
    depends_on: []
```

`inverse.create` undoes a creation; `inverse.delete` undoes a deletion.

A secret leaf is marked in `leaves`, so that its value is masked in plans and logs:

```yaml
leaves: { /example-cli-device:system/enable-secret: { sensitive: true } }
```

Be careful: NOS reads the configuration back after a commit and compares it with what it wrote. A
secret leaf that no `show` rule ever returns makes that comparison fail (see the limits in
[writing-an-adapter.md](writing-an-adapter.md), section 14).

Limits: the file is at most 2 MiB, at most 256 rules and expressions of at most 4096 characters.
The regular expression engine is a small bounded one: no lazy repetition, no look-around, no back
references.

### 2.3 Actions

An action is declared in the profile `settings.actions`, not in the declaration file:

```yaml
settings:
  declaration_file: /etc/nos/devices/example-cli.yaml
  yang_dir: /etc/nos/devices/yang
  actions:
    /example-cli-device:clear-counters:
      command: "clear counters {interface}"
      inputs: { interface: '[a-z0-9/]+' }
      output: '^cleared (?P<count>\d+) counters$'
```

Each input must match its regular expression in full. The output is built from the named groups of
`output`.

## 3. Built-in TL1 adapter

TL1 is a text protocol of commands such as `RTRV-...`, `ENT-...`, `ED-...` and `DLT-...` with an
identifier (AID) and a correlation tag (CTAG), and autonomous messages for alarms and events.

### 3.1 Profile

```yaml
name: example-tl1-device
brand: example
model: shelf-1
family: shelf
support_level: simulateur
transport:
  type: adapter
  package: example-tl1
  port: 22
  settings:
    mapping_file: /etc/nos/devices/example-tl1.yaml
    yang_dir: /etc/nos/devices/yang
    transport: ssh
    tid: SHELF1
    command_timeout_ms: 30000
  credential_refs:
    username: SHELF1_USER
    password: SHELF1_PASS
modules:
  source: adapter
```

| Setting | Meaning |
|---|---|
| `mapping_file`, `yang_dir` | Required. Absolute paths |
| `transport` | `ssh` (default) or `tcp`. **`tcp` sends the password in clear text** |
| `allow_cleartext` | Boolean. `false` refuses `transport: tcp` with a clear message. Write `true` to accept plain TCP on purpose. When the key is absent, `tcp` is still accepted but the server logs a warning each time the device connects (older profiles keep working) |
| `tid` | Target identifier written in every command (empty by default) |
| `command_timeout_ms` | 1 to 600000 (default 30000) |
| `keepalive_ms` | 10 to 3600000, idle traffic period (off by default) |
| `reconnect_initial_ms`, `reconnect_max_ms` | 1 to 3600000. After a loss of the session, the adapter logs in again by itself (while a keepalive is set or a notification stream is open). The first attempt waits `reconnect_initial_ms` (default 1000), each failed attempt doubles the wait, never above `reconnect_max_ms` (default 60000) |
| `actions` | Optional actions: `{"/module:name": {verb, aid, params, inputs, output}}` |

Any other setting is refused and the setting is named. The secret that holds the password is the one
named by `login.password_param` of the mapping, and the user name is the one of the credentials.

### 3.2 The mapping

```yaml
name: example-tl1
login: { verb: ACT-USER, user_param: username, password_param: password, logout: CANC-USER }
errors: { denied: DENY }
resources:
  - path: /example-tl1:ports/port
    key: aid
    retrieve: { verb: RTRV-PORT, aid: "", data: 'AID:name=,admin-state=,speed=' }
    create: { verb: ENT-PORT, aid: "{aid}", params: ["name={name}", "admin-state={admin-state}", "speed={speed}", "password={password}"] }
    modify: { verb: ED-PORT, aid: "{aid}", params: ["{param}={value}"] }
    delete: { verb: DLT-PORT, aid: "{aid}" }
leaves: { /example-tl1:ports/port/password: { sensitive: true } }
autonomous:
  - match: { code: '^REPT ALM' }
    kind: ALARM
    severity_from: atag_class
  - match: { code: '^REPT EVT CFG' }
    kind: CONFIG_CHANGE
ignore: ['^\s*TIME=']
```

The model (`yang/example-tl1.yang`):

```yang
module example-tl1 {
  yang-version 1.1;
  namespace "urn:example:tl1";
  prefix et;
  container ports {
    list port {
      key aid;
      leaf aid { type string; }
      leaf name { type string; }
      leaf admin-state { type string; }
      leaf speed { type uint32; }
      leaf password { type string; }
    }
  }
}
```

| Key | Meaning |
|---|---|
| `name` | Required, not empty |
| `login` | Required. `verb`, `user_param`, `password_param`, optional `logout` |
| `errors.denied` | If present, must be `DENY` |
| `resources` | One item per YANG **list**: `path`, `key` (a leaf of the list), `retrieve`, and optional `create`, `modify`, `delete` |
| `leaves` | `sensitive: true` marks leaves whose values are secrets |
| `autonomous` | Rules for messages that the device sends by itself: `match.code` (regular expression), `kind` (`ALARM`, `EVENT`, `CONFIG_CHANGE`, `STATE`), `severity_from: atag_class` |
| `ignore` | Regular expressions of lines to skip; they are also left out of the fingerprint |
| `keepalive` | Optional verb for idle traffic (default `RTRV-HDR`) |

`retrieve.data` is `AID-label:leaf=,leaf=`; it lists the leaves of a data line, which has the form
`AID,leaf=value,leaf=value`. Leaf names are the YANG leaf names. `retrieve.aid` cannot hold a
placeholder. In `create`, `modify` and `delete`, `aid` and each `params` entry are templates:
`{leaf}` and `{key}` give values, and in `modify` `{param}` and `{value}` give the changed leaf
and its value. `modify` sends one command per changed leaf. A `create` parameter whose leaf has
no value is left out. Verbs use letters, digits, `-` and `_` only. Every name is checked against
the YANG model when the device connects, and an error is raised before any command is sent.

The `password` leaf of the example is write-only: no `retrieve.data` returns it. NOS reads the
configuration back after a commit and compares. It ignores a leaf that the device did not show only
when the YANG model marks the leaf as sensitive: its type is a `crypt-hash` typedef or it carries
`nacm:default-deny-all` (see [transactions.md](transactions.md)). Mark such leaves in the model;
otherwise the commit fails (see the limits in [writing-an-adapter.md](writing-an-adapter.md),
section 14).

Behavior to know:

- TL1 has no transaction. `commit` sends the commands of the plan one at a time. If one is denied,
  the inverse commands of the accepted ones are sent in reverse order (`ENT` is undone by `DLT`, `ED`
  by `ED` with the old value, `DLT` by `ENT` with the old leaves). The guarantee is `revertible
  (inverse_commands)`.
- A `DENY` answer is a `REJECTED_BY_DEVICE` fault whose message holds the code. The effect is
  `Unchanged` if nothing was applied or everything was undone, `Modified` if something could not be
  undone, `Uncertain` after a timeout, a cut or a bad frame.
- Only one command is in flight at a time per device.
- Unsetting a leaf is refused, and there is no state data (`get_state` is not supported).
- The session is not reconnected by itself: the next call logs in again. A command that timed out
  is not sent again.
- Logs hold verbs and device names only, never a parameter, an AID or a password.

## 4. Generic REST adapter

The package `adapters/rest` manages any device with a JSON REST interface. Its mapping file says which
URLs to call and where each YANG leaf is in the JSON documents. The full description is in
`adapters/rest/README.md`. This is the example mapping of the repository
(`adapters/rest/mappings/example.yaml`, an invented inventory service):

```yaml
# Example correspondence file for the generic REST adapter using a project-authored synthetic service.
# base_url is a profile setting, not a file setting.
auth: bearer

resources:
  - path: /nos-rest-example:inventory/item
    key: id
    leaves:
      id: {pointer: /id, type: string, required: true}
      name: {pointer: /name, type: string}
      quantity: {pointer: /quantity, type: number}
    list:
      method: GET
      url: "{base_url}/items"
      read_pointer: /items
      success_codes: [200]
    get:
      method: GET
      url: "{base_url}/items/{id}"
      read_pointer: ""
      success_codes: [200]
    create:
      method: POST
      url: "{base_url}/items"
      body: '{"id": {id}, "name": {name}, "quantity": {quantity}}'
      success_codes: [201]
    replace:
      method: PUT
      url: "{base_url}/items/{id}"
      body: '{"name": {name}, "quantity": {quantity}}'
      success_codes: [200, 204]
    update:
      method: PATCH
      url: "{base_url}/items/{id}"
      body: '{"name": {name}, "quantity": {quantity}}'
      success_codes: [200, 204]
    delete:
      method: DELETE
      url: "{base_url}/items/{id}"
      success_codes: [200, 204]

pagination:
  style: link_header

fingerprint:
  source: etag
  url: "{base_url}/items"

state:
  - path: /nos-rest-example:service-state
    leaves:
      version: {pointer: /version, type: string}
    get:
      method: GET
      url: "{base_url}/status"
      read_pointer: ""

actions: []

notifications:
  style: poll
  url: "{base_url}/status"   # a poll needs a url: the adapter reads it and compares the value at read_pointer
  interval_s: 30
  read_pointer: ""

rollback: inverse
```

The profile:

```yaml
name: example-rest-device
brand: example
model: controller-1
family: controller
support_level: simulateur
transport:
  type: adapter
  package: rest
  port: 443
  settings:
    mapping: /etc/nos/devices/example-rest.yaml
    base_url: https://controller.example.net/api
    ca_file: /etc/nos/devices/controller-ca.pem
  credential_refs:
    token: CONTROLLER_TOKEN
modules:
  source: adapter
```

Settings of the package: `mapping` and `base_url` (required), `auth`, `token_url`, `timeout_s`
(default 10, at most 300), `ca_file`, `allow_insecure_http` and `verify_tls` (only `true` is
accepted). Credentials by scheme: `basic` needs the user name and the secret `password`; `bearer`
needs the secret `token`; `oauth2_client_credentials` needs the secrets `client_id` and
`client_secret`.

Summary of the mapping keys (unknown keys and YAML aliases are refused):

| Key | Meaning |
|---|---|
| `auth` | `none`, `basic`, `bearer`, `oauth2_client_credentials` |
| `rollback` | `inverse` (default), `snapshot` or `none`. This becomes the adapter rollback strategy |
| `resources` | Configuration data: `path`, `key`, `leaves` and the operations `list`, `get`, `create`, `replace`, `update`, `delete` |
| `state` | Read-only data: operations `list` and `get` |
| `actions` | `path`, `method`, `url`, `body`, `read_pointer`, `success_codes` |
| `pagination` | `style`: `link_header`, `cursor` or `offset`, with their options |
| `fingerprint` | `source`: `etag`, `header`, `body_pointer` or `hash` |
| `notifications` | `style`: `poll` or `sse`, `url` (required: a poll reads it, a stream follows it), `interval_s`, `read_pointer` |

An operation has `method`, `url` (it must start with `{base_url}`), `body`, `read_pointer`,
`headers` and `success_codes` (default `[200]`). Every request goes to the origin of `base_url`; HTTP
redirects are never followed. `adapters/rest/README.md` gives the complete rules, including the
fault mapping, retries and the OAuth 2 behavior.

## 5. Built-in RESTCONF adapter

The built-in `restconf` adapter manages a device that exposes RESTCONF (RFC 8040) and needs no
mapping file: the models come from the `yang/` directory of the package and the data is read as
RFC 7951 JSON. TLS is mandatory.

```yaml
name: example-restconf-device
brand: example
model: gateway-1
family: gateway
support_level: simulateur
transport:
  type: adapter
  package: example-restconf
  port: 443
  settings:
    auth: basic
    tls:
      ca_file: /etc/nos/devices/gateway-ca.pem
    use_yang_patch: auto
    timeouts:
      request_seconds: 30
  credential_refs:
    username: GATEWAY_USER
    password: GATEWAY_PASS
modules:
  source: adapter
```

| Setting | Meaning |
|---|---|
| `auth` | Required: `basic`, `bearer` or `mtls` |
| `tls.ca_file` | File with the certificates to trust |
| `tls.pinned_sha256` | SHA-256 pin of the device certificate (used if both are given) |
| `tls.client_cert_file` | Client certificate, for `mtls` |
| `root` | RESTCONF root (default found by discovery, else `/restconf`) |
| `use_yang_patch` | `auto` (default), `always` or `never` |
| `timeouts.request_seconds` | 1 to 3600 |
| `event_stream` | Notification stream (default `/streams/NETCONF/JSON`) |

One of `tls.ca_file` and `tls.pinned_sha256` is required. Credentials: `username` and `password` for
`basic`, `token` for `bearer`, `private_key` for `mtls`. Each write carries the `ETag` read at
`prepare` as `If-Match`; a changed device gives a `Conflict`. If the server supports YANG-patch
(RFC 8072), the edits leave in one atomic request and the guarantee is `transactional`; otherwise
there is one request per edit with undo requests, and the guarantee is `revertible
(inverse_commands)`.

## 6. SNMP

The package `adapters/snmp` manages devices with SNMP v1, v2c and v3. YANG models and map files are
generated from MIB files with `nos-snmp-mib2yang`:

```sh
nos-snmp-mib2yang --mib-dir DIR --mib NAME --out DIR
nos-snmp-mib2yang --mib-dir DIR --mib NAME --init-package DIR --name NAME
```

`--mib-dir` can be given several times (imported MIBs are read from these directories).
`--out` writes `yang/*.yang` and `mappings/*.map.json`. `--init-package` writes a whole adapter
package (manifest, launcher, README) with `--name` (lower case letters, digits and hyphens).
`--module-name` chooses the YANG module name. The same MIB always gives the same bytes. Exit codes:
0 done, 2 usage error or invalid MIB, 3 internal error.

The map file says, for each YANG leaf, the object identifier (OID), the SMI type, the access and the
enumerations. This is the example of the repository, generated from an invented MIB under an
experimental OID tree (`adapters/snmp/mappings/nos-snmp-example.map.json`):

```json
{
  "format": 1,
  "mib": "NOS-SNMP-EXAMPLE-MIB",
  "yang_module": "nos-snmp-example",
  "nodes": [
    {
      "path": "/nos-snmp-example:example-objects",
      "kind": "scalars",
      "oid": "1.3.6.1.3.99999.1",
      "columns": [
        {
          "leaf": "example-host-name",
          "oid": "1.3.6.1.3.99999.1.1",
          "smi_type": "DisplayString",
          "access": "read-write",
          "sensitive": false
        },
        {
          "leaf": "example-location",
          "oid": "1.3.6.1.3.99999.1.2",
          "smi_type": "DisplayString",
          "access": "read-write",
          "sensitive": false
        }
      ]
    },
    {
      "path": "/nos-snmp-example:example-objects/example-if-entry",
      "kind": "table",
      "oid": "1.3.6.1.3.99999.1.3.1",
      "index": [
        "example-if-index"
      ],
      "rowstatus": "1.3.6.1.3.99999.1.3.1.5",
      "columns": [
        {
          "leaf": "example-if-index",
          "oid": "1.3.6.1.3.99999.1.3.1.1",
          "smi_type": "Integer32",
          "access": "not-accessible",
          "sensitive": false
        },
        {
          "leaf": "example-if-name",
          "oid": "1.3.6.1.3.99999.1.3.1.2",
          "smi_type": "DisplayString",
          "access": "read-create",
          "sensitive": false
        },
        {
          "leaf": "example-if-mtu",
          "oid": "1.3.6.1.3.99999.1.3.1.3",
          "smi_type": "Integer32",
          "access": "read-create",
          "sensitive": false
        },
        {
          "leaf": "example-if-admin",
          "oid": "1.3.6.1.3.99999.1.3.1.4",
          "smi_type": "INTEGER",
          "access": "read-create",
          "sensitive": false,
          "enum": {
            "up": 1,
            "down": 2
          }
        },
        {
          "leaf": "example-if-row-status",
          "oid": "1.3.6.1.3.99999.1.3.1.5",
          "smi_type": "RowStatus",
          "access": "read-create",
          "sensitive": false,
          "enum": {
            "active": 1,
            "notInService": 2,
            "notReady": 3,
            "createAndGo": 4,
            "createAndWait": 5,
            "destroy": 6
          }
        },
        {
          "leaf": "example-if-secret",
          "oid": "1.3.6.1.3.99999.1.3.1.6",
          "smi_type": "OCTET STRING",
          "access": "read-create",
          "sensitive": true
        },
        {
          "leaf": "example-if-in-octets",
          "oid": "1.3.6.1.3.99999.1.3.1.7",
          "smi_type": "Counter64",
          "access": "read-only",
          "sensitive": false,
          "state": true
        }
      ]
    }
  ],
  "notifications": [
    {
      "name": "example-link-change",
      "oid": "1.3.6.1.3.99999.2.1",
      "kind": "event",
      "severity": "indeterminate",
      "payload": [
        "1.3.6.1.3.99999.1.3.1.2",
        "1.3.6.1.3.99999.1.3.1.4"
      ]
    }
  ]
}
```

Fields:

- `nodes[].kind` is `scalars` or `table`. A table has `index` and optionally a `rowstatus` OID, used to
  create and delete rows (`create_and_go` or `create_and_wait`, chosen by the `row_creation` setting).
- `columns[]` has `leaf`, `oid`, `smi_type`, `access`, `sensitive` (a secret that is never read back
  or logged), optional `enum` (names to numbers) and `state: true` for read-only data (`config
  false`).
- `notifications[]` becomes traps and informs: `name`, `oid`, `kind` (`event`, `alarm`,
  `config-change`, `state`), `severity` and the OIDs of the objects joined to the trap (`payload`).

A profile for a device polled with v2c:

```yaml
name: example-snmp-device
brand: example
model: radio-1
family: radio
support_level: simulateur
transport:
  type: adapter
  package: snmp
  port: 161
  settings:
    version: v2c
    models: [nos-snmp-example]
    trap_listen: "192.0.2.10:162"
  credential_refs:
    community: RADIO1_COMMUNITY
    trap_community: RADIO1_TRAP_COMMUNITY
modules:
  source: adapter
```

`credential_refs` names environment variables; the secrets themselves stay out of the profile. The
settings table (`version`, `timeout_s`, `retries`, `models`, `change_indicator_oid`, `row_creation`,
`allow_weak_crypto`, `trap_listen`, ...) and the SNMPv3 credentials are in `adapters/snmp/README.md`.

SNMP has no atomic transaction. The guarantee is `revertible (inverse_commands)`: `prepare` validates
and reads the current values, `commit` sends `SET` requests in blocks, and `revert` writes the
previous values back. The SNMP adapter uses UDP only.
