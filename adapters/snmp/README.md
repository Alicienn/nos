# SNMP adapter

A NOS southbound adapter for devices that are managed with SNMP. One process serves many devices, with one session
per device. Objects of the device are exposed through YANG models that are generated from MIB files.

## What it does

- Reads configuration and state with SNMP v1, v2c and v3 (`GET`, `GETNEXT`, and `GETBULK` on v2c and v3).
- Writes configuration with `SET`, as a transaction: values are checked and the previous values are read first,
  and the revert token holds those previous values.
- Receives traps and informs (v1, v2c, v3) and gives them to NOS as notifications.
- Uses no SNMP library: the protocol codec is part of the package, so the only dependencies are `grpcio`,
  `protobuf` and `cryptography` (used for AES and DES in SNMPv3).

## Install

The package is a directory (`adapter.yaml`, `bin/nos-snmp-adapter`, `nos_snmp/`, `yang/`, `mappings/`). NOS starts
`bin/nos-snmp-adapter` itself and passes `NOS_ADAPTER_SOCKET` and `NOS_ADAPTER_TOKEN`. The launcher finds the
Python SDK (`adapters/sdk-python`) next to the package. `NOS_SNMP_PACKAGE_DIR` can point to another package directory
that holds the models.

## Settings

`settings` is validated when a device connects; an unknown key or a bad value is refused with a validation fault.

| Key | Type | Default | Effect |
|---|---|---|---|
| `version` | string | required | `v1`, `v2c` or `v3`; chooses which credentials are expected |
| `timeout_s` | number | 5 | time to wait for an answer |
| `retries` | integer | 2 | number of retransmissions |
| `max_repetitions` | integer | 25 | block size of `GETBULK` |
| `max_varbinds_per_pdu` | integer | 20 | maximum number of values in one `SET` |
| `max_walk_varbinds` | integer | 100000 | cap on the values read by one operation (protects memory) |
| `models` | list | all models of the package | YANG modules to serve |
| `change_indicator_oid` | string | empty | object that changes when the configuration changes; used as the fingerprint |
| `row_creation` | string | `create_and_go` | `create_and_go` or `create_and_wait` to create a table row |
| `allow_weak_crypto` | boolean | false | true allows MD5, SHA-1 and DES |
| `context_name` | string | empty | SNMPv3 context |
| `trap_listen` | string | empty | `"ipv4:port"` where traps are received; empty means no listener |
| `trap_sources` | list | the device address | IPv4 addresses that may send traps for this device |
| `trap_kinds` | list | empty | `"<kind>:<trap oid>"` items that force the kind of a trap (`event`, `alarm`, `config-change`, `state`) |
| `config_change_traps` | boolean | false | true: a `config-change` trap gives a `CONFIG_CHANGE` notification, false: an `EVENT` |

## Credentials

`credential_refs` name the secrets that NOS gives to the adapter. They are never logged, never put in a fault, a
notification or a `repr`.

| Reference | Used with | Meaning |
|---|---|---|
| `community` | v1, v2c | community used to poll the device |
| `username` | v3 | USM user name (at most 32 bytes) |
| `auth_key` | v3 | authentication pass phrase (8 to 1024 bytes) |
| `priv_key` | v3 | privacy pass phrase; needs `auth_key` |
| `auth_protocol` | v3, optional | `sha256` (default), `sha224`, `sha384`, `sha512`, and with `allow_weak_crypto` `sha1`, `md5` |
| `priv_protocol` | v3, optional | `aes128` (default), `aes192`, `aes256`, and with `allow_weak_crypto` `des` |
| `trap_community` | optional | community that v1 and v2c traps of this device must carry; when absent it is not checked |

## Generate a model from a MIB

    nos-snmp-mib2yang --mib-dir DIR --mib NAME --out DIR
    nos-snmp-mib2yang --mib-dir DIR --mib NAME --init-package DIR --name NAME

The converter writes a YANG module and a map file `mappings/<module>.map.json` that gives, for each YANG leaf, the
OID, the SMI type, the access and the enumerations. Notifications of the MIB become the `notifications` entries of
the map: name, OID, `kind`, `severity` and the OIDs of the objects joined to the trap (`payload`). The same MIB
always gives the same bytes. A package for a device is made of the launcher, `adapter.yaml`, `yang/` and `mappings/`;
list the modules to serve in `models`. The files in `mibs/`, `yang/` and `mappings/` of this package are an invented
example under the experimental OID tree `1.3.6.1.3.99999`.

## Traps and informs

Set `trap_listen` (for example `"192.0.2.10:162"`; ports below 1024 need the right to bind them). Devices that use
the same text share one UDP socket, which is closed with the last of those devices. The socket is bound to the given
address only.

Reception, in this order:

1. A datagram from an address that no device lists in `trap_sources` (or, when that list is empty, the connect
   address) is dropped and counted; nothing is sent back.
2. Each source has a token bucket (`RATE_BURST`, `RATE_PER_SECOND` in `nos_snmp/traps.py`); a flood from one
   source does not starve the others.
3. A datagram is never read beyond `MAX_PACKET_BYTES`; a larger one is malformed.
4. v1 and v2c: if the device has the secret `trap_community`, the community must match. v3: the user, security level
   and digest must be those of the device (keys are localized to the engine identifier found in the message); an
   authenticated message that is older than the last one seen from that engine, by more than 150 seconds, is dropped.
   Traps of any version are accepted whatever version is used to poll the device.
5. An inform is acknowledged with a Response PDU that carries the same varbinds; each retransmission is
   acknowledged, and only the first is delivered (key: source address and request identifier).
6. The notification is queued. The queue is bounded (`QUEUE_SIZE`); when it is full the oldest notification is
   dropped and counted. The stream of notifications ends when the last device that has a listener disconnects.

Translation: a v1 trap becomes a v2 notification as RFC 3584 section 3 says (generic traps map to
`1.3.6.1.6.3.1.1.5.<n+1>`, enterprise-specific ones to `<enterprise>.0.<specific>`). The trap OID is looked up in the
`notifications` of the models of the device:

- Mapped trap: `payload_json` is `{"<module>:<name>": {"<leaf>": value}}`, one leaf per object named in `payload`
  (enumerations by name, sensitive objects left out). The `kind` is the one in the map unless `trap_kinds` says
  otherwise. The severity is a name or the OID of a varbind that holds a number from 0 to 5; otherwise `WARNING`.
- Unmapped trap: an `EVENT` with severity `WARNING`; the payload is `{"trap-oid": ..., "varbinds": {oid: value}}`
  with short texts without control characters.

`native_text` holds only the trap OID. The adapter keeps counters (`received`, `unknown_source`, `malformed`,
`auth_failed`, `duplicates`, `rate_limited`, `overflow`, `delivered`), which are available to tests through
`SnmpAdapter.trap_counters()`.

## Transactional guarantees

`atomic_commit` is false: SNMP has no atomic transaction across several `SET` requests. What the adapter does:

- `prepare` validates every change (access, type, range, length, enumeration) and reads the current values;
  nothing is sent.
- `commit` sends the `SET`s in blocks of `max_varbinds_per_pdu`; if a later block fails, the blocks already
  applied are written back and the error is reported with its effect.
- `revert` writes the previous values back from the revert token; reverting twice with the same token is a success
  and sends nothing the second time.
- The fingerprint is the value of `change_indicator_oid` when set, otherwise a hash of the configuration.

## Known limits

- SNMP runs over UDP only: no SNMP over TCP, TLS or DTLS (RFC 6353 is not supported).
- `GETBULK` is not used with v1 (the adapter walks with `GETNEXT`).
- Table rows are created with `RowStatus` only (`create_and_go` or `create_and_wait`).
- Traps: IPv4 only; no per-device time window for v1 and v2c; for v3, replay protection is the 150-second rule above
  and the inform request identifier, not a full RFC 3414 time synchronization.
- Notification text is bounded: at most 128 varbinds per packet and 256 characters per text.

## Example profile

A device polled with v3 (authentication and privacy) that sends traps to this host:

    settings:
      version: v3
      timeout_s: 3
      retries: 1
      models: [nos-snmp-example]
      change_indicator_oid: 1.3.6.1.2.1.1.3.0
      trap_listen: "192.0.2.10:162"
      trap_sources: ["192.0.2.55"]
      trap_kinds: ["alarm:1.3.6.1.3.99999.2.2"]
      config_change_traps: true
    credential_refs:
      username: nos-manager
      auth_key: snmp-auth-key
      priv_key: snmp-priv-key

A device polled with v2c:

    settings:
      version: v2c
      models: [nos-snmp-example]
      trap_listen: "192.0.2.10:162"
    credential_refs:
      community: snmp-community
      trap_community: snmp-trap-community

The values on the right of `credential_refs` are names of secrets held by NOS, not the secrets themselves.
