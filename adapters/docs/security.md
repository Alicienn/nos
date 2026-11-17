# Security of adapters

This page says what protects NOS from an adapter and from a device, what does not, and what you
must do as the author of an adapter. Read it before you give an adapter to anyone.

See also [writing-an-adapter.md](writing-an-adapter.md), [protocol-v1.md](protocol-v1.md) and
[transactions.md](transactions.md).

## 1. Threat model

NOS runs adapters that anybody can write. It treats **all data from an adapter and from a device as
untrusted**: texts, JSON, sizes, counts, timing. It also assumes that an adapter can have bugs.

What NOS protects against:

- an adapter that sends oversized, malformed or hostile data (limits, validation, sanitization);
- another local program that tries to talk to an adapter (private socket, token);
- a secret leaking through a profile, a log, an error, a plan or an environment variable;
- an adapter that lies about a device: NOS validates the data against the YANG model of the adapter
  before it stores it, and reads the device back after a commit.

What NOS does **not** protect against:

- **A malicious process adapter running with the rights of the NOS server.** A process adapter is a
  separate process, not a sandbox. It runs as the same user as NOS, can read the files that user can
  read, and can open network connections. Process separation limits mistakes and gives a clean
  restart; it does not contain an attacker. Install only adapters you trust.
- **A built-in adapter** (`cli`, `tl1`, `restconf`) runs **inside the NOS process**, with no
  isolation at all. Only adapters shipped with NOS are built in. A bug in one is a bug in NOS.
- **Clear-text transport chosen by the operator** (see section 4).
- A model or a mapping that exposes a secret as a readable leaf: if a leaf can be read, NOS stores
  its value in the configuration copy.

## 2. What NOS controls on your behalf

| Control | What it does |
|---|---|
| Private socket | The directory `<state_directory>/adapters` is created with mode `0700` (a symbolic link, wrong owner or wrong mode is refused), the socket has mode `0600`, no TCP port is opened |
| Launch token | A random 256-bit token (64 hexadecimal characters) per launch, sent in the `nos-adapter-token` metadata of every call; the adapter compares it in constant time |
| Clean launch | No shell. `env_clear()`; only `PATH`, `LANG`, `NOS_ADAPTER_*` and the literal `runtime.env` values. Secrets of the NOS process never reach the adapter |
| Restricted `runtime.env` | Names with `PASS`, `SECRET`, `TOKEN` or `KEY`, `NOS_ADAPTER_*`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH` are refused; only `$PACKAGE_DIR` is expanded |
| Credentials | Profiles hold only environment variable names (`credential_refs`). Values are read when `Connect` is called and sent only in `ConnectRequest`. They are not clonable, are zeroed when dropped and print as `***` |
| Limits | 16 MiB per message, 4096 bytes per path, 100 000 changes, bounded texts (see [protocol-v1.md](protocol-v1.md)) |
| Sanitization | Control and format characters are replaced, texts are cut at their limit, known secrets and the token become `***` |
| Output capture | `stdout` and `stderr` of the adapter are read line by line, limited in size and rate, sanitized and stripped of the token |
| Validation | Every configuration, state and notification payload is validated against the YANG model of the adapter before it enters the store or the event bus |
| Supervision | A health check every 10 s; a hung process is killed and restarted with a growing delay; after 5 failed starts it is given up |
| Memory | An optional `RLIMIT_DATA` of at least 512 MiB can be applied to a process adapter |
| Best-effort refusal | A device that cannot be undone is refused in a transaction unless the operator allows it |

## 3. Rules for the author of an adapter

1. **No secret in any file you ship.** Not in `adapter.yaml`, not in the YANG model, not in a mapping
   or declaration, not in a test fixture. The package must not mention a password, token or key.
   Test values must be random values made at run time.
2. **No secret in any output.** Never put a secret, or text that holds one, in a log, a fault
   message, a plan step, a warning, a notification, a fingerprint or an exception text. Mark a plan
   step `sensitive=True` when it holds a secret value; NOS then shows `***`. The Python SDK masks
   the secrets it received in `connect`, but do not rely on that: keep them out in the first
   place.
3. **Resolve secrets late, hold them briefly.** Use `credentials.secret("...")` inside `connect`.
   Do not write them to disk. Do not keep them in module-level variables.
4. **Send short, clean texts.** Faults at most 1024 bytes, plan steps 4096 bytes, no control
   characters. Do not forward a device banner or error page unfiltered. A device can put anything
   in it.
5. **Respect the limits.** Bound every read from the device: the size of a response, the number of
   entries, the depth of nesting, the number of pages. Refuse above the limit instead of allocating.
   Do not follow redirects blindly, especially with credentials.
6. **Do not change anything in `prepare`.** A dry run is a promise to the operator.
7. **Check what you send.** Build device commands from templates and escape values. Refuse a value
   that holds a control character or a command delimiter. Do not pass NOS data to a shell. Never
   build a shell command from a path or a leaf value.
8. **Verify the peer.** Use TLS with certificate and host name verification. Do not offer an option
   that turns verification off. Pin an SSH host key. If you must support a lab shortcut, make it an
   explicit, named, off-by-default setting, as `allow_insecure_http` and `allow_telnet` are.
9. **Report the effect honestly.** After a failed write, `Unchanged`, `Modified` or `Uncertain`
   must match what you know. Do not say `Unchanged` when you do not know.
10. **Use your own models.** Do not copy a manufacturer's YANG model or MIB into the repository.
    Dependencies of Python adapters must have permissive licenses.

## 4. Clear-text transports

Some devices only speak protocols that send secrets in the clear. NOS lets you use them, but not by
accident, and you should know the risk:

- **Telnet** (built-in `cli` adapter, `transport: telnet`) is refused unless the profile also sets
  `allow_telnet: true`. The user name, the password and all commands cross the network in clear
  text. Use it only on an isolated management network.
- **TL1 over plain TCP** (built-in `tl1` adapter, `transport: tcp`) sends the login command, with
  the **password in clear text**. `allow_cleartext: true` accepts it on purpose and
  `allow_cleartext: false` refuses it. For now a profile without the key is still accepted, with a
  warning in the log each time the device connects. Prefer `transport: ssh` (the default).
- **SNMP v1 and v2c** send the community string in clear text over UDP. Use SNMPv3 with
  authentication and privacy when the device allows it. Weak algorithms (MD5, SHA-1, DES) need the
  explicit setting `allow_weak_crypto: true`.
- **REST over HTTP** is refused unless `allow_insecure_http: true` is set. RESTCONF requires TLS and
  has no option to skip verification (`tls.ca_file` or `tls.pinned_sha256` is required).

## 5. What an operator should check

- Install adapters only from a source you trust and review their code. A process adapter has the
  rights of the NOS server.
- Keep the adapters directory writable only by administrators. A package in this directory is run
  by NOS.
- Give the NOS process only the environment variables it needs for `credential_refs`.
- Use the least privileged account on the device that can do the job (read-only for `sync-from`
  if you do not write).
- Keep clear-text devices on an isolated management network.

## 6. Known limits

- A process adapter is not sandboxed (section 1).
- A password sent by TL1 over TCP or by Telnet travels in clear text.
- A sensitive leaf that the adapter never reads back is ignored by the read-back after a commit,
  as long as the model marks it (type `crypt-hash`, or `nacm:default-deny-all`); it is then not kept
  in the store. An unmarked leaf that is never read back cannot be committed on an adapter device:
  after the commit NOS reads the configuration back and compares it with what it wrote. This
  limit protects secrets from appearing in the store, but it means a write-only secret needs a
  different design (see [writing-an-adapter.md](writing-an-adapter.md), section 14).
- The built-in `cli` and `tl1` adapters over SSH need the host key fingerprint. The server passes the
  one recorded in the device inventory (the same one NETCONF uses); a device without a recorded
  fingerprint, or with a wrong one, is refused, because an unknown host key is never trusted.
- Notification and log texts are sanitized, but the content of a notification payload that is valid
  for the model is stored as it is. Do not put secrets in notifications.
