# gnmi (built-in adapter)

Southbound gNMI for devices whose profile has `transport: type: gnmi` (for example
`profiles/arista-eos`). The adapter runs inside the NOS process (`runtime.type: builtin`,
`kind: gnmi`); there is no child process.

Enable it by putting this directory in the `adapters` packages directory of the daemon
configuration. A profile with a gNMI transport is then routed to it automatically: the port,
encoding, origin, read paths and required models come from the profile, the user and password
come from the environment variables named in the inventory entry of the device, and the TLS
certificate is pinned with the hexadecimal SHA-256 fingerprint stored in the inventory entry
(`fingerprint_host`; an optional `sha256:` prefix and `:` separators are accepted).

Without this package a device with a gNMI profile is refused with an explicit error: it is no
longer silently handled as a NETCONF device.

Put the YANG modules of the devices (OpenConfig, vendor) in `yang/`: they are the schema NOS
uses for the device configuration.

How it writes: one gNMI `Set` per transaction (deletions, replacements, updates: atomic on the
device). `prepare` reads the current values, so unchanged values produce no operation and the
previous values are kept to build `Revert`. `commit` re-reads the touched values and refuses to
write (conflict) when they changed since `prepare`. `Subscribe` and actions are not offered by
this adapter.

Settings (derived from the profile; set them by hand only for a package of your own): `tls`
(`pinned_sha256` or `ca_file`, optional `server_name`), `origin`, `read_paths`,
`required_models`, `target`, `encoding` (`json_ietf` only), `timeouts`
(`connect_seconds`, `request_seconds`).
