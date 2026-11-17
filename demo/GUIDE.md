# NOS local demo

This demo starts the server and three simulated routers (`pe-paris`, `pe-lyon`,
`pe-lille`). It recreates the certificates and the data at every start.
The `demo` / `demo` account is public and reserved for this local demo: do not
reuse it elsewhere and do not expose its ports on a public network.

## Start

From the repository root, with Rust, OpenSSL and the SSH tools installed:

```sh
CARGO_BUILD_JOBS=3 demo/demarrer.sh
```

The script compiles the two binaries, starts the routers, registers the three
devices, runs `sync-from`, then starts the server. It prints the ports,
the demo credentials and the path of the logs. To open the CLI:

```sh
ssh -o PubkeyAuthentication=no -p 12024 demo@127.0.0.1
```

Type `demo` at the password prompt. `?` displays help. In the CLI,
device operations can be run while the server stays
up:

```text
devices device pe-paris check-sync
devices device pe-paris sync-from
devices device pe-paris compare-config
```

These commands have been supported by the interactive CLI since WP829. The
startup test checks the initial `sync-from` of the three routers; the
commands above are a manual walk-through and their output depends on the
changes made since startup.

RESTCONF is available at
`https://127.0.0.1:18888/restconf/data/nos-server:system-state/status`:

```sh
curl --cacert "/tmp/nos-demo-$(id -u)/ca.pem" -u demo:demo \
  https://127.0.0.1:18888/restconf/data/nos-server:system-state/status
```

## Container

The human build-and-verify bench is:

```sh
bash demo/conteneur/test-demo.sh
```

It builds the image from the repository root, runs the checks, then
removes its container, its image and its temporary files. To start
the demo in interactive mode:

```sh
demo/docker.sh
```

The full Docker output is not exercised in this clone; see
`agentwork/reports/wp835.md`.

## Stop

```sh
demo/arreter.sh
```

The script stops the server and the simulators. The local files remain
in `/tmp/nos-demo-$(id -u)` and can be deleted manually.
