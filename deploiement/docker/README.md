# Docker image of `nos-server`

## Build

From the repository root:

```sh
docker build -t nos-server:essai -f deploiement/docker/Dockerfile .
```

The first stage compiles the workspace in release mode. The runtime image contains
the binary, Python 3.12, `grpcio` 1.85.1, `protobuf` 7.36.2 and the local
`ncs` package. No device package, configuration file, certificate, key or
credential is added to the image. The user is `nos` (non-zero system UID).

The base image references currently use version tags.
The spec asks for `@sha256` registry digests; this value must be
pinned by the orchestrator from an approved registry before publication.

## Starting a node

Mount a J4/J6 configuration file at `/etc/nos/config.yaml` and the
certificates at the paths it declares. The `/var/lib/nos` volume keeps the
data. Example launch (the certificate files are created outside the
image):

```sh
docker run --rm \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 -p 830:830 -p 2024:2024 -p 9464:9464 \
  nos-server:essai
```

The service ports are RESTCONF/JSON-RPC over HTTPS (`8888`), NETCONF over SSH (`830`)
and CLI over SSH (`2024`). Prometheus listens on `9464`. Port `9333` is reserved for
replication in the J8 topology; no Raft transport is wired into the
binary of this checkout.

The `nos-server --version` command is not implemented yet. To inspect
the binary, use `nos-server servir --help` or `nos-server --help`.

## Three-process topology

`compose-grappe.yaml` describes three processes on a private network, with one
volume per instance. It is not a replicated cluster: the module
`crates/nos-server/src/cluster.rs` is empty in this revision and no
election, replication or failover is available. Launching this file therefore does not prove
the availability scenarios required by WP821.

The test certificates must be generated locally by
`test-image.sh`; they stay in a temporary directory and are never
included in the image. Do not use this test configuration in production.

## Update

Rebuild the image with an explicit version tag, check the
new binary, back up the data volume, then restart the service.
The configuration and certificate mounts remain managed by the operator.
