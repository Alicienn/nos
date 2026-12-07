# Installation

## Requirements

| Item | Detail |
|---|---|
| System | Linux x86_64 or arm64, or WSL2. Native Windows is not supported |
| Rust | 1.99.1, pinned by `rust-toolchain.toml` (with `rustfmt`, `clippy`, `llvm-tools-preview`) |
| System tools | `cmake` and `clang` (to build libyang 3), `protobuf-compiler` (gRPC) |
| Python | 3.12 with `grpcio` and `protobuf`, only for the Python services of NSO packages and for Python adapters |

On Debian or Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends cmake clang protobuf-compiler
rustup toolchain install
```

`rustup toolchain install`, run at the root of the repository, installs the version requested by
`rust-toolchain.toml`.

## Build

```sh
cargo build --release -p nos-server
```

The binary is `target/release/nos-server`. The first build is long: it compiles libyang.

To check only that everything compiles:

```sh
cargo check --workspace --all-targets
```

## Docker image

```sh
docker build -t nos-server:trial -f deploiement/docker/Dockerfile .
```

The image contains the binary, `docker-entrypoint.sh`, Python 3.12, `grpcio`, `protobuf` and the local Python
package `ncs`. It contains no device package, configuration file, certificate, key or credential. The process runs
as the `nos` user with `WORKDIR /var/lib/nos` and `NOS_DONNEES=/var/lib/nos`.

Without arguments, `docker-entrypoint.sh` starts `nos-server serve --config /etc/nos/config.yaml --data /var/lib/nos`:

```sh
docker run -d --name nos \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 -p 830:830 -p 2024:2024 -p 9464:9464 \
  nos-server:trial
```

| Port | Use |
|---|---|
| 8888 | RESTCONF and JSON-RPC (HTTPS, probed by container `HEALTHCHECK`) |
| 830 | NETCONF (SSH) |
| 2024 | Interactive CLI (SSH) |
| 9464 | Prometheus metrics (optional) |

- The container `HEALTHCHECK` probes TCP `127.0.0.1:8888` (with fallback to `9464`), so the container becomes
  `healthy` even when `metrics` is omitted from `config.yaml`.
- If you publish `-p 9464:9464` and bind `metrics.address: 0.0.0.0:9464`, set either `metrics.tls: true` (HTTPS
  using the RESTCONF certificate and key) or `metrics.allow_non_loopback: true` (plaintext HTTP on an isolated
  container network).
- CLI flags and subcommands can be run directly (`docker run --rm nos-server:trial --version`) or against the
  running daemon (`docker exec nos nos-server --config /etc/nos/config.yaml packages list`, routed via
  `server.control_socket`).

The `/var/lib/nos` volume keeps the data. More details: `deploiement/docker/README.md`.

## First start

The server is used in two ways:

- **as one-shot commands**: `nos-server device r1 sync-from`. Each command opens the store, does its work
  and returns;
- **as a daemon**: `nos-server serve --config config.yaml`. The server opens its RESTCONF, JSON-RPC, NETCONF
  and CLI entry points and stays in service.

### 1. Choose the folders

| Folder | Option | Variable | Default |
|---|---|---|---|
| Data (store, history) | `--data` | `NOS_DONNEES` | `./nos-donnees` |
| Device profiles | `--profiles` | `NOS_PROFILS` | `./profils` |
| YANG schema cache | `--schema-cache` | `NOS_CACHE_SCHEMAS` | outside the repository |

The schema cache is refused if it is inside the repository: it receives the YANG models downloaded from the
devices, which must never enter git.

### 2. Provide the master key

Device credentials are encrypted on disk. The master key (32 bytes, base64) is read from `NOS_CLE_MAITRESSE`, or
from the file named by `NOS_CLE_MAITRESSE_FICHIER`. That file stays outside the repository.

```sh
head -c 32 /dev/urandom | base64 > ~/nos-master-key
chmod 600 ~/nos-master-key
export NOS_CLE_MAITRESSE_FICHIER=~/nos-master-key
```

### 3. Declare a device

No option takes a secret. You give the **name** of the environment variables that hold the user and the
password; the server reads them when it connects.

```sh
export NOS_R1_UTILISATEUR=admin
export NOS_R1_MOT_DE_PASSE='...'

nos-server device r1 add \
  --host 192.0.2.10 --port 830 \
  --profile nokia-sros \
  --host-fingerprint <sha256-of-the-host-key> \
  --var-user NOS_R1_UTILISATEUR \
  --var-password NOS_R1_MOT_DE_PASSE
```

### 4. Read, plan, apply

```sh
nos-server device r1 load-models   # downloads the YANG models of the device
nos-server device r1 sync-from         # reads its configuration
nos-server device r1 show-config       # shows the copy kept by the server
nos-server device r1 plan --set "/ex-conf:conf/description=new"
nos-server device r1 apply --set "/ex-conf:conf/description=new" --message "trial"
```

### 5. Start the daemon

The daemon needs a configuration file, a TLS certificate and an SSH host key. See
[Configuration](configuration.md).

```sh
nos-server --verify-config config.yaml   # checks the file without starting
nos-server serve --config config.yaml
```

Create the first user before opening a session:

```sh
nos-server user add admin --password-stdin
```

## Trying it without a device

`nos-testkit` provides a simulated device, reachable over NETCONF on SSH:

```sh
export NOS_SIM_UTILISATEUR=admin
export NOS_SIM_MOT_DE_PASSE='...'
cargo run -p nos-testkit --bin nos-sim -- --listen 127.0.0.1:8300 --name r1
```

Useful options: `--initial-config <file.xml>`, `--schema <file.yaml>`, `--without-candidate`,
`--behaviors <file.yaml>` (slowness, failures), `--fleet <n> --port-base <p>` (several devices).

## Published versions

No version is published yet. On each `v*` tag, the `release.yml` workflow builds the `x86_64` and `aarch64`
binaries, a component list (CycloneDX SBOM) and `cosign` signatures, then creates a draft GitHub release that a
human reviews. How to verify a release is described in `outils/ci/README.md`.
