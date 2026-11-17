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

The image contains the binary, Python 3.12, `grpcio`, `protobuf` and the local Python package `ncs`. It contains
no device package, configuration file, certificate, key or credential. The process runs as the `nos` user.

```sh
docker run --rm \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 -p 830:830 -p 2024:2024 -p 9464:9464 \
  nos-server:trial
```

| Port | Use |
|---|---|
| 8888 | RESTCONF and JSON-RPC (HTTPS) |
| 830 | NETCONF (SSH) |
| 2024 | Interactive CLI (SSH) |
| 9464 | Prometheus metrics |

The `/var/lib/nos` volume keeps the data. More details: `deploiement/docker/README.md`.

## First start

The server is used in two ways:

- **as one-shot commands**: `nos-server equipement r1 sync-from`. Each command opens the store, does its work
  and returns;
- **as a daemon**: `nos-server servir --config config.yaml`. The server opens its RESTCONF, JSON-RPC, NETCONF
  and CLI entry points and stays in service.

### 1. Choose the folders

| Folder | Option | Variable | Default |
|---|---|---|---|
| Data (store, history) | `--donnees` | `NOS_DONNEES` | `./nos-donnees` |
| Device profiles | `--profils` | `NOS_PROFILS` | `./profils` |
| YANG schema cache | `--cache-schemas` | `NOS_CACHE_SCHEMAS` | outside the repository |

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

nos-server equipement r1 ajouter \
  --hote 192.0.2.10 --port 830 \
  --profil nokia-sros \
  --empreinte-hote <sha256-of-the-host-key> \
  --var-utilisateur NOS_R1_UTILISATEUR \
  --var-mot-de-passe NOS_R1_MOT_DE_PASSE
```

### 4. Read, plan, apply

```sh
nos-server equipement r1 charger-modeles   # downloads the YANG models of the device
nos-server equipement r1 sync-from         # reads its configuration
nos-server equipement r1 show-config       # shows the copy kept by the server
nos-server equipement r1 plan --set "/ex-conf:conf/description=new"
nos-server equipement r1 appliquer --set "/ex-conf:conf/description=new" --message "trial"
```

### 5. Start the daemon

The daemon needs a configuration file, a TLS certificate and an SSH host key. See
[Configuration](configuration.md).

```sh
nos-server --verify-config config.yaml   # checks the file without starting
nos-server servir --config config.yaml
```

Create the first user before opening a session:

```sh
nos-server utilisateur ajouter admin --mot-de-passe-stdin
```

## Trying it without a device

`nos-testkit` provides a simulated device, reachable over NETCONF on SSH:

```sh
export NOS_SIM_UTILISATEUR=admin
export NOS_SIM_MOT_DE_PASSE='...'
cargo run -p nos-testkit --bin nos-sim -- --ecoute 127.0.0.1:8300 --nom r1
```

Useful options: `--config-initiale <file.xml>`, `--schema <file.yaml>`, `--sans-candidate`,
`--comportements <file.yaml>` (slowness, failures), `--flotte <n> --port-base <p>` (several devices).

## Published versions

No version is published yet. On each `v*` tag, the `release.yml` workflow builds the `x86_64` and `aarch64`
binaries, a component list (CycloneDX SBOM) and `cosign` signatures, then creates a draft GitHub release that a
human reviews. How to verify a release is described in `outils/ci/README.md`.
