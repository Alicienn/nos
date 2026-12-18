<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="documentation/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="documentation/assets/banner-light.svg">
  <img alt="NOS — Carrier-Grade YANG & Multi-Vendor Network Configuration Orchestrator in Safe Rust" src="documentation/assets/banner-dark.svg" width="100%">
</picture>

<br/>

[![CI](https://github.com/Alicienn/nos/actions/workflows/ci.yml/badge.svg)](https://github.com/Alicienn/nos/actions/workflows/ci.yml)
[![Docker Images](https://github.com/Alicienn/nos/actions/workflows/deploy-image.yml/badge.svg)](https://github.com/Alicienn/nos/actions/workflows/deploy-image.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust 1.99.1 (2024)](https://img.shields.io/badge/Rust-1.99.1_%C2%B7_Edition_2024-f97316.svg)](rust-toolchain.toml)
[![Memory Safety](https://img.shields.io/badge/unsafe-forbidden-10b981.svg)](Cargo.toml)
[![Mutation Gate](https://img.shields.io/badge/mutation_gate-%E2%89%A5_80%25_core-8b5cf6.svg)](documentation/testing-and-quality.md)

**[Quick Start (Docker)](#quick-start)** ·
**[Key Advantages](#key-advantages)** ·
**[Speed & Benchmarks](#benchmarks)** ·
**[Architecture](#architecture)** ·
**[Capabilities](#capabilities)** ·
**[Documentation](#documentation)**

</div>

---

> [!TIP]
> **Platform & Quick Start:** NOS targets **Linux** and **WSL2** (it relies on `/proc`, Unix domain sockets, `prlimit`, and `setsid`/`timeout` in local demo scripts). Start a production-ready [`nos-server`](#docker-server) container in seconds, or launch the all-in-one [`nos-demo`](#docker-demo) container (server + 3 simulated routers `pe-paris`, `pe-lyon`, `pe-lille`) to explore the interactive SSH CLI and RESTCONF API immediately.

**NOS (`nos-server`)** is an open-source **network configuration and service orchestrator** (Apache 2.0) written in Rust with **no `unsafe` in NOS's own workspace code** (`#![forbid(unsafe_code)]`; it links bundled C/C++ libraries `libyang3`, `aws-lc`, and `RocksDB`, and spawns `python3` / `prlimit` subprocesses for isolated service and adapter workers). It compiles YANG 1.1 models, runs deterministic **plan-then-apply** coordinated multi-device transactions over **NETCONF**, **RESTCONF**, **gNMI**, and **southbound adapters** (CLI, TL1, SNMP, REST), and exposes four unified northbound interfaces (**RESTCONF**, **JSON-RPC**, **NETCONF**, and a **multi-dialect interactive SSH CLI**), plus an optional **MCP** endpoint that lets AI assistants read the network and preview changes without ever applying them.

---

<a id="key-advantages"></a>
## <img src="documentation/assets/icons/sparkles.svg" width="20" height="20" align="absmiddle" alt=""> Why NOS — Key Advantages

<table>
  <tr>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/bolt.svg" width="18" height="18" align="absmiddle" alt=""> Sub-Millisecond Rust Core</h3>
      <ul>
        <li><b>No <code>unsafe</code> in NOS's workspace code</b> (<code>#![forbid(unsafe_code)]</code>) and no GC pauses; links bundled <code>libyang3</code>, <code>aws-lc</code>, and <code>RocksDB</code>.</li>
        <li>Merkle-fingerprinted YANG trees detect drift across a <b>50,000-node</b> device tree in <b>1.58 ms</b> (recorded local benchmark).</li>
        <li>Pure-Rust transactional <code>redb</code> engine commits history snapshots in <b>1.47 ms p50</b> (~7.6 MiB read RSS).</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/target.svg" width="18" height="18" align="absmiddle" alt=""> Deterministic Plan-Then-Apply</h3>
      <ul>
        <li>Pure-function planner: <b>the plan previewed is byte-for-byte what is sent</b> to the network.</li>
        <li><b>Coordinated multi-device transactions</b> with automatic compensation; partial failures are reported explicitly as <code>IncompleteAbandon</code> with affected devices marked <code>Uncertain</code>.</li>
        <li>Fine-grained per-device locks — disjoint transactions execute concurrently without blocking one another.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/shield.svg" width="18" height="18" align="absmiddle" alt=""> Multi-Node OpenRaft HA &amp; Fencing</h3>
      <ul>
        <li>Built-in <b>3-to-5 voter OpenRaft consensus</b> over mutual TLS gRPC (<code>9333/tcp</code>).</li>
        <li>Automatic leader election (<b>&lt; 5 s</b> SLA target), linearizable reads, and follower <code>503</code> + <code>X-Nos-Leader</code> routing.</li>
        <li><b>Term-fenced southbound commits</b> prevent evicted leaders from mutating router state during partitions.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/terminal.svg" width="18" height="18" align="absmiddle" alt=""> Multi-Vendor CLI &amp; 4 Entry Points</h3>
      <ul>
        <li>Interactive SSH CLI supporting <b>Cisco IOS-XR</b>, <b>Juniper Junos</b>, and <b>Nokia SR OS</b> command styles.</li>
        <li>Tab completion, contextual <code>?</code>, pipe filters (<code>| display xml|json|xpath|set|curly-braces</code>), <code>commit dry-run</code>, <code>commit confirmed</code>, and <code>rollback &lt;n&gt;</code>.</li>
        <li>Native <b>RESTCONF</b> (RFC 8040), <b>JSON-RPC</b> over HTTPS, and <b>NETCONF</b> (RFC 6241) over SSH.</li>
        <li>Optional <b>MCP</b> endpoint (<code>/mcp</code>) for AI assistants: read tools and plan previews, OAuth 2.1 scopes, NACM, and a cluster-wide kill switch.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/layers.svg" width="18" height="18" align="absmiddle" alt=""> Zero-Touch Onboarding, IPAM &amp; Services</h3>
      <ul>
        <li>One-command device onboarding: SSH host-key pinning, NETCONF <code>&lt;hello&gt;</code> capability discovery, and YANG download.</li>
        <li>Built-in transactional <b>Resource Manager</b> for <code>id-pool</code> (VLAN/VNI/RT/RD) and <code>ip-pool</code> (IPv4/IPv6 CIDR).</li>
        <li>Declarative XML service templates, isolated gRPC Python service workers, and reactive nano-service engine (plans, preconditions, post-actions, and Python callbacks).</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3><img src="documentation/assets/icons/lock.svg" width="18" height="18" align="absmiddle" alt=""> Enterprise AAA, NACM &amp; Time-Travel</h3>
      <ul>
        <li><b>RADIUS</b> (RFC 2865), <b>TACACS+</b> (RFC 8907), <b>OIDC / OAuth2 JWT</b> (RS256/ES256 + JWKS), and Argon2id local vault.</li>
        <li>Automatic <b>RFC 8341 NACM</b> group mapping, immutable audit trail, and AES-GCM encrypted device credentials.</li>
        <li>Full point-in-time configuration history, Git export, OpenTelemetry traces, and Prometheus metrics.</li>
      </ul>
    </td>
  </tr>
</table>

---

<a id="benchmarks"></a>
## <img src="documentation/assets/icons/chart.svg" width="20" height="20" align="absmiddle" alt=""> Speed & Measured Performance

All engine operations are continuously benchmarked with Criterion and [`nos-bench`](bench/README.md). Merge gates reject any median performance regression exceeding **5%**.

### Engine & Storage Microbenchmarks (Recorded Local Baselines)

> [!NOTE]
> **Provenance:** The medians below are archived local baselines from [`bench/resultats/local/petit.yaml`](bench/resultats/local/petit.yaml) (commit `3a0790b9`, Linux/WSL2 dev laptop) and milestone J1–J8 Criterion/`redb` runs (`bench/scenarios/stockage/done-when-redb.log`). They are **not** regenerated automatically on every push; reproduce them on your hardware with `cargo run --release -p nos-testkit --bin nos-bench -- --small`.

| Operation | Dataset / Workload | Median Latency | Engine Mechanism |
|---|---|---:|---|
| **Small transaction plan** | Single-leaf YANG path update | **0.02 ms** (`~20 µs`) | Pure in-memory typed tree diff (`nos-data`) |
| **Southbound `<edit-config>`** | NETCONF simulator round-trip | **0.78 ms** | Async `tokio` + `russh` + `quick-xml` |
| **Durable ACID store commit** | 1,000 sequential 5-leaf commits | **1.47 ms** *(p50)* | Copy-on-write B-tree (`redb`), ~7.6 MiB read RSS |
| **Drift check (unchanged)** | **50,000-node** YANG device tree | **1.58 ms** | `O(1)` root/branch Merkle fingerprint compare |
| **Southbound `<get-config>`** | **10,000-line** XML configuration | **1.68 ms** | Streaming XML parser & schema codec |
| **Apply diff to state tree** | **50,000-node** YANG device tree | **2.22 ms** | Structural persistent tree patch |
| **1,000-router fleet boot** | 1,000 simulated NETCONF routers | **3.33 ms** | Lightweight async fleet harness (`nos-sim --fleet`) |
| **YANG target validation** | **50,000-node** YANG 1.1 tree | **4.61 ms** | Compiled `libyang3` schema & constraint check |
| **1% tree diff computation** | **50,000-node** tree (1% mutated) | **14.85 ms** | Subtree pruning via branch hashes |

```mermaid
xychart-beta
    title "Measured Median Latency on Core Operations (milliseconds — lower is faster)"
    x-axis ["Small Plan", "NETCONF Edit", "ACID Commit", "50k Drift", "10k Get", "50k Apply", "50k Validate", "50k 1% Diff"]
    y-axis "Latency (ms)" 0 --> 16
    bar [0.02, 0.78, 1.47, 1.58, 1.68, 2.22, 4.61, 14.85]
```

### Carrier-Scale Fleet Objectives ([`bench/objectifs.yaml`](bench/objectifs.yaml))

| Scale Target | Fleet Scope | Enforced Ceiling | Operational Guarantee |
|---|---|---:|---|
| **Transaction engine overhead** | Single multi-check transaction | **≤ 50 ms** | Pure planning + NACM + intent logging |
| **Cold server startup** | **10,000** registered devices | **≤ 30 s** | Lazy subtree hydration & indexed metadata |
| **Single-parameter service update** | Service spanning **500** devices | **≤ 30 s** | **0** unconcerned devices touched |
| **Full service rollout** | Service spanning **500** devices | **≤ 180 s** | Parallel wave execution & per-device locks |
| **Fleet-wide drift audit** | **10,000** unchanged devices | **≤ 120 s** | `< 12 s` verified on 1,000-device test suite |
| **Initial fleet synchronization** | **1,000 × 50,000-line** configs | **≤ 600 s** | Orchestrator overhead **< 10%** of wire time |
| **HA leader failover** | 3-to-5 node OpenRaft mTLS cluster | **< 5 s** *(target)* | Election & term-fenced southbound (`test-cluster-failover.sh`; latency ceiling not yet asserted in CI) |
| **Live schema / package reload** | Active northbound traffic | **0 drops** | Atomic schema swap & bounded resident memory |

---

<a id="quick-start"></a>
## <img src="documentation/assets/icons/container.svg" width="20" height="20" align="absmiddle" alt=""> Quick Start (Docker Server)

NOS publishes two container images via GitHub Container Registry (`.github/workflows/deploy-image.yml`), and both can also be built locally from the repository root:

- **`nos-server`** ([`deploy/docker/Dockerfile`](deploy/docker/Dockerfile)) — minimal non-root (`nos:nos`) production image containing `nos-server` and the isolated Python 3.12 service worker runtime. No credentials, keys, or demo configs are baked in.
- **`nos-demo`** ([`demo/container/Dockerfile`](demo/container/Dockerfile)) — self-contained evaluation lab packing `nos-server` alongside three simulated NETCONF routers (`pe-paris`, `pe-lyon`, `pe-lille`).

<a id="docker-server"></a>
### 1. Production Server Container (`nos-server`)

#### Build or pull the image

```sh
# Pull from GitHub Container Registry (when authenticated to ghcr.io)
docker pull ghcr.io/alicienn/nos-server:latest

# Or build locally from the repository root
docker build -t nos-server:local -f deploy/docker/Dockerfile .
```

#### Start `nos-server` with persistent state and TLS mounts

Mount your `config.yaml` at `/etc/nos/config.yaml`, your TLS/SSH key material at `/run/nos-tls`, and a persistent Docker volume at `/var/lib/nos`:

```sh
docker run -d --name nos \
  --restart unless-stopped \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 \
  -p 830:830 \
  -p 2024:2024 \
  ghcr.io/alicienn/nos-server:latest
```

| Port | Protocol | Purpose |
|---:|---|---|
| **`8888/tcp`** | HTTPS (TLS 1.3 / mTLS) | **RESTCONF** (RFC 8040) & **JSON-RPC** API, optional **MCP** endpoint (`/mcp`, off by default) + container `HEALTHCHECK` |
| **`830/tcp`** | SSH | **NETCONF** northbound server (RFC 6241 + LSA upper-node link) |
| **`2024/tcp`** | SSH | **Interactive Operator CLI** (IOS-XR / Junos / SR OS dialects) |
| **`9464/tcp`** | HTTP / HTTPS *(optional)* | **Prometheus** `/metrics` exporter |
| **`9333/tcp`** | gRPC over mTLS *(optional)* | **OpenRaft** multi-node HA cluster replication |

#### Drive the running container

`docker-entrypoint.sh` forwards subcommands straight to `nos-server` and routes live operations through `server.control_socket`:

```sh
# Check binary version & verify configuration syntax
docker run --rm ghcr.io/alicienn/nos-server:latest --version
docker exec nos nos-server --config /etc/nos/config.yaml devices
docker exec nos nos-server --config /etc/nos/config.yaml packages list

# Connect to the interactive operator CLI over SSH
ssh -p 2024 admin@127.0.0.1
```

<details>
<summary><b><img src="documentation/assets/icons/file-code.svg" width="16" height="16" align="absmiddle" alt=""> Example minimal <code>config.yaml</code> for <code>nos-server</code> (click to expand)</b></summary>

```yaml
server:
  data_directory: /var/lib/nos
  control_socket: /var/lib/nos/control.sock

restconf:
  listen: 0.0.0.0:8888
  tls_certificate: /run/nos-tls/server.crt
  tls_private_key: /run/nos-tls/server.key

netconf_north:
  listen: 0.0.0.0:830
  host_key: /run/nos-tls/ssh_host_ed25519_key

cli_ssh:
  listen: 0.0.0.0:2024
  host_key: /run/nos-tls/ssh_host_ed25519_key

metrics:
  address: 0.0.0.0:9464
  tls: true
```

Full schema reference: [`documentation/configuration.md`](documentation/configuration.md) and [`deploy/docker/README.md`](deploy/docker/README.md).
</details>

<details>
<summary><b><img src="documentation/assets/icons/shield.svg" width="16" height="16" align="absmiddle" alt=""> Deploy a 3-Node OpenRaft mTLS High-Availability Cluster with Docker Compose</b></summary>

[`deploy/docker/docker-compose.cluster-ha.yml`](deploy/docker/docker-compose.cluster-ha.yml) boots three clustered nodes (`nos-1`, `nos-2`, `nos-3`) over mutual TLS gRPC (`9333/tcp`):

```sh
# 1. Generate ephemeral PKI, SSH host keys, and per-node configs outside the Git tree
export NOS_CLUSTER_HA_DIR="$(bash deploy/docker/gen-cluster-certs.sh)"

# 2. Launch the 3-node OpenRaft cluster
docker compose -f deploy/docker/docker-compose.cluster-ha.yml up -d

# 3. Inspect Raft quorum, term, and leader status
docker compose -f deploy/docker/docker-compose.cluster-ha.yml exec nos-1 \
  nos-server --config /etc/nos/config.yaml cluster status

# Optional: run the automated leader-kill (< 5 s failover) & user-replication test suite
bash deploy/docker/test-cluster-failover.sh
```
</details>

---

<a id="docker-demo"></a>
### 2. Zero-Config 3-Router Sandbox (`nos-demo`)

Want to test NOS in 30 seconds without external routers or certificates? Launch `nos-demo`:

```sh
# Pull from ghcr.io (or build locally: docker build -t nos-demo:local -f demo/container/Dockerfile .)
docker run -d --name nos-demo -p 12024:2024 -p 18888:8888 ghcr.io/alicienn/nos-demo:latest

# Open the interactive SSH CLI (password: demo)
ssh -o PubkeyAuthentication=no -p 12024 demo@127.0.0.1
```

Try these commands inside the interactive CLI:

```text
devices device pe-paris check-sync
devices device pe-paris compare-config
show configuration devices device pe-paris | display curly-braces
cli-style junos
```

> [!WARNING]
> The `demo` / `demo` credentials and ephemeral certificates inside `nos-demo` are public and strictly intended for local `127.0.0.1` evaluation. Never expose `nos-demo` ports on an untrusted network.

---

### 3. Build from Source & Day-1 Device Workflow (Linux / WSL2)

<details>
<summary><b><img src="documentation/assets/icons/cpu.svg" width="16" height="16" align="absmiddle" alt=""> Compile <code>nos-server</code> natively with Cargo (click to expand)</b></summary>

```sh
# System dependencies (Debian / Ubuntu)
sudo apt-get install -y cmake clang protobuf-compiler libprotobuf-dev libpcre2-dev pkg-config

# Install the pinned Rust toolchain (1.99.1 in rust-toolchain.toml) and build
rustup toolchain install
cargo build --release -p nos-server
./target/release/nos-server --help
```
</details>

Once a router is reachable (or onboarded via `nos-server device onboard`), every change follows the **sync → plan → apply → verify** loop:

```sh
# Zero-touch onboarding: pin SSH host keys, discover NETCONF capabilities, and sync
nos-server device r1 fetch-host-keys
nos-server device r1 sync-from

# Preview the exact deterministic plan before touching the network
nos-server device r1 plan  --set "/ex-conf:conf/description=core-uplink"

# Apply atomically, verify zero out-of-band drift, and inspect the audit history
nos-server device r1 apply --set "/ex-conf:conf/description=core-uplink"
nos-server device r1 check-sync
nos-server history --device r1
```

---

<a id="architecture"></a>
## <img src="documentation/assets/icons/network.svg" width="20" height="20" align="absmiddle" alt=""> Architecture & Transaction Flow

NOS is organized as a modular Cargo workspace compiled into a **single binary (`nos-server`)**. Every crate communicates strictly through human-owned trait contracts in [`contrats/`](contrats/), keeping external libraries (`libyang3`, `redb`, `openraft`, `russh`) isolated behind clean boundaries.

### System Architecture

```mermaid
flowchart TB
    subgraph North["Northbound Access & Enterprise AAA (nos-north)"]
        RC["RESTCONF, JSON-RPC & MCP (HTTPS :8888)"]
        NC["NETCONF Server (SSH :830)"]
        CLI["Interactive Multi-Vendor CLI (SSH :2024)"]
        AAA["AAA & RFC 8341 NACM (RADIUS / TACACS+ / OIDC / Argon2id)"]
    end

    subgraph Core["Orchestration & Service Plane (nos-server)"]
        SVC["nos-services (XML Templates, Nano-Services, Resource Pools)"]
        TXN["nos-txn (Pure Planner, Per-Device Locks, Waves, Rules, Queues)"]
        CMP["nos-compat (Service Packages & Supervised gRPC Python Workers)"]
    end

    subgraph State["Typed Data & Replicated Storage"]
        YANG["nos-yang (YANG 1.1 Compiler via libyang3)"]
        DATA["nos-data (Typed Merkle Tree, XPath, Diff, XML/JSON Codecs)"]
        STORE["nos-store (ACID redb History + OpenRaft mTLS HA :9333)"]
    end

    subgraph South["Southbound Connectors, Adapters & LSA"]
        DEV["nos-devices (Inventory, AES-GCM Vault, Drift Audit, Fleet)"]
        CON["nos-connect (NETCONF / gNMI Profiles: SR OS, Junos, EOS)"]
        ADP["nos-adapter (Supervised gRPC SDK: CLI, TL1, SNMP, REST)"]
        LSA["Lower NOS Stages (2-Stage LSA Commit Queue)"]
    end

    RC & NC & CLI --> AAA --> SVC & TXN
    SVC <--> CMP
    SVC --> TXN
    TXN --> DATA & YANG & STORE
    TXN --> DEV
    DEV --> CON & ADP & LSA
```

### Life of a Coordinated Multi-Device Transaction

> [!IMPORTANT]
> **Core Invariant & Ordering:** Step 2 (`Plan`) is a pure function over the typed YANG data tree with zero network I/O — the diff and fingerprint previewed during `plan` / `commit dry-run` are **identical** to what is dispatched during `apply`. When a transaction mixes NETCONF devices and external adapter participants, NETCONF devices commit before external adapters (and running-only or confirmed-commit devices apply to running during prepare). If a later participant fails, NOS issues compensating rollbacks and reports any failed compensation explicitly as `IncompleteAbandon` with the affected devices marked `Uncertain`.

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator / API
    participant North as nos-north (YANG + NACM)
    participant Txn as nos-txn (Pure Planner)
    participant Store as nos-store (redb + OpenRaft)
    participant Net as Routers (NETCONF / gNMI / Adapters)

    Op->>North: Propose change (CLI / RESTCONF / NETCONF)
    North->>Txn: Validated YANG paths & caller identity
    Txn->>Txn: Compute pure tree diff, safety rules & plan fingerprint
    Txn->>Txn: Acquire fine-grained locks ONLY on targeted devices
    Txn->>Store: Replicate write-ahead intent across Raft quorum
    par Parallel Southbound Commit (Term-Fenced)
        Txn->>Net: lock -> edit-config -> validate -> commit (Router A)
        Txn->>Net: lock -> edit-config -> validate -> commit (Router B)
    end
    alt Any router rejects or loses connectivity
        Txn->>Net: Automatic rollback to pre-transaction configuration
        Txn-->>Op: Atomic failure report (zero partial state left behind)
    else All targeted routers succeed
        Txn->>Net: Read-back & Merkle fingerprint verification
        Txn->>Store: Seal immutable commit (author, timestamp, diff)
        Txn-->>Op: Commit ID + verified plan summary
    end
```

---

<a id="capabilities"></a>
## <img src="documentation/assets/icons/sliders.svg" width="20" height="20" align="absmiddle" alt=""> Operator Capabilities

| Domain | Built-In Capabilities | Documentation |
|---|---|---|
| **Northbound Entry Points** | HTTPS RESTCONF (RFC 8040), JSON-RPC, SSH NETCONF (RFC 6241), and SSH interactive CLI with Cisco IOS-XR / Junos / Nokia SR OS styles, `{ ... }` block paste, `load merge/replace terminal`, pipe filters, `commit dry-run`, and `commit confirmed`. Optional MCP endpoint for AI assistants (read and plan preview, never apply). | [Entry points](documentation/entry-points.md) · [CLI](documentation/command-line.md) · [MCP](documentation/mcp.md) |
| **Southbound & Profiles** | Declarative YAML device profiles (Nokia SR OS, Juniper Junos, Arista EOS, OpenConfig), NETCONF over SSH, gNMI, zero-touch SSH host-key fetch, capability discovery, and supervised Python/built-in adapters (`cli`, `tl1`, `snmp`, `rest`, `restconf`). | [Devices & profiles](documentation/devices-and-profiles.md) · [Adapters](documentation/adapters.md) |
| **Services & Resource Pools** | Declarative XML templates, service memory (clean create/update/delete), reactive nano-service engine (plans, preconditions, backtracking, post-actions, and Python callbacks advancing automatically on server commits), and transactional `id-pool` / `ip-pool` IPAM allocations persisted in the store. | [Services & packages](documentation/services-and-packages.md) |
| **Cluster HA & LSA Scale** | 3–5 node OpenRaft mTLS HA cluster (`nos-server cluster status / add / remove / transfer-leader`), plus multi-layer Layered Service Architecture (LSA: `top` → `middle` → … → `lower`) with recursive commit queue and deep sync. | [Operations](documentation/operations.md) · [Layered architecture](documentation/lsa.md) |
| **Security & Observability** | RADIUS, TACACS+, OIDC/OAuth2 JWT, Argon2id local accounts, RFC 8341 NACM, AES-GCM encrypted device credentials, safety rules, wave deployments, alarms, Git export, OpenTelemetry traces, and Prometheus `/metrics`. | [Operations](documentation/operations.md) |

<details>
<summary><b><img src="documentation/assets/icons/plug.svg" width="16" height="16" align="absmiddle" alt=""> Existing Service Package Interoperability (click to expand)</b></summary>

NOS includes an interoperability layer (`nos-compat`) designed so existing NSO 6.x service packages (YANG models, XML templates, and Python service logic) can run without modification:

- **Supported today:** project-authored minimal compatibility YANG interface declarations; services anywhere in the tree (including `augment /ncs:services`); XML templates and XPath functions (`tags`, `foreach`/`when`, `insert`/`guard`, `for`, `copy-tree`, macros, `if-ned-id`); the Python `ncs` API (`maagic`, `maapi` with `shared_*`, templates, actions, validations, `ncs.resource_manager`, and reactive nano-service callbacks); NETCONF NED packages loaded side-by-side in multiple versions by `ned-id`; coordinated mixed commits; fault-isolated package loading (a broken package is quarantined without blocking server startup).
- **Out of scope:** Java-based CLI/generic NEDs, `migrate` between NED versions, CDB subscribers, and cross-engine commit-queue pairing.
</details>

---

## <img src="documentation/assets/icons/check-circle.svg" width="20" height="20" align="absmiddle" alt=""> Verification & Quality Gates

> [!NOTE]
> **Project rule:** A feature is considered done **only** if automated tests prove it works **and** differential mutation testing proves those tests actually catch bugs.

| Quality Gate | Core (`nos-data`, `nos-txn`, `nos-services`), Security & Raft | All Other Crates | Tooling |
|---|---:|---:|---|
| **Mutation Testing Score** | **≥ 80 %** | **≥ 70 %** | `cargo-mutants` & `mutmut` |
| **Line Coverage** | **≥ 85 %** | **≥ 75 %** | `cargo llvm-cov` & `coverage.py` |
| **Performance Regression** | **≤ 5 %** | **≤ 5 %** | `nos-bench` & Criterion |
| **Static Safety & Docs** | `0` warnings / `0` `unsafe` / `0` `unwrap()` | `0` warnings / `0` `unsafe` / `0` `unwrap()` | `clippy -D warnings` & `rustdoc` |

Check your changes locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash tools/verif-rouge/tests_complets.sh --workspace
```

Details on the 7 test layers (unit, locked acceptance tests, `proptest` properties, RFC requirement traceability, device simulators, `cargo-fuzz`, and end-to-end YAML scenarios) live in [`documentation/testing-and-quality.md`](documentation/testing-and-quality.md).

### How NOS Is Built

Most of the code, tests, and specifications in NOS are written by AI coding agents working under a strict human-governed pipeline:
- **Human-owned contracts:** Inter-module Rust trait contracts in [`contrats/`](contrats/) and milestone acceptance criteria are reviewed and locked by humans.
- **Independent locked acceptance tests:** Acceptance test suites are authored from the contracts before implementation and mechanically protected against weakening or removal.
- **Automated proof gates:** Changes must pass `clippy -D warnings`, line-coverage thresholds (`cargo llvm-cov`), differential mutation testing (`cargo-mutants` / `mutmut`), and publication hygiene checks (`tools/juridique/`). See [`AGENTS.md`](AGENTS.md) and [`BRIEF-AGENTS.md`](BRIEF-AGENTS.md).

---

<a id="documentation"></a>
## <img src="documentation/assets/icons/book.svg" width="20" height="20" align="absmiddle" alt=""> Documentation

| Guide | What You Will Find |
|---|---|
| **[Installation](documentation/installation.md)** | System prerequisites, source build, container images, first startup |
| **[Configuration](documentation/configuration.md)** | Complete `config.yaml` reference, TLS/SSH settings, environment variables |
| **[Command Line](documentation/command-line.md)** | All `nos-server` subcommands, flags, and exit codes |
| **[Entry Points](documentation/entry-points.md)** | RESTCONF, JSON-RPC, NETCONF server, interactive SSH CLI, and the optional MCP endpoint |
| **[Devices & Profiles](documentation/devices-and-profiles.md)** | Device inventory, encrypted credentials, onboarding, authoring a YAML profile |
| **[Services & Packages](documentation/services-and-packages.md)** | XML templates, nano-services, resource pools, packages, Python `ncs` API |
| **[Operations](documentation/operations.md)** | AAA, NACM rights, audit log, alarms, Prometheus/OTel, OpenRaft HA cluster, upgrades |
| **[MCP Endpoint](documentation/mcp.md)** | Read-only Model Context Protocol access and plan previews for AI assistants (OAuth 2.1, runtime mode switch) |
| **[Layered Architecture (LSA)](documentation/lsa.md)** | Multi-layer (`top`/`middle`/`lower`) NOS topologies, `dispatch-map`, multi-stage commit queues |
| **[Southbound Adapters](documentation/adapters.md)** | Adapter protocol (`nos.adapter.v1`), supervisor, built-in adapters, [Python SDK guide](adapters/docs/writing-an-adapter.md) |
| **[Architecture](documentation/architecture.md)** | Crate map (`M1`–`M9`), module contracts, storage internals, transaction path |
| **[Testing & Quality](documentation/testing-and-quality.md)** | Test suites, coverage & mutation gates, traceability, `nos-testkit` binaries |
| **[Contributing](documentation/contributing.md)** | Repository workflow, contract rules, agent collaboration, publication hygiene |

<details>
<summary><b><img src="documentation/assets/icons/folder.svg" width="16" height="16" align="absmiddle" alt=""> Repository Layout (click to expand)</b></summary>

| Folder | Role |
|---|---|
| `crates/` | Rust workspace crates (`nos-yang`, `nos-data`, `nos-store`, `nos-txn`, `nos-devices`, `nos-connect`, `nos-services`, `nos-north`, `nos-compat`, `nos-adapter`, `nos-server`, `nos-testkit`) |
| `deploy/docker/` | Production `nos-server` Dockerfile, entrypoint, and 3-node OpenRaft HA Compose stack |
| `demo/` | Local and containerized 3-router interactive demo (`pe-paris`, `pe-lyon`, `pe-lille`) |
| `adapters/` | Southbound Python adapter SDK (`sdk-python`) and SNMP, REST, and example adapters |
| `profiles/` | Declarative multi-vendor device profiles (Nokia SR OS, Juniper Junos, Arista EOS, Cisco IOS-XR/XE, Nokia SR Linux) |
| `contrats/` | Human-governed inter-module trait contracts |
| `bench/` | Carrier performance objectives (`objectifs.yaml`), benchmark scenarios, and recorded baselines |
| `tests/end-to-end/` | Declarative YAML end-to-end verification scenarios replayed by `nos-scenario` |
| `testbed/` | Containerlab network test bench topologies and certificate scripts |
| `fuzz/` | Continuous `cargo-fuzz` targets |
| `tools/` | CI threshold gates, RFC traceability, workflow validator, and publication hygiene checks |
| `connaissances/` & `docs/rfc/` | Extracted RFC requirements (`RFC6241`, `RFC8040`, `RFC8341`, ...) and reference standards |
| `documentation/` | Complete user and architecture documentation |
</details>

---

## <img src="documentation/assets/icons/scale.svg" width="20" height="20" align="absmiddle" alt=""> Licence & Trademarks

Distributed under the **[Apache License 2.0](LICENSE)**.

NOS is an independent open-source project. It is not affiliated with, sponsored by, endorsed by, or certified by Cisco Systems, Inc., Juniper Networks, Nokia, or Arista Networks. **Cisco**, **NSO**, **IOS-XR**, **Juniper**, **Junos**, **Nokia**, **SR OS**, and **Arista EOS** are trademarks or registered trademarks of their respective owners, used solely to identify third-party products, command dialects, or interoperability interfaces. Compatibility statements do not imply identical behaviour across every version or configuration.

Repository content is independently authored for NOS or derived from identified redistributable public standards. Compatibility declarations in `crates/nos-compat/yang/ncs/` provide only the interface identifiers required for package interoperability; their implementations and descriptions are project-authored. Automated publication checks live in `tools/juridique/`. Public comparative claims require a documented, reproducible, and reviewable methodology.
