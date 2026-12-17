# Testing and quality

The rule of the project: something is "done" only if a test proves it, and if the mutation test proves that the
test is worth anything.

## Everyday commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash tools/verif-rouge/tests_complets.sh --workspace     # the whole workspace
bash tools/verif-rouge/tests_complets.sh -p nos-data     # a single crate
cargo test --workspace --doc                              # documentation examples
```

`tests_complets.sh` runs `cargo nextest`, leaving out the locked tests that are still waiting. You therefore
need `cargo-nextest`:

```sh
cargo install --locked cargo-nextest
```

Python tests of the `ncs` library:

```sh
pip install pytest grpcio protobuf
bash tools/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests
```

Tests of the repository tools:

```sh
python3 -m pytest -q tools
```

Tests of the Python adapters (see `adapters/README.md`):

```sh
python3 -m pip install -r adapters/requirements.txt
python3 -m pytest -q adapters/sdk-python/tests
python3 -m pytest -q adapters/example/tests adapters/snmp/tests adapters/rest/tests
```

## The seven kinds of tests

| Kind | Tool | Where |
|---|---|---|
| Unit | `cargo nextest` | `crates/*/src` |
| Acceptance (locked) | `cargo nextest` | `crates/*/tests` |
| Properties | `proptest` | at least one per central function of M2, M4 and M7 |
| RFC conformance | tests cited by requirement | `crates/*/tests`, `tests/end-to-end` |
| Reference devices | project-authored simulators and Netopeer2 | `testbed/` |
| Failures and robustness | failure scenarios, `cargo-fuzz`, `cargo-mutants` | `tests/end-to-end`, `fuzz/` |

Examples of properties that are checked:

- applying to A the difference between A and B gives B;
- creating then deleting a service puts the configuration back exactly as it was;
- the plan equals what is sent;
- two transactions on different devices never block each other.

## Thresholds

| Measure | Core (M2, M4, M7), security, replication | Other modules |
|---|---|---|
| Mutation test score | at least 80 % | at least 70 % |
| Line coverage | at least 85 % (M2, M4, M7) | at least 75 % |
| Regression of performance measures | at most 5 % | at most 5 % |

```sh
# Coverage
cargo llvm-cov nextest --workspace --json --summary-only --output-path target/coverage.json
python3 tools/ci/seuils.py couverture target/coverage.json

# Mutation, on the changed lines
cargo mutants --in-diff <file.diff>
```

## Locked tests

Acceptance tests are written **before** the code, by a different agent from the one that codes. They are
locked: they cannot be changed, deleted or disabled (`#[ignore]`, an always-false `#[cfg]`, `todo!()`). An
automatic check blocks it. If a locked test seems wrong, ask a question, do not work around it.

## Requirement traceability

Each requirement has an identifier: `RFC6241-7.2-MUST-3` for an RFC, `NSO-SERVICE-DELETE-04` for a reference
behaviour, `BRIEF-SIG-1` for a project commitment. The requirements are in `connaissances/exigences/`.

A test cites what it covers:

```rust
// exigence: RFC6241-7.2-MUST-3
#[test]
fn edit_config_refuses_an_unknown_target() { /* ... */ }
```

The report lists what is covered and what is not. An uncovered MUST requirement blocks the end of the
milestone.

```sh
python3 tools/tracabilite/rapport.py --jalon J4
python3 tools/tracabilite/rapport.py --toutes
```

## End-to-end scenarios

Scenarios are YAML files in `tests/end-to-end/`, one folder per milestone (`j10_lsa` is the one of the layered
architecture). A scenario declares its targets (the server, the devices), then a series of steps with the
expected result.

```sh
# Read and check the scenarios, without a network
cargo run -p nos-testkit --bin nos-scenario -- --verify tests/end-to-end/j10_lsa

# Play them (the testbed is needed for those marked `banc: true`)
cargo run -p nos-testkit --bin nos-scenario -- --filter standalone tests/end-to-end/j10_lsa
```

Exit codes of `nos-scenario`: 0 everything passed, 1 an expectation is not met, 2 invalid file or arguments, 3
run error.

## Integration environments

The public tree contains project-authored scenarios, examples and profiles. Operators provide endpoints and runtime
configuration when executing an integration scenario.

## The tools of `nos-testkit`

| Binary | Role |
|---|---|
| `nos-sim` | Simulated device over NETCONF on SSH. Light, can be started by the thousand (`--fleet`), with adjustable slowness and failures |
| `nos-scenario` | Replays the end-to-end scenarios |
| `nos-compare` | Compares two captures (configuration, exchanges, plan) |
| `nos-conformance` | Runs the conformance kit of a device profile |
| `nos-bench` | Runs the performance measures |

## Performance measures

```sh
cargo run --release -p nos-testkit --bin nos-bench -- --small
cargo run --release -p nos-testkit --bin nos-bench -- --bulk --machine banc-1
```

The medians are compared with a reference taken on the **same machine**. A regression of more than 5 % blocks
the merge. The objectives are in `bench/objectifs.yaml`, for example:

| Objective | Threshold |
|---|---|
| Check the drifts of 10,000 unchanged devices | 120 s at most |
| Overhead of a small transaction | 50 ms at most |
| Deploy a service on 500 devices | 180 s at most |
| Change one parameter of a service on 500 devices | 30 s at most |
| Start with 10,000 devices | 30 s at most |

These are project objectives and are measured on local project components and simulators.

## Fuzzing

```sh
cargo +nightly fuzz build <target>
mkdir -p target/fuzz-corpus/<target>
cargo +nightly fuzz run <target> target/fuzz-corpus/<target> -- -max_total_time=60
```

Thirteen targets cover the readers: XML, JSON, YANG, XPath, NETCONF frames (client and server), RESTCONF URIs,
CLI, gNMI, templates, package metadata, package archives (gz and plain tar: nothing may leave the state folder)
and the messages of the Python bridge (protobuf). The corpus never goes into the repository. See `fuzz/README.md`.

## Continuous integration

| Workflow | When | Content |
|---|---|---|
| `ci.yml` | pushes and pull requests | format, Clippy, tests, coverage, mutation of the diff, short fuzz, tools, traceability, scenarios, small benchmarks |
| `nightly.yml` | every night | full mutation, long fuzz, bulk benchmarks, machine-pending tests |
| `release.yml` | every `v*` tag | x86_64 and arm64 binaries, SBOM, signatures, draft release |
| `deploy-image.yml` | pushes to `master`/`main`, `v*` tags, manual | builds and pushes `nos-server` and `nos-demo` container images to GHCR |

The measures and the testbed need dedicated runners (`self-hosted`). The details are in `tools/ci/README.md`.
