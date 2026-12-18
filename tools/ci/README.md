# Continuous integration (WP020)

Three GitHub Actions workflows apply the automatic rules of the brief; two Python scripts (standard library)
apply the per-crate thresholds and check the workflows themselves.

| File | Role |
|---|---|
| `.github/workflows/ci.yml` | on every PR and every merge into `main` |
| `.github/workflows/nightly.yml` | every night (02:17 UTC) and by hand |
| `.github/workflows/release.yml` | on every `v*` tag |
| `.github/workflows/deploy-image.yml` | on every push to `master`/`main`, every `v*` tag, and by hand (builds & pushes `nos-server` and `nos-demo` to GHCR) |
| `seuils.py` | `seuils.py couverture <llvm-cov.json>` / `seuils.py mutation <outcomes.json>` / `seuils.py seuil <couverture\|mutation> <crate>` |
| `merge_mutants.py` | `merge_mutants.py <out outcomes.json> <shard outcomes.json>...`: merges the mutation shards for `seuils.py` |
| `verifier_workflows.py` | `verifier_workflows.py .github/workflows`: static check of the four workflows |
| `filtre_nextest.py` | prints the nextest filter that excludes the pending tests (CATALOGUE §1.11) |

## Jobs of `ci.yml`

| Job | Runner | What it does |
|---|---|---|
| `format-lint` | GitHub | `cargo fmt --check`, `cargo clippy -D warnings` |
| `tests` | GitHub | `tests_complets.sh --workspace` (without `banc_*`, without pending tests), Python tests of `nos-compat` (as soon as the folder exists), documentation tests |
| `coverage` | GitHub | `cargo llvm-cov nextest`, then `seuils.py couverture` |
| `mutation-plan` | GitHub | `cargo mutants --list --in-diff` (no build): counts the mutants of the PR diff, one shard per ~30 mutants (16 at most) |
| `mutation` | GitHub | one job per shard: `cargo mutants --in-diff --shard k/n` |
| `mutation-gate` | GitHub | `merge_mutants.py` (the shards' `outcomes.json`), then `seuils.py mutation`; fails if a shard failed or is missing |
| `fuzz-short` | GitHub | dated Rust nightly (only here), 60 s per target of `fuzz/fuzz_targets/`, one target per core; corpus kept between runs |
| `python` | GitHub | `coverage.py` and `mutmut` on the modified Python files (nothing to measure before J6) |
| `tools` | GitHub | tests of `tools/`, publication checks, agent settings, requirements |
| `traceability` | GitHub | traceability report published as an artifact (blocks only on a citation error) |
| `verify-scenarios` | GitHub | `nos-scenario --verify tests/end-to-end` (skipped while the folder is empty) |
| `bench-small` | **self-hosted** `[self-hosted, linux, mesures]`, opt-in with `MESURES_RUNNER_ENABLED=true` | `nos-bench --small --machine nos-mesures-1`; code 1 = regression of more than 5 %, code 3 = incompatible reference |

## Jobs of `nightly.yml`

`mutation-full` (the whole workspace, `seuils.py mutation`), `fuzz-long` (10 min per target, dated nightly),
and `bench-large` (**self-hosted** `mesures`, `nos-bench --bulk`).

## `release.yml`

`build` (matrix: `x86_64-unknown-linux-gnu` on `ubuntu-24.04`, `aarch64-unknown-linux-gnu` on the native ARM
runner `ubuntu-24.04-arm`): `cargo build --release -p nos-server`, CycloneDX SBOM (`cargo-cyclonedx`).
`publish`: `SHA256SUMS`, keyless `cosign sign-blob` signature of each binary, the SBOM and the checksum file
(one `*.sigstore.json` per file), then a GitHub release **as a draft** (a human reviews and publishes it).

Verify a release:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/<organization>/<repository>/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

## Free choices

- **SBOM: CycloneDX with `cargo-cyclonedx`.** Standardized format (ECMA-424), tool of the CycloneDX project, which reads
  `Cargo.lock` directly: the list is that of the built binary, with no external service.
- **Signature: keyless `cosign`** (GitHub OIDC identity). No secret to keep or renew; the certificate proves that the
  file comes from `release.yml` on a tag of the repository; the proof (`*.sigstore.json`) can be checked without any
  particular network. The price: verification assumes trusting Sigstore.
- **`aarch64`: native ARM runner** rather than cross-compilation: libyang (cmake) and `protoc` build as on x86_64,
  with no cross sysroot. Warning: the hosted runner `ubuntu-24.04-arm` is free only for a **public** repository;
  for a private repository it is billed (or must be replaced by a self-hosted ARM runner).
- **Tools installed by `cargo install --locked --version X`** in `~/.nos-outils`, cached by GitHub; the cache key
  names the tool versions, so it changes when a version changes, not on every edit of the workflow.
- **Actions cache budget (10 GB per repository)**: only the Rust build caches live there (`cargo-*`, the fuzz
  dependencies, the fuzz corpus, the tools). The Docker layers of `deploy-image.yml` go to the registry
  (`ghcr.io/<owner>/<image>:buildcache`): in the Actions cache they took half of the budget and evicted the Rust caches.
- **Runner disk cleanup in the background**: the hosted runner has ~14 GB free and the builds need more. The
  cleanup (2 to 3 minutes) starts first and runs while the toolchain and the caches are set up; the step
  "Wait for the disk cleanup" blocks before the first build. Jobs that build nothing do not clean up, and the
  self-hosted bench runner never has system folders removed.
- **Coverage profiles**: `LLVM_PROFILE_FILE_NAME=nos-%8m.profraw` (no pid). nextest runs one process per test; with
  the pid each process wrote its own file and merging 6,600+ files took ~8 minutes.
- **Concurrency**: a new push to a pull request cancels its previous run; runs on `master` are never cancelled,
  so every commit that lands is tested.
- **Rust toolchain**: `rustup toolchain install` without arguments reads `rust-toolchain.toml` (pinned stable). Only
  `fuzz-short` and `fuzz-long` install `nightly-2026-10-01` (never a bare `nightly`).

## To be provided by a human

`self-hosted` runners (the repository must be configured to accept them):

| Labels | For | Prerequisites |
|---|---|---|
| `self-hosted, linux, mesures` | `bench-small`, `bench-large` | stable, dedicated machine (same machine name in the references: `nos-mesures-1`), `rustup`, `git`, cmake, clang, protoc |
| `self-hosted, linux, banc` | `banc` of `nightly.yml` | Docker, containerlab, `rustup`, `git`, cmake, clang, protoc, a user allowed to run the testbed (see `testbed/README.md`) |

Repository secrets (night only, read through `env:`; no secret in `ci.yml` or `release.yml`, which only use
`GITHUB_TOKEN`): `NOS_SIM_UTILISATEUR`, `NOS_SIM_MOT_DE_PASSE` (`j0-sim` topology). Only the listed simulator credentials are used by the nightly topology workflow.

Repository variable: set `MESURES_RUNNER_ENABLED` to `true` only while the runner labelled
`self-hosted, linux, mesures` is registered and online. If the variable is absent or has another value,
`bench-small` is skipped so that an unavailable private runner cannot leave the public CI pending.

Repository setting: require approval before running the workflows of PRs from outside contributors; never
attach a self-hosted runner to a public repository without this rule.

## Re-running

- A PR: re-run the job from the "Actions" tab, or push an empty commit.
- The night: "Actions" tab > `nightly` > "Run workflow".
- A release: delete and recreate the `v*` tag (or delete the draft release, then re-run the workflow).
- Locally: `python3 tools/ci/seuils.py couverture target/couverture.json` after
  `cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json`; likewise for
  `mutation` with `target/mutants/mutants.out/outcomes.json`.

## What `verifier_workflows.py` rejects

A command only counts in a `run:` line of the **expected job**, outside `echo` / `printf` and outside a quoted
string (end-of-line comments ignored). Rejected: `continue-on-error: true`, `|| true`, `|| :`, `if: false`; any
`${{ ... }}` expression not fixed by the repository in a `run:` line (`github.event.*`, `github.head_ref`,
`inputs.*`...: go through `env:`); `pull_request_target`; an unpinned action; `curl|wget ... | sh`; `rustup default`,
`rustup update`, `rustup toolchain install stable` and a nightly without a date; a self-hosted job of `ci.yml` whose
**job-level** `if:` does not contain
`github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository`;
testbed secrets outside the `env:` of the `avec-banc.sh` steps; `build` of `release.yml` otherwise than with
`contents: read`. The expected jobs of `nightly.yml` and `release.yml` are checked like those of `ci.yml`.

Limits of the static check (text reading, no interpretation of the shell or of GitHub expressions): a heredoc or a
script called from a file escapes the check of its lines; a logically false condition written other than `false`,
`0`, `! true` (for example `1 == 2`) is not recognized; a failure masked by a means other than `|| true`, `|| :`,
`|| echo`, `; true` is not seen; a command in a local composite action is not followed. Human review of
`.github/**` therefore remains necessary.

## Thresholds (`agentwork/config/project.yaml`, section `seuils`)

Core (`crates_coeur`): mutation 80 %, line coverage 85 %. Other crates: 70 % and 75 %. Added, at the core mutation
threshold: `nos-north/src/{tls,nacm,users}.rs`, `nos-devices/src/identifiers.rs`,
`nos-store/src/replication/**`. The Python files of `crates/nos-compat/python/ncs/` count for `nos-compat`.
Mutation = killed mutants (timeouts included) / viable mutants; coverage = covered lines / lines of
`crates/<crate>/src/`. A crate with no measurable line or no viable mutant is "not measured", without failure.
Codes: 0 / 1 (failing crates named) / 2 (unreadable input).
Only the files `crates/<crate>/src/**` and `crates/<crate>/python/ncs/**` **under the repository root** count
(`--racine`, default: current folder); `~/.cargo/...` or another repository are ignored. A mutant whose summary is
neither killed, nor missed, nor timeout, nor unviable (`Failure`, unknown) is ignored in the computation but reported by a
`WARNING` on the error output. If the input contains files but none is attributed to a crate (wrong `--racine`,
paths outside the repository, symbolic link), `seuils.py` exits with **code 2** and gives the number of discarded files;
"not measured" only applies to an input without any file or mutant. With no Rust change in a PR, `ci.yml` cleanly skips the mutation.

## Tests

```sh
python3 -m pytest -q tools/ci
python3 tools/ci/verifier_workflows.py .github/workflows
```
