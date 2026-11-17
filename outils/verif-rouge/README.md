# Common verification tools (WP004)

Python scripts (standard library) called by the `done_when` of all the WPs. They work in the current directory
(the repository, or a mini-workspace in the tests) and run with or without `CARGO_TARGET_DIR`.

| Tool | Role |
|---|---|
| `rouge.sh -p <crate> --test <name> [--test <name>...]` | end-of-WP check for `T` packages: the test file **compiles and fails** |
| `rouge.sh --py <file.py>` | same contract for a `pytest` file |
| `score_mutants.py <directory> <threshold>` | `cargo mutants` score (`<directory>/mutants.out/`) |
| `mutation_python.py --seuil <n> --tests <tests> <sources>` | same computation with `mutmut` for Python code |
| `tests_en_attente.py` | writes `outils/ci/tests_en_attente.txt` (CATALOGUE §1.11) |
| `tests_complets.sh <nextest options>` / `--py <directory>` | all the tests, except the pending tests |

## rouge.sh

Steps: (a) `cargo test -p <crate> --test <name> --no-run`; (b) each test (`#[test]`, `#[tokio::test]`, function
of a `proptest!` block) carries `// exigence: <ID>[, <ID>...]` or `// exigence-na: <ID> <reason>` within the 5 lines
before its attribute or in its body; (c) `cargo test ... --no-fail-fast`.

The citation must be on its **own** comment line: a citation on the line of the previous test's `}`
(`} // exigence: X`) is not counted for the next test, and a citation in the body of a test does not serve
the next one. A `#[should_panic]` that panics is "ok" for libtest, so it is counted as a passing test (code 1);
a test that stops abruptly (the number of results differs from the number of announced tests) gives code 1.
In Python, an `xfail` or skipped test is counted as a test that does not fail (code 1).

| Code | Meaning |
|---|---|
| 0 | at least one test, none passes, none is ignored |
| 1 | a test passes or is ignored, or there is no test ("test too weak or ignored") |
| 2 | does not compile (Python: syntax error) |
| 3 | a test without a requirement citation (the list is printed) |
| 4 | usage error |

Several `--test`: the final code is the largest. Python mode: `py_compile`, `# exigence:` citations, then
`pytest`; a passed or skipped test gives code 1, and so does a collection error.

## Mutation scores

`score_mutants.py`: "mutants killed: c / t"; timeouts count as killed, unviable mutants are
ignored; code 0 if `t > 0` and `c >= threshold % of t`, 1 otherwise, 2 if `<directory>/mutants.out` is missing (reference
baseline failing) or if the threshold is outside 0..100. `mutation_python.py` tells tests from sources by their name (a
`tests` component, or `test_*.py`, `*_test.py`, `conftest.py` = test; the rest = source), counts unchecked or
interrupted mutants as missed, copies the smallest directory common to the sources and the tests under `target/`, writes
a `pyproject.toml` for `mutmut` and applies the same computation. Expected version: **mutmut 3.x** (installed with
`pip`, like `pytest` and `coverage.py`). Python side of `nos-compat`: `grpcio`, `protobuf`, `pytest`, `coverage.py`,
`mutmut` (BRIEF-TECH-16); no Cargo dependency.

## Common shape of the `done_when` (CATALOGUE §1.10)

- `T` WP (Rust): `cargo fmt --all -- --check`; `cargo clippy -p <crate> --all-targets -- -D warnings`;
  `outils/verif-rouge/rouge.sh -p <crate> --test <target>`; `proptest!` guard without `failure_persistence: None`.
- Code WP (Rust): fmt; clippy `-p`; `cargo nextest run -p <crate> --no-tests=pass --lib --test <target>`;
  `outils/verif-rouge/tests_complets.sh -p <crate>`; `cargo llvm-cov nextest ... --fail-under-lines <85|75>`;
  `cargo mutants ... -o target/mutants-<id> ...; python3 outils/verif-rouge/score_mutants.py target/mutants-<id> <80|70>`.
- Code WP (Python): `pytest`, `coverage`, `mutation_python.py`.
- Any command that runs **all** the tests of a crate or of the workspace goes through `tests_complets.sh`
  (`-p <crate>`, `--workspace`, `--profile banc`). Option `--dry-run`: prints the command without running it.

## Tests

```sh
python3 -m pytest -q outils/verif-rouge
```

`test_rouge.py` builds Cargo mini-workspaces (real compilation, `cargo-nextest` required);
`test_workspace.py` reads the `Cargo.toml` files and checks the technical choices of the brief.

## `echantillon_mutants.sh` (MVP, human decision of 2026-11-12)

End-of-milestone mutation sample on the critical code (nos-txn, security, replication):
`outils/verif-rouge/echantillon_mutants.sh <crate> <milestone start revision> <threshold> [seed] [size]`.
About 50 mutants drawn from the code changed since the milestone start (`--in-diff`, interleaved slice
`--shard k/n`, k = seed mod n), tests of the crate alone. The printed seed lets the draw be replayed.
Replaces, for the MVP, the full per-package mutation; a full pass is still due before v1.
