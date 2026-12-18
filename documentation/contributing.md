# Contributing

This repository is built by AI agents, under the control of a human team. The rules below apply to humans and to
agents alike. The reference texts are [BRIEF-AGENTS.md](../BRIEF-AGENTS.md) and [AGENTS.md](../AGENTS.md).

## Before proposing a change

Run the checks that compile nothing:

```sh
cargo fmt --all -- --check
python3 tools/juridique/verifier_proprete.py
```

Then push the branch and open a pull request. The CI (`.github/workflows/ci.yml`) builds the workspace and runs
`cargo clippy --workspace --all-targets -- -D warnings`, `tools/verif-rouge/tests_complets.sh --workspace` and the
other checks; fix what it reports. Do not build locally: the `target/` folders fill the disk and duplicate the CI.

Work on Linux or WSL2. Agents never run on native Windows.

## Code rules

- **No `unsafe`**: forbidden in the whole workspace.
- **No `unwrap()` or `expect()`** in the code: Clippy refuses them. An error propagates with an error type
  (`thiserror` in libraries, `anyhow` in the binary).
- **Every public item is documented.**
- **A new dependency** must be listed in the brief. Otherwise, ask the question first.
- **No secret** in the code, the tests, the logs or the error messages. An error never copies the value of an
  option.
- Identifiers, file names, YAML keys, comments and documentation are in **English** (milestone J9). A few
  public names, such as the words of the `nos-server` commands and some environment variables, are still being
  aligned: quote them as the repository has them today. By decision, some files stay in French: `agentwork/**`,
  `connaissances/**`, `.ai/**`, `contrats/**`, `BRIEF-AGENTS.md`, `AGENTS.md`, `CLAUDE.md` and
  `CHANGELOG.md`.

## What is not modified

| Files | Reason |
|---|---|
| `contrats/**` | A contract changes only with a human validation |
| The locked tests (`crates/*/tests`, `tests/end-to-end`) | They define what "done" means |
| `agentwork/config/**`, `agentwork/state/DECISIONS.md` | Configuration and decisions of the pipeline |
| `.github/**`, `.claude/**`, `.codex/**`, `.agents/**` | Continuous integration and agent settings |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `rustfmt.toml` | Unless the work package owns them |

Weakening a test is forbidden: no `#[ignore]`, no empty test or test without an assertion, no `todo!()` in a
test, no `#![allow(...)]` at crate level.

## The cycle of a work package

The work is cut into packages (`agentwork/packages/WP<NN>-*.md`). A package fits in one to three agent sessions.

```text
Spec written → human validation → "tests" package (locked tests, failing)
  → "code" package → automatic check → mutation test
  → review → merge → end-to-end tests and measures
```

| Role | What it does | What it does not do |
|---|---|---|
| Specifier | Writes the spec, citing the requirements | Write code |
| Tester | Writes the tests before the code | Read the code in progress |
| Coder | Writes the code until the tests pass | Change the locked tests |
| Reviewer | Reviews, runs the mutation test, ranks the problems | Fix things itself |
| Integrator | Assembles, runs the end-to-end tests and the measures | Touch the code of the modules |

Rules of a package:

- it declares the files it owns (`owns`) and touches nothing else;
- the agent commits in its worktree and never pushes;
- it writes a report in `agentwork/reports/<wp>.md`: what changed, the proof that it works, the choices that are
  not obvious.

Three human validations are mandatory: the spec of each package, every change of a contract, the end of each
milestone.

## What "done" means

- the `done_when` commands of the package pass;
- the automatic check passes (owned files, locked tests, protected files);
- the mutation and coverage thresholds are met (see [Testing and quality](testing-and-quality.md));
- the measures have not regressed by more than 5 %;
- the report is written.

"I think it is good" does not mean done.

## When to stop and ask a question

**Not specified does not mean allowed to invent.** Stop and write the question in
`agentwork/state/QUESTIONS.md`, with the options and their consequences, when:

- the spec contradicts the brief, a decision or a contract;
- a contract or a public API must change;
- a dependency must be added;
- a point touches security;
- information is missing.

Then continue with the work that does not depend on the answer.

## Repository checks

Every contribution must be authored for this project or carry terms that permit redistribution. Automated checks
reject:

- third-party documentation, code or models without a compatible licence;
- generated binaries and opaque archives without an approved redistribution basis;
- private keys, credentials and secrets;
- decompiler output.

```sh
python3 tools/juridique/verifier_proprete.py            # files tracked by git
python3 tools/juridique/verifier_proprete.py --arbre    # also the files not yet tracked
```

Project documentation belongs in `documentation/`. Runtime output, credentials and generated files are not source
material and must not be committed. The complete rules are documented in `tools/juridique/README.md`.

## Commit messages

```text
type(scope): short summary
```

Types in use: `feat`, `fix`, `docs`, `test`, `chore`, `refactor`. Example:
`fix(nos-store): PEM markers written in two parts`.

## Where to find what

| Need | File |
|---|---|
| The decisions of the project | `BRIEF-AGENTS.md`, `agentwork/state/DECISIONS.md` |
| The open questions | `agentwork/state/QUESTIONS.md` |
| What a human still has to validate | `agentwork/state/A-VALIDER-PAR-HUMAIN.md` |
| The list of work packages | `agentwork/CATALOGUE.md` |
| The report of a milestone | `agentwork/reports/jalons/` |
| The module contracts | `contrats/` |
| The requirements | `connaissances/exigences/` |
