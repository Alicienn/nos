# Claude agent hooks (WP001)

These scripts (Python, standard library) are declared in `.claude/settings.json` as `PreToolUse` hooks.
Claude Code calls them before every tool: the JSON event arrives on standard input,
code 0 = allowed, code 2 = denied (reason on the error output). Any internal error results in a denial.

| Script | Tool | Role |
|---|---|---|
| `bash_guard.py` | `Bash` (and `PowerShell` with `--powershell`) | allowlist of the subagents' commands |
| `pre_commit.py` | `Bash` | `cargo fmt --check` before any `git commit` (compiles nothing) |
| `path_guard.py` | `Read`, `Grep`, `Glob`, `Edit`, `Write` | keeps the conventional machine-local `.private/` root opaque |
| `settings_check.py` | none | check of `.claude/settings.json` (exit 0 = compliant) |
| `hook_common.py` | none | shared functions |

## No local build before a commit

`pre_commit.py` only runs `cargo fmt --all -- --check`, which compiles nothing. Builds, `cargo clippy`
and the tests run in CI on every pull request (`.github/workflows/ci.yml`): a local build fills the
disk with `target/` folders and duplicates the CI. Push the branch, open the pull request and fix what
the CI reports.

## Allowlist (`bash_guard.py`)

Every segment of the command (split on `&&`, `||`, `;`, `|`, `&`, newlines, outside quotes)
must be allowed:

- `cargo`, `git`, `containerlab` (except `git push`, `git remote`, `git config --global|--system`,
  `git credential`, `git filter-branch`, `git reset --hard`, `cargo install|publish|login|logout|owner|yank`);
- `python3` / `python` with a script under `tools/`, or `-m pytest` / `-m coverage`
  with public project paths;
- `bash` / `sh` with a script under `tools/`, or direct execution of such a script;
- `mkdir -p <relative path>`, `rm -rf target/<...>` (fuzzing corpus of the `done_when` checks);
- **`wsl -e bash -c '<command>'`** (or `wsl.exe`, `-lc`): the subagents run on the Windows host and
  must build under WSL2 (brief). The inner command is checked with the same list, plus
  `source ~/.nos-env` and `cd <path inside the worktree>`.

Denied outright: `` ` ``, `$(`, `<(`, `>(`, `eval`, `exec`, `sudo`, `env` without a program, `printenv`,
`set` alone, `export -p`, redirections to an absolute path or one containing `..`, and the PowerShell tool.

**Exemption of the main checkout.** The allowlist applies when the session's current folder
is a worktree (`.git` is a file), that is, to the subagents. The orchestrator works in the main checkout of the
repository (`.git` is a folder) and runs the WPs outside the gate under human control:
it is exempt. The `deny` rules of `settings.json` and `path_guard.py` apply to everyone.

## Testing

```bash
python3 tools/hooks/settings_check.py
python3 -m pytest -q tools/hooks
```

The `pre_commit` tests format-check a small crate in a temporary folder; they are skipped
(`pytest.skip`, explicit reason) only if `cargo` is absent (neither native nor under WSL).

## Adding a command to the allowlist

An agent never modifies these files: it asks a question in its report (section `## Question`,
CATALOGUE §1.9), with the command, the need and the risks. A human decides, then updates
`bash_guard.py`, its tests, and `.claude/settings.json` if needed.

## Fixes after the independent review (2026-11-10)

The review found bypasses; they are closed and tested (`test_*_bypasses_denied`):
allowlists of **subcommands** for `git` and `cargo` (instead of denylists), unknown global options
denied, `$`, `{`, `}` and `~` denied everywhere (except `source ~/.nos-env` in WSL), assignments
limited to a list (`RUST_LOG`, `RUST_BACKTRACE`, `RUSTDOCFLAGS='-D warnings'`...), `-C` and
`--manifest-path` limited to the worktree, patterns of `path_guard.py` tested on every suffix of absolute
paths, broad Grep/Glob denied in a worktree, writing denied in `.claude/`, `tools/hooks/` and the
non-git folders, `Monitor`, `NotebookEdit`, `MultiEdit` matchers, and `|| exit 2` on each hook (a hook
that fails to start denies instead of letting the call through).

**Accepted limit**: `cargo`, `python3 tools/...` and `bash tools/...` run code that the agent can
write (build.rs, tests, scripts). The allowlist prevents accidents and direct actions; it does not
replace the gate or the review when facing a hostile agent.
