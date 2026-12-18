"""Tests for the project's Claude Code hooks (WP001). Run: python3 -m pytest -q tools/hooks"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import settings_check  # noqa: E402

PY = sys.executable


def call_hook(script: str, evt, *args: str, cwd_evt: str | None = None):
    if isinstance(evt, dict):
        evt = dict(evt)
        evt.setdefault("cwd", cwd_evt)
        stdin_text = json.dumps(evt)
    else:
        stdin_text = evt
    return subprocess.run([PY, str(HERE / script), *args], input=stdin_text, capture_output=True, text=True,
                          encoding="utf-8", timeout=600)


@pytest.fixture()
def worktree(tmp_path):
    """A fake subagent worktree: `.git` is a file."""
    (tmp_path / ".git").write_text("gitdir: ../.git/worktrees/x\n", encoding="utf-8")
    return tmp_path


def bash(cmd: str, cwd: str):
    return call_hook("bash_guard.py", {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd})


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd", [
    "cargo nextest run",
    "git status",
    "git commit -m x",
    "containerlab deploy -t testbed/topologies/j0.clab.yml",
    "python3 tools/juridique/verifier_proprete.py",
    "python3 -m pytest -q tools/hooks",
    "RUSTDOCFLAGS='-D warnings' cargo doc -p nos-data --no-deps",
    "cargo +nightly fuzz build fuzz_xml",
    "wsl.exe -e bash -c 'source ~/.nos-env && cargo test -p nos-data'",
    "mkdir -p target/fuzz-corpus/x",
    "bash agentwork/scripts/prepare-worktree.sh",
])
def test_bash_allowed(cmd, worktree):
    # exigence: BRIEF-SEC-3
    r = bash(cmd, str(worktree))
    assert r.returncode == 0, r.stderr


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd,word", [
    ("ls", "ls"),
    ("cat x", "cat"),
    ("curl http://x", "curl"),
    ("rm -rf target", "rm"),
    ("docker run x", "docker"),
    ('python3 -c "print(1)"', "-c"),
    ("python3 /tmp/x.py", "/tmp/x.py"),
    ("bash agentwork/scripts/driver.sh", "bash"),
])
def test_bash_denies_program(cmd, word, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2
    assert word in r.stderr


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd", [
    "git push",
    "git push origin main",
    "git remote add x y",
    "cargo install cargo-mutants",
    "git config --global user.name x",
    "git -C . push",
    "wsl.exe -e bash -c 'git push'",
])
def test_bash_denies_subcommand(cmd, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2
    assert "forbidden" in r.stderr


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd", [
    "cargo build && curl x",
    "git status; rm -rf /",
    "cargo test | tee /tmp/x",
    "cargo test & curl x",
    "wsl.exe -e bash -c 'cargo test && curl x'",
    "wsl -e bash -c 'cd /etc && cargo test'",
])
def test_bash_denies_chaining(cmd, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2
    assert "allowed" in r.stderr or "outside the worktree" in r.stderr


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd", ["cargo $(echo build)", "git `id`", "eval cargo build"])
def test_bash_denies_substitution(cmd, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2
    assert "substitution" in r.stderr or "eval" in r.stderr


# exigence: BRIEF-SEC-5
@pytest.mark.parametrize("cmd,word", [("printenv", "printenv"), ("env", "env"), ("export -p", "export"),
                                     ("set", "set")])
def test_bash_denies_secrets(cmd, word, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2
    assert word in r.stderr


# exigence: BRIEF-SEC-3
def test_bash_redirection(worktree):
    assert bash("cargo test 2>&1", str(worktree)).returncode == 0
    assert bash("cargo test > target/log.txt", str(worktree)).returncode == 0
    r = bash("cargo test > /etc/x", str(worktree))
    assert r.returncode == 2 and "redirection" in r.stderr
    r = bash("cargo test > ../x", str(worktree))
    assert r.returncode == 2 and "redirection" in r.stderr


# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("stdin_text", ["", "{not json", "[1, 2]"])
def test_bash_invalid_json(stdin_text):
    r = call_hook("bash_guard.py", stdin_text)
    assert r.returncode == 2
    assert "denied" in r.stderr


# exigence: BRIEF-SEC-3
def test_powershell_denied_to_subagents(worktree):
    r = call_hook("bash_guard.py", {"tool_name": "PowerShell", "tool_input": {"command": "Get-ChildItem"},
                                  "cwd": str(worktree)}, "--powershell")
    assert r.returncode == 2 and "PowerShell" in r.stderr


# exigence: BRIEF-SEC-3
def test_main_checkout_exempt(tmp_path):
    (tmp_path / ".git").mkdir()
    assert bash("ls -la", str(tmp_path)).returncode == 0


# --- pre_commit ---------------------------------------------------------------------------------------

def cargo_available() -> bool:
    if os.name == "nt":
        if shutil.which("wsl.exe") is None:
            return False
        r = subprocess.run(["wsl.exe", "-e", "bash", "-c", "test -f ~/.nos-env && source ~/.nos-env; cargo --version"],
                           capture_output=True, text=True)
        return r.returncode == 0
    return shutil.which("cargo") is not None


def make_crate(folder: Path, source: str) -> None:
    (folder / ".git").mkdir(exist_ok=True)
    (folder / "Cargo.toml").write_text('[package]\nname = "trial"\nversion = "0.1.0"\nedition = "2021"\n',
                                        encoding="utf-8")
    (folder / "src").mkdir(exist_ok=True)
    (folder / "src" / "lib.rs").write_text(source, encoding="utf-8", newline="\n")


def commit(folder: Path):
    return call_hook("pre_commit.py", {"tool_name": "Bash", "tool_input": {"command": "git commit -m x"},
                                       "cwd": str(folder)})


CLEAN = "/// Adds.\npub fn add_numbers(a: i32, b: i32) -> i32 {\n    a + b\n}\n"


@pytest.fixture()
def rust_required():
    if not cargo_available():
        pytest.skip("cargo missing from the machine (neither native nor under WSL)")


# exigence: BRIEF-TECH-1
def test_commit_denied_if_fmt_fails(tmp_path, rust_required):
    make_crate(tmp_path, "pub fn add_numbers(a:i32,b:i32)->i32{a+b}\n")
    r = commit(tmp_path)
    assert r.returncode == 2
    assert "cargo fmt" in r.stderr


# exigence: BRIEF-TECH-1
def test_commit_does_not_build(tmp_path, rust_required):
    """Clippy, builds and tests belong to the CI: a formatted crate with a clippy warning is accepted
    and nothing is compiled (no `target/` folder)."""
    make_crate(tmp_path, "/// F.\npub fn f() -> i32 {\n    let unused = 3;\n    1\n}\n")
    r = commit(tmp_path)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "target").exists()


# exigence: BRIEF-TECH-1
def test_pre_commit_checks_compile_nothing():
    import pre_commit
    assert pre_commit.CHECKS, "the formatting check must stay"
    for name, cmd in pre_commit.CHECKS:
        assert cmd.split()[:2] == ["cargo", "fmt"], (name, cmd)


# exigence: BRIEF-TECH-1
def test_commit_allowed_if_green(tmp_path, rust_required):
    make_crate(tmp_path, CLEAN)
    r = commit(tmp_path)
    assert r.returncode == 0, r.stderr


# exigence: BRIEF-TECH-1
def test_commit_without_cargo(tmp_path):
    (tmp_path / ".git").mkdir()
    assert commit(tmp_path).returncode == 0


# exigence: BRIEF-TECH-1
def test_commit_detected_in_wsl(tmp_path, rust_required):
    make_crate(tmp_path, "pub fn add_numbers(a:i32,b:i32)->i32{a+b}\n")
    r = call_hook("pre_commit.py", {"tool_name": "Bash",
                                    "tool_input": {"command": "wsl.exe -e bash -c 'git commit -m x'"},
                                    "cwd": str(tmp_path)})
    assert r.returncode == 2 and "cargo fmt" in r.stderr


# exigence: BRIEF-TECH-1
def test_non_commit_allowed(tmp_path):
    make_crate(tmp_path, "badly formatted")
    r = call_hook("pre_commit.py", {"tool_name": "Bash", "tool_input": {"command": "git status"},
                                    "cwd": str(tmp_path)})
    assert r.returncode == 0


# --- path_guard --------------------------------------------------------------------------------------

def read_hook(tool: str, ti: dict):
    return call_hook("path_guard.py", {"tool_name": tool, "tool_input": ti, "cwd": str(ROOT)})


@pytest.mark.parametrize("tool,ti", [
    ("Read", {"file_path": str(ROOT / ".private" / "reference.bin")}),
    ("Grep", {"pattern": "x", "path": str(ROOT / ".private" / "reference")}),
    ("Grep", {"pattern": "x", "path": ".private"}),
    ("Glob", {"pattern": ".private/**/*.bin"}),
    ("Write", {"file_path": ".private/generated/output.bin", "content": ""}),
])
def test_read_denied(tool, ti):
    r = read_hook(tool, ti)
    assert r.returncode == 2
    assert "forbidden" in r.stderr


@pytest.mark.parametrize("ti", [
    {"file_path": str(ROOT / "BRIEF-AGENTS.md")},
    {"file_path": str(ROOT / "docs" / "rfc" / "rfc6241_netconf.html")},
])
def test_read_allowed(ti):
    r = read_hook("Read", ti)
    assert r.returncode == 0, r.stderr


# exigence: BRIEF-JUR-1
def test_read_invalid_json():
    r = call_hook("path_guard.py", "")
    assert r.returncode == 2


# --- settings_check --------------------------------------------------------------------------------

def load_settings():
    return json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))


# exigence: BRIEF-SEC-3
def test_settings_check_compliant():
    r = subprocess.run([PY, str(HERE / "settings_check.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def _diffs(data):
    return settings_check.check_settings(data, ROOT)


# exigence: BRIEF-SEC-3
def test_settings_check_detects(tmp_path):
    d = load_settings()
    d["permissions"]["allow"].append("Bash(*)")
    e = _diffs(d)
    assert any("Bash(*)" in x for x in e)

    d = load_settings()
    d["permissions"]["defaultMode"] = "bypassPermissions"
    assert any("bypassPermissions" in x for x in _diffs(d))

    d = load_settings()
    d["hooks"]["PreToolUse"] = [b for b in d["hooks"]["PreToolUse"]
                                if not any("path_guard" in h["command"] for h in b["hooks"])]
    assert any("hook missing: path_guard.py" in x for x in _diffs(d))

    d = load_settings()
    d["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = "python3 tools/hooks/bash_guard_absent.py bash_guard.py"
    assert any("not found" in x for x in _diffs(d))

    d = load_settings()
    d["permissions"]["deny"] = [x for x in d["permissions"]["deny"] if "git push" not in x]
    assert any("git push" in x for x in _diffs(d))

    # same thing from the command line: exit 1
    f = tmp_path / "s.json"
    f.write_text(json.dumps(d), encoding="utf-8")
    r = subprocess.run([PY, str(HERE / "settings_check.py"), "--settings", str(f)], capture_output=True, text=True)
    assert r.returncode == 1 and "git push" in r.stdout


# --- bypasses found by the independent review ---------------------------------------------------------

# exigence: BRIEF-SEC-3
@pytest.mark.parametrize("cmd", [
    "git --no-pager push",
    "git -C. push",
    "git --git-dir=.git push origin",
    "git $'push'",
    "git {push,origin}",
    "git -P remote add x y",
    "git -c alias.x=push x",
    "git reset --har HEAD",
    "git config --gl user.name x",
    "cargo --offline install x",
    "cargo -q publish",
    "cargo add serde",
    "cargo build --config build.rustc-wrapper=x",
    "GIT_SSH_COMMAND=curl git fetch",
    "PATH=tools cargo build",
    "RUSTC_WRAPPER=x cargo build",
    "LD_PRELOAD=x cargo build",
    "env PATH=x cargo build",
    "RUSTDOCFLAGS='-C linker=x' cargo doc",
    "git -C /c/Users/x/NOS status",
    "cargo build --manifest-path /tmp/x/Cargo.toml",
    "wsl -e bash -c 'cd $HOME && python3 tools/x.py'",
    "wsl -e bash -c 'cd ~ && cargo build'",
    "wsl -e bash -c 'cd - && cargo build'",
    "bash agentwork/scripts/prepare-worktree.sh-evil",
    "cargo test > .claude/settings.json",
    "cargo test > tools/hooks/bash_guard.py",
    "python3 -m pytest -p evil tools/hooks",
    "python3 -m pytest --basetemp=/tmp/x tools/hooks",
    "python3 tools/../x.py",
    "wsl -e bash -c 'wsl -e bash -c cargo'",
    "git grep -Ocurl x",
    "git grep --open-files-in-pager=curl x",
    "git diff --outp=/tmp/x",
    "git log --out=/tmp/x",
    "git log --ext-d",
    "git grep --no-index x -- docs",
    "git diff --no-index /dev/null .private/a.bin",
    "cargo test > .private/x",
    "cargo build -Zfoo",
    "git grep --op=x y",
    "git grep --o=x y",
    "git diff ~/x",
])
def test_bash_bypasses_denied(cmd, worktree):
    r = bash(cmd, str(worktree))
    assert r.returncode == 2, cmd
    assert "denied" in r.stderr


# exigence: BRIEF-SEC-3
def test_bash_dev_null_allowed(worktree):
    assert bash("python3 -m pytest -q tools", str(worktree)).returncode == 0
    assert bash("git diff HEAD~1 --stat", str(worktree)).returncode == 0
    assert bash("git diff --name-only main", str(worktree)).returncode == 0
    assert bash("git log --oneline -n 5", str(worktree)).returncode == 0
    assert bash("git grep -n fn -- crates", str(worktree)).returncode == 0
    assert bash("cargo test 2>/dev/null", str(worktree)).returncode == 0
    assert bash("git -C crates status", str(worktree)).returncode == 0


def read_hook_wt(tool: str, ti: dict, wt: Path):
    return call_hook("path_guard.py", {"tool_name": tool, "tool_input": ti, "cwd": str(wt)})


@pytest.mark.parametrize("tool,ti", [
    ("Grep", {"pattern": "x"}),
    ("Grep", {"pattern": "x", "path": ".private"}),
    ("Grep", {"pattern": "x", "path": "."}),
    ("Glob", {"pattern": ".private/**/*.bin"}),
    ("Glob", {"pattern": "**/*.rs"}),
    ("Read", {"file_path": "C:/workspace/project/.private/reference.bin"}),
    ("Read", {"file_path": ".private/a.bin."}),
    ("Read", {"file_path": ".private/a.bin::$DATA"}),
    ("Edit", {"file_path": ".claude/settings.json", "old_string": "a", "new_string": "b"}),
    ("Write", {"file_path": "tools/hooks/bash_guard.py", "content": ""}),
    ("NotebookEdit", {"notebook_path": "tools/hooks/x.ipynb"}),
    ("Write", {"file_path": ".private/x.md", "content": ""}),
    ("Grep", {"pattern": "x", "path": "crates/../.private"}),
    ("Read", {"file_path": "crates/../.private/a.bin"}),
    ("Write", {"file_path": "crates/../.claude/settings.json", "content": ""}),
    ("Read", {"file_path": "public/../.private/a.bin"}),
    ("Read", {"file_path": "C:/workspace/project/.private/index.md"}),
])
def test_read_bypasses_denied(tool, ti, worktree):
    r = read_hook_wt(tool, ti, worktree)
    assert r.returncode == 2, (tool, ti)
    assert "forbidden" in r.stderr


@pytest.mark.parametrize("tool,ti", [
    ("Grep", {"pattern": "x", "path": "crates"}),
    ("Grep", {"pattern": "x", "path": "docs/rfc"}),
    ("Glob", {"pattern": "crates/**/*.rs"}),
    ("Write", {"file_path": "crates/nos-data/src/diff.rs", "content": ""}),
    ("Write", {"file_path": "agentwork/reports/wp999.md", "content": ""}),
])
def test_read_worktree_allowed(tool, ti, worktree):
    r = read_hook_wt(tool, ti, worktree)
    assert r.returncode == 0, r.stderr


# exigence: BRIEF-SEC-3
def test_write_worktree_nested_under_claude(tmp_path):
    """A real worktree lives under `.claude/worktrees/`: its own files remain editable."""
    wt = tmp_path / "repo" / ".claude" / "worktrees" / "agent-x"
    wt.mkdir(parents=True)
    (wt / ".git").write_text("gitdir: x\n", encoding="utf-8")
    ok = read_hook_wt("Edit", {"file_path": str(wt / "tools" / "juridique" / "rules.py")}, wt)
    assert ok.returncode == 0, ok.stderr
    ok = read_hook_wt("Write", {"file_path": "crates/nos-data/src/diff.rs", "content": ""}, wt)
    assert ok.returncode == 0, ok.stderr
    r = read_hook_wt("Write", {"file_path": str(wt / ".claude" / "settings.json"), "content": ""}, wt)
    assert r.returncode == 2 and "forbidden" in r.stderr
    r = read_hook_wt("Write", {"file_path": str(tmp_path / "repo" / "crates" / "x.rs"), "content": ""}, wt)
    assert r.returncode == 2 and "outside your worktree" in r.stderr
