"""PreToolUse hook (Bash): `cargo fmt --check` is mandatory before `git commit` (WP001).

If a segment of the command (including the inner command of a `wsl -e bash -c '...'`) is `git commit`
and a `Cargo.toml` exists at the root of the repository (or worktree) that contains `cwd`, the hook runs
`cargo fmt --all -- --check` and denies the commit if it fails. Formatting compiles nothing.

Builds, clippy and tests run in CI only (`.github/workflows/ci.yml`): a local build fills the disk with
`target/` folders and the CI already runs `cargo clippy --workspace --all-targets -- -D warnings`
and the whole test suite on every pull request.
On Windows, cargo is run under WSL (`wsl.exe -e bash -c`), because the project never builds natively.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_common  # noqa: E402
import bash_guard  # noqa: E402

# Only checks that compile nothing: clippy, builds and tests belong to the CI.
CHECKS = [
    ("cargo fmt", "cargo fmt --all -- --check"),
]


def contains_commit(command: str) -> bool:
    try:
        segments = bash_guard.split_command(command)
    except ValueError:
        return "git commit" in command
    for seg in segments:
        try:
            words = shlex.split(seg, posix=True)
        except ValueError:
            if "git commit" in seg:
                return True
            continue
        while words and bash_guard.RE_ASSIGNMENT.match(words[0]):
            words = words[1:]
        if not words:
            continue
        base = words[0].replace("\\", "/").rsplit("/", 1)[-1]
        if base in ("wsl", "wsl.exe") and words[-1:] and len(words) >= 4:
            if contains_commit(words[-1]):
                return True
            continue
        if base == "git":
            rest = words[1:]
            j = 0
            while j < len(rest) and rest[j] in ("-C", "-c") and j + 1 < len(rest):
                j += 2
            if rest[j:j + 1] == ["commit"]:
                return True
    return False


def root(cwd: Optional[str]) -> Optional[Path]:
    if not cwd:
        return None
    p = Path(cwd).resolve()
    while True:
        if (p / ".git").exists():
            return p
        if p.parent == p:
            return None
        p = p.parent


def run_command(cmd: str, folder: Path) -> subprocess.CompletedProcess:
    if os.name == "nt":
        inner = f"cd {shlex.quote(hook_common.to_posix(str(folder)))} && " \
                  f"{{ test -f ~/.nos-env && source ~/.nos-env; }}; {cmd}"
        argv: List[str] = ["wsl.exe", "-e", "bash", "-c", inner]
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return subprocess.run(cmd, shell=True, cwd=str(folder), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def main() -> None:
    evt = hook_common.read_event()
    ti = evt.get("tool_input") or {}
    command = ti.get("command") if isinstance(ti, dict) else None
    if not isinstance(command, str) or not contains_commit(command):
        hook_common.permit()
    root_dir = root(evt.get("cwd"))
    if root_dir is None or not (root_dir / "Cargo.toml").is_file():
        hook_common.permit()
    for name, cmd in CHECKS:
        res = run_command(cmd, root_dir)
        if res.returncode != 0:
            output = (res.stdout + res.stderr).splitlines()[-40:]
            hook_common.refuse(f"{name} failed before the commit ({cmd}):\n" + "\n".join(output))
    hook_common.permit()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        hook_common.refuse(f"internal error in the pre_commit hook ({e!r})")
