"""Functions shared by the project's Claude Code hooks (standard library only).

Hook contract: the JSON event comes in on standard input (`tool_name`, `tool_input`, `cwd`).
Exit code 0 = allowed; 2 = denied, reason on the error output. Any internal error = denial.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Dict, NoReturn, Optional

TOOLS_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOLS_ROOT.parent


def refuse(reason: str) -> NoReturn:
    print(f"[hook NOS] denied: {reason}", file=sys.stderr)
    sys.exit(2)


def permit() -> NoReturn:
    sys.exit(0)


def read_event() -> Dict[str, Any]:
    """Read the JSON event; deny if the input is empty or unreadable."""
    try:
        try:
            sys.stdin.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass
        raw = sys.stdin.read()
    except Exception as e:  # pragma: no cover - broken input
        refuse(f"standard input unreadable ({e})")
    if not raw.strip():
        refuse("empty event (denied by default)")
    try:
        evt = json.loads(raw)
    except json.JSONDecodeError as e:
        refuse(f"unreadable JSON ({e}): denied by default")
    if not isinstance(evt, dict):
        refuse("JSON event that is not an object")
    return evt


def to_posix(path: str) -> str:
    """`C:\\Users\\x` or `C:/Users/x` -> `/mnt/c/Users/x`; a POSIX path is returned as is."""
    c = path.replace("\\", "/")
    m = re.match(r"^([A-Za-z]):(/.*)?$", c)
    if m:
        return f"/mnt/{m.group(1).lower()}{m.group(2) or ''}"
    return c


def normalize(path: str) -> str:
    """Normalized POSIX form, without `.` or `//`, to compare Windows and WSL paths."""
    p = to_posix(path)
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    prefix = "/" if p.startswith("/") else ""
    return prefix + "/".join(parts)


def is_absolute(path: str) -> bool:
    c = path.replace("\\", "/")
    return c.startswith("/") or bool(re.match(r"^[A-Za-z]:", c)) or c.startswith("~")


def within(path: str, root: str) -> bool:
    a, r = normalize(path).lower(), normalize(root).lower()
    return a == r or a.startswith(r.rstrip("/") + "/")


def is_main_checkout(cwd: Optional[str]) -> bool:
    """True if `cwd` is the main checkout of the repository (`.git` is a folder).

    The main checkout is the orchestrator's workstation (WPs outside the gate, under human control);
    the subagents work in a worktree, where `.git` is a file: the allowlist applies there.
    """
    if not cwd:
        return False
    try:
        p = Path(cwd).resolve()
    except Exception:
        return False
    while True:
        g = p / ".git"
        if g.exists():
            return g.is_dir()
        if p.parent == p:
            return False
        p = p.parent


def repo_relative(path: str, cwd: Optional[str]) -> Optional[str]:
    """Path relative to the root of the repository (or worktree) that contains `cwd`, in POSIX form; None if outside the repository."""
    roots = []
    if cwd:
        p = Path(cwd)
        try:
            p = p.resolve()
        except Exception:
            pass
        while True:
            if (p / ".git").exists():
                roots.append(str(p))
                break
            if p.parent == p:
                break
            p = p.parent
    roots.append(str(REPO_ROOT))
    target = path
    if not is_absolute(target):
        base = cwd or str(REPO_ROOT)
        target = str(PurePosixPath(normalize(base)) / target.replace("\\", "/"))
    n = normalize(target)
    for r in roots:
        rn = normalize(r)
        if within(n, rn):
            rel = n[len(rn):].lstrip("/")
            return rel
    return None


def env_bool(name: str) -> bool:
    return os.environ.get(name, "") not in ("", "0", "false", "False")
