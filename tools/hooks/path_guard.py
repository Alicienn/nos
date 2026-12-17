"""PreToolUse hook (Read, Grep, Glob, Edit, Write, NotebookEdit) for public worktrees (WP001).

Machine-local material may be placed under the conventional ``.private`` root. The hook treats that root as opaque;
its contents and purpose are deliberately not described by tracked policy.

The patterns are tested on **every suffix** of an absolute path (a worktree can target the main checkout
by its absolute path). In a worktree (subagent), in addition:
- Grep and Glob deny a target that contains the local-only root;
- Edit, Write and NotebookEdit deny `.claude/**`, `tools/hooks/**`, `.git/**` and the non-git folders
  local-only folders of the main checkout.
Applies only to the agent's tools, not to the project's scripts.
"""

from __future__ import annotations

import os
import re
import sys
from typing import List, Optional

try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import hook_common  # noqa: E402
except BaseException as _e:
    print(f"[hook NOS] denied: hook unusable ({_e!r})", file=sys.stderr)
    sys.exit(2)

FORBIDDEN = [".private/**"]
# Roots of the forbidden zones: a search (Grep/Glob) whose target contains them is denied.
ZONES = [".private"]
ALLOWED_ZONES: List[str] = []
WORKTREE_WRITE_FORBIDDEN = [".claude/**", "tools/hooks/**", ".git/**", ".private/**"]
WORKTREE_WRITE_ALLOWED: List[str] = []


def _pattern_to_regex(pattern: str) -> "re.Pattern[str]":
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == len(pattern):
            out.append("(?:/.*)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


REGEX = [(_m, _pattern_to_regex(_m)) for _m in FORBIDDEN]


def clean(path: str) -> str:
    """Normalized POSIX form; removes the Windows traps (trailing dots/spaces, `:$DATA` streams)."""
    c = path.replace("\\", "/")
    segs = []
    for i, s in enumerate(c.split("/")):
        if i == 0 and re.match(r"^[A-Za-z]:$", s):
            segs.append(s)
            continue
        if s in (".", ".."):
            segs.append(s)
            continue
        if ":" in s:
            s = s.split(":", 1)[0]
        s = s.rstrip(". ")
        segs.append(s)
    return "/".join(segs)


def _match(rel: str, patterns) -> Optional[str]:
    rel = rel.replace("\\", "/").strip("/")
    for m, rx in patterns:
        if rx.match(rel):
            return m
        if m.endswith("/**") and rx.match(rel + "/x"):
            return m
    return None


def suffixes(path: str) -> List[str]:
    """All the suffixes of a path (by segments), from longest to shortest."""
    segs = [s for s in hook_common.normalize(path).split("/") if s]
    return ["/".join(segs[i:]) for i in range(len(segs))]


def forbidden_pattern(rel: str) -> Optional[str]:
    return _match(rel, REGEX)


def candidates(path: str, cwd: Optional[str]) -> List[str]:
    """Relative paths to test: relative to the repository if possible, plus every suffix of an absolute path."""
    c = clean(path)
    out = []
    rel = hook_common.repo_relative(c, cwd)
    if rel is not None:
        out.append(rel)
    if hook_common.is_absolute(c) or "~" in c:
        out.extend(suffixes(c))
    elif rel is None:
        out.append(hook_common.normalize(c))
    return out


def is_forbidden(path: str, cwd: Optional[str]) -> Optional[str]:
    for r in candidates(path, cwd):
        m = forbidden_pattern(r)
        if m:
            return f"\"{r}\" (pattern {m})"
    return None


def _ancestor_or_equal(a: str, b: str) -> bool:
    a, b = a.strip("/").lower(), b.strip("/").lower()
    return a == "" or a == b or b.startswith(a + "/")


def _literal_prefix(pattern: str) -> str:
    segs = []
    for s in pattern.replace("\\", "/").split("/"):
        if any(ch in s for ch in "*?[{"):
            break
        segs.append(s)
    return "/".join(segs)


def broad_search(rel_target: str) -> Optional[str]:
    rel_target = rel_target.strip("/")
    for z in ZONES:
        if _ancestor_or_equal(rel_target, z) or _ancestor_or_equal(z, rel_target):
            if any(_ancestor_or_equal(p, rel_target) for p in ALLOWED_ZONES):
                continue
            return z
    return None


def search_targets(tool: str, ti: dict, cwd: Optional[str]) -> List[str]:
    """Folders (relative, all candidate forms) that Grep / Glob will walk."""
    base = ti.get("path") if isinstance(ti.get("path"), str) and ti.get("path") else ""
    if tool == "Glob" and isinstance(ti.get("pattern"), str):
        pre = _literal_prefix(ti["pattern"])
        base = (base.rstrip("/\\") + "/" + pre) if base else pre
    if not base:
        return [""]
    out = []
    for r in candidates(base, cwd):
        out.append(r)
    return out or [""]


def main() -> None:
    evt = hook_common.read_event()
    tool = str(evt.get("tool_name") or "")
    ti = evt.get("tool_input") or {}
    if not isinstance(ti, dict):
        hook_common.refuse("tool_input unreadable")
    cwd = evt.get("cwd")
    worktree = not hook_common.is_main_checkout(cwd)

    paths = []
    for key in ("file_path", "path", "notebook_path"):
        v = ti.get(key)
        if isinstance(v, str) and v:
            paths.append(v)
    if tool == "Glob" and isinstance(ti.get("pattern"), str):
        base = ti.get("path") if isinstance(ti.get("path"), str) else ""
        paths.append((base.rstrip("/\\") + "/" if base else "") + ti["pattern"])
    if tool == "Grep" and isinstance(ti.get("glob"), str) and isinstance(ti.get("path"), str):
        paths.append(ti["path"].rstrip("/\\") + "/" + ti["glob"])

    for c in paths:
        r = is_forbidden(c, cwd)
        if r:
            hook_common.refuse(f"{tool} on {r} forbidden by the public-worktree rules")

    if worktree and tool in ("Grep", "Glob"):
        for target in search_targets(tool, ti, cwd):
            z = broad_search(target)
            if z:
                hook_common.refuse(f"{tool} on \"{target or '.'}\" walks the forbidden zone \"{z}\"; "
                               "give a precise tracked project path")

    if worktree and tool in ("Edit", "Write", "NotebookEdit", "MultiEdit"):
        forbidden_patterns = [(m, _pattern_to_regex(m)) for m in WORKTREE_WRITE_FORBIDDEN]
        allowed_patterns = [(m, _pattern_to_regex(m)) for m in WORKTREE_WRITE_ALLOWED]
        root = worktree_root(cwd)
        for c in paths:
            r = relative_to(clean(c), root, cwd)
            if r is None:
                hook_common.refuse(f"{tool} on \"{c}\": writing outside your worktree is forbidden")
            m = _match(r, forbidden_patterns)
            if m and not _match(r, allowed_patterns):
                hook_common.refuse(f"{tool} on \"{r}\" forbidden in a worktree (pattern {m})")
    hook_common.permit()


def worktree_root(cwd: Optional[str]) -> Optional[str]:
    """Root of the worktree (folder that contains `.git`) above `cwd`."""
    if not cwd:
        return None
    from pathlib import Path
    p = Path(cwd)
    try:
        p = p.resolve()
    except Exception:
        pass
    while True:
        if (p / ".git").exists():
            return str(p)
        if p.parent == p:
            return None
        p = p.parent


def relative_to(path: str, root: Optional[str], cwd: Optional[str]) -> Optional[str]:
    """Path relative to the worktree root; None if it leaves the worktree."""
    if root is None:
        return None
    if hook_common.is_absolute(path):
        absolute = hook_common.normalize(path)
    else:
        base = cwd or root
        try:
            from pathlib import Path
            base = str(Path(base).resolve())
        except Exception:
            pass
        absolute = hook_common.normalize(hook_common.normalize(base) + "/" + path.replace("\\", "/"))
    rn = hook_common.normalize(root)
    if not hook_common.within(absolute, rn):
        return None
    return absolute[len(rn):].lstrip("/")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException as e:
        hook_common.refuse(f"internal error in the path_guard hook ({e!r})")
