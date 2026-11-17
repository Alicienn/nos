"""Check `.claude/settings.json` and the hooks (WP001).

    python3 outils/hooks/verifier_settings.py [--settings <file>]

Exit 0 if everything is compliant, 1 otherwise (list of diffs), 2 usage error.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent.parent
REQUIRED_DENY = ["git push", "git remote", "cargo install", "cargo publish", "sudo", "rm -rf"]
REQUIRED_HOOKS = {
    "garde_bash.py": "Bash",
    "avant_commit.py": "Bash",
    "garde_lecture.py": "Read|Grep|Glob|Edit|Write",
}
READ_TOOLS = {"Read", "Grep", "Glob", "Edit", "Write"}
RE_BASH = re.compile(r"^Bash\((.+?)(?::\*|\s\*|\*)?\)$")


def _bash_patterns(items: List[Any]) -> List[str]:
    out = []
    for r in items:
        if isinstance(r, str):
            m = RE_BASH.match(r.strip())
            if m:
                out.append(m.group(1).strip())
    return out


def check_settings(data: Dict[str, Any], root: Path) -> List[str]:
    diffs: List[str] = []
    perms = data.get("permissions") or {}
    if perms.get("defaultMode") == "bypassPermissions":
        diffs.append("defaultMode = bypassPermissions (forbidden)")
    allow = perms.get("allow") or []
    for r in allow:
        if isinstance(r, str) and r.replace(" ", "") in ("Bash(*)", "Bash", "Bash(:*)"):
            diffs.append(f"allow contains {r} (any command allowed)")
    deny = _bash_patterns(perms.get("deny") or [])
    for d in REQUIRED_DENY:
        if not any(x == d or x.startswith(d) for x in deny):
            diffs.append(f"deny without \"{d}\"")
    for tool in ("Read", "Edit", "Write", "Glob", "Grep"):
        if not any(isinstance(r, str) and (r == tool or r.startswith(tool + "(")) for r in allow):
            diffs.append(f"allow without {tool}")

    pre = ((data.get("hooks") or {}).get("PreToolUse")) or []
    found: Dict[str, List[str]] = {}
    for block in pre:
        matcher = str(block.get("matcher") or "")
        for h in block.get("hooks") or []:
            cmd = str(h.get("command") or "")
            for script in REQUIRED_HOOKS:
                if script in cmd:
                    found.setdefault(script, []).append(matcher)
                    m = re.search(r"(outils/hooks/[A-Za-z0-9_]+\.py)", cmd)
                    if not m or not (root / m.group(1)).is_file():
                        diffs.append(f"hook script not found: {m.group(1) if m else cmd}")
    for script, expected_matcher in REQUIRED_HOOKS.items():
        if script not in found:
            diffs.append(f"hook missing: {script}")
            continue
        expected = set(expected_matcher.split("|"))
        seen = set()
        for mt in found[script]:
            seen |= set(mt.split("|"))
        if not expected <= seen:
            diffs.append(f"hook {script} without the matcher {sorted(expected - seen)}")
    return diffs


def main(argv: List[str]) -> int:
    path = ROOT / ".claude" / "settings.json"
    if argv:
        if len(argv) == 2 and argv[0] == "--settings":
            path = Path(argv[1])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"settings unreadable: {path} ({e})")
        return 1
    diffs = check_settings(data, ROOT)
    if diffs:
        print(f"{path}: {len(diffs)} diff(s)")
        for e in diffs:
            print(f"  - {e}")
        return 1
    print(f"{path} compliant")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
