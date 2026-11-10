"""Contrôle de `.claude/settings.json` et des hooks (WP001).

    python3 outils/hooks/verifier_settings.py [--settings <fichier>]

Sortie 0 si tout est conforme, 1 sinon (liste des écarts), 2 erreur d'usage.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RACINE = Path(__file__).resolve().parent.parent.parent
DENY_OBLIGATOIRES = ["git push", "git remote", "cargo install", "cargo publish", "sudo", "rm -rf"]
HOOKS_OBLIGATOIRES = {
    "garde_bash.py": "Bash",
    "avant_commit.py": "Bash",
    "garde_lecture.py": "Read|Grep|Glob|Edit|Write",
}
OUTILS_LECTURE = {"Read", "Grep", "Glob", "Edit", "Write"}
RE_BASH = re.compile(r"^Bash\((.+?)(?::\*|\s\*|\*)?\)$")


def _motifs_bash(liste: List[Any]) -> List[str]:
    out = []
    for r in liste:
        if isinstance(r, str):
            m = RE_BASH.match(r.strip())
            if m:
                out.append(m.group(1).strip())
    return out


def verifier(data: Dict[str, Any], racine: Path) -> List[str]:
    ecarts: List[str] = []
    perms = data.get("permissions") or {}
    if perms.get("defaultMode") == "bypassPermissions":
        ecarts.append("defaultMode = bypassPermissions (interdit)")
    allow = perms.get("allow") or []
    for r in allow:
        if isinstance(r, str) and r.replace(" ", "") in ("Bash(*)", "Bash", "Bash(:*)"):
            ecarts.append(f"allow contient {r} (toute commande permise)")
    deny = _motifs_bash(perms.get("deny") or [])
    for d in DENY_OBLIGATOIRES:
        if not any(x == d or x.startswith(d) for x in deny):
            ecarts.append(f"deny sans « {d} »")
    for outil in ("Read", "Edit", "Write", "Glob", "Grep"):
        if not any(isinstance(r, str) and (r == outil or r.startswith(outil + "(")) for r in allow):
            ecarts.append(f"allow sans {outil}")

    pre = ((data.get("hooks") or {}).get("PreToolUse")) or []
    trouves: Dict[str, List[str]] = {}
    for bloc in pre:
        matcher = str(bloc.get("matcher") or "")
        for h in bloc.get("hooks") or []:
            cmd = str(h.get("command") or "")
            for script in HOOKS_OBLIGATOIRES:
                if script in cmd:
                    trouves.setdefault(script, []).append(matcher)
                    m = re.search(r"(outils/hooks/[A-Za-z0-9_]+\.py)", cmd)
                    if not m or not (racine / m.group(1)).is_file():
                        ecarts.append(f"script de hook introuvable : {m.group(1) if m else cmd}")
    for script, matcher_attendu in HOOKS_OBLIGATOIRES.items():
        if script not in trouves:
            ecarts.append(f"hook absent : {script}")
            continue
        attendus = set(matcher_attendu.split("|"))
        vus = set()
        for mt in trouves[script]:
            vus |= set(mt.split("|"))
        if not attendus <= vus:
            ecarts.append(f"hook {script} sans le matcher {sorted(attendus - vus)}")
    return ecarts


def main(argv: List[str]) -> int:
    chemin = RACINE / ".claude" / "settings.json"
    if argv:
        if len(argv) == 2 and argv[0] == "--settings":
            chemin = Path(argv[1])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    try:
        data = json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"settings illisible : {chemin} ({e})")
        return 1
    ecarts = verifier(data, RACINE)
    if ecarts:
        print(f"{chemin} : {len(ecarts)} écart(s)")
        for e in ecarts:
            print(f"  - {e}")
        return 1
    print(f"{chemin} conforme")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
