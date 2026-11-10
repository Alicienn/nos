"""Hook PreToolUse (Bash) : `cargo fmt --check` et `cargo clippy -D warnings` obligatoires avant `git commit` (WP001).

Si un segment de la commande (y compris la commande interne d'un `wsl -e bash -c '...'`) est `git commit`
et qu'un `Cargo.toml` existe à la racine du dépôt (ou du worktree) qui contient `cwd`, le hook lance
`cargo fmt --all -- --check` puis `cargo clippy --all-targets -- -D warnings` et refuse le commit si l'un échoue.
Sous Windows, cargo est lancé sous WSL (`wsl.exe -e bash -c`), car le projet ne compile jamais en natif.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commun  # noqa: E402
import garde_bash  # noqa: E402

CONTROLES = [
    ("cargo fmt", "cargo fmt --all -- --check"),
    ("cargo clippy", "cargo clippy --all-targets -- -D warnings"),
]


def contient_commit(commande: str) -> bool:
    try:
        segments = garde_bash.decouper(commande)
    except ValueError:
        return "git commit" in commande
    for seg in segments:
        try:
            mots = shlex.split(seg, posix=True)
        except ValueError:
            if "git commit" in seg:
                return True
            continue
        while mots and garde_bash.RE_AFFECTATION.match(mots[0]):
            mots = mots[1:]
        if not mots:
            continue
        base = mots[0].replace("\\", "/").rsplit("/", 1)[-1]
        if base in ("wsl", "wsl.exe") and mots[-1:] and len(mots) >= 4:
            if contient_commit(mots[-1]):
                return True
            continue
        if base == "git":
            reste = mots[1:]
            j = 0
            while j < len(reste) and reste[j] in ("-C", "-c") and j + 1 < len(reste):
                j += 2
            if reste[j:j + 1] == ["commit"]:
                return True
    return False


def racine(cwd: Optional[str]) -> Optional[Path]:
    if not cwd:
        return None
    p = Path(cwd).resolve()
    while True:
        if (p / ".git").exists():
            return p
        if p.parent == p:
            return None
        p = p.parent


def lancer(cmd: str, dossier: Path) -> subprocess.CompletedProcess:
    if os.name == "nt":
        interne = f"cd {shlex.quote(commun.vers_posix(str(dossier)))} && " \
                  f"{{ test -f ~/.nos-env && source ~/.nos-env; }}; {cmd}"
        argv: List[str] = ["wsl.exe", "-e", "bash", "-c", interne]
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return subprocess.run(cmd, shell=True, cwd=str(dossier), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def main() -> None:
    evt = commun.lire_evenement()
    ti = evt.get("tool_input") or {}
    commande = ti.get("command") if isinstance(ti, dict) else None
    if not isinstance(commande, str) or not contient_commit(commande):
        commun.permettre()
    rac = racine(evt.get("cwd"))
    if rac is None or not (rac / "Cargo.toml").is_file():
        commun.permettre()
    for nom, cmd in CONTROLES:
        res = lancer(cmd, rac)
        if res.returncode != 0:
            sortie = (res.stdout + res.stderr).splitlines()[-40:]
            commun.refuser(f"{nom} a échoué avant le commit ({cmd}) :\n" + "\n".join(sortie))
    commun.permettre()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        commun.refuser(f"erreur interne du hook avant_commit ({e!r})")
