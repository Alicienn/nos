"""Fonctions communes aux hooks Claude Code du projet (bibliothèque standard seulement).

Contrat des hooks : l'événement JSON arrive sur l'entrée standard (`tool_name`, `tool_input`, `cwd`).
Code de sortie 0 = permis ; 2 = refusé, raison sur la sortie d'erreur. Toute erreur interne = refus.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Dict, NoReturn, Optional

RACINE_OUTILS = Path(__file__).resolve().parent.parent
RACINE_DEPOT = RACINE_OUTILS.parent


def refuser(raison: str) -> NoReturn:
    print(f"[hook NOS] refusé : {raison}", file=sys.stderr)
    sys.exit(2)


def permettre() -> NoReturn:
    sys.exit(0)


def lire_evenement() -> Dict[str, Any]:
    """Lit l'événement JSON ; refuse si l'entrée est vide ou illisible."""
    try:
        try:
            sys.stdin.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass
        brut = sys.stdin.read()
    except Exception as e:  # pragma: no cover - entrée cassée
        refuser(f"entrée standard illisible ({e})")
    if not brut.strip():
        refuser("événement vide (refus par défaut)")
    try:
        evt = json.loads(brut)
    except json.JSONDecodeError as e:
        refuser(f"JSON illisible ({e}) : refus par défaut")
    if not isinstance(evt, dict):
        refuser("événement JSON qui n'est pas un objet")
    return evt


def vers_posix(chemin: str) -> str:
    """`C:\\Users\\x` ou `C:/Users/x` -> `/mnt/c/Users/x` ; un chemin POSIX est rendu tel quel."""
    c = chemin.replace("\\", "/")
    m = re.match(r"^([A-Za-z]):(/.*)?$", c)
    if m:
        return f"/mnt/{m.group(1).lower()}{m.group(2) or ''}"
    return c


def normaliser(chemin: str) -> str:
    """Forme POSIX normalisée, sans `.` ni `//`, pour comparer des chemins Windows et WSL."""
    p = vers_posix(chemin)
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


def est_absolu(chemin: str) -> bool:
    c = chemin.replace("\\", "/")
    return c.startswith("/") or bool(re.match(r"^[A-Za-z]:", c)) or c.startswith("~")


def dans(chemin: str, racine: str) -> bool:
    a, r = normaliser(chemin).lower(), normaliser(racine).lower()
    return a == r or a.startswith(r.rstrip("/") + "/")


def est_copie_principale(cwd: Optional[str]) -> bool:
    """Vrai si `cwd` est la copie principale du dépôt (`.git` est un dossier).

    La copie principale est le poste de l'orchestrateur (WP hors portail, sous contrôle humain) ;
    les sous-agents travaillent dans un worktree, où `.git` est un fichier : la liste blanche s'y applique.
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


def relatif_depot(chemin: str, cwd: Optional[str]) -> Optional[str]:
    """Chemin relatif à la racine du dépôt (ou du worktree) qui contient `cwd`, en POSIX ; None si hors dépôt."""
    racines = []
    if cwd:
        p = Path(cwd)
        try:
            p = p.resolve()
        except Exception:
            pass
        while True:
            if (p / ".git").exists():
                racines.append(str(p))
                break
            if p.parent == p:
                break
            p = p.parent
    racines.append(str(RACINE_DEPOT))
    cible = chemin
    if not est_absolu(cible):
        base = cwd or str(RACINE_DEPOT)
        cible = str(PurePosixPath(normaliser(base)) / cible.replace("\\", "/"))
    n = normaliser(cible)
    for r in racines:
        rn = normaliser(r)
        if dans(n, rn):
            rel = n[len(rn):].lstrip("/")
            return rel
    return None


def env_bool(nom: str) -> bool:
    return os.environ.get(nom, "") not in ("", "0", "false", "False")
