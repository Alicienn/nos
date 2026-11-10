"""Mutation du code Python avec `mutmut` (WP004).

Usage : mutation_python.py --seuil <n> --tests <fichiers ou dossiers> <sources...> [--garder]

Tous les chemins donnés (avec ou sans --tests, dans n'importe quel ordre) sont classés par leur nom, pas par leur
position : est un TEST un chemin dont un composant s'appelle `tests`, ou un fichier test_*.py, *_test.py ou
conftest.py ; tout le reste est une SOURCE à muter. Un fichier source ne doit donc pas se trouver sous un dossier
`tests` ni s'appeler test_*.py. Il faut au moins un test et une source (sinon code 4).

Le travail se fait dans une copie sous target/ : on copie le plus petit dossier commun aux sources et aux tests,
on y écrit un pyproject.toml pour mutmut, puis on lance `python3 -m mutmut run` et `mutmut results --all true`.
Version attendue : mutmut 3.x (README). Même calcul et mêmes codes que score_mutants.py : 0 si t > 0 et
c >= seuil % de t ; 1 sinon ; 2 si mutmut ne s'exécute pas (mutmut absent, base de référence en échec) ;
4 erreur d'usage. Les délais comptent comme tués ; les mutants ignorés ("skipped") ne comptent pas ; les mutants
survivants, sans test, suspects, "not checked" ou interrompus comptent comme manqués.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction
from typing import Dict, List, Optional, Tuple

RE_LIGNE = re.compile(r"^\s*(\S+):\s+(\S.*?)\s*$")
TUES = {"killed", "timeout", "segfault", "caught"}
# Un mutant non vérifié ou interrompu n'a pas été tué : il compte comme manqué.
MANQUES = {"survived", "no tests", "suspicious", "not checked", "check was interrupted by user"}
IGNORES = {"skipped"}


def est_test(chemin: str) -> bool:
    """Vrai si le chemin désigne un test (dossier `tests`, test_*.py, *_test.py, conftest.py)."""
    p = chemin.replace("\\", "/").rstrip("/")
    base = p.rsplit("/", 1)[-1]
    return (
        base == "tests"
        or "/tests/" in p + "/"
        or fnmatch.fnmatch(base, "test_*.py")
        or fnmatch.fnmatch(base, "*_test.py")
        or base == "conftest.py"
    )


def classer(arguments: List[str]) -> Tuple[List[str], List[str]]:
    """Sépare (tests, sources)."""
    tests = [a for a in arguments if est_test(a)]
    sources = [a for a in arguments if not est_test(a)]
    return tests, sources


def analyser_sortie(texte: str) -> Dict[str, int]:
    """Compte les mutants par état à partir de la sortie de `mutmut results --all true`."""
    compte: Dict[str, int] = {}
    for ligne in texte.splitlines():
        m = RE_LIGNE.match(ligne)
        if not m or "__mutmut_" not in m.group(1):
            continue
        etat = m.group(2).strip().lower()
        compte[etat] = compte.get(etat, 0) + 1
    return compte


def tues_et_total(compte: Dict[str, int]) -> Tuple[int, int]:
    """(c, t) : tués, et tués + manqués."""
    c = sum(n for e, n in compte.items() if e in TUES)
    manques = sum(n for e, n in compte.items() if e in MANQUES)
    return c, c + manques


def verdict(c: int, t: int, seuil: Fraction) -> int:
    """Code de sortie : 0 si t > 0 et c >= seuil % de t, 1 sinon."""
    return 0 if t > 0 and c * 100 >= seuil * t else 1


def copier(racine: str, destination: str) -> None:
    """Copie le dossier de travail sans caches ni dossiers générés."""
    ignorer = shutil.ignore_patterns("__pycache__", ".git", "target", "mutants", ".pytest_cache", "*.pyc")
    shutil.copytree(racine, destination, ignore=ignorer)


def ecrire_config(travail: str, sources: List[str], tests: List[str]) -> None:
    """Écrit pyproject.toml (section [tool.mutmut]) dans la copie."""

    def liste(xs: List[str]) -> str:
        return "[" + ", ".join('"' + x.replace("\\", "/") + '"' for x in xs) + "]"

    with open(os.path.join(travail, "pyproject.toml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"[tool.mutmut]\npaths_to_mutate = {liste(sources)}\ntests_dir = {liste(tests)}\n")


def lancer_mutmut(travail: str) -> Optional[str]:
    """Lance mutmut dans `travail` ; rend la sortie de `results --all true`, ou None si mutmut échoue."""
    env = dict(os.environ)
    env["PYTHONPATH"] = travail + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # Le code de sortie de `run` n'est pas fiable (non nul s'il reste des mutants vivants) : on lit les résultats.
    subprocess.run([sys.executable, "-m", "mutmut", "run"], cwd=travail, env=env)
    res = subprocess.run([sys.executable, "-m", "mutmut", "results", "--all", "true"], cwd=travail, env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    if res.returncode != 0 and not res.stdout.strip():
        sys.stderr.write(res.stderr)
        return None
    return res.stdout


def main(argv: List[str]) -> int:
    seuil: Optional[Fraction] = None
    elements: List[str] = []
    garder = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--seuil" and i + 1 < len(argv):
            try:
                seuil = Fraction(argv[i + 1])
            except (ValueError, ZeroDivisionError):
                print(f"mutation_python : seuil illisible : {argv[i + 1]}", file=sys.stderr)
                return 4
            i += 2
        elif a == "--tests":
            i += 1
        elif a == "--garder":
            garder = True
            i += 1
        elif a.startswith("-"):
            print(f"mutation_python : option inconnue : {a}", file=sys.stderr)
            return 4
        else:
            elements.append(a)
            i += 1
    tests, sources = classer(elements)
    if seuil is None or not tests or not sources:
        print("usage : mutation_python.py --seuil <n> --tests <fichiers> <sources...>", file=sys.stderr)
        return 4
    for chemin in tests + sources:
        if not os.path.exists(chemin):
            print(f"mutation_python : introuvable : {chemin}", file=sys.stderr)
            return 4
    absolus = [os.path.abspath(p) for p in tests + sources]
    dossiers = [p if os.path.isdir(p) else os.path.dirname(p) for p in absolus]
    racine = os.path.commonpath(dossiers)
    rel = lambda p: os.path.relpath(os.path.abspath(p), racine)  # noqa: E731
    os.makedirs("target", exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="mutation-python-", dir="target")
    try:
        travail = os.path.join(tmp, "travail")
        copier(racine, travail)
        ecrire_config(travail, [rel(s) for s in sources], [rel(t) for t in tests])
        sortie = lancer_mutmut(travail)
    finally:
        if not garder:
            shutil.rmtree(tmp, ignore_errors=True)
    if sortie is None:
        print("mutation_python : mutmut n'a pas pu s'exécuter (installé ? base de référence en échec ?)",
              file=sys.stderr)
        return 2
    compte = analyser_sortie(sortie)
    c, t = tues_et_total(compte)
    if not compte:
        print("mutation_python : aucun résultat de mutmut", file=sys.stderr)
        return 2
    print(f"mutants tués : {c} / {t}")
    code = verdict(c, t, seuil)
    if code:
        print(f"mutation_python : sous le seuil de {seuil} %", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
