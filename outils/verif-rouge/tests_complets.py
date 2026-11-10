"""Lance tous les tests d'une crate ou du workspace, sauf les tests en attente (CATALOGUE §1.11, WP004).

Usage :
  tests_complets.sh <options nextest>            (-p <crate>, --workspace, --profile banc...)
  tests_complets.sh --py <dossier>               (tests pytest)
  --dry-run                                       affiche la commande sans la lancer

Régénère d'abord outils/ci/tests_en_attente.txt (tests_en_attente.py), puis lance
`cargo nextest run <options> --no-tests=pass -E 'not (binary_id(<crate>::<cible>) | ...)'`.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tests_en_attente  # noqa: E402

RE_TEST_RUST = re.compile(r"^crates/([^/]+)/tests/([^/]+)\.rs$")
FICHIER_MACHINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests_attente_machine.txt")


def tests_attente_machine(chemin: str = FICHIER_MACHINE) -> List[str]:
    """Rend les entrées `fichier::test` de tests_attente_machine.txt (CATALOGUE §6 point 40), sans commentaires."""
    if not os.path.isfile(chemin):
        return []
    entrees = []
    with open(chemin, encoding="utf-8") as f:
        for ligne in f:
            ligne = ligne.split("#", 1)[0].strip()
            if ligne:
                entrees.append(ligne)
    return entrees


def filtre_machine(entrees: List[str], racine: str = ".") -> List[str]:
    """Expressions `(binary_id(c::t) & test(=nom))` des tests en attente de machine dont le fichier existe."""
    ids = []
    for e in entrees:
        fichier, _, nom = e.partition("::")
        m = RE_TEST_RUST.match(fichier.replace("\\", "/"))
        if m and nom and os.path.isfile(os.path.join(racine, fichier)):
            ids.append(f"(binary_id({m.group(1)}::{m.group(2)}) & test(={nom}))")
    return ids


def filtre_nextest(liste: List[str], racine: str = ".", machine: Optional[List[str]] = None) -> Optional[str]:
    """Expression `not (binary_id(...) | ...)` des fichiers Rust de la liste, ou None.

    Seuls les fichiers qui existent sous `racine` comptent : nextest refuse un `binary_id` qui ne correspond à rien
    (« no binary IDs matched »), donc une faute de frappe dans un `locked_tests` ferait échouer toute la commande.
    """
    ids = []
    for chemin in liste:
        chemin = chemin.replace("\\", "/")
        m = RE_TEST_RUST.match(chemin)
        if m and os.path.isfile(os.path.join(racine, chemin)):
            ids.append(f"binary_id({m.group(1)}::{m.group(2)})")
    ids += filtre_machine(machine or [], racine)
    if not ids:
        return None
    return "not (" + " | ".join(ids) + ")"


def commande_rust(
    options: List[str], liste: List[str], racine: str = ".", machine: Optional[List[str]] = None
) -> List[str]:
    """Commande cargo nextest complète (`machine` : entrées de tests_attente_machine.txt à exclure)."""
    cmd = ["cargo", "nextest", "run", *options, "--no-tests=pass"]
    f = filtre_nextest(liste, racine, machine)
    if f:
        cmd += ["-E", f]
    return cmd


def commande_python(dossier: str, liste: List[str]) -> List[str]:
    """Commande pytest avec un --ignore par fichier Python de la liste."""
    cmd = [sys.executable, "-m", "pytest", "-q", dossier]
    for chemin in liste:
        if chemin.endswith(".py"):
            cmd.append(f"--ignore={chemin}")
    return cmd


def main(argv: List[str]) -> int:
    dry = "--dry-run" in argv
    argv = [a for a in argv if a != "--dry-run"]
    liste = tests_en_attente.ecrire(os.getcwd())
    if argv[:1] == ["--py"]:
        if len(argv) != 2:
            print("usage : tests_complets.sh --py <dossier>", file=sys.stderr)
            return 4
        cmd = commande_python(argv[1], liste)
    else:
        cmd = commande_rust(argv, liste, os.getcwd(), tests_attente_machine())
    if dry:
        print(" ".join(shlex.quote(a) for a in cmd))
        return 0
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
