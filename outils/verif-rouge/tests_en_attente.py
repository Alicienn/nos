"""Liste des tests verrouillés en attente de leur WP de code (CATALOGUE §1.11, WP004).

Usage : tests_en_attente.py [--racine <dossier>]

Pour chaque WP de code `X` de agentwork/packages/ qui a un paquet `XT` : si agentwork/reports/<x>t.md existe et
agentwork/reports/<x>.md n'existe pas, les `locked_tests` de `X` sont en attente. La liste (un chemin par ligne) est
écrite dans outils/ci/tests_en_attente.txt (ignoré par git). Le dossier de travail par défaut est le dossier courant.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from typing import List

ICI = os.path.dirname(os.path.abspath(__file__))
DEPOT = os.path.abspath(os.path.join(ICI, "..", ".."))


def _charger_specs():
    """Charge agentwork/awlib/specs.py (bibliothèque standard seulement) sans importer le paquet awlib."""
    chemin = os.path.join(DEPOT, "agentwork", "awlib", "specs.py")
    spec = importlib.util.spec_from_file_location("awlib_specs", chemin)
    if spec is None or spec.loader is None:
        raise ImportError(f"specs.py illisible : {chemin}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["awlib_specs"] = module
    spec.loader.exec_module(module)
    return module


def calculer(racine: str) -> List[str]:
    """Rend la liste des fichiers de tests en attente, dans l'ordre des paquets."""
    specs = _charger_specs()
    paquets = os.path.join(racine, "agentwork", "packages")
    rapports = os.path.join(racine, "agentwork", "reports")
    if not os.path.isdir(paquets):
        return []
    fichiers = sorted(f for f in os.listdir(paquets) if f.endswith(".md"))
    ids = {}
    for f in fichiers:
        ident = f.split("-", 1)[0]
        if ident.endswith(".md"):
            ident = ident[:-3]
        ids[ident.upper()] = os.path.join(paquets, f)
    attente: List[str] = []
    for ident in sorted(ids):
        if ident.endswith("T") or (ident + "T") not in ids:
            continue
        x = ident.lower()
        if not os.path.isfile(os.path.join(rapports, x + "t.md")) or os.path.isfile(os.path.join(rapports, x + ".md")):
            continue
        with open(ids[ident], encoding="utf-8") as f:
            meta, _ = specs.parse_frontmatter(f.read())
        for t in meta.get("locked_tests", []):
            t = specs.normalize_rel(t)
            if t and t not in attente:
                attente.append(t)
    return attente


def ecrire(racine: str) -> List[str]:
    """Calcule et écrit outils/ci/tests_en_attente.txt ; rend la liste."""
    liste = calculer(racine)
    cible = os.path.join(racine, "outils", "ci", "tests_en_attente.txt")
    os.makedirs(os.path.dirname(cible), exist_ok=True)
    with open(cible, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(t + "\n" for t in liste))
    return liste


def main(argv: List[str]) -> int:
    racine = os.getcwd()
    if argv[:1] == ["--racine"] and len(argv) == 2:
        racine = os.path.abspath(argv[1])
    elif argv:
        print("usage : tests_en_attente.py [--racine <dossier>]", file=sys.stderr)
        return 4
    liste = ecrire(racine)
    print(f"tests en attente : {len(liste)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
