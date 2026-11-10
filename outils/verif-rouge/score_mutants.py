"""Score de mutation de `cargo mutants` (WP004).

Usage : score_mutants.py <dossier> <seuil>

Lit <dossier>/mutants.out/{caught,timeout,missed}.txt. Les délais comptent comme tués ; les mutants non viables
(unviable.txt) sont ignorés. Affiche « mutants tués : c / t ».
Codes : 0 si t > 0 et c >= seuil % de t ; 1 sinon ; 2 si le dossier ou les résultats manquent (la base de
référence a échoué) ou si le seuil est hors de 0..100 ; 4 erreur d'usage (arguments, seuil illisible).
"""

from __future__ import annotations

import os
import sys
from fractions import Fraction
from typing import List, Optional


def compter(chemin: str) -> Optional[int]:
    """Nombre de lignes non vides du fichier, ou None s'il n'existe pas."""
    if not os.path.isfile(chemin):
        return None
    with open(chemin, encoding="utf-8", errors="replace") as f:
        return sum(1 for ligne in f if ligne.strip())


def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print("usage : score_mutants.py <dossier> <seuil>", file=sys.stderr)
        return 4
    dossier = argv[0]
    try:
        seuil = Fraction(argv[1])
    except (ValueError, ZeroDivisionError):
        print(f"score_mutants : seuil illisible : {argv[1]}", file=sys.stderr)
        return 4
    if not 0 <= seuil <= 100:
        print(f"score_mutants : seuil hors de 0..100 : {argv[1]}", file=sys.stderr)
        return 2
    sortie = os.path.join(dossier, "mutants.out")
    if not os.path.isdir(sortie):
        print(f"score_mutants : {sortie} introuvable (la base de référence a échoué ?)", file=sys.stderr)
        return 2
    caught = compter(os.path.join(sortie, "caught.txt"))
    timeout = compter(os.path.join(sortie, "timeout.txt"))
    missed = compter(os.path.join(sortie, "missed.txt"))
    if caught is None and timeout is None and missed is None:
        print(f"score_mutants : aucun résultat dans {sortie}", file=sys.stderr)
        return 2
    c = (caught or 0) + (timeout or 0)
    t = c + (missed or 0)
    print(f"mutants tués : {c} / {t}")
    if t == 0:
        print("score_mutants : aucun mutant testé", file=sys.stderr)
        return 1
    if c * 100 >= seuil * t:
        return 0
    print(f"score_mutants : sous le seuil de {argv[1]} %", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
