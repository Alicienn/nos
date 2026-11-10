#!/usr/bin/env python3
"""Affiche le filtre nextest `not (binary_id(...) | ...)` des tests en attente (CATALOGUE §1.11), ou rien.

Sert aux étapes de la CI qui appellent nextest par un autre chemin que `tests_complets.sh` (couverture, mutation) :
les tests verrouillés dont le WP de code n'est pas encore fusionné y sont exclus comme dans `tests_complets.sh`.
Usage : filtre_nextest.py   (dossier courant = racine du dépôt)
"""

from __future__ import annotations

import os
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ICI, "..", "verif-rouge"))

import tests_complets  # noqa: E402
import tests_en_attente  # noqa: E402


def main() -> int:
    liste = tests_en_attente.ecrire(os.getcwd())
    filtre = tests_complets.filtre_nextest(liste, os.getcwd(), tests_complets.tests_attente_machine())
    if filtre:
        print(filtre)
    return 0


if __name__ == "__main__":
    sys.exit(main())
