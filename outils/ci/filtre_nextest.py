#!/usr/bin/env python3
"""Print the nextest filter `not (binary_id(...) | ...)` for the pending tests (CATALOGUE §1.11), or nothing.

Used by the CI steps that call nextest by a path other than `tests_complets.sh` (coverage, mutation):
locked tests whose code WP is not merged yet are excluded there, as in `tests_complets.sh`.
Usage: filtre_nextest.py   (current folder = repository root)
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "verif-rouge"))

import tests_complets  # noqa: E402
import tests_en_attente  # noqa: E402


def main() -> int:
    pending = tests_en_attente.ecrire(os.getcwd())
    nextest_filter = tests_complets.filtre_nextest(pending, os.getcwd(), tests_complets.tests_attente_machine())
    if nextest_filter:
        print(nextest_filter)
    return 0


if __name__ == "__main__":
    sys.exit(main())
