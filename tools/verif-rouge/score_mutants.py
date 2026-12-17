"""Mutation score of `cargo mutants` (WP004).

Usage: score_mutants.py <directory> <threshold>

Reads <directory>/mutants.out/{caught,timeout,missed}.txt. Timeouts count as killed; unviable mutants
(unviable.txt) are ignored. Prints "mutants killed: c / t".
Codes: 0 if t > 0 and c >= threshold % of t; 1 otherwise; 2 if the directory or the results are missing (the
reference baseline failed) or if the threshold is outside 0..100; 4 usage error (arguments, unreadable threshold).
"""

from __future__ import annotations

import os
import sys
from fractions import Fraction
from typing import List, Optional


def count(path: str) -> Optional[int]:
    """Number of non-empty lines of the file, or None if it does not exist."""
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return sum(1 for line in f if line.strip())


def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print("usage: score_mutants.py <directory> <threshold>", file=sys.stderr)
        return 4
    directory = argv[0]
    try:
        threshold = Fraction(argv[1])
    except (ValueError, ZeroDivisionError):
        print(f"score_mutants: unreadable threshold: {argv[1]}", file=sys.stderr)
        return 4
    if not 0 <= threshold <= 100:
        print(f"score_mutants: threshold outside 0..100: {argv[1]}", file=sys.stderr)
        return 2
    out = os.path.join(directory, "mutants.out")
    if not os.path.isdir(out):
        print(f"score_mutants: {out} not found (reference baseline failed?)", file=sys.stderr)
        return 2
    caught = count(os.path.join(out, "caught.txt"))
    timeout = count(os.path.join(out, "timeout.txt"))
    missed = count(os.path.join(out, "missed.txt"))
    if caught is None and timeout is None and missed is None:
        print(f"score_mutants: no result in {out}", file=sys.stderr)
        return 2
    c = (caught or 0) + (timeout or 0)
    t = c + (missed or 0)
    print(f"mutants killed: {c} / {t}")
    if t == 0:
        print("score_mutants: no mutant tested", file=sys.stderr)
        return 1
    if c * 100 >= threshold * t:
        return 0
    print(f"score_mutants: below the threshold of {argv[1]} %", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
