"""Regenerate the public snapshots used when local agent notes are absent."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "outils" / "verif-rouge"))
sys.path.insert(0, str(ROOT / "outils" / "tracabilite"))

import tests_en_attente  # noqa: E402
import rapport  # noqa: E402


def main() -> int:
    packages = ROOT / "agentwork" / "packages"
    reports = ROOT / "agentwork" / "reports"
    if not packages.is_dir() or not reports.is_dir():
        print("local agent notes are required to regenerate snapshots", file=sys.stderr)
        return 1

    pending = tests_en_attente.compute(str(ROOT))
    pending_path = ROOT / "outils" / "verif-rouge" / "tests_en_attente.txt"
    pending_path.write_text("".join(f"{path}\n" for path in pending), encoding="utf-8")

    directory = ROOT / "outils" / "tracabilite" / "perimetres"
    directory.mkdir(parents=True, exist_ok=True)
    for milestone in range(9):
        result = rapport.Result(f"J{milestone}")
        known = rapport.load_requirements(ROOT, result)
        rapport.compute_scope(ROOT, milestone, known, result)
        identifiers = sorted(result.scope, key=rapport.id_key)
        (directory / f"J{milestone}.txt").write_text(
            "".join(f"{identifier}\n" for identifier in identifiers), encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
