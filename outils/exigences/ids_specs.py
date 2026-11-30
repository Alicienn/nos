"""Check that every precise NSO identifier cited by specs exists in connaissances/exigences/.

Usage: ids_specs.py <glob pattern of the specs> [--exigences <folder>]

Exit code 0 if they all exist, 1 otherwise (list printed). Written by the orchestrator (CATALOGUE section 6
point 30) to replace a one-line `python3 -c` command that the gate runner could not read.
"""

import glob
import pathlib
import re
import sys

PATTERN = re.compile(r"NSO-[A-Z]+-[A-Z0-9]+-[0-9]{2}")


def unknown_ids(specs_pattern: str, folder: str) -> list:
    base = " ".join(p.read_text(encoding="utf-8") for p in pathlib.Path(folder).rglob("*.md"))
    text = " ".join(pathlib.Path(f).read_text(encoding="utf-8") for f in sorted(glob.glob(specs_pattern)))
    return sorted(i for i in set(PATTERN.findall(text)) if i not in base)


def main(argv: list) -> int:
    if not argv:
        print("usage: ids_specs.py <glob pattern of the specs> [--exigences <folder>]", file=sys.stderr)
        return 2
    if argv[0] == "--j1":
        packages = pathlib.Path("agentwork/packages")
        if packages.is_dir():
            argv = ["agentwork/packages/WP1*.md"] + argv[1:]
        else:
            snapshot = pathlib.Path("outils/tracabilite/perimetres/J1.txt")
            folder = "connaissances/exigences"
            if len(argv) == 3 and argv[1] == "--exigences":
                folder = argv[2]
            if not snapshot.is_file():
                print(f"snapshot missing: {snapshot}", file=sys.stderr)
                return 2
            base = " ".join(p.read_text(encoding="utf-8") for p in pathlib.Path(folder).rglob("*.md"))
            text = snapshot.read_text(encoding="utf-8")
            bad = sorted(i for i in set(PATTERN.findall(text)) if i not in base)
            print("unknown identifiers:", bad)
            return 1 if bad else 0
    folder = "connaissances/exigences"
    if len(argv) == 3 and argv[1] == "--exigences":
        folder = argv[2]
    bad = unknown_ids(argv[0], folder)
    print("unknown identifiers:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
