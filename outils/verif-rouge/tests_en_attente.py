"""List of locked tests waiting for their code WP (CATALOGUE §1.11, WP004).

Usage: tests_en_attente.py [--racine <directory>]

When local package notes are present, compute pending locked tests from them. Otherwise read the public snapshot
`outils/verif-rouge/tests_en_attente.txt`. The resulting list is written to `outils/ci/tests_en_attente.txt`.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from typing import List

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def _load_specs():
    """Load agentwork/awlib/specs.py (standard library only) without importing the awlib package."""
    path = os.path.join(REPO, "agentwork", "awlib", "specs.py")
    spec = importlib.util.spec_from_file_location("awlib_specs", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"specs.py unreadable: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["awlib_specs"] = module
    spec.loader.exec_module(module)
    return module


def compute(root: str) -> List[str]:
    """Return the list of pending test files, in package order."""
    specs = _load_specs()
    packages = os.path.join(root, "agentwork", "packages")
    reports = os.path.join(root, "agentwork", "reports")
    if not os.path.isdir(packages):
        snapshot = os.path.join(root, "outils", "verif-rouge", "tests_en_attente.txt")
        if not os.path.isfile(snapshot):
            return []
        with open(snapshot, encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    files = sorted(f for f in os.listdir(packages) if f.endswith(".md"))
    ids = {}
    for f in files:
        ident = f.split("-", 1)[0]
        if ident.endswith(".md"):
            ident = ident[:-3]
        ids[ident.upper()] = os.path.join(packages, f)
    pending: List[str] = []
    for ident in sorted(ids):
        if ident.endswith("T"):
            continue
        with open(ids[ident], encoding="utf-8") as f:
            meta, _ = specs.parse_frontmatter(f.read())
        # Test packages of X: `XT` if it exists, otherwise the `...T` packages among its dependencies that write
        # the files of its `locked_tests` (J10: WP1002T writes the tests of WP1003).
        locked = {specs.normalize_rel(t) for t in meta.get("locked_tests", []) if t}
        test_packages = [ident + "T"] if (ident + "T") in ids else []
        for dep in meta.get("depends", []) or []:
            dep = str(dep).upper()
            if dep.endswith("T") and dep in ids and dep not in test_packages:
                with open(ids[dep], encoding="utf-8") as g:
                    meta_t, _ = specs.parse_frontmatter(g.read())
                if locked & {specs.normalize_rel(o) for o in meta_t.get("owns", []) if o}:
                    test_packages.append(dep)
        if not test_packages:
            continue
        x = ident.lower()
        t_done = any(os.path.isfile(os.path.join(reports, p.lower() + ".md")) for p in test_packages)
        if not t_done or os.path.isfile(os.path.join(reports, x + ".md")):
            continue
        for t in meta.get("locked_tests", []):
            t = specs.normalize_rel(t)
            if t and t not in pending:
                pending.append(t)
    return pending


def ecrire(root: str) -> List[str]:
    """Compute and write outils/ci/tests_en_attente.txt; return the list."""
    # Name kept: called from outils/ci/filtre_nextest.py and from tests_complets.py.
    lst = compute(root)
    target = os.path.join(root, "outils", "ci", "tests_en_attente.txt")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(t + "\n" for t in lst))
    return lst


def main(argv: List[str]) -> int:
    root = os.getcwd()
    if argv[:1] == ["--racine"] and len(argv) == 2:
        root = os.path.abspath(argv[1])
    elif argv:
        print("usage: tests_en_attente.py [--racine <directory>]", file=sys.stderr)
        return 4
    lst = ecrire(root)
    print(f"pending tests: {len(lst)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
