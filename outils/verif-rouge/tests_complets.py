"""Run all the tests of a crate or of the workspace, except the pending tests (CATALOGUE §1.11, WP004).

Usage:
  tests_complets.sh <nextest options>            (-p <crate>, --workspace, --profile banc...)
  tests_complets.sh --py <directory>             (pytest tests)
  --dry-run                                       print the command without running it

First regenerates outils/ci/tests_en_attente.txt (tests_en_attente.py), then runs
`cargo nextest run <options> --no-tests=pass -E 'not (binary_id(<crate>::<target>) | ...)'`.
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

RE_RUST_TEST = re.compile(r"^crates/([^/]+)/tests/([^/]+)\.rs$")
MACHINE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests_attente_machine.txt")


def tests_attente_machine(path: str = MACHINE_FILE) -> List[str]:
    """Return the `file::test` entries of tests_attente_machine.txt (CATALOGUE §6 point 40), without comments."""
    # Name kept: called from outils/ci/filtre_nextest.py.
    if not os.path.isfile(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                entries.append(line)
    return entries


def machine_filter(entries: List[str], root: str = ".") -> List[str]:
    """`(binary_id(c::t) & test(=name))` expressions of the machine-pending tests whose file exists."""
    ids = []
    for e in entries:
        file, _, name = e.partition("::")
        m = RE_RUST_TEST.match(file.replace("\\", "/"))
        if m and name and os.path.isfile(os.path.join(root, file)):
            ids.append(f"(binary_id({m.group(1)}::{m.group(2)}) & test(={name}))")
    return ids


def filtre_nextest(lst: List[str], root: str = ".", machine: Optional[List[str]] = None) -> Optional[str]:
    """`not (binary_id(...) | ...)` expression for the Rust files of the list, or None.

    Name kept: called from outils/ci/filtre_nextest.py.

    Only files that exist under `root` count: nextest refuses a `binary_id` that matches nothing
    ("no binary IDs matched"), so a typo in a `locked_tests` would make the whole command fail.
    """
    ids = []
    for path in lst:
        path = path.replace("\\", "/")
        m = RE_RUST_TEST.match(path)
        if m and os.path.isfile(os.path.join(root, path)):
            ids.append(f"binary_id({m.group(1)}::{m.group(2)})")
    ids += machine_filter(machine or [], root)
    if not ids:
        return None
    return "not (" + " | ".join(ids) + ")"


def rust_command(
    options: List[str], lst: List[str], root: str = ".", machine: Optional[List[str]] = None
) -> List[str]:
    """Complete cargo nextest command (`machine`: entries of tests_attente_machine.txt to exclude)."""
    cmd = ["cargo", "nextest", "run", *options, "--no-tests=pass"]
    f = filtre_nextest(lst, root, machine)
    if f:
        cmd += ["-E", f]
    return cmd


def python_command(directory: str, lst: List[str]) -> List[str]:
    """pytest command with one --ignore per Python file of the list."""
    cmd = [sys.executable, "-m", "pytest", "-q", directory]
    for path in lst:
        if path.endswith(".py"):
            cmd.append(f"--ignore={path}")
    return cmd


def main(argv: List[str]) -> int:
    dry = "--dry-run" in argv
    argv = [a for a in argv if a != "--dry-run"]
    lst = tests_en_attente.ecrire(os.getcwd())
    if argv[:1] == ["--py"]:
        if len(argv) != 2:
            print("usage: tests_complets.sh --py <directory>", file=sys.stderr)
            return 4
        cmd = python_command(argv[1], lst)
    else:
        cmd = rust_command(argv, lst, os.getcwd(), tests_attente_machine())
    if dry:
        print(" ".join(shlex.quote(a) for a in cmd))
        return 0
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
