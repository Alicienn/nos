"""Mutation of Python code with `mutmut` (WP004).

Usage: mutation_python.py --seuil <n> --tests <files or directories> <sources...> [--garder]

All the given paths (with or without --tests, in any order) are classified by their name, not by their
position: a TEST is a path with a component named `tests`, or a test_*.py, *_test.py or conftest.py file;
everything else is a SOURCE to mutate. A source file therefore must not sit under a `tests` directory nor be
named test_*.py. At least one test and one source are required (otherwise code 4).

The work happens in a copy under target/: the smallest directory common to the sources and the tests is copied,
a pyproject.toml for mutmut is written there, then `python3 -m mutmut run` and `mutmut results --all true` are run.
Expected version: mutmut 3.x (README). Same computation and same codes as score_mutants.py: 0 if t > 0 and
c >= threshold % of t; 1 otherwise; 2 if mutmut does not run (mutmut missing, reference baseline failing);
4 usage error. Timeouts count as killed; skipped mutants ("skipped") do not count; surviving mutants, mutants
without tests, suspicious ones, "not checked" or interrupted ones count as missed.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction
from typing import Dict, List, Optional, Tuple

RE_LINE = re.compile(r"^\s*(\S+):\s+(\S.*?)\s*$")
KILLED = {"killed", "timeout", "segfault", "caught"}
# An unchecked or interrupted mutant has not been killed: it counts as missed.
MISSED = {"survived", "no tests", "suspicious", "not checked", "check was interrupted by user"}
IGNORED = {"skipped"}


def is_test(path: str) -> bool:
    """True if the path designates a test (`tests` directory, test_*.py, *_test.py, conftest.py)."""
    p = path.replace("\\", "/").rstrip("/")
    base = p.rsplit("/", 1)[-1]
    return (
        base == "tests"
        or "/tests/" in p + "/"
        or fnmatch.fnmatch(base, "test_*.py")
        or fnmatch.fnmatch(base, "*_test.py")
        or base == "conftest.py"
    )


def classify(arguments: List[str]) -> Tuple[List[str], List[str]]:
    """Split into (tests, sources)."""
    tests = [a for a in arguments if is_test(a)]
    sources = [a for a in arguments if not is_test(a)]
    return tests, sources


def parse_output(text: str) -> Dict[str, int]:
    """Count the mutants per state from the output of `mutmut results --all true`."""
    counts: Dict[str, int] = {}
    for line in text.splitlines():
        m = RE_LINE.match(line)
        if not m or "__mutmut_" not in m.group(1):
            continue
        state = m.group(2).strip().lower()
        counts[state] = counts.get(state, 0) + 1
    return counts


def killed_and_total(counts: Dict[str, int]) -> Tuple[int, int]:
    """(c, t): killed, and killed + missed."""
    c = sum(n for e, n in counts.items() if e in KILLED)
    missed = sum(n for e, n in counts.items() if e in MISSED)
    return c, c + missed


def verdict(c: int, t: int, threshold: Fraction) -> int:
    """Exit code: 0 if t > 0 and c >= threshold % of t, 1 otherwise."""
    return 0 if t > 0 and c * 100 >= threshold * t else 1


def copy_tree(root: str, destination: str) -> None:
    """Copy the working directory without caches or generated directories."""
    ignore = shutil.ignore_patterns("__pycache__", ".git", "target", "mutants", ".pytest_cache", "*.pyc")
    shutil.copytree(root, destination, ignore=ignore, dirs_exist_ok=True)


def write_config(work: str, sources: List[str], tests: List[str]) -> None:
    """Write pyproject.toml ([tool.mutmut] section) and sitecustomize.py in the copy."""

    def as_list(xs: List[str]) -> str:
        return "[" + ", ".join('"' + x.replace("\\", "/") + '"' for x in xs) + "]"

    # Child Python subprocesses spawned during `mutmut` stats collection (`python3 -s -B -c ...`)
    # inherit `MUTANT_UNDER_TEST=stats` without mutmut's pytest stats plugin loaded. Clearing `"stats"`
    # at child interpreter startup avoids crashing them while preserving active mutant names.
    with open(os.path.join(work, "sitecustomize.py"), "w", encoding="utf-8", newline="\n") as sc:
        sc.write(
            "import os as _os\n"
            'if _os.environ.get("MUTANT_UNDER_TEST") == "stats":\n'
            '    _os.environ["MUTANT_UNDER_TEST"] = ""\n'
        )

    norm_sources = [s.replace("\\", "/") for s in sources]
    top_source_dirs = sorted({s.split("/", 1)[0] for s in norm_sources})
    test_roots = {t.replace("\\", "/").split("/", 1)[0] for t in tests}
    also_copy = sorted(
        entry
        for entry in os.listdir(work)
        if entry not in ("pyproject.toml", "mutants", "__pycache__", ".pytest_cache")
        and entry not in top_source_dirs
        and entry not in test_roots
    )

    with open(os.path.join(work, "pyproject.toml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "[tool.mutmut]\n"
            f"source_paths = {as_list(top_source_dirs)}\n"
            f"only_mutate = {as_list(norm_sources)}\n"
            f"pytest_add_cli_args_test_selection = {as_list(tests)}\n"
            f"also_copy = {as_list(also_copy)}\n"
            'process_isolation = "forkserver"\n'
            'forkserver_warmup = "none"\n'
        )


def run_mutmut(work: str) -> Optional[str]:
    """Run mutmut in `work`; return the output of `results --all true`, or None if mutmut fails."""
    env = dict(os.environ)
    abs_work = os.path.abspath(work)
    env["PYTHONPATH"] = abs_work + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # The exit code of `run` is not reliable (non-zero if live mutants remain): we read the results.
    subprocess.run([sys.executable, "-m", "mutmut", "run"], cwd=work, env=env)
    res = subprocess.run([sys.executable, "-m", "mutmut", "results", "--all", "true"], cwd=work, env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    if res.returncode != 0 and not res.stdout.strip():
        sys.stderr.write(res.stderr)
        return None
    return res.stdout


def main(argv: List[str]) -> int:
    threshold: Optional[Fraction] = None
    items: List[str] = []
    keep = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--seuil" and i + 1 < len(argv):
            try:
                threshold = Fraction(argv[i + 1])
            except (ValueError, ZeroDivisionError):
                print(f"mutation_python: unreadable threshold: {argv[i + 1]}", file=sys.stderr)
                return 4
            i += 2
        elif a == "--tests":
            i += 1
        elif a == "--garder":
            keep = True
            i += 1
        elif a.startswith("-"):
            print(f"mutation_python: unknown option: {a}", file=sys.stderr)
            return 4
        else:
            items.append(a)
            i += 1
    tests, sources = classify(items)
    if threshold is None or not tests or not sources:
        print("usage: mutation_python.py --seuil <n> --tests <files> <sources...>", file=sys.stderr)
        return 4
    for path in tests + sources:
        if not os.path.exists(path):
            print(f"mutation_python: not found: {path}", file=sys.stderr)
            return 4
    absolute = [os.path.abspath(p) for p in tests + sources]
    directories = [p if os.path.isdir(p) else os.path.dirname(p) for p in absolute]
    root = os.path.commonpath(directories)
    rel = lambda p: os.path.relpath(os.path.abspath(p), root)  # noqa: E731
    os.makedirs("target", exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="mutation-python-", dir="target")
    try:
        work = tmp
        copy_tree(root, work)
        write_config(work, [rel(s) for s in sources], [rel(t) for t in tests])
        output = run_mutmut(work)
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)
    if output is None:
        print("mutation_python: mutmut could not run (installed? reference baseline failing?)",
              file=sys.stderr)
        return 2
    counts = parse_output(output)
    c, t = killed_and_total(counts)
    if not counts:
        print("mutation_python: no mutmut result", file=sys.stderr)
        return 2
    print(f"mutants killed: {c} / {t}")
    code = verdict(c, t, threshold)
    if code:
        print(f"mutation_python: below the threshold of {threshold} %", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
