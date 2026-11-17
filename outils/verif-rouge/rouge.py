"""Check "the test compiles and fails" (engine of rouge.sh, WP004).

Usage:
  rouge.sh -p <crate> --test <name> [--test <name>...]
  rouge.sh --py <file.py>

Exit codes: 0 everything is red; 1 a test passes, is ignored, or there is no test; 2 does not compile
(or Python syntax error); 3 missing requirement citation; 4 usage error.
"""

from __future__ import annotations

import ast
import bisect
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as etree
from typing import List, Optional, Tuple

USAGE = (
    "usage: rouge.sh -p <crate> --test <name> [--test <name>...]\n"
    "       rouge.sh --py <file.py>"
)

RE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*(?:-[A-Za-z0-9_.]+)*$")
RE_CITATION_RUST = re.compile(r"//[/!]?[ \t]*exigence(-na)?[ \t]*:[ \t]*(.*)$")
RE_CITATION_PY = re.compile(r"#[ \t]*exigence(-na)?[ \t]*:[ \t]*(.*)$")
RE_ATTR_TEST = re.compile(r"#\[\s*(?:::\s*)?(?:tokio\s*::\s*)?test\b[^\]]*\]")
RE_FN = re.compile(r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)")
RE_RAW = re.compile(r'b?r(#*)"')
RE_RESULT = re.compile(r"^test (\S.*?) \.\.\. (ok|FAILED|ignored)\b", re.MULTILINE)
RE_RUNNING = re.compile(r"^running (\d+) tests?$", re.MULTILINE)


# ---------------------------------------------------------------- citations


def is_valid_citation(text: str, na: bool) -> bool:
    """True if the text after "exigence:" (or "exigence-na:") is well formed."""
    text = text.strip()
    if not text:
        return False
    if na:
        words = text.split(None, 1)
        return len(words) == 2 and bool(RE_ID.match(words[0].rstrip(",")))
    ids = [i.strip() for i in text.split(",")]
    return all(i and RE_ID.match(i) for i in ids)


def has_citation(lines: List[str], start: int, end: int, python: bool = False) -> bool:
    """Look for a valid citation in lines start..end (numbers from 1, bounds included)."""
    pattern = RE_CITATION_PY if python else RE_CITATION_RUST
    for n in range(max(start, 1), min(end, len(lines)) + 1):
        m = pattern.search(lines[n - 1])
        if m and is_valid_citation(m.group(2), bool(m.group(1))):
            return True
    return False


# ---------------------------------------------------------------- Rust: file analysis


def mask(src: str) -> str:
    """Replace comments and string or character contents with spaces (same positions)."""
    out = list(src)
    n = len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "br" and not (i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")) and RE_RAW.match(src, i):
            m = RE_RAW.match(src, i)
            assert m is not None
            end = '"' + m.group(1)
            j = src.find(end, m.end())
            j = n if j < 0 else j + len(end)
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = src.find("'", i + 3)
                j = n if j < 0 else j + 1
                blank(i, j)
                i = j
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "'":
                blank(i, i + 3)
                i += 3
            else:
                i += 1  # lifetime
        else:
            i += 1
    return "".join(out)


def _match_bracket(masked: str, start: int, opening: str, closing: str) -> int:
    """Position of the closing bracket that matches the opening one at `start`, or -1."""
    depth = 0
    for k in range(start, len(masked)):
        ch = masked[k]
        if ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return k
    return -1


def rust_test_functions(src: str) -> List[Tuple[str, int, int]]:
    """Return (name, attribute line, body end line) of each test in the file.

    Covers `#[test]`, `#[tokio::test]` and the functions of a `proptest!` block (they carry `#[test]`).
    """
    masked = mask(src)
    starts = [0]
    for m in re.finditer("\n", src):
        starts.append(m.end())

    def line(pos: int) -> int:
        return bisect.bisect_right(starts, pos)

    result: List[Tuple[str, int, int]] = []
    for attr in RE_ATTR_TEST.finditer(masked):
        f = RE_FN.match(masked, attr.end())
        if not f:
            continue
        opening = masked.find("(", f.end())
        if opening < 0:
            continue
        closing = _match_bracket(masked, opening, "(", ")")
        if closing < 0:
            continue
        m = re.compile(r"[{;]").search(masked, closing)
        if not m or m.group() == ";":
            continue
        end = _match_bracket(masked, m.start(), "{", "}")
        if end < 0:
            end = len(masked) - 1
        result.append((f.group(1), line(attr.start()), line(end)))
    return result


def rust_tests_without_citation(src: str) -> List[str]:
    """Names of the tests that have no valid citation (5 lines before the attribute, or in the body)."""
    lines = src.split("\n")
    missing: List[str] = []
    previous_end = 0
    for name, start, end in rust_test_functions(src):
        lo = max(start - 5, previous_end + 1)
        if not has_citation(lines, lo, end):
            missing.append(name)
        previous_end = end
    return missing


# ---------------------------------------------------------------- Rust: execution


def _run(cmd: List[str], capture: bool = False) -> subprocess.CompletedProcess:
    if capture:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    return subprocess.run(cmd)


def find_test_file(crate: str, name: str) -> Optional[str]:
    """Path of the crate's tests/<name>.rs file, according to `cargo metadata`."""
    p = _run(["cargo", "metadata", "--no-deps", "--format-version", "1"], capture=True)
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
        except ValueError:
            data = {}
        for pkg in data.get("packages", []):
            if pkg.get("name") != crate:
                continue
            for t in pkg.get("targets", []):
                if "test" in t.get("kind", []) and t.get("name") == name:
                    return t.get("src_path")
            return os.path.join(os.path.dirname(pkg.get("manifest_path", "")), "tests", name + ".rs")
    path = os.path.join("crates", crate, "tests", name + ".rs")
    return path if os.path.isfile(path) else None


def red_rust(crate: str, name: str) -> int:
    print(f"== red: {crate} / {name}")
    # (a) does it compile?
    if _run(["cargo", "test", "-p", crate, "--test", name, "--no-run"]).returncode != 0:
        print(f"red: {name} does not compile (code 2)", file=sys.stderr)
        return 2
    # (b) citations
    path = find_test_file(crate, name)
    if path is None or not os.path.isfile(path):
        print(f"red: test file not found for {name}", file=sys.stderr)
        return 2
    with open(path, encoding="utf-8") as f:
        src = f.read()
    missing = rust_tests_without_citation(src)
    if missing:
        print("red: tests without citation \"// exigence: <ID>\" (or \"// exigence-na: <ID> <reason>\"):",
              file=sys.stderr)
        for t in missing:
            print(f"  - {t}", file=sys.stderr)
        return 3
    # (c) all red?
    p = _run(["cargo", "test", "-p", crate, "--test", name, "--no-fail-fast"], capture=True)
    sys.stdout.write(p.stdout)
    sys.stderr.write(p.stderr)
    results = RE_RESULT.findall(p.stdout)
    announced = sum(int(x) for x in RE_RUNNING.findall(p.stdout))
    if not results:
        print(f"red: {name} contains no test (code 1)", file=sys.stderr)
        return 1
    if announced != len(results):
        print(f"red: run interrupted ({len(results)} results for {announced} announced tests) (code 1)",
              file=sys.stderr)
        return 1
    too_weak = [test_name for test_name, state, *_ in results if state in ("ok", "ignored")]
    if too_weak:
        print("red: test too weak or ignored:", file=sys.stderr)
        for t in too_weak:
            print(f"  - {t}", file=sys.stderr)
        return 1
    print(f"red: {len(results)} test(s), all red")
    return 0


# ---------------------------------------------------------------- Python


def python_tests(src: str) -> List[Tuple[str, int, int]]:
    """(name, first line with decorators, last line) of each test_* function in the file."""
    tree = ast.parse(src)
    res: List[Tuple[str, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            res.append((node.name, start, node.end_lineno or node.lineno))
    res.sort(key=lambda t: t[1])
    return res


def python_tests_without_citation(src: str) -> List[str]:
    """Names of the test_* functions without a valid "# exigence:" (5 lines before, or in the body)."""
    lines = src.split("\n")
    missing: List[str] = []
    previous_end = 0
    for name, start, end in python_tests(src):
        lo = max(start - 5, previous_end + 1)
        if not has_citation(lines, lo, end, python=True):
            missing.append(name)
        previous_end = max(previous_end, end)
    return missing


def red_python(file: str) -> int:
    print(f"== red (python): {file}")
    if subprocess.run([sys.executable, "-m", "py_compile", file]).returncode != 0:
        print(f"red: {file} does not compile (code 2)", file=sys.stderr)
        return 2
    with open(file, encoding="utf-8") as f:
        src = f.read()
    missing = python_tests_without_citation(src)
    if missing:
        print("red: tests without citation \"# exigence: <ID>\" (or \"# exigence-na: <ID> <reason>\"):",
              file=sys.stderr)
        for t in missing:
            print(f"  - {t}", file=sys.stderr)
        return 3
    with tempfile.TemporaryDirectory() as tmp:
        xml = os.path.join(tmp, "report.xml")
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}",
                            file], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        sys.stdout.write(p.stdout)
        if not os.path.isfile(xml):
            print("red: pytest produced no report (code 1)", file=sys.stderr)
            return 1
        cases = list(etree.parse(xml).getroot().iter("testcase"))
    if not cases:
        print(f"red: {file} contains no test (code 1)", file=sys.stderr)
        return 1
    too_weak: List[str] = []
    for c in cases:
        name = c.get("name", "?")
        collection_error = any("collection failure" in (e.get("message") or "") for e in c.findall("error"))
        if collection_error:
            print(f"red: collection error, no test run ({name}) (code 1)", file=sys.stderr)
            return 1
        if c.find("failure") is None and c.find("error") is None:
            too_weak.append(name)  # passed or skipped
    if too_weak:
        print("red: test too weak or skipped:", file=sys.stderr)
        for t in too_weak:
            print(f"  - {t}", file=sys.stderr)
        return 1
    print(f"red: {len(cases)} test(s), all red")
    return 0


# ---------------------------------------------------------------- usage


def main(argv: List[str]) -> int:
    crate: Optional[str] = None
    tests: List[str] = []
    py: Optional[str] = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--package", "--test", "--py"):
            if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                print(f"red: {a} requires a value\n{USAGE}", file=sys.stderr)
                return 4
            v = argv[i + 1]
            if a in ("-p", "--package"):
                crate = v
            elif a == "--test":
                tests.append(v)
            else:
                py = v
            i += 2
        else:
            print(f"red: unknown argument: {a}\n{USAGE}", file=sys.stderr)
            return 4
    if py is not None:
        if crate is not None or tests:
            print(f"red: --py cannot be combined with -p / --test\n{USAGE}", file=sys.stderr)
            return 4
        return red_python(py)
    if crate is None or not tests:
        print(USAGE, file=sys.stderr)
        return 4
    return max(red_rust(crate, t) for t in tests)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
