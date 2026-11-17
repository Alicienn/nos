#!/usr/bin/env python3
"""Check the adapter author documentation (WP1130).

Usage:
    check_docs.py [DOCS_DIR] [--forbidden FILE]

Checks, for the five documents of `adapters/docs`:
  - each file exists and is not empty;
  - every fenced block marked `yaml` or `yml` loads (PyYAML safe loader);
  - every relative link points to an existing file;
  - no `TODO` or `FIXME` marker;
  - no name from the forbidden list (one name per line, `#` starts a comment, case ignored);
  - the prose is English: no common French word outside code blocks and code spans.

Exit codes: 0 all good, 1 at least one problem, 2 usage error. Python standard library and PyYAML.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Iterable

import yaml

DOCUMENTS = (
    "writing-an-adapter.md",
    "protocol-v1.md",
    "declarative-formats.md",
    "security.md",
    "transactions.md",
)

HERE = Path(__file__).resolve().parent
DEFAULT_DOCS = HERE.parent.parent / "adapters" / "docs"
DEFAULT_FORBIDDEN = HERE / "forbidden_names.txt"

# Short list of common French words that are not English words. Words that are also English
# ("a", "son", "comme", ...) are left out on purpose.
FRENCH_WORDS = frozenset(
    """
    le la les des une sont avec dans pour mais donc ainsi alors chaque lorsque quand sans sous
    nous vous ils elles leur leurs notre votre peut peuvent doit doivent faut est pas
    etre avoir tres cette ceci cela aussi dont fichier fichiers equipement adaptateur exemple
    """.split()
)

FENCE = re.compile(r"^(?P<indent>\s*)(?P<mark>`{3,}|~{3,})\s*(?P<info>[^`\s]*)")
LINK = re.compile(r"(?<!!)\[[^\]]*\]\((?P<target>[^)\s]+)(?:\s+\"[^\"]*\")?\)")
INLINE_CODE = re.compile(r"`[^`]*`")
WORD = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ]+")
MARKER = re.compile(r"\b(?:TODO|FIXME)\b")
EXTERNAL = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#)")


class Problem:
    """One problem found: file, line number (0 when it concerns the whole file) and text."""

    def __init__(self, path: Path, line: int, text: str) -> None:
        self.path = path
        self.line = line
        self.text = text

    def __str__(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else str(self.path)
        return f"{where}: {self.text}"


def load_forbidden(path: Path) -> list[str]:
    """Read the forbidden names: one per line, blank lines and `#` comments ignored."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    names = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            names.append(line)
    return names


def split_blocks(text: str) -> list[tuple[int, str, list[str], bool]]:
    """Split Markdown into `(first line number, info string, lines, is_code)` segments."""
    segments: list[tuple[int, str, list[str], bool]] = []
    current: list[str] = []
    start = 1
    in_code = False
    fence = ""
    info = ""
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.match(line)
        if not in_code and match:
            if current:
                segments.append((start, "", current, False))
            current, start, in_code = [], number + 1, True
            fence, info = match.group("mark"), match.group("info")
            continue
        if in_code and match and match.group("mark").startswith(fence[0]) and len(match.group("mark")) >= len(fence) and not match.group("info"):
            segments.append((start, info, current, True))
            current, start, in_code = [], number + 1, False
            continue
        current.append(line)
    if current or in_code:
        segments.append((start, info if in_code else "", current, in_code))
    return segments


def check_yaml(path: Path, start: int, lines: list[str]) -> Iterable[Problem]:
    """Report a YAML block that does not load."""
    try:
        list(yaml.safe_load_all("\n".join(lines)))
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        offset = mark.line if mark is not None else 0
        reason = getattr(error, "problem", None) or "invalid YAML"
        yield Problem(path, start + offset, f"YAML block does not load: {reason}")


def check_links(path: Path, number: int, line: str) -> Iterable[Problem]:
    """Report relative links whose target does not exist."""
    for match in LINK.finditer(INLINE_CODE.sub("", line)):
        target = match.group("target")
        if EXTERNAL.match(target):
            continue
        file_part = target.split("#", 1)[0]
        if file_part and not (path.parent / file_part).exists():
            yield Problem(path, number, f"broken link: {target}")


def check_french(path: Path, number: int, line: str) -> Iterable[Problem]:
    """Report French words in a prose line."""
    prose = INLINE_CODE.sub(" ", line)
    prose = LINK.sub(" ", prose)
    words = [w for w in WORD.findall(prose) if not (len(w) > 1 and w.isupper())]
    found = sorted({w.lower() for w in words if w.lower() in FRENCH_WORDS or _accented(w)})
    if found:
        yield Problem(path, number, "French text: " + ", ".join(found))


def _accented(word: str) -> bool:
    # A word with an accented letter is French here: the documents are written in plain ASCII English.
    return any(ord(c) > 127 and c.isalpha() for c in word)


def check_forbidden(path: Path, number: int, line: str, names: list[str]) -> Iterable[Problem]:
    """Report forbidden names (whole word, case ignored)."""
    for name in names:
        if re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", line, re.IGNORECASE):
            yield Problem(path, number, "forbidden name found (see forbidden_names.txt)")


def check_file(path: Path, names: list[str]) -> list[Problem]:
    """Run every check on one document."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return [Problem(path, 0, "file is missing or cannot be read")]
    if not text.strip():
        return [Problem(path, 0, "file is empty")]
    problems: list[Problem] = []
    for start, info, lines, is_code in split_blocks(text):
        if is_code and info.lower() in ("yaml", "yml"):
            problems.extend(check_yaml(path, start, lines))
        for offset, line in enumerate(lines):
            number = start + offset
            if MARKER.search(line):
                problems.append(Problem(path, number, "TODO or FIXME marker"))
            problems.extend(check_forbidden(path, number, line, names))
            if not is_code:
                problems.extend(check_links(path, number, line))
                problems.extend(check_french(path, number, line))
    return problems


def check_docs(docs: Path, forbidden: Path | None = None) -> list[Problem]:
    """Check the five documents in `docs` and return the problems."""
    names = load_forbidden(forbidden if forbidden is not None else DEFAULT_FORBIDDEN)
    problems: list[Problem] = []
    for name in DOCUMENTS:
        problems.extend(check_file(docs / name, names))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the adapter author documentation.")
    parser.add_argument("docs", nargs="?", default=str(DEFAULT_DOCS), help="directory of the documents")
    parser.add_argument("--forbidden", default=str(DEFAULT_FORBIDDEN), help="file of forbidden names")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return 2 if exit_.code else 0
    docs = Path(args.docs)
    if not docs.is_dir():
        print(f"check_docs: not a directory: {docs}", file=sys.stderr)
        return 2
    problems = check_docs(docs, Path(args.forbidden))
    for problem in problems:
        print(problem)
    if problems:
        print(f"check_docs: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print(f"check_docs: {len(DOCUMENTS)} documents are good")
    return 0


if __name__ == "__main__":
    sys.exit(main())
