"""Collection of the requirement citations in the repository (WP012).

A citation is a comment at the start of a line:

- Rust    : ``//`` followed by ``exigence: <ID>[, <ID>...]`` or by ``exigence-na: <ID> <reason>``;
- Python  : the same with ``#``;
- YAML scenario: the ``exigences:`` list at the top of the file (column 0) and the ``#`` comments.

Only comments that start the line (after whitespace) count: text of this kind inside a string is never
a citation. This module does not check the identifiers (that is the job of ``rapport.py``); it returns
what it read, with file and line. Standard library only.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Iterable, NamedTuple

REQUIREMENT = "exigence"
REQUIREMENT_NA = "exigence-na"
NO_REQUIREMENT = "no-requirement"  # "no requirement" written outside `outils/`: error
# Values that say "this test covers no requirement" (existing usage in the WP003 tests); only accepted
# in files under `outils/`. The marker words are the ones already used in the repository's tests.
NONE_VALUES = {"—", "–", "-", "aucune"}


def is_test(file: str) -> bool:
    """True if a citation in this file (relative path) counts as coverage: a test, not production code.

    These cover: `crates/**/tests/**`, `fuzz/**`, `tests/bout-en-bout/**`, `outils/**/test_*.py` and
    `crates/nos-compat/python/tests/**`. Everything in `crates/**/src/**` is production code (the
    `#[cfg(test)]` modules of `src/` are not distinguished).
    """
    if "/src/" in file:
        return False
    return file.startswith(("crates/", "fuzz/", "tests/", "outils/"))

# Locations of the citations, relative to the repository root (FIXED by the WP012 spec).
PATTERNS = {
    "rust": ["crates/**/tests/**/*.rs", "crates/**/src/**/*.rs", "fuzz/fuzz_targets/*.rs"],
    "python": ["outils/**/test_*.py", "crates/nos-compat/python/tests/**/*.py"],
    "yaml": ["tests/bout-en-bout/**/*.yaml"],
}

_MARK = {"rust": r"//[/!]*", "python": r"#", "yaml": r"#"}
_RE_COMMENT = {
    kind: re.compile(rf"^\s*{mark}\s*exigence(-na)?\s*:\s*(.*?)\s*$") for kind, mark in _MARK.items()
}
# Key of the spec headers (specs are written in French and keep this key).
_RE_REQUIREMENTS_KEY = re.compile(r"^exigences:\s*(.*?)\s*$")
_RE_BLOCK_ITEM = re.compile(r"^\s+-\s*(.*?)\s*$")


class Citation(NamedTuple):
    """A citation found: identifier (or reference), kind, location and reason (``exigence-na``)."""

    id: str
    kind: str  # REQUIREMENT or REQUIREMENT_NA
    file: str  # path relative to the root, separator "/"
    line: int
    reason: str = ""


def load_ids():
    """Load ``outils/exigences/ids.py`` by its path (shared WP009 module, never copied)."""
    name = "nos_requirements_ids"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parent.parent / "exigences" / "ids.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover - incomplete repository
        raise ImportError(f"ids.py not found: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # needed by the dataclasses of the module
    spec.loader.exec_module(module)
    return module


def _without_comment(text: str) -> str:
    return re.sub(r"\s+#.*$", "", text).strip()


def _clean(item: str) -> str:
    return item.strip().strip("'\"").strip()


def requirements_list(lines: list[str]) -> tuple[int, list[str]] | None:
    """Read the ``exigences:`` field (column 0) of a list of lines: form ``[a, b]`` or dash list.

    Returns ``(line number, items)`` for the first occurrence, or ``None`` if there is none.
    """
    for i, line in enumerate(lines):
        m = _RE_REQUIREMENTS_KEY.match(line)
        if not m:
            continue
        rest = _without_comment(m.group(1))
        if rest.startswith("["):
            buffer = rest
            j = i
            while "]" not in buffer and j + 1 < len(lines):
                j += 1
                buffer += " " + _without_comment(lines[j])
            inside = buffer[1 : buffer.index("]")] if "]" in buffer else buffer[1:]
            items = [_clean(e) for e in inside.split(",")]
            return i + 1, [e for e in items if e]
        if rest == "":
            items = []
            j = i + 1
            while j < len(lines):
                mb = _RE_BLOCK_ITEM.match(lines[j])
                if not mb:
                    if lines[j].strip() == "" or lines[j].lstrip().startswith("#"):
                        j += 1
                        continue
                    break
                items.append(_clean(_without_comment(mb.group(1))))
                j += 1
            return i + 1, [e for e in items if e]
        return i + 1, [_clean(rest)]
    return None


def citations_from_lines(lines: Iterable[str], file_kind: str, file: str) -> list[Citation]:
    """Collect the citations of a file already read line by line (``file_kind``: rust, python, yaml)."""
    lines = list(lines)
    found: list[Citation] = []
    pattern = _RE_COMMENT[file_kind]
    for no, line in enumerate(lines, start=1):
        m = pattern.match(line)
        if not m:
            continue
        value = m.group(2)
        if value in NONE_VALUES:  # "no requirement" written explicitly
            if not file.startswith("outils/"):  # only accepted in the tools
                found.append(Citation("", NO_REQUIREMENT, file, no))
            continue
        if m.group(1):  # exigence-na: <ID> <reason>
            pieces = value.split(None, 1)
            identifier = pieces[0] if pieces else ""
            reason = pieces[1].strip() if len(pieces) > 1 else ""
            found.append(Citation(identifier, REQUIREMENT_NA, file, no, reason))
        else:
            identifiers = [e for e in re.split(r"[,\s]+", value) if e]
            if not identifiers:
                found.append(Citation("", REQUIREMENT, file, no))
            for identifier in identifiers:
                found.append(Citation(identifier, REQUIREMENT, file, no))
    if file_kind == "yaml":
        header = requirements_list(lines)
        if header is not None:
            no, items = header  # `exigences: []` gives no citation, without error
            for identifier in items:
                found.append(Citation(identifier, REQUIREMENT, file, no))
    return found


def files_to_read(root: Path) -> list[tuple[Path, str]]:
    """Files that carry citations, sorted, without duplicates: ``[(path, kind)]``."""
    root = Path(root)
    seen: set[Path] = set()
    result: list[tuple[Path, str]] = []
    for kind, patterns in PATTERNS.items():
        for pattern in patterns:
            for path in sorted(root.glob(pattern)):
                if path.is_file() and path not in seen:
                    seen.add(path)
                    result.append((path, kind))
    result.sort(key=lambda t: t[0].relative_to(root).as_posix())
    return result


def collect(root: Path) -> list[Citation]:
    """All the citations of the repository, in (file, line) order. An unreadable file is ignored."""
    root = Path(root)
    everything: list[Citation] = []
    for path, kind in files_to_read(root):
        relative = path.relative_to(root).as_posix()
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                everything += citations_from_lines(stream, kind, relative)
        except OSError:
            continue
    return everything
