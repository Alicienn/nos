#!/usr/bin/env python3
"""Generic publication check for the repository.

Usage:
    verifier_proprete.py                 # files tracked or indexed by git
    verifier_proprete.py --arbre         # + non-ignored files of the working tree
    verifier_proprete.py --copie PATH... # compare with an optional local reference root

Exit codes: 0 clean, 1 violation(s), 2 usage error or repository not found.
The script never reads the network or describes the contents of machine-local reference material.
"""

from __future__ import annotations

import argparse
import codecs
import os
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Pattern, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import regles  # noqa: E402

EXCERPT_WORDS = 6  # number of words shown in a copy report (<= WORD_THRESHOLD)


class UsageError(Exception):
    """Usage error or repository not found (exit code 2)."""


# ---------------------------------------------------------------------------
# Path patterns
# ---------------------------------------------------------------------------


@lru_cache(maxsize=None)
def _glob_to_regex(pattern: str) -> Pattern[str]:
    """Translate a glob (`*`, `?`, `**`) into an anchored, case-insensitive regular expression."""
    i, out = 0, ""
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif c == "*":
            out += "[^/]*"
            i += 1
        elif c == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(c)
            i += 1
    return re.compile(out + r"\Z", re.IGNORECASE | re.DOTALL)


def matches(path: str, patterns: Iterable[str]) -> bool:
    """True if `path` (relative, `/` separator) matches one of the patterns."""
    return any(_glob_to_regex(p).match(path) for p in patterns)


# ---------------------------------------------------------------------------
# Git
# ---------------------------------------------------------------------------


def _git(root: Path, *args: str) -> bytes:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise UsageError(f"git not found: {exc}") from exc
    if res.returncode != 0:
        raise UsageError("git repository not found or unreadable: " + res.stderr.decode("utf-8", "replace").strip())
    return res.stdout


def repo_root(start: Path) -> Path:
    """Root of the git repository that contains `start`."""
    if not start.is_dir():
        raise UsageError(f"directory not found: {start}")
    out = _git(start, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    return Path(out)


def list_files(root: Path, tree: bool) -> List[str]:
    """Files to check: indexed (default) or indexed + non-ignored (`tree`)."""
    args = ["ls-files", "-z", "--cached"]
    if tree:
        args += ["--others", "--exclude-standard"]
    raw = _git(root, *args)
    names = sorted({n.decode("utf-8", "surrogateescape") for n in raw.split(b"\0") if n})
    return names


# ---------------------------------------------------------------------------
# One-off authorizations
# ---------------------------------------------------------------------------


def load_authorizations(root: Path) -> Set[str]:
    """Read `autorisations.txt` (`path | justification`); the justification is mandatory."""
    file = root / regles.AUTHORIZATIONS_FILE
    if not file.is_file():
        return set()
    authorized: Set[str] = set()
    for num, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        path, sep, justification = line.partition("|")
        if not sep or not path.strip() or not justification.strip():
            raise UsageError(f"{regles.AUTHORIZATIONS_FILE}:{num}: format `path | justification` required")
        authorized.add(path.strip())
    return authorized


# ---------------------------------------------------------------------------
# Check
# ---------------------------------------------------------------------------

Violation = Tuple[str, str, str]  # path, rule, reason


def _probe_ok(path: Path) -> bool:
    """True if the file is a readable regular text file (UTF-8, no NUL in its first CONTENT_PROBE bytes)."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        with open(path, "rb") as f:
            raw = f.read(regles.CONTENT_PROBE)
    except OSError:
        return False
    if b"\0" in raw:
        return False
    for cut in range(4):  # the cut may fall in the middle of a character
        try:
            (raw[: len(raw) - cut] if cut else raw).decode("utf-8")
            return True
        except UnicodeDecodeError:
            continue
    return False


def read_chunks(path: Path) -> Iterator[str]:
    """Whole file as text chunks (streamed), each prefixed with the tail of the previous one.

    Yields nothing for a binary / non-UTF-8 / unreadable file. Bytes that fail to decode after the probe are
    replaced rather than hiding the rest of the file.
    """
    if not _probe_ok(path):
        return
    tail = ""
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        with open(path, "rb") as f:
            while True:
                raw = f.read(regles.CONTENT_CHUNK)
                text = dec.decode(raw, final=not raw)
                if text:
                    yield tail + text
                    tail = text[-regles.CONTENT_OVERLAP:]
                if not raw:
                    break
    except OSError:
        return

@lru_cache(maxsize=None)
def _glob_to_regex(pattern: str) -> Pattern[str]:
    """Translate a glob (`*`, `?`, `**`) into an anchored, case-insensitive regular expression."""
    i, out = 0, ""
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif c == "*":
            out += "[^/]*"
            i += 1
        elif c == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(c)
            i += 1
    return re.compile(out + r"\Z", re.IGNORECASE | re.DOTALL)


def matches(path: str, patterns: Iterable[str]) -> bool:
    """True if `path` (relative, `/` separator) matches one of the patterns."""
    return any(_glob_to_regex(p).match(path) for p in patterns)


# ---------------------------------------------------------------------------
# Git
# ---------------------------------------------------------------------------


def _git(root: Path, *args: str) -> bytes:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise UsageError(f"git not found: {exc}") from exc
    if res.returncode != 0:
        raise UsageError("git repository not found or unreadable: " + res.stderr.decode("utf-8", "replace").strip())
    return res.stdout


def repo_root(start: Path) -> Path:
    """Root of the git repository that contains `start`."""
    if not start.is_dir():
        raise UsageError(f"directory not found: {start}")
    out = _git(start, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    return Path(out)


def list_files(root: Path, tree: bool) -> List[str]:
    """Files to check: indexed (default) or indexed + non-ignored (`tree`)."""
    args = ["ls-files", "-z", "--cached"]
    if tree:
        args += ["--others", "--exclude-standard"]
    raw = _git(root, *args)
    names = sorted({n.decode("utf-8", "surrogateescape") for n in raw.split(b"\0") if n})
    return names


# ---------------------------------------------------------------------------
# One-off authorizations
# ---------------------------------------------------------------------------


def load_authorizations(root: Path) -> Set[str]:
    """Read `autorisations.txt` (`path | justification`); the justification is mandatory."""
    file = root / regles.AUTHORIZATIONS_FILE
    if not file.is_file():
        return set()
    authorized: Set[str] = set()
    for num, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        path, sep, justification = line.partition("|")
        if not sep or not path.strip() or not justification.strip():
            raise UsageError(f"{regles.AUTHORIZATIONS_FILE}:{num}: format `path | justification` required")
        authorized.add(path.strip())
    return authorized


# ---------------------------------------------------------------------------
# Check
# ---------------------------------------------------------------------------

Violation = Tuple[str, str, str]  # path, rule, reason


def _probe_ok(path: Path) -> bool:
    """True if the file is a readable regular text file (UTF-8, no NUL in its first CONTENT_PROBE bytes)."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        with open(path, "rb") as f:
            raw = f.read(regles.CONTENT_PROBE)
    except OSError:
        return False
    if b"\0" in raw:
        return False
    for cut in range(4):  # the cut may fall in the middle of a character
        try:
            (raw[: len(raw) - cut] if cut else raw).decode("utf-8")
            return True
        except UnicodeDecodeError:
            continue
    return False


def read_chunks(path: Path) -> Iterator[str]:
    """Whole file as text chunks (streamed), each prefixed with the tail of the previous one.

    Yields nothing for a binary / non-UTF-8 / unreadable file. Bytes that fail to decode after the probe are
    replaced rather than hiding the rest of the file.
    """
    if not _probe_ok(path):
        return
    tail = ""
    pending = b""
    try:
        with open(path, "rb") as f:
            while True:
                raw = f.read(regles.CONTENT_CHUNK)
                if not raw:
                    break
                raw = pending + raw
                # Do not cut a UTF-8 sequence: keep up to 3 trailing bytes for the next round.
                cut = 0
                while cut < 3 and cut < len(raw) and (raw[len(raw) - 1 - cut] & 0xC0) == 0x80:
                    cut += 1
                if cut and cut < len(raw):
                    pending, raw = raw[len(raw) - cut - 1:], raw[: len(raw) - cut - 1]
                else:
                    pending = b""
                text = raw.decode("utf-8", errors="replace")
                yield tail + text
                tail = text[-regles.CONTENT_OVERLAP:]
            if pending:
                yield tail + pending.decode("utf-8", errors="replace")
    except OSError:
        return


@lru_cache(maxsize=None)
def _content_regex(pattern: str) -> Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def check_file(root: Path, rel: str) -> Optional[Violation]:
    """First violation of a file, or None."""
    for rule in regles.PATH_RULES:
        if matches(rel, rule.patterns) and not matches(rel, rule.exempt):
            return (rel, rule.name, f"{rule.reason} [{rule.requirement}]")
    excepted = matches(rel, regles.CONTENT_EXCEPTIONS)
    rules = [
        r for r in regles.CONTENT_RULES
        if (not excepted or r.name in regles.NO_EXCEPTION_RULES)
        and not (r.only and not matches(rel, r.only))
        and not matches(rel, r.exempt)
    ]
    if not rules:
        return None
    found: dict = {}
    for chunk in read_chunks(root / rel):
        for rule in rules:
            if rule.name not in found and _content_regex(rule.regex).search(chunk):
                found[rule.name] = rule
    for rule in rules:  # rule order = priority, as before
        if rule.name in found:
            return (rel, rule.name, f"{rule.reason} [{rule.requirement}]")
    return None

def check_all(root: Path, tree: bool) -> List[Violation]:
    """Check all tracked files (or the whole tree)."""
    authorized = load_authorizations(root)
    violations: List[Violation] = []
    for rel in list_files(root, tree):
        if rel in authorized:
            continue
        v = check_file(root, rel)
        if v:
            violations.append(v)
    return violations


# ---------------------------------------------------------------------------
# Anti-copy
# ---------------------------------------------------------------------------

_PUNCTUATION = re.compile(r"[^\w\s]", re.UNICODE)


def words_with_lines(text: str) -> Tuple[List[str], List[int]]:
    """Normalized words (lowercase, punctuation removed) and the line number of each."""
    words: List[str] = []
    lines: List[int] = []
    for num, line in enumerate(text.splitlines(), 1):
        for word in _PUNCTUATION.sub("", line.lower()).split():
            words.append(word)
            lines.append(num)
    return words, lines


def read_full_text(path: Path) -> Optional[str]:
    """Full UTF-8 text of a file, or None (binary, unreadable)."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _files_under(base: Path) -> List[Path]:
    if base.is_file():
        return [base]
    found: List[Path] = []
    for directory, subdirs, names in os.walk(base, followlinks=True):
        subdirs[:] = [s for s in subdirs if s != ".git"]
        found.extend(Path(directory) / n for n in names)
    return sorted(found)


def index_sources(root: Path) -> Tuple[Dict[int, List[int]], List[str]]:
    """Fingerprints of word runs in the optional local reference root."""
    files: List[Path] = []
    for directory in regles.SOURCE_DIRS:
        base = root / directory
        if base.is_dir():
            files.extend(_files_under(base))
    _SOURCE_WORDS.clear()
    _SOURCE_RUNS.clear()
    index: Dict[int, List[int]] = {}
    names: List[str] = []
    n = regles.WORD_THRESHOLD
    for f in files:
        text = read_full_text(f)
        if text is None:
            continue
        words, _ = words_with_lines(text)
        names.append(f.relative_to(root).as_posix())
        _SOURCE_WORDS[len(names) - 1] = words
        for i in range(len(words) - n + 1):
            bucket = index.setdefault(hash(tuple(words[i : i + n])), [])
            if not bucket or bucket[-1] != len(names) - 1:
                bucket.append(len(names) - 1)
    if not names:
        raise UsageError("local reference material missing")
    return index, names


_SOURCE_WORDS: Dict[int, List[str]] = {}
_SOURCE_RUNS: Dict[int, Set[Tuple[str, ...]]] = {}


def _source_contains(src: int, run: Tuple[str, ...]) -> bool:
    """Check on the words themselves (not on the fingerprint) that the source contains the run."""
    if src not in _SOURCE_RUNS:
        words, n = _SOURCE_WORDS[src], regles.WORD_THRESHOLD
        _SOURCE_RUNS[src] = {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}
    return run in _SOURCE_RUNS[src]


def _find_source(index: Dict[int, List[int]], run: Tuple[str, ...]) -> Optional[int]:
    for src in index.get(hash(run), ()):
        if _source_contains(src, run):
            return src
    return None


def check_copy(root: Path, paths: Sequence[str]) -> List[Violation]:
    """Look for any run of WORD_THRESHOLD words shared with local reference material."""
    index, names = index_sources(root)
    n = regles.WORD_THRESHOLD
    source_dirs = [(root / d).resolve() for d in regles.SOURCE_DIRS]
    violations: List[Violation] = []
    for arg in paths:
        base = Path(arg)
        if not base.exists():
            raise UsageError(f"path not found: {arg}")
        for f in _files_under(base):
            real = f.resolve()
            if any(d == real or d in real.parents for d in source_dirs):
                continue  # a source is not compared with itself
            text = read_full_text(f)
            if text is None:
                continue
            words, lines = words_with_lines(text)
            previous = False
            try:
                shown = f.resolve().relative_to(root).as_posix()
            except ValueError:
                shown = f.as_posix()
            for i in range(len(words) - n + 1):
                src = _find_source(index, tuple(words[i : i + n]))
                if src is None:
                    previous = False
                    continue
                if not previous:  # one violation per continuous run of shared words
                    excerpt = " ".join(words[i : i + EXCERPT_WORDS])
                    violations.append(
                        (
                            shown,
                            "copy-12-words",
                            f"line {lines[i]}, {n} shared words starting with \"{excerpt}\", "
                            f"source: {names[src]} [BRIEF-JUR-2]",
                        )
                    )
                previous = True
    return violations


# ---------------------------------------------------------------------------
# Program
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point; returns the exit code."""
    p = argparse.ArgumentParser(description="Publication check of the git repository.")
    p.add_argument("--arbre", action="store_true", help="also check non-ignored, non-indexed files")
    p.add_argument("--copie", nargs="+", metavar="PATH", help="anti-copy check of the given paths")
    p.add_argument("--depot", default=".", metavar="DIR", help="directory inside the repository to check (default: current directory)")
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        root = repo_root(Path(args.depot).resolve())
        if args.copie:
            violations = check_copy(root, args.copie)
        else:
            violations = check_all(root, args.arbre)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path, rule, reason in violations:
        print(f"{path}\t{rule}\t{reason}")
    if violations:
        print(f"{len(violations)} violation(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
