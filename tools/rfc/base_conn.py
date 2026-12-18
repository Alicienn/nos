#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Functions shared by the knowledge base tools (WP005).

Standard library only. The module name avoids a collision with
``tools/hooks/hook_common.py`` when pytest loads several tool folders.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Callable, Iterable

MANIFEST_FORMAT = 1

# Page marker written by the tools: <!-- page: 12 -->
RE_PAGE_MARKER = re.compile(r"^\s*<!--\s*page:\s*(\d+)\s*-->\s*$")
# Old marker of the existing base: <!-- source: file.pdf p.12 -->
RE_OLD_MARKER = re.compile(r"<!--\s*source:\s*(?P<src>.+?)\s+p\.(?P<n>\d+)\s*-->")


# Markdown files of the card folders that are not cards (no header expected).
NON_CARD_NAMES = {"index.md", "readme.md"}


def is_card(path: Path) -> bool:
    """False for ``index.md`` and ``README.md`` (case-insensitive comparison)."""
    return Path(path).name.casefold() not in NON_CARD_NAMES


class ToolError(Exception):
    """Expected tool error. ``code`` is the exit code (2 = usage, 1 = data)."""

    def __init__(self, message: str, code: int = 2) -> None:
        super().__init__(message)
        self.code = code


def run(function: Callable[[list[str] | None], int], argv: list[str] | None = None) -> int:
    """Run ``function(argv)`` and translate the errors into an exit code.

    Messages go to the error output; ``SystemExit`` (argparse) is converted to a code.
    """
    try:
        return function(argv)
    except ToolError as error:
        print(f"error: {error}", file=sys.stderr)
        return error.code
    except SystemExit as output:
        code = output.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 2


# --------------------------------------------------------------------------- files


def sha256_bytes(data: bytes) -> str:
    """Hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Hexadecimal SHA-256 digest of a file."""
    return sha256_bytes(Path(path).read_bytes())


def read_utf8(path: Path) -> str:
    """Read a UTF-8 file without translating the line endings."""
    try:
        return Path(path).read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise ToolError(f"{path} is not valid UTF-8 ({error})", code=1) from error
    except OSError as error:
        raise ToolError(f"cannot read {path}: {error}", code=2) from error


def write_utf8(path: Path, text: str) -> None:
    """Write a UTF-8 file, creating the folders; the line endings are not translated."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


# --------------------------------------------------------------------------- repository


def repo_root(start_dir: Path | None = None) -> Path:
    """Repository root: first ancestor of the current folder that contains ``.git`` (folder or file)."""
    current = Path(start_dir if start_dir is not None else os.getcwd()).resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    raise ToolError("current folder is outside a git repository: cannot check the output")


def main_checkout_root(root: Path) -> Path | None:
    """Root of the main checkout when ``root`` is a git worktree (``.git`` file), otherwise ``None``.

    Equivalent of ``git rev-parse --git-common-dir`` (its parent), read from git's files
    (``.git`` -> ``gitdir`` -> ``commondir``) so that no process is started.
    """
    marker = Path(root) / ".git"
    if not marker.is_file():
        return None
    try:
        content = marker.read_text(encoding="utf-8").strip()
        if not content.startswith("gitdir:"):
            return None
        gitdir = Path(content.split(":", 1)[1].strip())
        if not gitdir.is_absolute():
            gitdir = Path(root) / gitdir
        common = (gitdir / (gitdir / "commondir").read_text(encoding="utf-8").strip()).resolve()
    except OSError:
        return None
    return common.parent if common.name == ".git" else None


def check_output_path(path: str | Path) -> Path:
    """Validate a write path. Return the resolved path (links followed).

    Allowed: under the current repository root, or under the main checkout root (when the current
    repository is a worktree). Refused: any other place, and always ``docs/`` (case-insensitive
    comparison). Raise ``ToolError`` (code 2) otherwise.
    """
    root = repo_root()
    roots = [root]
    main_checkout = main_checkout_root(root)
    if main_checkout is not None:
        roots.append(Path(os.path.realpath(main_checkout)))
    resolved = Path(os.path.realpath(Path(path)))
    for candidate in roots:
        try:
            relative = resolved.relative_to(candidate)
        except ValueError:
            continue
        if relative.parts and relative.parts[0].casefold() == "docs":
            raise ToolError(f"output refused: {path} is under docs/")
        return resolved
    raise ToolError(f"output refused: {path} is outside the repository ({root})")


# --------------------------------------------------------------------------- text


def slug(text: str, maximum: int = 60) -> str:
    """Lowercase ASCII slug, words separated by ``-``, at most ``maximum`` characters."""
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_only = decomposed.encode("ascii", "ignore").decode("ascii").lower()
    words = re.sub(r"[^a-z0-9]+", "-", ascii_only).strip("-")
    return words[:maximum].strip("-")


def unique_name(name: str, taken: set[str]) -> str:
    """Add ``-2``, ``-3``... before ``.md`` if ``name`` is already taken; record the result in ``taken``."""
    base = name[:-3] if name.endswith(".md") else name
    candidate = f"{base}.md"
    n = 2
    while candidate.lower() in taken:
        candidate = f"{base}-{n}.md"
        n += 1
    taken.add(candidate.lower())
    return candidate


def compress_pages(pages: Iterable[int]) -> str:
    """``[1, 2, 3, 7]`` -> ``"1-3, 7"``."""
    listing = sorted(set(pages))
    parts: list[str] = []
    i = 0
    while i < len(listing):
        j = i
        while j + 1 < len(listing) and listing[j + 1] == listing[j] + 1:
            j += 1
        parts.append(str(listing[i]) if i == j else f"{listing[i]}-{listing[j]}")
        i = j + 1
    return ", ".join(parts)


# --------------------------------------------------------------------------- manifest


def utc_now() -> str:
    """UTC date-time in ISO 8601 format (seconds)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_manifest(path: Path) -> dict[str, dict]:
    """Read a ``manifeste.json``; return ``{source_path: entry}`` (empty if the file does not exist)."""
    path = Path(path)
    if not path.exists():
        return {}
    try:
        data = json.loads(read_utf8(path))
        entries = data["sources"]
        return {e["chemin"]: e for e in entries}
    except (ValueError, KeyError, TypeError) as error:
        raise ToolError(f"unreadable manifest: {path} ({error})", code=1) from error


def write_manifest(path: Path, entries: dict[str, dict]) -> None:
    """Write a manifest sorted by source path."""
    listing = [entries[key] for key in sorted(entries)]
    text = json.dumps({"format": MANIFEST_FORMAT, "sources": listing}, ensure_ascii=False, indent=2)
    write_utf8(Path(path), text + "\n")


def update_manifest(path: Path, entry: dict) -> None:
    """Add or replace the entry of ``entry['chemin']`` in the manifest."""
    entries = read_manifest(path)
    previous_entry = entries.get(entry["chemin"])
    if previous_entry and previous_entry.get("pages_ecartees") and not entry.get("pages_ecartees"):
        entry["pages_ecartees"] = previous_entry["pages_ecartees"]  # a re-conversion keeps the excluded pages
    entries[entry["chemin"]] = entry
    write_manifest(path, entries)


def manifest_entry(path: str, markdown: str, sha256: str, pages: int, empty: list[int],
                     sha256_source: str | None = None, date: str | None = None) -> dict:
    """Build a manifest entry (fields common to all the tools)."""
    entry = {
        "chemin": path,
        "markdown": markdown,
        "sha256": sha256,
        "sha256_source": sha256_source if sha256_source is not None else sha256,
        "pages": pages,
        "pages_vides": len(empty),
        "liste_pages_vides": sorted(empty),
        "pages_ecartees": [],
        "converti_le": date or utc_now(),
    }
    return entry


# --------------------------------------------------------------------------- dependencies


def load_markitdown():
    """Import ``markitdown``; exit code 2 with a clear message if it is missing."""
    try:
        from markitdown import MarkItDown  # noqa: WPS433
    except ImportError as error:
        raise ToolError(
            "the markitdown library is missing. Install it for this python3 "
            "(human action): pip install 'markitdown[pdf]'"
        ) from error
    return MarkItDown
