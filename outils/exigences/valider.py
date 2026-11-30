#!/usr/bin/env python3
"""Check the format of all the requirement files of a folder (WP009).

    python3 outils/exigences/valider.py connaissances/exigences

Files read: ``rfc/RFC*.md``, ``brief.md``, ``nso/*.md``. Checks: identifier format, global
uniqueness, mandatory columns and permitted values. One line per error:
``file:line: reason``.

Exit codes: 0 everything is valid (warnings do not count), 1 at least one error, 2 usage error.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ids  # noqa: E402

# Public compatibility contracts are project-authored and backed by synthetic project tests.
NSO_AUTHORITY = "tests du projet"
NSO_STATUS = "défini par le projet"
NSO_MILESTONES = tuple(f"J{n}" for n in range(1, 9)) + ("après v1.0",)
RE_RFC_SHEET = re.compile(r"^(\S.*?)(?: p\. (\d+))?$")


def _error(file: Path, line: int, reason: str) -> str:
    return f"{file}:{line}: {reason}"


def _check_rfc(e: ids.Requirement, info: ids.IdInfo, errors: list[str]) -> None:
    c = e.fields
    name = e.file.name
    if name != f"RFC{info.group}.md":
        errors.append(_error(e.file, e.line, f"{e.id}: RFC {info.group} does not belong in {name}"))
    if c["section"] != info.section:
        errors.append(_error(e.file, e.line, f"{e.id}: column section {c['section']!r} differs from the identifier"))
    if c["niveau"] not in ("MUST", "SHOULD"):
        errors.append(_error(e.file, e.line, f"level {c['niveau']!r} not permitted (MUST or SHOULD)"))
    elif c["niveau"] != info.level:
        errors.append(_error(e.file, e.line, f"{e.id}: column niveau {c['niveau']!r} differs from the identifier"))
    if not c["texte"]:
        errors.append(_error(e.file, e.line, f"{e.id}: empty text"))
    m = RE_RFC_SHEET.match(c["fiche"])
    if not m:
        errors.append(_error(e.file, e.line, f"{e.id}: source sheet missing"))
    elif not (e.file.parent / m.group(1)).is_file():
        errors.append(_error(e.file, e.line, f"{e.id}: source sheet not found: {m.group(1)}"))


def _check_brief(e: ids.Requirement, info: ids.IdInfo, errors: list[str]) -> None:
    c = e.fields
    if c["theme"] != info.group:
        errors.append(_error(e.file, e.line, f"{e.id}: column theme {c['theme']!r} differs from the identifier"))
    for column in ("exigence", "rubrique du brief"):
        if not c[column]:
            errors.append(_error(e.file, e.line, f"{e.id}: column {column!r} empty"))


def _check_nso(e: ids.Requirement, knowledge_root: Path, errors: list[str], warnings: set[str]) -> None:
    c = e.fields
    if not c["contrat"]:
        errors.append(_error(e.file, e.line, f"{e.id}: empty compatibility contract"))
    if c["autorite"] != NSO_AUTHORITY:
        errors.append(_error(e.file, e.line, f"{e.id}: authority must be {NSO_AUTHORITY!r}"))
    if c["statut"] != NSO_STATUS:
        errors.append(_error(e.file, e.line, f"{e.id}: status must be {NSO_STATUS!r}"))
    if c["jalon"] not in NSO_MILESTONES:
        errors.append(_error(e.file, e.line, f"{e.id}: milestone {c['jalon']!r} not permitted (J1 to J8, après v1.0)"))
    if c["notes"] != "—":
        errors.append(_error(e.file, e.line, f"{e.id}: public notes must be '—'"))


def validate(folder: Path) -> tuple[list[str], list[str]]:
    """Check a requirements folder; returns (errors, warnings)."""
    folder = Path(folder)
    requirements, problems = ids.load_with_problems(folder)
    errors = [_error(p.file, p.line, p.reason) for p in problems]
    warnings: set[str] = set()
    knowledge_root = folder.resolve().parent

    if not ids.requirement_files(folder):
        warnings.add(f"{folder}: no requirement file found")

    seen: dict[str, ids.Requirement] = {}
    for e in requirements:
        try:
            info = ids.parse_id(e.id)
        except ids.IdError:
            errors.append(_error(e.file, e.line, f"invalid identifier: {e.id!r}"))
            continue
        if info.kind != e.kind:
            errors.append(_error(e.file, e.line, f"{e.id}: identifier of kind {info.kind!r} in a table of kind {e.kind!r}"))
            continue
        if e.id in seen:
            before = seen[e.id]
            errors.append(
                _error(e.file, e.line, f"duplicate identifier {e.id} (already defined at {before.file}:{before.line})")
            )
            continue
        seen[e.id] = e
        if e.kind == "rfc":
            _check_rfc(e, info, errors)
        elif e.kind == "brief":
            _check_brief(e, info, errors)
        elif e.kind == "gnmi":
            continue  # a gNMI requirement is a heading; the loader already checked its identifier
        else:
            _check_nso(e, knowledge_root, errors, warnings)
    return errors, sorted(warnings)


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print("usage: valider.py <requirements folder>", file=sys.stderr)
        return 2
    folder = Path(argv[0])
    if not folder.is_dir():
        print(f"error: {folder} is not a folder", file=sys.stderr)
        return 2
    errors, warnings = validate(folder)
    for a in warnings:
        print(f"warning: {a}", file=sys.stderr)
    for e in errors:
        print(e)
    if errors:
        print(f"{len(errors)} error(s)", file=sys.stderr)
        return 1
    print(f"ok: {folder} valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
