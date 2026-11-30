"""Requirement identifiers: parsing, group references, loading of the requirement files (WP009).

Shared module (used by `extraire.py`, `valider.py` and by the WP012 traceability report).
Standard library only. Formats fixed by CATALOGUE section 1.8 and the WP009 spec:

- RFC   : ``RFC<n>-<section>-<MUST|SHOULD>-<k>``   (e.g. ``RFC6241-7.2-MUST-3``)
- brief : ``BRIEF-<THEME>-<n>``                      (e.g. ``BRIEF-PERF-4``)
- compatibility: ``NSO-<DOMAIN>-<SUBJECT>-<NN>``     (stable legacy prefix, e.g. ``NSO-SERVICE-DELETE-04``)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, NamedTuple

# --- formats -----------------------------------------------------------------------------------

SECTION = r"(?:\d+(?:\.\d+)*|[A-Z](?:\.\d+)*)"
DOMAINES_NSO = ("DEVICE", "TXN", "SERVICE", "TEMPLATE", "NB", "CLI", "PKG", "PYAPI", "OPS", "HA")

RE_RFC = re.compile(rf"^RFC(\d+)-({SECTION})-(MUST|SHOULD)-(\d+)$", re.ASCII)
RE_GNMI = re.compile(rf"^gNMI-spec-({SECTION})-(MUST|SHOULD)-(\d+)$", re.ASCII)
RE_BRIEF = re.compile(r"^BRIEF-([A-Z]+)-(\d+)$", re.ASCII)
RE_NSO = re.compile(rf"^NSO-({'|'.join(DOMAINES_NSO)})-([A-Z0-9]+)-(\d{{2}})$", re.ASCII)

RE_REF_RFC = re.compile(rf"^RFC(\d+)(?:-({SECTION})(?:\.\.({SECTION}))?)?$", re.ASCII)
RE_REF_BRIEF_THEME = re.compile(r"^BRIEF-([A-Z]+)$", re.ASCII)
RE_REF_BRIEF_RANGE = re.compile(r"^BRIEF-([A-Z]+)-(\d+)\.\.(\d+)$", re.ASCII)
RE_REF_NSO = re.compile(rf"^NSO-({'|'.join(DOMAINES_NSO)})(?:-([A-Z0-9]+))?$", re.ASCII)
RE_REF_GNMI = re.compile(rf"^gNMI-spec(?:-({SECTION}))?$", re.ASCII)

# Expected table headers, by kind of requirement. The column names are those of the requirement
# files under connaissances/exigences/, which are written in French: they are kept as they are.
HEADERS = {
    "rfc": ("id", "section", "niveau", "texte", "fiche"),
    "brief": ("id", "theme", "exigence", "rubrique du brief"),
    "nso": ("id", "contrat", "autorite", "statut", "jalon", "notes"),
}


class IdError(ValueError):
    """Invalid or unknown identifier or group reference."""


@dataclass(frozen=True)
class IdInfo:
    """Result of parsing an identifier.

    ``kind`` is ``rfc``, ``gnmi``, ``brief`` or ``nso``. ``group`` is the RFC number (text), the brief
    theme or the NSO domain. ``section`` and ``level`` are used for RFCs and gNMI; ``subject`` is only
    used for NSO.
    """

    id: str
    kind: str
    group: str
    rank: int
    section: str = ""
    level: str = ""
    subject: str = ""


@lru_cache(maxsize=None)
def parse_id(identifier: str) -> IdInfo:
    """Parse a full identifier; raises ``IdError`` if it matches no format.

    >>> parse_id("RFC6241-7.2-MUST-3").section
    '7.2'
    """
    m = RE_RFC.fullmatch(identifier)
    if m:
        rank = int(m.group(4))
        if rank < 1:
            raise IdError(f"zero rank in {identifier!r} (the rank starts at 1)")
        return IdInfo(identifier, "rfc", m.group(1), rank, section=m.group(2), level=m.group(3))
    m = RE_GNMI.fullmatch(identifier)
    if m:
        rank = int(m.group(3))
        if rank < 1:
            raise IdError(f"zero rank in {identifier!r} (the rank starts at 1)")
        return IdInfo(identifier, "gnmi", "gNMI-spec", rank, section=m.group(1), level=m.group(2))
    m = RE_BRIEF.fullmatch(identifier)
    if m:
        rank = int(m.group(2))
        if rank < 1:
            raise IdError(f"zero number in {identifier!r}")
        return IdInfo(identifier, "brief", m.group(1), rank)
    m = RE_NSO.fullmatch(identifier)
    if m:
        return IdInfo(identifier, "nso", m.group(1), int(m.group(3)), subject=m.group(2))
    raise IdError(f"invalid identifier: {identifier!r}")


def is_valid(identifier: str) -> bool:
    """True if ``identifier`` matches an RFC, gNMI, brief or NSO format."""
    try:
        parse_id(identifier)
    except IdError:
        return False
    return True


# --- sections ----------------------------------------------------------------------------------


def section_key(section: str) -> tuple:
    """Sort key of a section: numeric ones first (1, 1.1, 2, 10), then annexes (A, A.1, B)."""
    parts = section.split(".")
    if parts[0].isdigit():
        return (0, "", tuple(int(p) for p in parts))
    return (1, parts[0], tuple(int(p) for p in parts[1:]))


def section_within(section: str, base: str) -> bool:
    """True if ``section`` is ``base`` or a subsection of ``base`` (7.2.1 is within 7.2, 7.20 is not)."""
    return section == base or section.startswith(base + ".")


def _component(c: str):
    return int(c) if c.isdigit() else c


def _section_in_range(section: str, start: str, end: str) -> bool:
    d, f, s = start.split("."), end.split("."), section.split(".")
    n = len(d)
    if len(f) != n or d[:-1] != f[:-1]:
        raise IdError(f"range {start}..{end}: the bounds must be sibling sections")
    if d[-1].isdigit() != f[-1].isdigit():
        raise IdError(f"range {start}..{end}: bounds of a different nature")
    low, high = _component(d[-1]), _component(f[-1])
    if low > high:
        raise IdError(f"range {start}..{end}: bounds in the wrong order")
    if len(s) < n or s[: n - 1] != d[:-1]:
        return False
    c = s[n - 1]
    if c.isdigit() != d[-1].isdigit():
        return False
    return low <= _component(c) <= high


# --- group references --------------------------------------------------------------------------


def expand(ref: str, known: Iterable[str]) -> list[str]:
    """Expand a reference (identifier or group) into identifiers among ``known``.

    Recognized forms: exact identifier; ``RFC6241-7.2`` (section and subsections);
    ``RFC6241-7.1..7.9`` (sibling sections and subsections); ``RFC8040`` (the whole RFC);
    ``BRIEF-PERF-1..9``; ``BRIEF-PERF``; ``NSO-DEVICE``; ``NSO-TXN-ROLLBACK``;
    ``gNMI-spec`` (external reference) and ``gNMI-spec-<section>`` (section and subsections).

    The order of ``known`` is kept. Raises ``IdError`` for a malformed reference, an absent RFC, an
    unknown identifier or an empty RFC / brief group. An NSO group without identifiers returns an
    empty list (WP010 and WP011 deliver later; the spec then cites the subject).
    """
    known = list(known)
    ref = ref.strip()

    if is_valid(ref):
        if ref not in known:
            raise IdError(f"unknown identifier: {ref}")
        return [ref]

    m = RE_REF_GNMI.fullmatch(ref)
    if m:
        section = m.group(1)
        if section is None:
            return []
        return [
            info.id
            for identifier in known
            if is_valid(identifier)
            and (info := parse_id(identifier)).kind == "gnmi"
            and section_within(info.section, section)
        ]

    valid = [parse_id(i) for i in known if is_valid(i)]

    m = RE_REF_RFC.fullmatch(ref)
    if m:
        number, start, end = m.group(1), m.group(2), m.group(3)
        of_the_rfc = [i for i in valid if i.kind == "rfc" and i.group == number]
        if not of_the_rfc:
            raise IdError(f"RFC{number} unknown: no requirement loaded for this RFC ({ref})")
        if start is None:
            chosen = of_the_rfc
        elif end is None:
            chosen = [i for i in of_the_rfc if section_within(i.section, start)]
        else:
            chosen = [i for i in of_the_rfc if _section_in_range(i.section, start, end)]
        if not chosen:
            raise IdError(f"no requirement for {ref}")
        return [i.id for i in chosen]

    m = RE_REF_BRIEF_RANGE.fullmatch(ref)
    if m:
        theme, low, high = m.group(1), int(m.group(2)), int(m.group(3))
        if low > high:
            raise IdError(f"range {ref}: bounds in the wrong order")
        chosen = [i for i in valid if i.kind == "brief" and i.group == theme and low <= i.rank <= high]
        if not chosen:
            raise IdError(f"no requirement for {ref}")
        return [i.id for i in chosen]

    m = RE_REF_BRIEF_THEME.fullmatch(ref)
    if m:
        chosen = [i for i in valid if i.kind == "brief" and i.group == m.group(1)]
        if not chosen:
            raise IdError(f"unknown brief theme: {ref}")
        return [i.id for i in chosen]

    m = RE_REF_NSO.fullmatch(ref)
    if m:
        domain, subject = m.group(1), m.group(2)
        return [
            i.id
            for i in valid
            if i.kind == "nso" and i.group == domain and (subject is None or i.subject == subject)
        ]

    raise IdError(f"invalid reference: {ref!r}")


# --- reading Markdown tables -------------------------------------------------------------------


def escape_cell(cell: str) -> str:
    """Prepare a text for a table cell: ``\\`` and ``|`` are escaped."""
    return cell.replace("\\", "\\\\").replace("|", "\\|")


def split_row(row: str) -> list[str]:
    """Split a table row ``| a | b |`` into cells (escapes undone, whitespace stripped)."""
    s = row.strip()
    if s.startswith("|"):
        s = s[1:]
    cells: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            current.append(s[i + 1])
            i += 2
            continue
        if c == "|":
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(c)
        i += 1
    rest = "".join(current).strip()
    if rest:
        cells.append(rest)
    return cells


def _is_separator(row: str) -> bool:
    cells = split_row(row)
    return bool(cells) and all(re.fullmatch(r":?-{1,}:?", c) for c in cells)


class Table(NamedTuple):
    """A Markdown table: line of its separator, header, rows ``(line number, cells)``."""

    line: int
    header: list[str]
    rows: list[tuple[int, list[str]]]


def read_tables(text: str) -> list[Table]:
    """Extract the Markdown tables of a text (a table starts with a header followed by ``|---|``)."""
    lines = text.replace("\r\n", "\n").split("\n")
    tables: list[Table] = []
    i = 0
    while i < len(lines):
        if (
            lines[i].lstrip().startswith("|")
            and i + 1 < len(lines)
            and lines[i + 1].lstrip().startswith("|")
            and _is_separator(lines[i + 1])
        ):
            header = [c.lower() for c in split_row(lines[i])]
            start = i + 1
            i += 2
            rows: list[tuple[int, list[str]]] = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append((i + 1, split_row(lines[i])))
                i += 1
            tables.append(Table(start, header, rows))
        else:
            i += 1
    return tables


# --- loading a requirements folder -------------------------------------------------------------


@dataclass
class Requirement:
    """One row of a requirement file."""

    id: str
    kind: str
    file: Path
    line: int
    fields: dict[str, str] = field(default_factory=dict)


class Problem(NamedTuple):
    """A structural defect found while reading (file, line, reason)."""

    file: Path
    line: int
    reason: str


def requirement_files(folder: Path) -> list[tuple[Path, str]]:
    """Requirement files of a folder with the expected kind: ``rfc/RFC*.md``, ``brief.md``, ``nso/*.md``."""
    folder = Path(folder)
    found: list[tuple[Path, str]] = []
    found += [(p, "rfc") for p in sorted((folder / "rfc").glob("RFC*.md"))]
    if (folder / "brief.md").is_file():
        found.append((folder / "brief.md", "brief"))
    found += [(p, "nso") for p in sorted((folder / "nso").glob("*.md")) if p.name.lower() != "readme.md"]
    if (folder / "gnmi.md").is_file():
        found.append((folder / "gnmi.md", "gnmi"))
    return found


def load_with_problems(folder: Path) -> tuple[list[Requirement], list[Problem]]:
    """Load all the requirements of a folder; also returns the structural defects encountered."""
    requirements: list[Requirement] = []
    problems: list[Problem] = []
    for path, expected in requirement_files(folder):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            problems.append(Problem(path, 1, f"cannot read: {e}"))
            continue
        if expected == "gnmi":
            for no, line in enumerate(text.splitlines(), start=1):
                m = re.fullmatch(r"###\s+(gNMI-spec-.+?)\s*", line)
                if not m:
                    continue
                identifier = m.group(1)
                try:
                    info = parse_id(identifier)
                except IdError:
                    problems.append(Problem(path, no, f"invalid gNMI identifier: {identifier}"))
                    continue
                if info.kind != "gnmi":
                    problems.append(Problem(path, no, f"invalid gNMI identifier: {identifier}"))
                    continue
                requirements.append(
                    Requirement(identifier, "gnmi", path, no, {"section": info.section, "niveau": info.level})
                )
            continue
        tables = read_tables(text)
        if not tables:
            problems.append(Problem(path, 1, "no requirement table"))
            continue
        for table in tables:
            kind = next((k for k, v in HEADERS.items() if tuple(table.header) == v), None)
            if kind is None:
                problems.append(Problem(path, table.line, f"unknown table header: {table.header}"))
                continue
            if kind != expected:
                problems.append(
                    Problem(path, table.line, f"table of kind {kind!r} in a file of kind {expected!r}")
                )
                continue
            for no, cells in table.rows:
                if len(cells) != len(table.header):
                    problems.append(
                        Problem(path, no, f"{len(cells)} columns instead of {len(table.header)}")
                    )
                    continue
                fields = dict(zip(table.header, cells))
                requirements.append(Requirement(fields["id"], kind, path, no, fields))
    return requirements, problems


def load(folder: Path) -> list[Requirement]:
    """Load all the requirements (RFC, gNMI, brief, NSO) of a ``connaissances/exigences`` folder."""
    return load_with_problems(folder)[0]


def known_ids(folder: Path) -> list[str]:
    """Identifiers of all the requirements of a folder, in file order."""
    return [e.id for e in load(folder)]
