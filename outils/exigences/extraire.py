#!/usr/bin/env python3
"""Extract the MUST / SHOULD requirements from the RFC sheets and write one file per RFC (WP009).

    python3 outils/exigences/extraire.py                # writes connaissances/exigences/rfc/RFC<n>.md
    python3 outils/exigences/extraire.py --verifier     # recomputes in memory, exit code 1 if a file differs

Numbering rule (fixed by the WP009 spec, reproducible by hand):

- the section of a requirement is that of the sheet containing the sentence (one sheet = one section);
- keywords counted, in capitals only and as whole words:
  MUST family = MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT;
  SHOULD family = SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED;
  "MUST NOT" is a single occurrence; MAY and OPTIONAL do not count;
- k = rank of the occurrence within the section and family, in reading order, starting at 1;
  two keywords in the same sentence give two requirements;
- excluded: the terminology sentence that cites the BCP 14 / RFC 2119 keywords and the "preamble"
  sheet (section 0: title page, abstract, table of contents).

Before splitting into sentences, the ``<!-- page: N -->`` markers are removed (they sometimes fall in
the middle of a sentence); the page of each requirement is the one where its keyword appears.

Exit codes: 0 everything is fine, 1 a file differs (``--verifier``), 2 usage or data error.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ids  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RFC_DIR = ROOT / "connaissances" / "rfc"
DEFAULT_OUTPUT_DIR = ROOT / "connaissances" / "exigences" / "rfc"

MAX_TEXT_LENGTH = 500

RE_KEYWORD = re.compile(
    r"(?<![\w-])(MUST\s+NOT|MUST|SHALL\s+NOT|SHALL|REQUIRED|SHOULD\s+NOT|SHOULD|NOT\s+RECOMMENDED|RECOMMENDED)(?![\w-])"
)
RE_PAGE_MARKER = re.compile(r"^\s*<!--\s*page:\s*(\d+)\s*-->\s*$")
RE_SENTENCE_END = re.compile(r"(?<=[.!?])[\"')\]]*\s+(?=[\"'(\[<A-Z0-9])")
RE_BULLET = re.compile(r"^\s*(?:o|\*|-|\d+\.|[a-z]\))\s{1,4}\S")
RE_FINAL_PUNCTUATION = re.compile(r"[.!?:]\s*$")
RE_CITED_KEYWORDS = re.compile(r"key\s*words", re.I)
RE_BCP14_REFERENCE = re.compile(r"RFC\s*2119|BCP\s*14")


class ExtractionError(Exception):
    """Unusable input data (sheet without header, duplicate section...)."""


@dataclass
class Raw:
    """A keyword occurrence found in a sheet."""

    level: str
    text: str
    page: int


@dataclass
class Requirement:
    """A numbered requirement."""

    id: str
    rfc: int
    section: str
    level: str
    text: str
    sheet: Path
    page: int


@dataclass
class Sheet:
    """An analyzed section sheet."""

    rfc: int
    section: str
    start_page: int
    requirements: list[Raw]


def family(keyword: str) -> str:
    """``MUST`` or ``SHOULD`` depending on the family of the keyword."""
    word = " ".join(keyword.split())
    return "MUST" if word.startswith(("MUST", "SHALL", "REQUIRED")) else "SHOULD"


# --- reading a sheet ---------------------------------------------------------------------------


def split_header(content: str) -> tuple[dict[str, str], list[str]]:
    """Split the simple YAML header (``key: value``) from the body; returns (header, body lines)."""
    lines = content.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise ExtractionError("sheet without header")
    meta: dict[str, str] = {}
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return meta, lines[i + 1 :]
        key, sep, value = lines[i].partition(":")
        if sep:
            meta[key.strip()] = value.strip().strip('"')
    raise ExtractionError("sheet header not terminated")


def _lines_with_pages(body: list[str], initial_page: int) -> list[tuple[str, int]]:
    """Remove the page markers; returns (line, page) and rejoins the sentences cut by a page break.

    A page break appears as "empty line, marker, continuation". The empty line is removed when the
    text line that precedes it does not end with sentence-ending punctuation.
    """
    output: list[tuple[str, int]] = []
    page = initial_page
    for line in body:
        m = RE_PAGE_MARKER.match(line)
        if not m:
            output.append((line, page))
            continue
        page = int(m.group(1))
        # A marker leads a page: look at the empty line that precedes it.
        if output and not output[-1][0].strip():
            before = next((t for t, _ in reversed(output) if t.strip()), "")
            if before and not before.lstrip().startswith("#") and not RE_FINAL_PUNCTUATION.search(before):
                output.pop()
    return output


def _paragraphs(lines: list[tuple[str, int]]):
    """Groups of non-empty lines; yields (text, forced breaks, [(line start, page)])."""
    group: list[tuple[str, int]] = []
    for line, page in lines + [("", 0)]:
        if line.strip():
            group.append((line, page))
            continue
        if group:
            yield _assemble(group)
            group = []


def _assemble(group: list[tuple[str, int]]):
    pieces: list[str] = []
    breaks: list[int] = []
    starts: list[tuple[int, int]] = []
    position = 0
    for i, (line, page) in enumerate(group):
        clean = " ".join(line.split())
        if i:
            position += 1  # the joining space
        if i and RE_BULLET.match(line):
            breaks.append(position)
        starts.append((position, page))
        pieces.append(clean)
        position += len(clean)
    return " ".join(pieces), breaks, starts


def _sentences(text: str, breaks: list[int]) -> list[tuple[int, int]]:
    """Bounds (start, end) of the sentences of a paragraph."""
    points = set(breaks)
    for m in RE_SENTENCE_END.finditer(text):
        points.add(m.end())
    bounds: list[tuple[int, int]] = []
    start = 0
    for p in sorted(points) + [len(text)]:
        if p > start:
            bounds.append((start, p))
            start = p
    return bounds


def _page_of(position: int, starts: list[tuple[int, int]]) -> int:
    page = starts[0][1]
    for d, p in starts:
        if d <= position:
            page = p
        else:
            break
    return page


def _excerpt(sentence: str, position: int) -> str:
    """The sentence, trimmed to ``MAX_TEXT_LENGTH`` characters around the keyword if it is too long."""
    sentence = sentence.strip()
    if len(sentence) <= MAX_TEXT_LENGTH:
        return sentence
    half = MAX_TEXT_LENGTH // 2
    start = max(0, position - half)
    end = min(len(sentence), position + half)
    if start > 0:
        jump = sentence.find(" ", start)
        start = jump + 1 if 0 <= jump < position else start
    if end < len(sentence):
        jump = sentence.rfind(" ", position, end)
        end = jump if jump > position else end
    return ("… " if start > 0 else "") + sentence[start:end].strip() + (" …" if end < len(sentence) else "")


def parse_sheet(content: str) -> Sheet:
    """Analyze a section sheet: returns its keyword occurrences in reading order."""
    meta, body = split_header(content)
    try:
        rfc = int(meta["rfc"])
        section = meta["section"]
    except (KeyError, ValueError) as e:
        raise ExtractionError(f"incomplete sheet header ({e})") from e
    pages = re.findall(r"\d+", meta.get("pages", ""))
    start_page = int(pages[0]) if pages else 0

    # The first heading "# n. Title" is not text to analyze.
    for i, line in enumerate(body):
        if line.startswith("# "):
            body = body[:i] + body[i + 1 :]
            break

    found: list[Raw] = []
    for text, breaks, starts in _paragraphs(_lines_with_pages(body, start_page)):
        for start, end in _sentences(text, breaks):
            sentence = text[start:end]
            if RE_CITED_KEYWORDS.search(sentence) and RE_BCP14_REFERENCE.search(sentence):
                continue  # BCP 14 terminology paragraph
            for m in RE_KEYWORD.finditer(sentence):
                found.append(
                    Raw(
                        family(m.group(1)),
                        _excerpt(sentence, m.start()),
                        _page_of(start + m.start(), starts),
                    )
                )
    return Sheet(rfc, section, start_page, found)


# --- numbering an RFC --------------------------------------------------------------------------


def extract_rfc(rfc_folder: Path) -> list[Requirement]:
    """Number the requirements of an RFC from the folder of its sheets (``rfc<n>/*.md``).

    Sections are put in numeric order (1, 1.1, 2, 10, then the annexes): the result does not depend
    on the order of the files on disk.
    """
    rfc_folder = Path(rfc_folder)
    sheets: dict[str, tuple[Path, Sheet]] = {}
    for path in sorted(rfc_folder.glob("*.md")):
        if path.name.lower() in ("index.md", "readme.md"):
            continue
        try:
            sheet = parse_sheet(path.read_text(encoding="utf-8"))
        except ExtractionError as e:
            raise ExtractionError(f"{path}: {e}") from e
        if sheet.section == "0":
            continue  # preamble: see `ignored_preamble`
        if not re.fullmatch(ids.SECTION, sheet.section):
            raise ExtractionError(f"{path}: section {sheet.section!r} cannot be numbered")
        if sheet.section in sheets:
            raise ExtractionError(
                f"{path}: section {sheet.section} already present in {sheets[sheet.section][0].name}"
            )
        sheets[sheet.section] = (path, sheet)

    result: list[Requirement] = []
    for section in sorted(sheets, key=ids.section_key):
        path, sheet = sheets[section]
        ranks = {"MUST": 0, "SHOULD": 0}
        for raw in sheet.requirements:
            ranks[raw.level] += 1
            result.append(
                Requirement(
                    f"RFC{sheet.rfc}-{section}-{raw.level}-{ranks[raw.level]}",
                    sheet.rfc,
                    section,
                    raw.level,
                    raw.text,
                    path,
                    raw.page,
                )
            )
    return result


def ignored_preamble(rfc_folder: Path) -> int:
    """Number of keywords found in the "preamble" sheets (section 0), which are not counted."""
    total = 0
    for path in sorted(Path(rfc_folder).glob("*.md")):
        try:
            sheet = parse_sheet(path.read_text(encoding="utf-8"))
        except ExtractionError:
            continue
        if sheet.section == "0":
            total += len(sheet.requirements)
    return total


# --- writing -----------------------------------------------------------------------------------


def render(rfc: int, requirements: list[Requirement], output: Path) -> str:
    """Exact content of the file ``RFC<rfc>.md``.

    The generated files are part of the French-language knowledge base (connaissances/exigences/rfc):
    their title and sentences are kept as they are, because ``--verifier`` compares them byte for byte.
    """
    must_count = sum(1 for e in requirements if e.level == "MUST")
    should_count = sum(1 for e in requirements if e.level == "SHOULD")
    lines = [
        f"# RFC {rfc} — exigences MUST et SHOULD",
        "",
        f"Fichier généré par `outils/exigences/extraire.py` à partir des fiches de `connaissances/rfc/rfc{rfc}/`. "
        "Ne pas le modifier à la main : `extraire.py --verifier` le compare à la sortie de l'outil.",
        "",
        f"Exigences MUST : {must_count}. Exigences SHOULD : {should_count}.",
        "",
        "| id | section | niveau | texte | fiche |",
        "|---|---|---|---|---|",
    ]
    for e in requirements:
        sheet = Path(os.path.relpath(e.sheet, output)).as_posix()
        lines.append(
            f"| {e.id} | {e.section} | {e.level} | {ids.escape_cell(e.text)} | {ids.escape_cell(sheet)} p. {e.page} |"
        )
    return "\n".join(lines) + "\n"


def compute(rfc_folder: Path, output: Path) -> dict[str, str]:
    """Content of all the files to produce: ``{file name: content}``."""
    rfc_folder = Path(rfc_folder)
    files: dict[str, str] = {}
    folders = sorted(
        (p for p in rfc_folder.iterdir() if p.is_dir() and re.fullmatch(r"rfc\d+", p.name)),
        key=lambda p: int(p.name[3:]),
    )
    if not folders:
        raise ExtractionError(f"no rfc<n> folder in {rfc_folder}")
    for folder in folders:
        number = int(folder.name[3:])
        requirements = extract_rfc(folder)
        files[f"RFC{number}.md"] = render(number, requirements, Path(output))
    return files


def compare(expected: dict[str, str], output: Path) -> list[str]:
    """Differences between the recomputed output and the files present in ``output``."""
    diffs: list[str] = []
    for name, content in expected.items():
        path = Path(output) / name
        if not path.is_file():
            diffs.append(f"missing: {path}")
        elif path.read_bytes() != content.encode("utf-8"):
            diffs.append(f"differs from the tool output: {path}")
    if Path(output).is_dir():
        for path in sorted(Path(output).glob("RFC*.md")):
            if path.name not in expected:
                diffs.append(f"extra (no source sheet): {path}")
    return diffs


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Extract the MUST / SHOULD requirements from the RFC sheets.")
    parser.add_argument("--rfc", type=Path, default=DEFAULT_RFC_DIR, help="folder of the sheets (connaissances/rfc)")
    parser.add_argument("--sortie", type=Path, default=DEFAULT_OUTPUT_DIR, help="folder of the requirement files")
    parser.add_argument("--verifier", action="store_true", help="write nothing; exit code 1 if a file differs")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0

    try:
        files = compute(args.rfc, args.sortie)
    except (ExtractionError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    lost = sum(ignored_preamble(p) for p in args.rfc.iterdir() if p.is_dir() and re.fullmatch(r"rfc\d+", p.name))
    if lost:
        print(f"warning: {lost} keyword(s) in preambles, not counted", file=sys.stderr)

    if args.verifier:
        diffs = compare(files, args.sortie)
        for d in diffs:
            print(d, file=sys.stderr)
        if diffs:
            return 1
        print(f"ok: {len(files)} files identical to the tool output")
        return 0

    args.sortie.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        with open(args.sortie / name, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
    print(f"{len(files)} files written to {args.sortie}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
