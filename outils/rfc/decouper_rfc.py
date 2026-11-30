#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Split an RFC (publisher HTML or text) into one card per numbered section.

Usage:
    decouper_rfc.py <rfc.html|rfc.txt> --sortie connaissances/rfc [--rfc 6241] [--chemin NAME]

Writes ``<output>/rfc<n>/<section>-<slug>.md`` (appendices included: ``A``, ``A.1``) and
``0-preambule.md`` for what precedes section 1, and completes ``<output>/manifeste.json``.
The headers (``RFC 6241 ... June 2011``) and page footers (``Enns, et al. ... [Page 44]``) of the
text format are removed; the RFC page number is kept in the card header (``pages``).
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

import base_conn as bc
import entete

RE_FOOTER = re.compile(r"\S.*\[Page\s+(\d+)\]\s*$")
RE_HEADER = re.compile(r"^RFC\s+\d+\s{2,}\S.*\S\s+[A-Za-z]+\s+\d{4}\s*$")
RE_SECTION = re.compile(
    r"^(?P<appendix>Appendix\s+)?(?P<num>[A-Z](?:\.\d+)*|\d+(?:\.\d+)*)\.\s+(?P<title>\S.*?)\s*$"
)
TITLE_MARK = "\x01"  # placed in front of the titles of the publisher HTML (``selflink`` links)


def read_source(path: Path) -> str:
    """Read an RFC (UTF-8, Windows-1252 fallback: the publisher declares this charset in some HTML)."""
    data = Path(path).read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def html_to_text(raw: str) -> str:
    """Remove the tags of the publisher HTML; mark the section title lines."""
    raw = re.sub(r'<span class="h\d">\s*<a[^>]*class="selflink"[^>]*>(.*?)</a>',
                  TITLE_MARK + r"\1", raw, flags=re.S)
    raw = re.sub(r"<[^>]+>", "", raw)
    return html.unescape(raw).replace("\xa0", " ")


def prepare_lines(content: str, is_html: bool) -> tuple[list[tuple[str, int, bool]], set[int]]:
    """Useful lines ``(text, RFC page, html_title_line)`` and page numbers seen in the footers."""
    text = html_to_text(content) if is_html else content
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x0c", "")
    page = 1
    lines: list[tuple[str, int, bool]] = []
    footers: set[int] = set()
    for line in text.split("\n"):
        footer = RE_FOOTER.match(line)
        if footer:
            number = int(footer.group(1))
            footers.add(number)
            page = number + 1
            continue
        if RE_HEADER.match(line):
            continue
        html_title = line.startswith(TITLE_MARK)
        lines.append((line.lstrip(TITLE_MARK).rstrip(), page, html_title))
    return lines, footers


def _is_title(line: str, html_title: bool, is_html: bool) -> re.Match | None:
    if is_html and not html_title:
        return None
    if re.search(r"(?:\s\.){3,}|\.{4,}", line):  # table of contents
        return None
    return RE_SECTION.match(line)


def _clean_body(lines: list[tuple[str, int]], start_page_number: int) -> str:
    """De-indent by 3 spaces, collapse multiple blank lines, add the page-change markers."""
    non_empty = [text for text, _ in lines if text.strip()]
    indent = min([len(t) - len(t.lstrip(" ")) for t in non_empty] + [3]) if non_empty else 0
    output: list[str] = []
    current_page = start_page_number
    for text, page in lines:
        if text.strip() and page != current_page:
            output.append(f"<!-- page: {page} -->")
            current_page = page
        line = text[indent:] if text[:indent].strip() == "" else text
        if not line.strip():
            if output and output[-1] == "":
                continue
            line = ""
        output.append(line)
    while output and output[0] == "":
        output.pop(0)
    while output and output[-1] == "":
        output.pop()
    return "\n".join(output)


def rfc_number(path: Path, content: str, option: int | None) -> int:
    """RFC number: option, otherwise file name (``rfc6241...``), otherwise "Request for Comments: n"."""
    if option is not None:
        return option
    m = re.match(r"rfc[-_]?(\d+)", Path(path).name, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r"Request for Comments:\s*(\d+)", content)
    if m:
        return int(m.group(1))
    raise bc.ToolError("RFC number not found: give --rfc")


def split_rfc(path: Path, output: Path, number: int | None = None, source_name: str | None = None) -> list[dict]:
    """Split an RFC and complete the manifest of ``output``; return the cards written."""
    path = Path(path)
    content = read_source(path)
    is_html = path.suffix.lower() in (".html", ".htm") or "<span class=\"h" in content[:20000]
    n = rfc_number(path, content, number)
    source = source_name or path.name
    lines, footers = prepare_lines(content, is_html)

    # Locating the titles.
    titles: list[tuple[int, re.Match]] = []
    for idx, (text, _page, html_title) in enumerate(lines):
        m = _is_title(text, html_title, is_html)
        if m:
            titles.append((idx, m))
    if not titles:
        raise bc.ToolError(f"no numbered section found in {path}", code=1)

    # Pages: total, pages without text.
    pages_with_text = {page for text, page, _ in lines if text.strip()}
    total = max(footers | pages_with_text) if (footers or pages_with_text) else 0
    empty = [p for p in range(1, total + 1) if p not in pages_with_text]

    folder = output / f"rfc{n}"
    taken: set[str] = set()
    written: list[dict] = []

    def write_card(section: str, title: str, heading: str | None, chunk: list[tuple[str, int, bool]],
                     skip: int = 0) -> None:
        """Write a card; the first ``skip`` lines (the title) count for the pages but not for the body."""
        useful = [(t, p) for t, p, _ in chunk if t.strip()]
        if not useful:
            return
        first_page, last_page = useful[0][1], useful[-1][1]
        body = _clean_body([(t, p) for t, p, _ in chunk[skip:]], first_page)
        header_md = f"# {heading}\n\n" if heading else ""
        name = bc.unique_name(f"{section}-{bc.slug(title) or 'sans-titre'}.md", taken)
        fields = {
            "source": source, "version_doc": "rfc", "rfc": n, "section": section, "titre": title,
            "pages": [first_page, last_page],
        }
        text = entete.write(fields, f"\n<!-- page: {first_page} -->\n\n{header_md}{body}\n")
        bc.write_utf8(folder / name, text)
        written.append({"file": folder / name, "section": section, "title": title, "pages": [first_page, last_page]})

    write_card("0", "Préambule", None, lines[:titles[0][0]])
    for position, (idx, m) in enumerate(titles):
        end = titles[position + 1][0] if position + 1 < len(titles) else len(lines)
        section = m.group("num")
        title = " ".join(m.group("title").split())
        label = ("Appendix " if m.group("appendix") else "") + section
        # the title line is part of the chunk (it gives the first page); the body skips it.
        write_card(section, title, f"{label}. {title}", lines[idx:end], skip=1)

    entry = bc.manifest_entry(
        source, "", bc.sha256_bytes(path.read_bytes()), total, empty,
        sha256_source=bc.sha256_bytes(path.read_bytes()),
    )
    bc.update_manifest(output / "manifeste.json", entry)
    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="decouper_rfc.py", description="Split an RFC into cards by section.")
    parser.add_argument("rfc", help="RFC file (publisher .html or .txt)")
    parser.add_argument("--sortie", dest="output", required=True, help="root folder of the RFCs (e.g. connaissances/rfc)")
    parser.add_argument("--rfc", type=int, dest="number", help="RFC number (default: deduced from the file)")
    parser.add_argument("--chemin", dest="path", help="name of the source in the manifest (default: file name)")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point; return the exit code (0 ok, 1 data, 2 usage)."""
    return bc.run(_main, argv)


def _main(argv: list[str] | None) -> int:
    args = build_parser().parse_args(argv)
    output = bc.check_output_path(args.output)
    source = Path(args.rfc)
    if not source.is_file():
        raise bc.ToolError(f"file not found: {source}")
    written = split_rfc(source, output, args.number, args.path)
    for card in written:
        print(f"{card['file']} pages {card['pages'][0]}-{card['pages'][1]}")
    print(f"{len(written)} card(s) written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
