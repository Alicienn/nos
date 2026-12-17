# -*- coding: utf-8 -*-
"""Tests of the RFC requirement extraction (WP009). Dummy sheets, except RFC 6242 and 7950 read-only."""

from __future__ import annotations

from pathlib import Path

import extraire

ROOT = Path(__file__).resolve().parents[2]
SHEETS = ROOT / "connaissances" / "rfc"


def sheet(folder: Path, section: str, body: str, rfc: int = 9999, pages: str = "[1, 1]") -> Path:
    """Write a dummy sheet `rfc<rfc>/<section>-x.md`."""
    d = folder / f"rfc{rfc}"
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{section}-x.md"
    path.write_text(
        f'---\nsource: "x"\nrfc: {rfc}\nsection: "{section}"\ntitre: "T"\npages: {pages}\n---\n\n'
        f"<!-- page: 1 -->\n\n# {section}. Title\n\n{body}\n",
        encoding="utf-8",
    )
    return path


def ids_of(folder: Path, rfc: int = 9999) -> list[str]:
    return [e.id for e in extraire.extract_rfc(folder / f"rfc{rfc}")]


def test_simple_numbering(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "4.2", "A MUST x. B SHOULD y. C MUST z.")
    assert ids_of(tmp_path) == ["RFC9999-4.2-MUST-1", "RFC9999-4.2-SHOULD-1", "RFC9999-4.2-MUST-2"]


def test_must_not_single_occurrence(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "The server MUST NOT do a. The server MUST do b.")
    assert ids_of(tmp_path) == ["RFC9999-3-MUST-1", "RFC9999-3-MUST-2"]


def test_must_not_split_by_line_break(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "The server MUST\nNOT do a.")
    assert ids_of(tmp_path) == ["RFC9999-3-MUST-1"]


def test_two_keywords_one_sentence(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "The server MUST a and MUST b.")
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert [e.id for e in ex] == ["RFC9999-3-MUST-1", "RFC9999-3-MUST-2"]
    assert ex[0].text == ex[1].text == "The server MUST a and MUST b."


def test_families(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(
        tmp_path,
        "5",
        "It is REQUIRED here. The peer SHALL reply. This is RECOMMENDED. That is NOT RECOMMENDED. The peer MAY skip it.",
    )
    assert ids_of(tmp_path) == ["RFC9999-5-MUST-1", "RFC9999-5-MUST-2", "RFC9999-5-SHOULD-1", "RFC9999-5-SHOULD-2"]


def test_shall_not_and_should_not(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "5", "It SHALL NOT fail. It SHOULD NOT wait.")
    assert ids_of(tmp_path) == ["RFC9999-5-MUST-1", "RFC9999-5-SHOULD-1"]


def test_lowercase_ignored(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "5", "The server must reply and should wait. It is required. Mustard.")
    assert ids_of(tmp_path) == []


def test_yang_code_lowercase_ignored(tmp_path):
    # exigence: BRIEF-TRACE-1
    code = '  leaf x {\n    must "../y > 3";\n    when "../z = 1";\n  }\n\n  leaf y {\n    description "It MUST be set.";\n  }'
    sheet(tmp_path, "7", code)
    assert ids_of(tmp_path) == ["RFC9999-7-MUST-1"]


def test_boilerplate_excluded(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(
        tmp_path,
        "2",
        'The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",\n"SHOULD", "SHOULD NOT", '
        '"RECOMMENDED", "MAY", and\n"OPTIONAL" in this document are to be interpreted as described in\n'
        "BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all\ncapitals, as shown here.",
    )
    assert ids_of(tmp_path) == []


def test_boilerplate_excluded_but_not_the_rest_of_the_section(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(
        tmp_path,
        "2",
        'The key words "MUST" and "SHOULD" in this document are to be interpreted as described in RFC 2119.\n\n'
        "The server MUST log it.",
    )
    assert ids_of(tmp_path) == ["RFC9999-2-MUST-1"]


def test_boilerplate_keywords_as_one_word(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(
        tmp_path,
        "2",
        'The keywords "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",\n'
        '"RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in\n'
        "RFC 2119.",
    )
    assert ids_of(tmp_path) == []


def test_real_terminology_rfc6020_and_rfc7895():
    # exigence: BRIEF-CONN-3
    for path in (SHEETS / "rfc6020" / "2-keywords.md", SHEETS / "rfc7895" / "1.1-terminology.md"):
        assert extraire.parse_sheet(path.read_text(encoding="utf-8")).requirements == []


def test_subsection_separate(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "7.2", "A MUST a.")
    sheet(tmp_path, "7.2.1", "B MUST b.")
    assert ids_of(tmp_path) == ["RFC9999-7.2-MUST-1", "RFC9999-7.2.1-MUST-1"]


def test_numeric_order_of_sections(tmp_path):
    # exigence: BRIEF-TRACE-1
    for s in ("10", "2", "2.10", "2.9", "1"):
        sheet(tmp_path, s, "A MUST a.")
    sheet(tmp_path, "A", "B MUST b.")
    assert [i.split("-")[1] for i in ids_of(tmp_path)] == ["1", "2", "2.9", "2.10", "10", "A"]


def test_annex(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "A.1", "A MUST a.")
    assert ids_of(tmp_path) == ["RFC9999-A.1-MUST-1"]


def test_preamble_ignored(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "0", "Abstract MUST be short.")
    sheet(tmp_path, "1", "A MUST a.")
    assert ids_of(tmp_path) == ["RFC9999-1-MUST-1"]
    assert extraire.ignored_preamble(tmp_path / "rfc9999") == 1


def test_page_marker_in_the_middle_of_a_sentence(tmp_path):
    # exigence: BRIEF-TRACE-1
    body = "Intro sentence.  The server MUST\n\n<!-- page: 5 -->\nNOT do x when the\n\n<!-- page: 6 -->\npeer is idle."
    sheet(tmp_path, "4.3", body)
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert [e.id for e in ex] == ["RFC9999-4.3-MUST-1"]
    assert ex[0].text == "The server MUST NOT do x when the peer is idle."
    assert "<!--" not in ex[0].text
    assert ex[0].page == 1  # the page is that of the keyword


def test_page_marker_keeps_the_page_of_the_keyword(tmp_path):
    # exigence: BRIEF-TRACE-1
    body = "The peer is told that the server\n\n<!-- page: 8 -->\nMUST reply."
    sheet(tmp_path, "4", body)
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert ex[0].text == "The peer is told that the server MUST reply."
    assert ex[0].page == 8


def test_page_marker_between_two_paragraphs_keeps_the_break(tmp_path):
    # exigence: BRIEF-TRACE-1
    body = "First paragraph ends here.\n\n<!-- page: 3 -->\nSecond paragraph MUST start here."
    sheet(tmp_path, "4", body)
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert ex[0].text == "Second paragraph MUST start here."
    assert ex[0].page == 3


def test_rfc7950_sentence_after_page_marker():
    # exigence: BRIEF-CONN-3
    ex = {e.id: e for e in extraire.extract_rfc(SHEETS / "rfc7950") if e.section == "9.10.3"}
    must = [e for e in ex.values() if e.level == "MUST"]
    assert len(must) == 1
    assert must[0].text.startswith("Otherwise, an identity with the matching name MUST be defined")
    assert must[0].text.endswith("submodules.")
    assert must[0].page == 164
    assert "<!--" not in must[0].text


def test_rfc6241_sentence_cut_by_page_marker():
    # exigence: BRIEF-CONN-3
    ex = [e for e in extraire.extract_rfc(SHEETS / "rfc6241") if e.section == "4.3"]
    text = " ".join(e.text for e in ex)
    assert "the data-model-specific value MUST be used by the server" in text
    assert "<!--" not in text


def test_real_rfc6242():
    # exigence: BRIEF-CONN-3
    ex = {e.id: e for e in extraire.extract_rfc(SHEETS / "rfc6242")}
    assert "]]>]]>" in ex["RFC6242-4.3-MUST-1"].text
    assert ex["RFC6242-4.3-MUST-1"].sheet.name.startswith("4.3-")
    assert "SHALL" in ex["RFC6242-5-MUST-1"].text
    assert "MUST NOT" in ex["RFC6242-5-MUST-2"].text
    assert not [i for i in ex if i.startswith("RFC6242-2-")]  # terminology excluded


def test_render_escapes_the_bars(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "The value MUST be a | b or c\\d.")
    output = tmp_path / "sortie"
    files = extraire.compute(tmp_path, output)
    import ids

    tables = ids.read_tables(files["RFC9999.md"])
    assert len(tables) == 1
    row = tables[0].rows[0][1]
    assert row[3] == "The value MUST be a | b or c\\d."
    assert row[4] == "../rfc9999/3-x.md p. 1"


def test_extract_writes_then_verify(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "A MUST a.")
    output = tmp_path / "sortie"
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output)]) == 0
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output), "--verifier"]) == 0


def test_extract_verify(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "A MUST a.")
    output = tmp_path / "sortie"
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output)]) == 0
    file = output / "RFC9999.md"
    content = file.read_text(encoding="utf-8")
    file.write_text(content.replace("A MUST a.", "A MUST b."), encoding="utf-8")
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output), "--verifier"]) == 1


def test_verify_missing_or_extra_file(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "A MUST a.")
    output = tmp_path / "sortie"
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output), "--verifier"]) == 1  # missing
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output)]) == 0
    (output / "RFC1.md").write_text("x", encoding="utf-8")
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(output), "--verifier"]) == 1  # extra


def test_duplicate_section_is_an_error(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "A MUST a.")
    d = tmp_path / "rfc9999"
    (d / "3-other.md").write_text((d / "3-x.md").read_text(encoding="utf-8"), encoding="utf-8")
    assert extraire.main(["--rfc", str(tmp_path), "--sortie", str(tmp_path / "s")]) == 2


def test_very_long_text_is_trimmed_around_the_keyword(tmp_path):
    # exigence: BRIEF-TRACE-1
    long = " ".join(f"word{i}" for i in range(400))
    sheet(tmp_path, "3", f"{long} MUST {long}")
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert len(ex) == 1
    assert "MUST" in ex[0].text
    assert len(ex[0].text) <= extraire.MAX_TEXT_LENGTH + 10


def test_bullets_separated(tmp_path):
    # exigence: BRIEF-TRACE-1
    sheet(tmp_path, "3", "The list is:\n\no  The server MUST a;\no  The client SHOULD b.")
    ex = extraire.extract_rfc(tmp_path / "rfc9999")
    assert [e.text for e in ex] == ["o The server MUST a;", "o The client SHOULD b."]
