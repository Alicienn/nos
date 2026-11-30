# -*- coding: utf-8 -*-
"""Tests of decouper_rfc.py (fake RFCs, in the text format and in the publisher's site format)."""

import base_conn as bc
import decouper_rfc
import entete

RFC_TEXT = """\


Network Working Group                                          A. Author
Request for Comments: 9999                                       Example
Category: Standards Track                                      July 2020


                     Fake document title

Abstract

   Fake summary of the document.

Table of Contents

   1.  Introduction . . . . . . . . . . . . . . . . . . . . . . . .  2
   2.  Body  . . . . . . . . . . . . . . . . . . . . . . . . . . .  2
     2.1.  Detail . . . . . . . . . . . . . . . . . . . . . . . . .  3
   Appendix A.  Annex  . . . . . . . . . . . . . . . . . . . . . .  3
     A.1.  Sub-annex  . . . . . . . . . . . . . . . . . . . . . .  3



Author                      Standards Track                     [Page 1]

RFC 9999                    Short title                       July 2020


1.  Introduction

   Text of the introduction.

2.  Body

   Body text, page two.

Author                      Standards Track                     [Page 2]

RFC 9999                    Short title                       July 2020


   Rest of the body, page three.

2.1.  Detail

   Detail text.

Appendix A.  Annex

   Annex text.

A.1.  Sub-annex

   Sub-annex text.

Author                      Standards Track                     [Page 3]
"""

RFC_HTML = """\
<html><head>
<meta http-equiv="content-type" content="text/html; charset=windows-1252"></head><body><pre>Internet Engineering Task Force (IETF)                         A. Author
Request for Comments: 9998                                       Example
                                                                July 2020

           <span class="h1">Fake title in HTML</span>

Abstract

   Summary with a link <a href="https://example.org/rfc/rfc1">RFC 1</a> &amp; an entity &eacute;.

Table of Contents

   <a href="#section-3">3</a>.  Section three . . . . . . . . . . . . . . . . . . . . . .  <a href="#page-2">2</a>
     <a href="#section-3.1">3.1</a>.  Subsection . . . . . . . . . . . . . . . . . . . . .  <a href="#page-2">2</a>
     <a href="#section-4.1">4.1</a>.  Four one  . . . . . . . . . . . . . . . . . . . . . .  <a href="#page-3">3</a>
   <a href="#section-5">5</a>.  Five  . . . . . . . . . . . . . . . . . . . . . . . . .  <a href="#page-3">3</a>

<span class="grey">Author                      Standards Track                    [Page 1]</span></pre>
<hr class="noprint"><!--NewPage--><pre class="newpage"><span id="page-2"></span>
<span class="grey"><a href="https://www.rfc-editor.org/rfc/rfc9998">RFC 9998</a>                    Short title                   July 2020</span>


<span class="h2"><a class="selflink" id="section-3" href="#section-3">3</a>.  Section three</span>

   Text of section three.

<span class="h3"><a class="selflink" id="section-3.1" href="#section-3.1">3.1</a>.  Subsection</span>

   Text of the subsection, see <a href="https://example.org/x">a link</a>.

<span class="grey">Author                      Standards Track                    [Page 2]</span></pre>
<hr class="noprint"><!--NewPage--><pre class="newpage"><span id="page-3"></span>
<span class="grey"><a href="https://www.rfc-editor.org/rfc/rfc9998">RFC 9998</a>                    Short title                   July 2020</span>


<span class="h3"><a class="selflink" id="section-4.1" href="#section-4.1">4.1</a>.  Four one</span>

   Text of four one &lt;tag&gt;.

<span class="h2"><a class="selflink" id="section-5" href="#section-5">5</a>.  Five</span>

   Text of five.

Author                      Standards Track                    [Page 3]
</pre>
</body></html>
"""


def _cards(folder):
    result = {}
    for path in sorted(folder.glob("*.md")):
        fields, body = entete.read(path.read_text(encoding="utf-8"))
        result[path.name] = (fields, body)
    return result


def test_rfc_txt_sections(repo):
    # exigence: BRIEF-CONN-3
    (repo / "rfc9999.txt").write_text(RFC_TEXT, encoding="utf-8")
    assert decouper_rfc.main(["rfc9999.txt", "--sortie", "rfc"]) == 0
    cards = _cards(repo / "rfc" / "rfc9999")
    assert {name: fields["pages"] for name, (fields, _) in cards.items()} == {
        "0-preambule.md": [1, 1],
        "1-introduction.md": [2, 2],
        "2-body.md": [2, 3],
        "2.1-detail.md": [3, 3],
        "A-annex.md": [3, 3],
        "A.1-sub-annex.md": [3, 3],
    }
    fields, body = cards["2.1-detail.md"]
    assert fields == {"source": "rfc9999.txt", "version_doc": "rfc", "rfc": 9999, "section": "2.1",
                      "titre": "Detail", "pages": [3, 3]}
    assert entete.validate(fields, rfc=True) == []
    assert "Detail text." in body
    # appendix: number and title
    assert cards["A.1-sub-annex.md"][0]["section"] == "A.1"
    # headers and page footers removed, no table of contents line in the sections
    for name, (_, text) in cards.items():
        assert "[Page" not in text and "RFC 9999 " not in text, name
        if name != "0-preambule.md":
            assert ". . . ." not in text, name
    # the two-page section marks the page change, and the text is de-indented
    body_two = cards["2-body.md"][1]
    assert "Body text, page two." in body_two and "<!-- page: 3 -->" in body_two
    assert "\nRest of the body, page three." in body_two
    assert "Annex text." in cards["A-annex.md"][1]
    # the table of contents and the summary are in the preamble
    assert "Fake summary" in cards["0-preambule.md"][1]


def test_rfc_txt_manifest(repo):
    # exigence: BRIEF-CONN-3
    (repo / "rfc9999.txt").write_text(RFC_TEXT, encoding="utf-8")
    assert decouper_rfc.main(["rfc9999.txt", "--sortie", "rfc"]) == 0
    manifest = bc.read_manifest(repo / "rfc" / "manifeste.json")
    entry = manifest["rfc9999.txt"]
    assert entry["pages"] == 3 and entry["pages_vides"] == 0
    assert entry["sha256"] == bc.sha256_file(repo / "rfc9999.txt")
    # a second RFC is added to the same manifest
    (repo / "rfc9998.html").write_text(RFC_HTML, encoding="utf-8")
    assert decouper_rfc.main(["rfc9998.html", "--sortie", "rfc"]) == 0
    assert sorted(bc.read_manifest(repo / "rfc" / "manifeste.json")) == ["rfc9998.html", "rfc9999.txt"]


def test_rfc_html_publisher_format(repo):
    # exigence: BRIEF-CONN-3
    (repo / "rfc9998.html").write_text(RFC_HTML, encoding="utf-8")
    assert decouper_rfc.main(["rfc9998.html", "--sortie", "rfc"]) == 0
    cards = _cards(repo / "rfc" / "rfc9998")
    assert {name: (fields["section"], fields["pages"]) for name, (fields, _) in cards.items()} == {
        "0-preambule.md": ("0", [1, 1]),
        "3-section-three.md": ("3", [2, 2]),
        "3.1-subsection.md": ("3.1", [2, 2]),
        "4.1-four-one.md": ("4.1", [3, 3]),
        "5-five.md": ("5", [3, 3]),
    }
    assert all(fields["rfc"] == 9998 and fields["version_doc"] == "rfc" for fields, _ in cards.values())
    body = cards["4.1-four-one.md"][1]
    assert "Text of four one <tag>." in body  # entities decoded, tags removed
    assert "<a " not in cards["3.1-subsection.md"][1]
    assert "a link" in cards["3.1-subsection.md"][1]
    assert "&" in cards["0-preambule.md"][1] and "é" in cards["0-preambule.md"][1]
    manifest = bc.read_manifest(repo / "rfc" / "manifeste.json")
    assert manifest["rfc9998.html"]["pages"] == 3


def test_rfc_number_and_usage(repo):
    # exigence: BRIEF-CONN-3
    (repo / "x.txt").write_text(RFC_TEXT, encoding="utf-8")
    assert decouper_rfc.main(["x.txt", "--sortie", "rfc"]) == 0  # number read from "Request for Comments"
    assert (repo / "rfc" / "rfc9999").is_dir()
    assert decouper_rfc.main(["x.txt", "--sortie", "rfc", "--rfc", "1234", "--chemin", "other.txt"]) == 0
    assert (repo / "rfc" / "rfc1234" / "1-introduction.md").is_file()
    assert decouper_rfc.main(["x.txt", "--sortie", "docs/rfc"]) == 2
    assert decouper_rfc.main(["absent.txt", "--sortie", "rfc"]) == 2
    (repo / "empty.txt").write_text("Nothing\nnumbered\n", encoding="utf-8")
    assert decouper_rfc.main(["empty.txt", "--sortie", "rfc", "--rfc", "5"]) == 1
