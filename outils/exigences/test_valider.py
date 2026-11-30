# -*- coding: utf-8 -*-
"""Tests of `valider.py` and of the delivered `brief.md` file (WP009)."""

from __future__ import annotations

from pathlib import Path

import ids
import valider

ROOT = Path(__file__).resolve().parents[2]
REQUIREMENTS = ROOT / "connaissances" / "exigences"

HEADER_NSO = "| id | contrat | autorite | statut | jalon | notes |\n|---|---|---|---|---|---|\n"
HEADER_RFC = "| id | section | niveau | texte | fiche |\n|---|---|---|---|---|\n"
HEADER_BRIEF = "| id | theme | exigence | rubrique du brief |\n|---|---|---|---|\n"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def nso_row(
    id_="NSO-SERVICE-DELETE-04",
    authority="tests du projet",
    status="défini par le projet",
    milestone="J3",
    notes="—",
):
    return f"| {id_} | point de compatibilité observable | {authority} | {status} | {milestone} | {notes} |\n"


def test_validate_nso_project_contract(tmp_path, capsys):
    # exigence: BRIEF-TRACE-1
    folder = tmp_path / "exigences"
    write(folder / "nso" / "service.md", HEADER_NSO + nso_row())
    assert valider.main([str(folder)]) == 0
    output = capsys.readouterr()
    assert output.err == ""


def test_validate_nso_project_registry_is_self_contained(tmp_path, capsys):
    # exigence: BRIEF-TRACE-1
    folder = tmp_path / "connaissances" / "exigences"
    write(folder / "nso" / "service.md", HEADER_NSO + nso_row())
    errors, warnings = valider.validate(folder)
    assert errors == []
    assert warnings == []
    assert valider.main([str(folder)]) == 0


def test_validate_nso(tmp_path, capsys):
    # exigence: BRIEF-TRACE-3
    folder = tmp_path / "exigences"
    text = (
        HEADER_NSO
        + nso_row("NSO-SERVICE-DELETE-01", status="maybe")
        + nso_row("NSO-SERVICE-DELETE-02", authority="unreviewed")
        + nso_row("NSO-SERVICE-DELETE-03", milestone="J9")
        + nso_row("NSO-SERVICE-DELETE-04", notes="unexpected")
    )
    write(folder / "nso" / "service.md", text)
    assert valider.main([str(folder)]) == 1
    output = capsys.readouterr().out.strip().splitlines()
    assert len(output) == 4
    assert "status" in output[0] and "service.md:3" in output[0]
    assert "authority" in output[1] and "service.md:4" in output[1]
    assert "milestone" in output[2] and "service.md:5" in output[2]
    assert "notes" in output[3] and "service.md:6" in output[3]


def test_validate_nso_rejects_non_project_authority(tmp_path):
    # exigence: BRIEF-TRACE-3
    folder = tmp_path / "connaissances" / "exigences"
    write(folder / "nso" / "s.md", HEADER_NSO + nso_row(authority="unreviewed"))
    errors, _ = valider.validate(folder)
    assert len(errors) == 1 and "authority" in errors[0]


def test_validate_nso_permitted_values(tmp_path):
    # exigence: BRIEF-TRACE-3
    folder = tmp_path / "exigences"
    text = HEADER_NSO
    for i, milestone in enumerate(["J1", "J8", "après v1.0"], start=1):
        text += nso_row(f"NSO-OPS-AUDIT-0{i}", milestone=milestone)
    write(folder / "nso" / "ops.md", text)
    assert valider.validate(folder)[0] == []


def test_validate_duplicate(tmp_path, capsys):
    # exigence: BRIEF-TRACE-1
    folder = tmp_path / "exigences"
    write(folder / "nso" / "a.md", HEADER_NSO + nso_row())
    write(folder / "nso" / "b.md", HEADER_NSO + nso_row())
    assert valider.main([str(folder)]) == 1
    output = capsys.readouterr().out
    assert "a.md:3" in output and "b.md:3" in output


def test_validate_invalid_id_and_unknown_table(tmp_path, capsys):
    # exigence: BRIEF-TRACE-1
    folder = tmp_path / "exigences"
    write(folder / "nso" / "a.md", HEADER_NSO + nso_row("NSO-FOO-X-01"))
    write(folder / "nso" / "b.md", "| a | b |\n|---|---|\n| 1 | 2 |\n")
    write(folder / "nso" / "c.md", "text only\n")
    assert valider.main([str(folder)]) == 1
    output = capsys.readouterr().out
    assert "invalid identifier" in output
    assert "unknown table header" in output
    assert "no requirement table" in output


def test_validate_rfc(tmp_path):
    # exigence: BRIEF-CONN-3
    folder = tmp_path / "exigences"
    sheet = write(tmp_path / "rfc" / "rfc9999" / "3-x.md", "x")
    path = folder / "rfc" / "RFC9999.md"
    good = "| RFC9999-3-MUST-1 | 3 | MUST | t | ../../rfc/rfc9999/3-x.md p. 2 |\n"
    write(path, HEADER_RFC + good)
    assert sheet.is_file()
    assert valider.validate(folder)[0] == []
    # section, level, sheet: three defects
    bad = (
        "| RFC9999-3-MUST-1 | 4 | MUST | t | ../../rfc/rfc9999/3-x.md p. 2 |\n"
        "| RFC9999-3-MUST-2 | 3 | SHOULD | t | ../../rfc/rfc9999/3-x.md p. 2 |\n"
        "| RFC9999-3-MUST-3 | 3 | MUST | t | ../../rfc/rfc9999/absent.md p. 2 |\n"
        "| RFC9999-3-MUST-4 | 3 | MUST |  | ../../rfc/rfc9999/3-x.md p. 2 |\n"
        "| RFC1-3-MUST-1 | 3 | MUST | t | ../../rfc/rfc9999/3-x.md p. 2 |\n"
    )
    write(path, HEADER_RFC + bad)
    errors, _ = valider.validate(folder)
    assert len(errors) == 5


def test_validate_brief(tmp_path):
    # exigence: BRIEF-TRACE-1
    folder = tmp_path / "exigences"
    write(folder / "brief.md", HEADER_BRIEF + "| BRIEF-SEC-1 | SEC | e | r |\n| BRIEF-SEC-2 | PERF | e | r |\n| BRIEF-SEC-3 | SEC |  | r |\n")
    errors, _ = valider.validate(folder)
    assert len(errors) == 2


def test_validate_usage(tmp_path):
    # exigence: BRIEF-TRACE-1
    assert valider.main([]) == 2
    assert valider.main([str(tmp_path / "does-not-exist")]) == 2
    assert valider.main(["a", "b"]) == 2


def test_brief_fixed_numbers():
    # exigence: BRIEF-TRACE-1
    expected = {
        "SIG": [1, 2, 3, 4], "PERF": [1, 2, 3, 4, 5, 6, 7, 8, 10, 11],
        "PRUD": [1, 2, 3], "SEC": [1, 2, 3, 4, 5], "JUR": [1, 2, 3, 4, 5, 6],
        "TEST": [1, 2, 3, 4, 6, 7, 8, 9], "TRACE": [1, 2, 3], "BANC": [1, 2, 3],
        "CONN": [1, 2, 3, 4], "TECH": list(range(1, 17)), "PROD": list(range(1, 11)),
    }
    obtained: dict[str, list[int]] = {}
    for e in ids.load(REQUIREMENTS):
        if e.kind == "brief":
            info = ids.parse_id(e.id)
            obtained.setdefault(info.group, []).append(info.rank)
    assert {t: sorted(v) for t, v in obtained.items()} == expected


def test_brief_valid_and_themes_aligned():
    # exigence: BRIEF-TRACE-1
    errors, _ = valider.validate(REQUIREMENTS)
    assert errors == []


def test_brief_meaning_of_the_numbers_cited_by_the_catalogue():
    # exigence: BRIEF-TRACE-1
    brief = {e.id: e.fields["exigence"] for e in ids.load(REQUIREMENTS) if e.kind == "brief"}
    assert "10 000" in brief["BRIEF-PERF-1"]
    assert "5 %" in brief["BRIEF-PERF-10"]
    assert "Windows" in brief["BRIEF-TECH-11"]
    assert "redistribution" in brief["BRIEF-JUR-1"]
    assert "provenance" in brief["BRIEF-JUR-6"]
    assert "mutmut" in brief["BRIEF-TECH-16"]
    assert "alarmes" in brief["BRIEF-PROD-10"]
