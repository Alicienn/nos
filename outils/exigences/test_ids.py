# -*- coding: utf-8 -*-
"""Tests of `ids.py`: formats, group references, loading (WP009)."""

from __future__ import annotations

import pytest

import ids

RFC9999 = [
    "RFC9999-7.1-MUST-1",
    "RFC9999-7.2-MUST-1",
    "RFC9999-7.2.1-SHOULD-1",
    "RFC9999-7.3-MUST-1",
    "RFC9999-7.5.2-MUST-1",
    "RFC9999-7.10-MUST-1",
    "RFC9999-8.1-MUST-1",
    "RFC9999-A.1-MUST-1",
    "RFC9999-A.2-MUST-1",
    "RFC9999-B-MUST-1",
]
PERF = [f"BRIEF-PERF-{n}" for n in range(1, 12)]


@pytest.mark.parametrize(
    "identifier",
    [
        "RFC6241-7.2-MUST-3",
        "RFC8040-A.1-SHOULD-12",
        "RFC8040-B-MUST-1",
        "BRIEF-PERF-1",
        "BRIEF-TECH-16",
        "NSO-SERVICE-DELETE-04",
        "NSO-PYAPI-MAAGIC2-10",
        "gNMI-spec-3.3.2-MUST-1",
        "gNMI-spec-3.5.1.5.2-SHOULD-3",
    ],
)
def test_ids_valid_formats(identifier):
    # exigence: BRIEF-TRACE-1
    assert ids.is_valid(identifier)


@pytest.mark.parametrize(
    "identifier",
    [
        "RFC6241-7.2-MAY-1",
        "RFC6241-7.2-MUST-0",
        "RFC6241-7.2-MUST",
        "RFC6241-7.-MUST-1",
        "RFC6241-a-MUST-1",
        "RFC6241-7.2-must-1",
        "BRIEF-perf-1",
        "BRIEF-PERF-0",
        "BRIEF-PERF",
        "NSO-SERVICE-DELETE-4",
        "NSO-FOO-X-01",
        "NSO-SERVICE-del-01",
        "",
        "RFC6241-7.2-MUST-1 ",
        "gNMI-spec-3.3.2",
        "gNMI-spec-3.3-MAY-1",
        "gNMI-spec-3.3-MUST-0",
    ],
)
def test_ids_invalid_formats(identifier):
    # exigence: BRIEF-TRACE-1
    assert not ids.is_valid(identifier)


def test_parse_id_fields():
    # exigence: BRIEF-TRACE-1
    r = ids.parse_id("RFC6241-7.2.1-SHOULD-3")
    assert (r.kind, r.group, r.section, r.level, r.rank) == ("rfc", "6241", "7.2.1", "SHOULD", 3)
    b = ids.parse_id("BRIEF-PERF-11")
    assert (b.kind, b.group, b.rank) == ("brief", "PERF", 11)
    n = ids.parse_id("NSO-TXN-ROLLBACK-02")
    assert (n.kind, n.group, n.subject, n.rank) == ("nso", "TXN", "ROLLBACK", 2)
    with pytest.raises(ids.IdError):
        ids.parse_id("RFC6241-7.2-MAY-1")


def test_group_section():
    # exigence: BRIEF-TRACE-1
    known = ["RFC9999-7.2-MUST-1", "RFC9999-7.2.1-MUST-1", "RFC9999-7.3-MUST-1", "RFC9999-7.20-MUST-1"]
    assert ids.expand("RFC9999-7.2", known) == ["RFC9999-7.2-MUST-1", "RFC9999-7.2.1-MUST-1"]


def test_group_range():
    # exigence: BRIEF-TRACE-1
    known = ["RFC9999-7.1-MUST-1", "RFC9999-7.5.2-MUST-1", "RFC9999-7.10-MUST-1", "RFC9999-8.1-MUST-1"]
    assert ids.expand("RFC9999-7.1..7.9", known) == ["RFC9999-7.1-MUST-1", "RFC9999-7.5.2-MUST-1"]


def test_group_annex_range():
    # exigence: BRIEF-TRACE-1
    assert ids.expand("RFC9999-A.1..A.2", RFC9999) == ["RFC9999-A.1-MUST-1", "RFC9999-A.2-MUST-1"]
    assert ids.expand("RFC9999-A..B", RFC9999) == [
        "RFC9999-A.1-MUST-1",
        "RFC9999-A.2-MUST-1",
        "RFC9999-B-MUST-1",
    ]


def test_group_malformed_range():
    # exigence: BRIEF-TRACE-1
    with pytest.raises(ids.IdError):
        ids.expand("RFC9999-7.9..7.1", RFC9999)
    with pytest.raises(ids.IdError):
        ids.expand("RFC9999-7.1..8.9", RFC9999)


def test_group_whole_rfc():
    # exigence: BRIEF-TRACE-1
    assert ids.expand("RFC9999", RFC9999 + ["RFC1111-1-MUST-1"]) == RFC9999


def test_group_brief():
    # exigence: BRIEF-TRACE-1
    r = ids.expand("BRIEF-PERF-1..9", PERF + ["BRIEF-SEC-1"])
    assert r == [f"BRIEF-PERF-{n}" for n in range(1, 10)]
    assert "BRIEF-PERF-10" not in r
    assert ids.expand("BRIEF-PERF", PERF + ["BRIEF-SEC-1"]) == PERF


def test_group_nso():
    # exigence: BRIEF-TRACE-1
    known = ["NSO-TXN-ROLLBACK-01", "NSO-TXN-ROLLBACK-02", "NSO-TXN-LOCK-01", "NSO-DEVICE-SYNC-01"]
    assert ids.expand("NSO-TXN", known) == known[:3]
    assert ids.expand("NSO-TXN-ROLLBACK", known) == known[:2]
    assert ids.expand("NSO-DEVICE", known) == ["NSO-DEVICE-SYNC-01"]
    assert ids.expand("NSO-HA", known) == []  # domain not delivered yet
    assert ids.expand("NSO-TXN-ROLLBACK-02", known) == ["NSO-TXN-ROLLBACK-02"]


def test_group_gnmi():
    # exigence: BRIEF-TRACE-1
    assert ids.expand("gNMI-spec", RFC9999) == []
    assert ids.expand("gNMI-spec-3.2", RFC9999) == []
    known = ["gNMI-spec-3.2-MUST-1", "gNMI-spec-3.2.1-MUST-1", "gNMI-spec-3.3-MUST-1"]
    assert ids.expand("gNMI-spec-3.2", known) == known[:2]
    known += ["gNMI-spec-3.20-MUST-1"]
    assert ids.expand("gNMI-spec-3.2", known) == known[:2]


def test_group_unknown():
    # exigence: BRIEF-TRACE-1
    with pytest.raises(ids.IdError, match="RFC1234"):
        ids.expand("RFC1234-1", RFC9999)
    with pytest.raises(ids.IdError):
        ids.expand("RFC9999-99", RFC9999)
    with pytest.raises(ids.IdError):
        ids.expand("RFC9999-7.2-MUST-9", RFC9999)
    with pytest.raises(ids.IdError):
        ids.expand("BRIEF-ZZZ", PERF)
    with pytest.raises(ids.IdError):
        ids.expand("Anything at all", PERF)


def test_escape_round_trip():
    # exigence: BRIEF-TRACE-1
    text = "a | b \\| c \\ d"
    row = f"| x | {ids.escape_cell(text)} | y |"
    assert ids.split_row(row) == ["x", text, "y"]


def test_load_folder(tmp_path):
    # exigence: BRIEF-TRACE-1
    (tmp_path / "rfc").mkdir()
    (tmp_path / "rfc" / "RFC9999.md").write_text(
        "| id | section | niveau | texte | fiche |\n|---|---|---|---|---|\n"
        "| RFC9999-1-MUST-1 | 1 | MUST | t | f.md p. 1 |\n",
        encoding="utf-8",
    )
    (tmp_path / "brief.md").write_text(
        "| id | theme | exigence | rubrique du brief |\n|---|---|---|---|\n| BRIEF-SEC-1 | SEC | e | r |\n",
        encoding="utf-8",
    )
    assert ids.known_ids(tmp_path) == ["RFC9999-1-MUST-1", "BRIEF-SEC-1"]
