"""Tests of `rapport.py` and `citations.py` (WP012).

Each test builds a small repository in `tmp_path` (requirements, specs, dummy tests) and runs
`rapport.py --racine <tmp>`. The citation lines of the dummy repositories are written in lists of
strings: no line of this file starts with a citation mark, except the real ones.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPORT = Path(__file__).resolve().parent / "rapport.py"
sys.path.insert(0, str(REPORT.parent))
import rapport  # noqa: E402

HEADER_RFC = ["| id | section | niveau | texte | fiche |", "|---|---|---|---|---|"]
HEADER_BRIEF = ["| id | theme | exigence | rubrique du brief |", "|---|---|---|---|"]
HEADER_NSO = ["| id | contrat | autorite | statut | jalon | notes |", "|---|---|---|---|---|---|"]


def write(root: Path, path: str, lines: list[str]) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")


def rfc9999(root: Path, rows: list[tuple[str, str, str]] | None = None) -> None:
    """RFC9999: by default two MUST in 4.2 and one MUST in 5.1; otherwise triplets (section, level, rank)."""
    rows = rows or [("4.2", "MUST", "1"), ("4.2", "MUST", "2"), ("5.1", "MUST", "1")]
    body = [
        f"| RFC9999-{s}-{n}-{k} | {s} | {n} | Text of {s} {n} {k}. | f.md p. 1 |" for s, n, k in rows
    ]
    write(root, "connaissances/exigences/rfc/RFC9999.md", ["# RFC 9999", ""] + HEADER_RFC + body)


def brief(root: Path, identifiers: list[str]) -> None:
    body = [f"| {i} | {i.split('-')[1]} | Requirement {i}. | Section |" for i in identifiers]
    write(root, "connaissances/exigences/brief.md", ["# Brief", ""] + HEADER_BRIEF + body)


def nso(root: Path, rows: list[tuple[str, str]]) -> None:
    body = [
        f"| {i} | Project compatibility checkpoint | tests du projet | défini par le projet | {j} | — |"
        for i, j in rows
    ]
    write(root, "connaissances/exigences/nso/nso-device.md", ["# NSO", ""] + HEADER_NSO + body)


def spec(root: Path, name: str, requirements: list[str], body: list[str] | None = None) -> None:
    header = ["---", f"id: {name.split('-')[0]}", f"exigences: [{', '.join(requirements)}]", "---", ""]
    write(root, f"agentwork/packages/{name}.md", header + (body or ["# Spec"]))


def write_rust(root: Path, lines: list[str], name: str = "t.rs") -> None:
    write(root, f"crates/nos-x/tests/{name}", ["#[test]", "fn a() {}"] + lines)


def run(root: Path, *args: str, output: str = "rapport.md") -> tuple[int, str, str]:
    path = root / "_sortie" / output
    cmd = [sys.executable, str(REPORT), *args, "--racine", str(root), "--sortie", str(path)]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    return r.returncode, text, r.stdout


def section(report: str, title: str) -> str:
    """Body of the `## <title>` section of a report."""
    pieces = report.split("\n## ")
    for m in pieces:
        if m.startswith(title + "\n") or m.startswith("## " + title + "\n"):
            return m
    raise AssertionError(f"section absent: {title}")


def simple_repo(root: Path) -> None:
    rfc9999(root)
    spec(root, "WP001-a", ["RFC9999-4.2"])


def test_all_covered(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1", "// exigence: RFC9999-4.2-MUST-2"])
    code, report, output = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "J0: 2 requirements, 2 covered, 0 not applicable, 0 uncovered of which 0 MUST" in output
    covered = section(report, "Covered")
    assert "RFC9999-4.2-MUST-1" in covered and "RFC9999-4.2-MUST-2" in covered
    assert "crates/nos-x/tests/t.rs:3" in covered


def test_uncovered_must(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1"])
    code, report, output = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "RFC9999-4.2-MUST-2" in section(report, "Uncovered MUST")
    assert "RFC9999-4.2-MUST-2" not in section(report, "Covered")
    assert "1 uncovered of which 1 MUST" in output


def test_uncovered_should(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path, [("4.2", "MUST", "1"), ("4.2", "SHOULD", "1")])
    spec(tmp_path, "WP001-a", ["RFC9999-4.2"])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "RFC9999-4.2-SHOULD-1" in section(report, "Uncovered SHOULD")
    assert "RFC9999-4.2-SHOULD-1" not in section(report, "Uncovered MUST")


def test_milestone_by_identifier(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path)
    spec(tmp_path, "WP001-a", ["RFC9999-4.2"])
    spec(tmp_path, "WP101-b", ["RFC9999-5.1"])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    code0, report0, _ = run(tmp_path, "--jalon", "J0")
    code1, report1, _ = run(tmp_path, "--jalon", "J1", output="j1.md")
    assert code0 == 0
    assert "RFC9999-5.1-MUST-1" not in report0
    assert code1 == 1
    assert "RFC9999-5.1-MUST-1" in section(report1, "Uncovered MUST")
    assert "WP101" in section(report1, "Uncovered MUST")


def test_nso_group_filters_milestone(tmp_path):
    # exigence: BRIEF-TRACE-2
    nso(tmp_path, [("NSO-DEVICE-A-01", "J1"), ("NSO-DEVICE-B-01", "J2"), ("NSO-DEVICE-C-01", "après v1.0")])
    spec(tmp_path, "WP101-a", ["NSO-DEVICE"])
    write_rust(tmp_path, ["// exigence: NSO-DEVICE-A-01"])
    code, report, _ = run(tmp_path, "--jalon", "J1")
    assert code == 0
    assert "NSO-DEVICE-A-01" in section(report, "Covered")
    assert "NSO-DEVICE-B-01" not in report
    assert "NSO-DEVICE-C-01" not in report


def test_precise_nso_always_in_scope(tmp_path):
    # exigence: BRIEF-TRACE-2
    nso(tmp_path, [("NSO-DEVICE-A-01", "J1"), ("NSO-DEVICE-B-01", "J2")])
    spec(tmp_path, "WP101-a", ["NSO-DEVICE-B-01"])
    code, report, _ = run(tmp_path, "--jalon", "J1")
    assert code == 1
    assert "NSO-DEVICE-B-01" in section(report, "Uncovered MUST")
    assert "NSO-DEVICE-A-01" not in report


def test_brief_must(tmp_path):
    # exigence: BRIEF-TRACE-2
    brief(tmp_path, [f"BRIEF-PERF-{n}" for n in range(1, 9)])
    spec(tmp_path, "WP019-a", ["BRIEF-PERF-1..8"])
    lines = [f"// exigence: BRIEF-PERF-{n}" for n in range(1, 8)]
    write_rust(tmp_path, lines)
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "BRIEF-PERF-8" in section(report, "Uncovered MUST")
    assert "Requirement BRIEF-PERF-8." in report  # the brief text may appear in the report
    assert "BRIEF-PERF-7" in section(report, "Covered")


def test_python_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    brief(tmp_path, ["BRIEF-SEC-3"])
    spec(tmp_path, "WP001-a", ["BRIEF-SEC-3"])
    write(tmp_path, "outils/x/test_a.py", ["def test_a():", "    # exigence: BRIEF-SEC-3", "    assert True"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "outils/x/test_a.py:2" in section(report, "Covered")


def test_python_citation_compat(tmp_path):
    # exigence: BRIEF-TRACE-1
    brief(tmp_path, ["BRIEF-SEC-3"])
    spec(tmp_path, "WP001-a", ["BRIEF-SEC-3"])
    write(tmp_path, "crates/nos-compat/python/tests/sub/test_b.py", ["# exigence: BRIEF-SEC-3"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "BRIEF-SEC-3" in section(report, "Covered")


def test_scenario_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    brief(tmp_path, ["BRIEF-BANC-1", "BRIEF-BANC-2", "BRIEF-BANC-3"])
    spec(tmp_path, "WP022-a", ["BRIEF-BANC"])
    write(tmp_path, "tests/end-to-end/j0_x/a.yaml", ["nom: a", "exigences: [BRIEF-BANC-1]", "etapes: []"])
    write(tmp_path, "tests/end-to-end/j0_x/b.yaml", ["exigences:", "  - BRIEF-BANC-2  # note", "nom: b"])
    write(tmp_path, "tests/end-to-end/j0_x/c.yaml", ["# exigence: BRIEF-BANC-3", "nom: c"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    covered = section(report, "Covered")
    for i in ("BRIEF-BANC-1", "BRIEF-BANC-2", "BRIEF-BANC-3"):
        assert i in covered


def test_multiple_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    covered = section(report, "Covered")
    assert "RFC9999-4.2-MUST-1" in covered and "RFC9999-4.2-MUST-2" in covered


def test_fuzz_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write(tmp_path, "fuzz/fuzz_targets/f.rs", ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "fuzz/fuzz_targets/f.rs:1" in section(report, "Covered")


def test_production_code_citation_does_not_cover(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1"])
    write(tmp_path, "crates/nos-x/src/sub/m.rs", ["fn a() {}", "/// exigence: RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "RFC9999-4.2-MUST-2" in section(report, "Uncovered MUST")
    assert "RFC9999-4.2-MUST-2" not in section(report, "Covered")
    only = section(report, "Cited only in code, without test")
    assert "RFC9999-4.2-MUST-2" in only and "crates/nos-x/src/sub/m.rs:2" in only
    assert "RFC9999-4.2-MUST-1" not in only


def test_code_and_test_citation_is_covered(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    write(tmp_path, "crates/nos-x/src/m.rs", ["// exigence: RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "RFC9999-4.2-MUST-2" in section(report, "Covered")
    assert section(report, "Cited only in code, without test").strip().endswith("none")


def test_empty_scope_without_spec(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path)
    spec(tmp_path, "WP101-a", ["RFC9999-4.2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "empty scope" in section(report, "Errors")


def test_empty_scope_without_requirements_field(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path)
    write(tmp_path, "agentwork/packages/WP001-a.md", ["---", "id: WP001", "---", "# Spec"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "empty scope" in section(report, "Errors")


def test_milestone_snapshot_fallback(tmp_path):
    rfc9999(tmp_path)
    write(tmp_path, "outils/tracabilite/perimetres/J1.txt", ["RFC9999-4.2-MUST-1", "RFC9999-4.2-MUST-2"])
    result = rapport.Result("J1")
    known = rapport.load_requirements(tmp_path, result)
    rapport.compute_scope(tmp_path, 1, known, result)
    assert result.scope == {"RFC9999-4.2-MUST-1", "RFC9999-4.2-MUST-2"}
    assert result.errors == set()


def test_milestone_snapshots_match_local_specs():
    root = Path(__file__).resolve().parents[2]
    for milestone in range(9):
        result = rapport.Result(f"J{milestone}")
        known = rapport.load_requirements(root, result)
        rapport.compute_scope(root, milestone, known, result)
        snapshot = root / "outils" / "tracabilite" / "perimetres" / f"J{milestone}.txt"
        assert snapshot.read_text(encoding="utf-8").splitlines() == sorted(result.scope, key=rapport.id_key)


def test_invalid_nso_milestone(tmp_path):
    # exigence: BRIEF-TRACE-2
    nso(tmp_path, [("NSO-DEVICE-A-01", "J1"), ("NSO-DEVICE-B-01", "soon"), ("NSO-DEVICE-C-01", "J9")])
    spec(tmp_path, "WP101-a", ["NSO-DEVICE-A-01"])
    write_rust(tmp_path, ["// exigence: NSO-DEVICE-A-01"])
    code, report, _ = run(tmp_path, "--jalon", "J1")
    assert code == 1
    errors = section(report, "Errors")
    assert "invalid NSO milestone" in errors and "NSO-DEVICE-B-01" in errors and "NSO-DEVICE-C-01" in errors
    assert run(tmp_path, "--toutes")[0] == 1


def test_unknown_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-7"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    errors = section(report, "Errors")
    assert "RFC9999-4.2-MUST-7" in errors and "unknown" in errors
    assert "crates/nos-x/tests/t.rs:3" in errors


def test_citation_too_broad(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2", "// exigence: BRIEF-PERF-1..9"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    errors = section(report, "Errors")
    assert errors.count("citation too broad") == 2


def test_invalid_and_empty_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: anything at all", "// exigence:"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    errors = section(report, "Errors")
    assert "invalid identifier" in errors and "empty citation" in errors


@pytest.mark.parametrize("mark", ["—", "–", "-", "aucune"])
def test_no_requirement_accepted_under_tools(tmp_path, mark):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    write(tmp_path, "outils/x/test_a.py", ["def test_a():", f"    # exigence: {mark}", "    assert True"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert section(report, "Errors").strip().endswith("none")


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("crates/nos-x/tests/u.rs", "// exigence: —"),
        ("crates/nos-x/src/u.rs", "// exigence: aucune"),
        ("fuzz/fuzz_targets/u.rs", "// exigence: -"),
        ("tests/end-to-end/j0_x/u.yaml", "# exigence: –"),
        ("crates/nos-compat/python/tests/test_u.py", "# exigence: —"),
    ],
)
def test_no_requirement_refused_outside_tools(tmp_path, path, line):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    write(tmp_path, path, [line])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    errors = section(report, "Errors")
    assert "citation without requirement" in errors and f"{path}:1" in errors


def test_places_sorted_by_numeric_line(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    lines = ["// exigence: RFC9999-4.2-MUST-1"] * 12 + ["// exigence: RFC9999-4.2-MUST-2"]
    write_rust(tmp_path, lines)
    _, report, _ = run(tmp_path, "--jalon", "J0")
    covered = section(report, "Covered")
    assert "12 citation(s): crates/nos-x/tests/t.rs:3, crates/nos-x/tests/t.rs:4, crates/nos-x/tests/t.rs:5, …" in covered


def test_string_is_not_a_citation(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write_rust(tmp_path, ['let s = "// exigence: RFC9999-4.2-MUST-1";', '    let t = "# exigence: RFC9999-4.2-MUST-2";'])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "RFC9999-4.2-MUST-1" in section(report, "Uncovered MUST")


def test_not_applicable(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(
        tmp_path,
        ["// exigence: RFC9999-4.2-MUST-1", "// exigence-na: RFC9999-4.2-MUST-2 no SNMP"],
    )
    code, report, output = run(tmp_path, "--jalon", "J0")
    assert code == 0
    na = section(report, "Not applicable")
    assert "RFC9999-4.2-MUST-2" in na and "no SNMP" in na and "crates/nos-x/tests/t.rs:4" in na
    assert "RFC9999-4.2-MUST-2" not in section(report, "Covered")
    assert "1 not applicable" in output


def test_not_applicable_without_reason(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1", "// exigence-na: RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    assert "without reason" in section(report, "Errors")
    assert "RFC9999-4.2-MUST-2" in section(report, "Uncovered MUST")


def test_citation_in_spec_ignored(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path)
    body = ["# exigence: RFC9999-4.2-MUST-1", "// exigence: RFC9999-4.2-MUST-2"]
    spec(tmp_path, "WP001-a", ["RFC9999-4.2"], body)
    write(tmp_path, "agentwork/reports/wp001.md", body)
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    must = section(report, "Uncovered MUST")
    assert "RFC9999-4.2-MUST-1" in must and "RFC9999-4.2-MUST-2" in must


def test_deterministic_report(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    nso(tmp_path, [("NSO-DEVICE-A-01", "J1")])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1", "// exigence: RFC9999-4.2-MUST-9"])
    _, one, _ = run(tmp_path, "--jalon", "J0", output="one.md")
    _, two, _ = run(tmp_path, "--jalon", "J0", output="two.md")
    bytes_one = (tmp_path / "_sortie" / "one.md").read_bytes()
    bytes_two = (tmp_path / "_sortie" / "two.md").read_bytes()
    assert bytes_one == bytes_two and bytes_one


def test_usage(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    assert run(tmp_path, "--jalon", "X9")[0] == 2
    assert run(tmp_path, "--jalon", "J9")[0] == 2
    assert run(tmp_path)[0] == 2
    empty = tmp_path / "empty_dir"
    empty.mkdir()
    assert run(empty, "--jalon", "J0")[0] == 2
    assert run(empty, "--toutes")[0] == 2


def test_report_without_nso_text(tmp_path):
    # exigence: BRIEF-TRACE-2
    nso(tmp_path, [("NSO-DEVICE-A-01", "J1"), ("NSO-DEVICE-A-02", "J1")])
    spec(tmp_path, "WP101-a", ["NSO-DEVICE"])
    write_rust(tmp_path, ["// exigence: NSO-DEVICE-A-01"])
    code, report, output = run(tmp_path, "--jalon", "J1")
    assert code == 1
    assert "NSO-DEVICE-A-01" in section(report, "Covered")
    assert "NSO-DEVICE-A-02" in section(report, "Uncovered MUST")
    assert "Secret text" not in report and "Secret text" not in output


def test_empty_groups_and_unexpanded(tmp_path):
    # exigence: BRIEF-TRACE-2
    rfc9999(tmp_path)
    spec(tmp_path, "WP001-a", ["RFC9999-4.2", "RFC9999-9.9", "NSO-TXN-ROLLBACK", "NSO-DEVICE", "gNMI-spec"])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1", "// exigence: RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    absent = section(report, "Unexpanded references")
    for ref in ("RFC9999-9.9", "NSO-TXN-ROLLBACK", "gNMI-spec"):
        assert ref in absent
    assert section(report, "Errors").strip().endswith("none")


def test_gnmi_citation_loaded_and_counted(tmp_path):
    # exigence: BRIEF-TRACE-1
    write(
        tmp_path,
        "connaissances/exigences/gnmi.md",
        [
            "# gNMI",
            "",
            "### gNMI-spec-3.3.2-MUST-1",
            "",
            "Strength: MUST",
            "",
            "Requirement text.",
            "",
            "### gNMI-spec-3.3.2-SHOULD-1",
            "",
            "Strength: SHOULD",
            "",
            "Optional text.",
        ],
    )
    spec(tmp_path, "WP501-a", ["gNMI-spec-3.3.2"])
    write_rust(tmp_path, ["// exigence: gNMI-spec-3.3.2-MUST-1"])
    code, report, output = run(tmp_path, "--jalon", "J5")
    assert code == 0
    assert "gNMI-spec-3.3.2-MUST-1" in section(report, "Covered")
    assert "crates/nos-x/tests/t.rs:3" in section(report, "Covered")
    assert "gNMI-spec-3.3.2-SHOULD-1" in section(report, "Uncovered SHOULD")
    assert "J5: 2 requirements, 1 covered" in output


def test_unknown_spec_reference(tmp_path):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    spec(tmp_path, "WP002-b", ["RFC1234-1", "RFC9999-4.2-MUST-9"])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2"])
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 1
    errors = section(report, "Errors")
    assert "RFC1234-1" in errors and "RFC9999-4.2-MUST-9" in errors
    assert "agentwork/packages/WP002-b.md:3" in errors


def test_all(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    brief(tmp_path, ["BRIEF-SEC-3"])
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-1"])
    code, report, output = run(tmp_path, "--toutes")
    assert code == 0  # an uncovered MUST does not block --toutes
    assert "RFC9999-5.1-MUST-1" in section(report, "Uncovered MUST")
    assert "BRIEF-SEC-3" in section(report, "Uncovered MUST")
    assert "RFC9999-4.2-MUST-1" in section(report, "Covered")
    assert output.startswith("all requirements: 4 requirements")
    write_rust(tmp_path, ["// exigence: RFC9999-4.2-MUST-8"], name="u.rs")
    assert run(tmp_path, "--toutes")[0] == 1


def test_covered_and_na_citation(tmp_path):
    # exigence: BRIEF-TRACE-2
    simple_repo(tmp_path)
    write_rust(
        tmp_path,
        [
            "// exigence: RFC9999-4.2-MUST-1, RFC9999-4.2-MUST-2",
            "// exigence-na: RFC9999-4.2-MUST-2 postponed to WP999",
        ],
    )
    code, report, _ = run(tmp_path, "--jalon", "J0")
    assert code == 0
    assert "RFC9999-4.2-MUST-2" in section(report, "Covered")
    assert "RFC9999-4.2-MUST-2" not in section(report, "Not applicable")


@pytest.mark.parametrize("file", ["connaissances/exigences/rfc/RFC9999.md"])
def test_malformed_requirements_file(tmp_path, file):
    # exigence: BRIEF-TRACE-1
    simple_repo(tmp_path)
    write(tmp_path, file, ["# RFC 9999", "", "no table"])
    code, report, _ = run(tmp_path, "--toutes")
    assert code == 1
    assert "no requirement table" in section(report, "Errors")
