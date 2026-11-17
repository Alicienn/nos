# -*- coding: utf-8 -*-
"""Tests for `seuils.py`: per-crate coverage and mutation thresholds (WP020)."""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import seuils  # noqa: E402


def _write_json(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


def coverage(tmp_path, crates):
    """Fake llvm-cov JSON. `crates`: {relative file: (lines, covered)}."""
    files = [
        {"filename": f"/work/repo/{name}", "summary": {"lines": {"count": t, "covered": c, "percent": 0.0}}}
        for name, (t, c) in crates.items()
    ]
    return _write_json(tmp_path / "coverage.json", {"type": "llvm.coverage.json.export", "version": "2.0.1", "data": [{"files": files}]})


def mutants(tmp_path, results):
    """Fake `outcomes.json`. `results`: list of (relative file, summary); adds the Baseline row."""
    outcomes = [{"scenario": "Baseline", "summary": "Success"}]
    for file, summary in results:
        outcomes.append({"scenario": {"Mutant": {"name": "x", "file": file, "function": None}}, "summary": summary})
    return _write_json(tmp_path / "outcomes.json", {"outcomes": outcomes})


def batch(file, killed=0, missed=0, timeouts=0, unviable=0):
    return (
        [(file, "CaughtMutant")] * killed
        + [(file, "MissedMutant")] * missed
        + [(file, "Timeout")] * timeouts
        + [(file, "Unviable")] * unviable
    )


ROOT = "/work/repo"


def run(capsys, *args):
    args = list(args)
    if args and args[0] in ("couverture", "mutation"):
        args += ["--racine", ROOT]  # the absolute paths in the coverage JSON are under this root
    code = seuils.main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# exigence: BRIEF-TEST-9
def test_coverage_per_crate(tmp_path, capsys):
    f = coverage(tmp_path, {"crates/nos-data/src/lib.rs": (1000, 860), "crates/nos-yang/src/lib.rs": (1000, 760)})
    code, out, _ = run(capsys, "couverture", f)
    assert code == 0
    assert "nos-data" in out and "nos-yang" in out
    assert "86.0 %" in out and "76.0 %" in out


# exigence: BRIEF-TEST-9
def test_coverage_core_below_threshold(tmp_path, capsys):
    f = coverage(tmp_path, {"crates/nos-txn/src/lib.rs": (1000, 849), "crates/nos-data/src/lib.rs": (1000, 900)})
    code, out, _ = run(capsys, "couverture", f)
    assert code == 1
    assert "FAILURE" in out and "nos-txn" in out.split("FAILURE")[1]
    assert "nos-data" not in out.split("FAILURE")[1]


# exigence: BRIEF-TEST-9
def test_coverage_other_below_threshold(tmp_path, capsys):
    f = coverage(tmp_path, {"crates/nos-store/src/lib.rs": (1000, 749)})
    code, out, _ = run(capsys, "couverture", f)
    assert code == 1
    assert "nos-store" in out.split("FAILURE")[1]


# exigence: BRIEF-TEST-9
def test_coverage_limits(tmp_path, capsys):
    f = coverage(tmp_path, {"crates/nos-services/src/lib.rs": (1000, 850), "crates/nos-north/src/lib.rs": (1000, 750)})
    code, _, _ = run(capsys, "couverture", f)
    assert code == 0


# exigence: BRIEF-TEST-9
def test_coverage_sum_of_the_files_of_a_crate(tmp_path, capsys):
    # 90 % + 80 % for two files of the same size = 85 % for the crate; a single file at 80 % does not count alone.
    f = coverage(tmp_path, {"crates/nos-data/src/a.rs": (100, 90), "crates/nos-data/src/b/c.rs": (100, 80)})
    code, out, _ = run(capsys, "couverture", f)
    assert code == 0
    assert "170 / 200" in out


# exigence: BRIEF-TEST-9
def test_coverage_ignores_files_outside_src_and_crates_without_lines(tmp_path, capsys):
    f = coverage(
        tmp_path,
        {
            "crates/nos-txn/tests/trial.rs": (100, 0),
            "fuzz/fuzz_targets/fuzz_xml.rs": (100, 0),
            "crates/nos-yang/src/empty.rs": (0, 0),
        },
    )
    code, out, _ = run(capsys, "couverture", f)
    assert code == 0
    assert "nos-txn" not in out
    assert "not measured" in out


# exigence: BRIEF-TEST-7
def test_mutation_per_crate(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", killed=80, missed=20) + batch("crates/nos-connect/src/b.rs", killed=70, missed=30))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out and "70 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_below_threshold(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-services/src/a.rs", killed=79, missed=21) + batch("crates/nos-testkit/src/b.rs", killed=69, missed=31))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 1
    failing = out.split("FAILURE")[1]
    assert "nos-services" in failing and "nos-testkit" in failing


# exigence: BRIEF-TEST-7
def test_mutation_timeouts_counted(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-txn/src/a.rs", killed=75, timeouts=5, missed=20))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_unviable_excluded(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", killed=80, missed=20, unviable=10))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0  # 80 / 110 would be below the 80 % threshold if the unviable mutants counted
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_crate_without_viable_mutant_not_measured(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", unviable=10))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0
    assert "not measured" in out


# exigence: BRIEF-TEST-7
def test_mutation_security_file_at_core_threshold(tmp_path, capsys):
    # nos-north is an "other" crate (70 %): 75 % passes for the crate, but tls.rs must reach 80 %.
    f = mutants(tmp_path, batch("crates/nos-north/src/tls.rs", killed=75, missed=25) + batch("crates/nos-north/src/autre.rs", killed=100))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 1
    assert "nos-north/src/tls.rs" in out.split("FAILURE")[1]
    assert "nos-north " in out  # the crate itself is at 87.5 %: only the file is at fault
    assert "nos-north," not in out.split("FAILURE")[1]


# exigence: BRIEF-TEST-7
def test_mutation_replication_at_core_threshold(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-store/src/replication/raft.rs", killed=79, missed=21) + batch("crates/nos-store/src/autre.rs", killed=100))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 1
    assert "nos-store/src/replication/**" in out.split("FAILURE")[1]

    f2 = mutants(tmp_path, batch("crates/nos-store/src/replication/raft.rs", killed=80, missed=20))
    code, _, _ = run(capsys, "mutation", f2)
    assert code == 0


# exigence: BRIEF-TEST-7
def test_mutation_python_of_nos_compat_at_nos_compat_thresholds(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-compat/python/ncs/maapi.py", killed=70, missed=30))
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0
    assert "nos-compat" in out
    f2 = mutants(tmp_path, batch("crates/nos-compat/python/ncs/maapi.py", killed=69, missed=31))
    code, out, _ = run(capsys, "mutation", f2)
    assert code == 1


# exigence: BRIEF-TEST-7
def test_thresholds_read_from_project_yaml(tmp_path, capsys):
    config = tmp_path / "project.yaml"
    config.write_text(
        "seuils:\n"
        "  crates_coeur: [nos-data, nos-txn, nos-services]\n"
        "  mutation_coeur: 0.9\n"
        "  mutation_autres: 0.70\n"
        "  couverture_lignes_coeur: 0.85\n"
        "  couverture_lignes_autres: 0.75\n"
        "  recul_mesures_max: 0.05\n",
        encoding="utf-8",
    )
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", killed=85, missed=15))
    code, out, _ = run(capsys, "mutation", f, "--config", str(config))
    assert code == 1
    assert "nos-data" in out.split("FAILURE")[1]
    # with the repository file (80 %), the same 85 % rate passes
    code, _, _ = run(capsys, "mutation", f)
    assert code == 0


# exigence: BRIEF-TEST-9
def test_core_crate_list_read_from_project_yaml(tmp_path, capsys):
    config = tmp_path / "project.yaml"
    config.write_text(
        "seuils:\n"
        "  crates_coeur: [nos-store]\n"
        "  mutation_coeur: 0.80\n"
        "  mutation_autres: 0.70\n"
        "  couverture_lignes_coeur: 0.85\n"
        "  couverture_lignes_autres: 0.75\n",
        encoding="utf-8",
    )
    f = coverage(tmp_path, {"crates/nos-store/src/lib.rs": (1000, 800), "crates/nos-txn/src/lib.rs": (1000, 800)})
    code, out, _ = run(capsys, "couverture", f, "--config", str(config))
    assert code == 1
    failing = out.split("FAILURE")[1]
    assert "nos-store" in failing and "nos-txn" not in failing


# exigence: BRIEF-TEST-7
def test_threshold_prints_the_crate_percentage(capsys):
    code, out, _ = run(capsys, "seuil", "couverture", "nos-compat")
    assert (code, out.strip()) == (0, "75")
    code, out, _ = run(capsys, "seuil", "mutation", "nos-txn")
    assert (code, out.strip()) == (0, "80")
    code, out, _ = run(capsys, "seuil", "mutation", "nos-compat")
    assert (code, out.strip()) == (0, "70")


# exigence: BRIEF-TEST-7
@pytest.mark.parametrize("genre", ["couverture", "mutation"])
def test_unreadable_input(tmp_path, capsys, genre):
    code, _, err = run(capsys, genre, str(tmp_path / "missing.json"))
    assert code == 2 and "unreadable" in err

    broken = tmp_path / "broken.json"
    broken.write_text("{ not json", encoding="utf-8")
    code, _, err = run(capsys, genre, str(broken))
    assert code == 2 and "invalid JSON" in err

    other = tmp_path / "other.json"
    other.write_text("[]", encoding="utf-8")
    code, _, _ = run(capsys, genre, str(other))
    assert code == 2


# exigence: BRIEF-TEST-7
def test_configuration_unreadable_or_incomplete(tmp_path, capsys):
    f = coverage(tmp_path, {"crates/nos-data/src/lib.rs": (10, 10)})
    code, _, err = run(capsys, "couverture", f, "--config", str(tmp_path / "missing.yaml"))
    assert code == 2 and "configuration" in err

    incomplete = tmp_path / "incomplete.yaml"
    incomplete.write_text("seuils:\n  crates_coeur: [nos-data]\n", encoding="utf-8")
    code, _, err = run(capsys, "couverture", f, "--config", str(incomplete))
    assert code == 2 and "mutation_coeur" in err


# exigence: BRIEF-TEST-7
def test_usage(capsys):
    code, _, _ = run(capsys)
    assert code == 2
    code, _, _ = run(capsys, "inconnu", "x.json")
    assert code == 2
    code, _, _ = run(capsys, "couverture")
    assert code == 2


# exigence: BRIEF-TEST-9
def test_coverage_ignores_files_outside_the_repository(tmp_path, capsys):
    f = coverage(
        tmp_path,
        {
            "crates/nos-data/src/lib.rs": (1000, 900),
        },
    )
    doc = json.loads(open(f, encoding="utf-8").read())
    doc["data"][0]["files"] += [
        {"filename": "/home/ci/.cargo/registry/src/index/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
        {"filename": "/work/other-repo/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
        {"filename": "/work/depot/../x/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
    ]
    open(f, "w", encoding="utf-8").write(json.dumps(doc))
    code, out, _ = run(capsys, "couverture", f)
    assert code == 0
    assert "900 / 1000" in out


# exigence: BRIEF-TEST-7
def test_mutation_ignores_paths_outside_the_repository_or_unanchored(tmp_path, capsys):
    f = mutants(
        tmp_path,
        batch("crates/nos-data/src/a.rs", killed=80, missed=20)
        + batch("/home/ci/.cargo/registry/src/index/crates/nos-data/src/b.rs", missed=50)
        + batch("vendor/crates/nos-data/src/c.rs", missed=50),
    )
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_warns_about_an_unknown_or_failure_summary(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", killed=80, missed=20) + [("crates/nos-data/src/a.rs", "Failure"), ("crates/nos-data/src/a.rs", "Unexpected")])
    code, out, err = run(capsys, "mutation", f)
    assert code == 0  # ignored in the computation, but reported
    assert "WARNING" in err and "Failure" in err and "Unexpected" in err
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_no_warning_when_all_summaries_are_known(tmp_path, capsys):
    f = mutants(tmp_path, batch("crates/nos-data/src/a.rs", killed=8, missed=2, timeouts=1, unviable=3))
    _, _, err = run(capsys, "mutation", f)
    assert "WARNING" not in err


# exigence: BRIEF-TEST-7
def test_mutation_without_any_mutant_is_not_measured(tmp_path, capsys):
    f = mutants(tmp_path, [])
    code, out, _ = run(capsys, "mutation", f)
    assert code == 0 and "OK" in out


# exigence: BRIEF-TEST-9
def test_coverage_no_file_attributed_gives_code_2(tmp_path, capsys):
    # wrong --racine: all files are discarded; "OK" would be a false assurance
    f = coverage(tmp_path, {"crates/nos-data/src/lib.rs": (1000, 10), "crates/nos-txn/src/lib.rs": (1000, 10)})
    code = seuils.main(["couverture", f, "--racine", "/elsewhere"])
    captured = capsys.readouterr()
    assert code == 2
    assert "OK" not in captured.out
    assert "2 file(s)" in captured.err and "2 discarded" in captured.err and "--racine" in captured.err


# exigence: BRIEF-TEST-9
def test_coverage_files_outside_crates_gives_code_2(tmp_path, capsys):
    f = coverage(tmp_path, {"fuzz/fuzz_targets/fuzz_xml.rs": (100, 0), "crates/nos-txn/tests/trial.rs": (100, 0)})
    code, out, err = run(capsys, "couverture", f)
    assert code == 2 and "OK" not in out
    assert "none is attributed" in err


# exigence: BRIEF-TEST-9
def test_coverage_without_any_file_stays_not_measured(tmp_path, capsys):
    f = coverage(tmp_path, {})
    code, out, _ = run(capsys, "couverture", f)
    assert code == 0 and "OK" in out


# exigence: BRIEF-TEST-7
def test_mutation_no_mutant_attributed_gives_code_2(tmp_path, capsys):
    f = mutants(tmp_path, batch("/home/ci/.cargo/registry/src/index/crates/nos-data/src/b.rs", killed=50) + batch("vendor/x.rs", killed=5))
    code, out, err = run(capsys, "mutation", f)
    assert code == 2 and "OK" not in out
    assert "55 file(s) or mutant(s)" in err or "discarded" in err
    assert "discarded" in err
