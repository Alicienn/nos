# -*- coding: utf-8 -*-
"""Tests for `merge_mutants.py`: merging the outcomes of the cargo-mutants shards."""

from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "merge_mutants.py")
sys.path.insert(0, HERE)
import merge_mutants  # noqa: E402
import seuils  # noqa: E402

BASELINE = {"scenario": "Baseline", "summary": "Success"}


def mutant(file: str, summary: str) -> dict:
    return {"scenario": {"Mutant": {"file": file, "function": {"function_name": "f"}}}, "summary": summary}


def shard(*outcomes: dict) -> dict:
    return {"cargo_mutants_version": "25.0.1", "outcomes": [BASELINE, *outcomes], "total_mutants": len(outcomes),
            "caught": 0, "missed": 0, "timeout": 0, "unviable": 0, "success": 0}


# exigence: BRIEF-TEST-7
def test_merge_keeps_every_mutant_and_one_baseline():
    a = shard(mutant("crates/nos-north/src/mcp.rs", "CaughtMutant"), mutant("crates/nos-north/src/mcp.rs", "MissedMutant"))
    b = shard(mutant("crates/nos-north/src/tls.rs", "Timeout"), mutant("crates/nos-north/src/tls.rs", "CaughtMutant"))
    merged = merge_mutants.merge([a, b])
    assert sum(1 for o in merged["outcomes"] if o.get("scenario") == "Baseline") == 1
    assert merged["total_mutants"] == 4
    assert (merged["caught"], merged["missed"], merged["timeout"]) == (2, 1, 1)
    assert merged["cargo_mutants_version"] == "25.0.1"


# exigence: BRIEF-TEST-7
def test_merged_file_reads_like_one_run(tmp_path):
    files = []
    for k, summary in enumerate(["CaughtMutant", "MissedMutant", "CaughtMutant"]):
        path = tmp_path / f"shard-{k}.json"
        path.write_text(json.dumps(shard(mutant("crates/nos-north/src/mcp.rs", summary))), encoding="utf-8")
        files.append(str(path))
    out = tmp_path / "mutants" / "mutants.out" / "outcomes.json"
    p = subprocess.run([sys.executable, SCRIPT, str(out), *files], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    entries, discarded = seuils.read_mutants(str(out), os.getcwd())
    assert discarded == 0
    assert sorted(s for _, s in entries) == ["CaughtMutant", "CaughtMutant", "MissedMutant"]


# exigence: BRIEF-TEST-7
def test_refuses_a_file_that_is_not_an_outcomes_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"no": "outcomes"}), encoding="utf-8")
    p = subprocess.run([sys.executable, SCRIPT, str(tmp_path / "out.json"), str(bad)], capture_output=True, text=True)
    assert p.returncode == 1
    assert "not a cargo-mutants outcomes.json" in p.stderr
    p = subprocess.run([sys.executable, SCRIPT, str(tmp_path / "out.json")], capture_output=True, text=True)
    assert p.returncode == 2
