#!/usr/bin/env python3
"""Merge the `outcomes.json` files of the cargo-mutants shards into one file for `seuils.py mutation`.

Usage: merge_mutants.py <output outcomes.json> <shard outcomes.json>...

The mutation job runs in shards (`cargo mutants --shard k/n`): each shard writes its own `outcomes.json`. The
output keeps the fields of the first shard, then the outcomes of every shard, with a single `Baseline` entry
(each shard tests the unmutated tree once). The mutant counters are recomputed from the merged outcomes.

Exit codes: 0 merged; 1 a shard file is unreadable or is not an `outcomes.json`; 2 usage error.
Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List

# Counters of cargo-mutants' outcomes.json, recomputed from the merged outcomes (summary -> key).
COUNTERS = {
    "CaughtMutant": "caught",
    "MissedMutant": "missed",
    "Timeout": "timeout",
    "Unviable": "unviable",
    "Success": "success",
}


def _is_baseline(outcome: Any) -> bool:
    """Same rule as `seuils.read_mutants`: every scenario that is not a mutant is the baseline."""
    scenario = outcome.get("scenario") if isinstance(outcome, dict) else None
    return not (isinstance(scenario, dict) and "Mutant" in scenario)


def merge(documents: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One document: the fields of the first, the outcomes of all, a single baseline."""
    merged: Dict[str, Any] = dict(documents[0])
    outcomes: List[Any] = []
    baseline_seen = False
    for doc in documents:
        for outcome in doc["outcomes"]:
            if _is_baseline(outcome):
                if baseline_seen:
                    continue
                baseline_seen = True
            outcomes.append(outcome)
    merged["outcomes"] = outcomes
    mutants = [o for o in outcomes if not _is_baseline(o)]
    merged["total_mutants"] = len(mutants)
    for summary, key in COUNTERS.items():
        if key in merged:
            merged[key] = sum(1 for o in mutants if isinstance(o, dict) and o.get("summary") == summary)
    return merged


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    output, inputs = argv[0], argv[1:]
    documents = []
    for path in inputs:
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"merge_mutants.py: {path}: unreadable ({e})", file=sys.stderr)
            return 1
        if not isinstance(doc, dict) or not isinstance(doc.get("outcomes"), list):
            print(f"merge_mutants.py: {path}: not a cargo-mutants outcomes.json", file=sys.stderr)
            return 1
        documents.append(doc)
    merged = merge(documents)
    os.makedirs(os.path.dirname(output) or ".", exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2)
    print(f"{len(inputs)} shard(s), {merged['total_mutants']} mutant(s) -> {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
