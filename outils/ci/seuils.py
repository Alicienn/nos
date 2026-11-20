#!/usr/bin/env python3
"""Per-crate coverage and mutation thresholds (WP020).

Usage:
  seuils.py couverture <llvm-cov.json> [--config <project.yaml>]
  seuils.py mutation <outcomes.json> [--config <project.yaml>]
  seuils.py seuil <couverture|mutation> <crate> [--config <project.yaml>]
Common option: --racine <folder> (repository root, default: current folder). Only the files
`crates/<crate>/src/**` and `crates/<crate>/python/ncs/**` **under this root** count; everything else is ignored.

The thresholds come from the `seuils` section of agentwork/config/project.yaml (read with agentwork/awlib/config.py),
never from the code. Standard library only.

Exit codes: 0 every crate reaches its threshold; 1 at least one crate is below its threshold (it is named);
2 unreadable input (missing file, broken JSON, incomplete configuration, usage).

A crate with no measurable line (coverage) or no viable mutant (mutation) is "not measured": not a failure.
"""

from __future__ import annotations

import json
import os
import re
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DEFAULT_CONFIG = os.path.join(REPO_ROOT, "agentwork", "config", "project.yaml")

# Security and replication files, judged at the core mutation threshold (CATALOGUE / WP020).
# A pattern ending in "/" designates a whole folder.
SENSITIVE_FILES = (
    "nos-north/src/tls.rs",
    "nos-north/src/nacm.rs",
    "nos-north/src/users.rs",
    "nos-devices/src/identifiers.rs",
    "nos-store/src/replication.rs",
    "nos-store/src/replication/",
)

RE_CRATE_FILE = re.compile(r"^crates/([^/]+)/(src/.*|python/ncs/.*)$")


class InputError(Exception):
    """Unreadable input or configuration (exit code 2)."""


# --------------------------------------------------------------------------- configuration


def _load_awlib():
    sys.path.insert(0, os.path.join(REPO_ROOT, "agentwork"))
    try:
        from awlib import config as awconfig  # type: ignore
    finally:
        sys.path.pop(0)
    return awconfig


def load_thresholds(path: str) -> Dict[str, Any]:
    """The `seuils` section of project.yaml, validated."""
    if not os.path.isfile(path):
        raise InputError(f"configuration missing: {path}")
    try:
        cfg = _load_awlib().load_project_config(Path(path))
    except (OSError, ValueError) as e:
        raise InputError(f"configuration unreadable: {path} ({e})") from e
    s = cfg.get("seuils")
    if not isinstance(s, dict):
        raise InputError(f"section `seuils` missing from {path}")
    result: Dict[str, Any] = {}
    core = s.get("crates_coeur")
    if not isinstance(core, list) or not core:
        raise InputError("seuils.crates_coeur must be a non-empty list")
    result["crates_coeur"] = [str(c) for c in core]
    for key in ("mutation_coeur", "mutation_autres", "couverture_lignes_coeur", "couverture_lignes_autres"):
        v = s.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            raise InputError(f"seuils.{key} must be a number between 0 and 1")
        result[key] = Fraction(str(v))
    return result


def threshold_for(thresholds: Dict[str, Any], kind: str, crate: str) -> Fraction:
    core = crate in thresholds["crates_coeur"]
    if kind == "couverture":
        return thresholds["couverture_lignes_coeur" if core else "couverture_lignes_autres"]
    return thresholds["mutation_coeur" if core else "mutation_autres"]


# --------------------------------------------------------------------------- attribution


def relative_path(path: str, root: str) -> Optional[str]:
    """Path relative to the repository root, or None if the file is outside the repository (`~/.cargo/...`, `/rustc/...`)."""
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:/", p):
        if not p.startswith(r + "/"):
            return None
        p = p[len(r) + 1 :]
    if p.startswith("./"):
        p = p[2:]
    return None if p.startswith("../") or "/../" in p else p


def crate_of_file(path: str) -> Optional[str]:
    """Crate of a path **relative to the repository root** (anchored: `crates/<crate>/src/...`)."""
    m = RE_CRATE_FILE.match(path)
    return m.group(1) if m else None


def sensitive_group(path: str) -> Optional[str]:
    """Name of the sensitive group the file belongs to, or None."""
    p = path
    for pattern in SENSITIVE_FILES:
        if pattern.endswith("/"):
            if p.startswith(f"crates/{pattern}"):
                return pattern.rstrip("/") + "/**"
        elif p == f"crates/{pattern}":
            return pattern
    return None


# --------------------------------------------------------------------------- reading the inputs


def _read_json(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except OSError as e:
        raise InputError(f"file unreadable: {path} ({e.strerror or e})") from e
    except ValueError as e:
        raise InputError(f"invalid JSON: {path} ({e})") from e


def read_coverage(path: str, root: str) -> Tuple[List[Tuple[str, int, int]], int]:
    """List of (file, lines, covered lines) from the JSON of `cargo llvm-cov --json --summary-only`."""
    doc = _read_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise InputError(f"{path} is not an llvm-cov export (key `data` missing)")
    result: List[Tuple[str, int, int]] = []
    discarded = 0
    for block in doc["data"]:
        files = block.get("files") if isinstance(block, dict) else None
        if not isinstance(files, list):
            raise InputError(f"{path}: `data` block without a `files` list")
        for f in files:
            try:
                lines = f["summary"]["lines"]
                rel = relative_path(str(f["filename"]), root)
                if rel is not None:
                    result.append((rel, int(lines["count"]), int(lines["covered"])))
                else:
                    discarded += 1
            except (KeyError, TypeError, ValueError) as e:
                raise InputError(f"{path}: file without a line summary ({e})") from e
    return result, discarded


def read_mutants(path: str, root: str) -> Tuple[List[Tuple[str, str]], int]:
    """List of (file, summary) of the mutants in a cargo-mutants `outcomes.json` (the `Baseline` scenario is ignored)."""
    doc = _read_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("outcomes"), list):
        raise InputError(f"{path} is not a cargo-mutants `outcomes.json` (key `outcomes` missing)")
    result: List[Tuple[str, str]] = []
    discarded = 0
    for o in doc["outcomes"]:
        if not isinstance(o, dict):
            raise InputError(f"{path}: unreadable mutant result")
        scenario = o.get("scenario")
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue  # Baseline
        mutant = scenario["Mutant"]
        if not isinstance(mutant, dict) or "file" not in mutant:
            raise InputError(f"{path}: mutant without a file")
        rel = relative_path(str(mutant["file"]), root)
        if rel is not None:
            result.append((rel, str(o.get("summary", ""))))
        else:
            discarded += 1
    return result, discarded


# --------------------------------------------------------------------------- computations


Row = Tuple[str, int, int, Fraction]  # name, value, total, threshold; total 0 = not measured


def compute_coverage(entries: List[Tuple[str, int, int]], thresholds: Dict[str, Any]) -> List[Row]:
    per_crate: Dict[str, List[int]] = {}
    for file, total, covered in entries:
        crate = crate_of_file(file)
        if crate is None:
            continue
        counts = per_crate.setdefault(crate, [0, 0])
        counts[0] += covered
        counts[1] += total
    return [
        (crate, c, t, threshold_for(thresholds, "couverture", crate)) for crate, (c, t) in sorted(per_crate.items())
    ]


def mutant_killed(summary: str) -> Optional[bool]:
    """True if killed (timeouts included), False if missed, None if unviable or unknown."""
    if summary in ("CaughtMutant", "Timeout"):
        return True
    if summary == "MissedMutant":
        return False
    return None


def compute_mutation(entries: List[Tuple[str, str]], thresholds: Dict[str, Any]) -> List[Row]:
    crates: Dict[str, List[int]] = {}
    sensitive: Dict[str, List[int]] = {}
    for file, summary in entries:
        killed = mutant_killed(summary)
        if killed is None:
            continue
        crate = crate_of_file(file)
        if crate is None:
            continue
        counts = crates.setdefault(crate, [0, 0])
        counts[1] += 1
        counts[0] += 1 if killed else 0
        group = sensitive_group(file)
        if group is not None:
            g = sensitive.setdefault(group, [0, 0])
            g[1] += 1
            g[0] += 1 if killed else 0
    rows = [(c, v[0], v[1], threshold_for(thresholds, "mutation", c)) for c, v in sorted(crates.items())]
    rows += [(g, v[0], v[1], thresholds["mutation_coeur"]) for g, v in sorted(sensitive.items())]
    return rows


def check_attribution(kept: int, discarded: int, rows: List[Row], root: str) -> None:
    """Reject (code 2) an input that contains files none of which is attributed to a crate under `crates/`.

    With no file and no mutant at all, the result stays "not measured"; with files that were all discarded (outside
    the root, wrong `--racine`, symbolic link) or outside `crates/<crate>/src`, "OK" would be a false assurance."""
    total = kept + discarded
    if total > 0 and not rows:
        raise InputError(
            f"{total} file(s) or mutant(s) read, {discarded} discarded outside the root {root}, "
            f"none is attributed to a crate (crates/<crate>/src or python/ncs): check --racine or the paths"
        )


def warn_mutants(entries: List[Tuple[str, str]]) -> None:
    """Warn (on the error output) about mutants whose summary is neither killed, missed nor unviable: they are ignored."""
    unknown: Dict[str, List[str]] = {}
    for file, summary in entries:
        if summary not in ("CaughtMutant", "Timeout", "MissedMutant", "Unviable"):
            unknown.setdefault(summary or "(empty)", []).append(file)
    for summary, files in sorted(unknown.items()):
        examples = ", ".join(sorted(set(files))[:3])
        print(
            f"WARNING: {len(files)} mutant(s) with summary `{summary}` ignored in the computation (examples: {examples})",
            file=sys.stderr,
        )


def _crates_seen_without_viable_mutant(entries: List[Tuple[str, str]], thresholds: Dict[str, Any]) -> List[Row]:
    seen = {crate_of_file(f) for f, _ in entries} - {None}
    return [(c, 0, 0, threshold_for(thresholds, "mutation", c)) for c in sorted(seen)]  # type: ignore[arg-type]


def _pct(x: Fraction) -> str:
    return f"{float(x) * 100:.1f} %"


def display(kind: str, rows: List[Row]) -> List[str]:
    """Print the table; return the names of the rows below their threshold."""
    unit = "lines" if kind == "couverture" else "mutants"
    print(f"{'crate / group':<34} {unit:>15} {'rate':>9} {'threshold':>9}  status")
    failing: List[str] = []
    for name, v, t, threshold in rows:
        if t == 0:
            print(f"{name:<34} {'0 / 0':>15} {'-':>9} {_pct(threshold):>9}  not measured")
            continue
        ok = Fraction(v, t) >= threshold
        if not ok:
            failing.append(name)
        print(f"{name:<34} {f'{v} / {t}':>15} {_pct(Fraction(v, t)):>9} {_pct(threshold):>9}  {'ok' if ok else 'BELOW THRESHOLD'}")
    return failing


# --------------------------------------------------------------------------- command line


def _usage() -> int:
    print(__doc__, file=sys.stderr)
    return 2


def main(argv: List[str]) -> int:
    args = list(argv)
    config = DEFAULT_CONFIG
    if "--config" in args:
        i = args.index("--config")
        if i + 1 >= len(args):
            return _usage()
        config = args[i + 1]
        del args[i : i + 2]
    root = os.getcwd()
    if "--racine" in args:
        i = args.index("--racine")
        if i + 1 >= len(args):
            return _usage()
        root = args[i + 1]
        del args[i : i + 2]
    if not args:
        return _usage()
    command, rest = args[0], args[1:]
    try:
        thresholds = load_thresholds(config)
        if command == "seuil" and len(rest) == 2 and rest[0] in ("couverture", "mutation"):
            print(f"{float(threshold_for(thresholds, rest[0], rest[1]) * 100):g}")
            return 0
        if command == "couverture" and len(rest) == 1:
            coverage_entries, discarded = read_coverage(rest[0], root)
            rows = compute_coverage(coverage_entries, thresholds)
            check_attribution(len(coverage_entries), discarded, rows, root)
        elif command == "mutation" and len(rest) == 1:
            entries, discarded = read_mutants(rest[0], root)
            warn_mutants(entries)
            rows = compute_mutation(entries, thresholds)
            already = {n for n, _, _, _ in rows}
            check_attribution(len(entries), discarded, rows + _crates_seen_without_viable_mutant(entries, thresholds), root)
            rows += [x for x in _crates_seen_without_viable_mutant(entries, thresholds) if x[0] not in already]
            rows.sort(key=lambda x: (x[0].count("/") > 0, x[0]))
        else:
            return _usage()
    except InputError as e:
        print(f"seuils.py: {e}", file=sys.stderr)
        return 2
    failing = display(command, rows)
    if failing:
        print(f"FAILURE: below threshold: {', '.join(failing)}")
        return 1
    print("OK: every crate reaches its threshold.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
