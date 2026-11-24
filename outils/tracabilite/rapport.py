#!/usr/bin/env python3
"""Requirement traceability report (WP012).

    rapport.py --jalon J<N> [--racine <folder>] [--sortie <file.md>]
    rapport.py --toutes     [--racine <folder>] [--sortie <file.md>]

Computes the scope of a milestone from local specs or public identifier snapshots,
compares it with the citations of the tests and scenarios, writes a deterministic Markdown report and
prints a summary. Exit codes: 0 everything is fine; 1 a MUST of the scope is covered by no test, or a
citation error; 2 usage error. Standard library only; reuses ``outils/exigences/ids.py``.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import citations  # noqa: E402

ids = citations.load_ids()

RE_MILESTONE = re.compile(r"^J([0-8])$")
RE_SPEC = re.compile(r"^WP(\d)")
RE_NSO_MILESTONE = re.compile(r"^J(\d)$")
SECTIONS = (
    "Summary",
    "Uncovered MUST",
    "Uncovered SHOULD",
    "Not applicable",
    "Covered",
    "Cited only in code, without test",
    "Unexpanded references",
    "Errors",
)


class UsageError(Exception):
    """Usage error (exit code 2)."""


class Result:
    """Everything the report displays."""

    def __init__(self, label: str):
        self.label = label
        self.scope: set[str] = set()
        self.origins: dict[str, set[str]] = {}  # id -> specs that cite it
        self.requirements: dict = {}  # id -> ids.Requirement
        self.covered: dict[str, list[citations.Citation]] = {}
        self.not_applicable: dict[str, list[citations.Citation]] = {}
        self.in_code: dict[str, list[citations.Citation]] = {}  # cited only in crates/**/src
        self.unexpanded: set[str] = set()
        self.errors: set[str] = set()
        self.count = {"total": 0, "covered": 0, "na": 0, "uncovered": 0, "must": 0}
        self.lists: dict[str, list[str]] = {k: [] for k in ("must", "should", "na", "covered")}


# --- level, sort, text --------------------------------------------------------------------------


def level_of(identifier: str) -> str:
    info = ids.parse_id(identifier)
    return info.level if info.kind in ("rfc", "gnmi") else "MUST"


def id_key(identifier: str) -> tuple:
    """Uniform sort key: RFC, gNMI, brief, then NSO, with sections and ranks ordered."""
    info = ids.parse_id(identifier)
    order = {"rfc": 0, "gnmi": 1, "brief": 2, "nso": 3}[info.kind]
    if info.kind == "rfc":
        return (order, int(info.group), "", ids.section_key(info.section), info.level, "", info.rank)
    if info.kind == "gnmi":
        return (order, 0, "", ids.section_key(info.section), info.level, "", info.rank)
    return (order, 0, info.group, (0, "", ()), "", info.subject, info.rank)


def public_text(requirement) -> str:
    """Public RFC or brief text; empty string for gNMI and NSO (report on identifiers only)."""
    if requirement.kind == "rfc":
        return requirement.fields.get("texte", "")
    if requirement.kind == "brief":
        return requirement.fields.get("exigence", "")
    return ""


def one_line(text: str) -> str:
    return " ".join(text.split())


def location(c: citations.Citation) -> str:
    return f"{c.file}:{c.line}"


# --- reading the repository ---------------------------------------------------------------------


def load_requirements(root: Path, res: Result) -> list[str]:
    folder = root / "connaissances" / "exigences"
    if not folder.is_dir():
        raise UsageError(f"requirements folder absent: {folder}")
    requirements, problems = ids.load_with_problems(folder)
    for p in problems:
        try:
            name = Path(p.file).relative_to(root).as_posix()
        except ValueError:
            name = str(p.file)
        res.errors.add(f"{name}:{p.line}: requirements file: {p.reason}")
    for e in requirements:
        res.requirements.setdefault(e.id, e)
        if e.kind == "nso":
            value = e.fields.get("jalon", "").strip()
            if not (re.fullmatch(r"J[1-8]", value) or value == "après v1.0"):
                try:
                    name = Path(e.file).relative_to(root).as_posix()
                except ValueError:
                    name = str(e.file)
                res.errors.add(f"{name}:{e.line}: invalid NSO milestone for {e.id}: {value!r} (J1 to J8 or \"après v1.0\")")
    return list(res.requirements)


def classify_citations(everything: list[citations.Citation], res: Result) -> None:
    """Check every citation and file the good ones under ``covered`` and ``not_applicable``."""
    groups = (ids.RE_REF_RFC, ids.RE_REF_BRIEF_THEME, ids.RE_REF_BRIEF_RANGE, ids.RE_REF_NSO, ids.RE_REF_GNMI)
    for c in everything:
        place = location(c)
        if c.kind == citations.NO_REQUIREMENT:
            res.errors.add(f"{place}: citation without requirement (\"no requirement\" is only accepted under outils/)")
        elif c.id == "":
            res.errors.add(f"{place}: empty citation ({c.kind}: without identifier)")
        elif ids.is_valid(c.id):
            if c.id not in res.requirements:
                res.errors.add(f"{place}: unknown identifier: {c.id}")
            elif c.kind == citations.REQUIREMENT_NA:
                if c.reason.strip() == "":
                    res.errors.add(f"{place}: exigence-na without reason: {c.id}")
                else:
                    res.not_applicable.setdefault(c.id, []).append(c)
            elif citations.is_test(c.file):
                res.covered.setdefault(c.id, []).append(c)
            else:  # production code: does not cover
                res.in_code.setdefault(c.id, []).append(c)
        elif any(g.fullmatch(c.id) for g in groups):
            res.errors.add(f"{place}: citation too broad: {c.id} (cite a precise identifier)")
        else:
            res.errors.add(f"{place}: invalid identifier: {c.id}")


def nso_milestone(requirement) -> int | None:
    m = RE_NSO_MILESTONE.match(requirement.fields.get("jalon", "").strip())
    return int(m.group(1)) if m else None  # "après v1.0": outside any milestone


def compute_scope(root: Path, milestone: int, known: list[str], res: Result) -> None:
    """Scope from local spec headers or the public snapshot when local specs are absent."""
    packages = root / "agentwork" / "packages"
    if not packages.is_dir():
        snapshot = root / "outils" / "tracabilite" / "perimetres" / f"J{milestone}.txt"
        if snapshot.is_file():
            for identifier in snapshot.read_text(encoding="utf-8").splitlines():
                identifier = identifier.strip()
                if identifier:
                    if identifier not in res.requirements:
                        res.errors.add(f"{snapshot.relative_to(root).as_posix()}: unknown identifier: {identifier}")
                    else:
                        res.scope.add(identifier)
            if res.scope:
                return
        res.errors.add(f"agentwork/packages: empty scope: no spec WP{milestone}*.md for J{milestone}")
        return
    milestone_specs = 0
    specs_with_list = 0
    for path in sorted(packages.glob("WP*.md")):
        m = RE_SPEC.match(path.name)
        if not m or int(m.group(1)) != milestone:
            continue
        milestone_specs += 1
        wp_name = path.name.split("-", 1)[0]
        relative = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            res.errors.add(f"{relative}:1: unreadable spec: {e}")
            continue
        if not lines or lines[0].strip() != "---":
            continue
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), len(lines))
        found = citations.requirements_list(lines[1:end])
        if found is None:
            continue
        specs_with_list += 1
        no, refs = found
        no += 1
        for ref in refs:
            try:
                expanded = ids.expand(ref, known)
            except ids.IdError as e:
                if str(e).startswith("no requirement for"):
                    res.unexpanded.add(f"{ref} (section or range without MUST or SHOULD, {wp_name})")
                else:
                    res.errors.add(f"{relative}:{no}: unresolved spec reference: {ref} ({e})")
                continue
            if not expanded:
                res.unexpanded.add(f"{ref} (not expanded, {wp_name})")
                continue
            if not ids.is_valid(ref) and ids.RE_REF_NSO.fullmatch(ref):
                expanded = [i for i in expanded if (j := nso_milestone(res.requirements[i])) is not None and j <= milestone]
            for i in expanded:
                res.scope.add(i)
                res.origins.setdefault(i, set()).add(wp_name)
    if milestone_specs == 0:
        res.errors.add(f"agentwork/packages: empty scope: no spec WP{milestone}*.md for J{milestone}")
    elif specs_with_list == 0:
        res.errors.add(
            f"agentwork/packages: empty scope: none of the {milestone_specs} specs of J{milestone} "
            "has an exigences: field"
        )


# --- computation and writing --------------------------------------------------------------------


def build(root: Path, milestone: int | None) -> Result:
    res = Result("all requirements" if milestone is None else f"J{milestone}")
    known = load_requirements(root, res)
    classify_citations(citations.collect(root), res)
    if milestone is None:
        res.scope = set(known)
    else:
        compute_scope(root, milestone, known, res)

    for identifier in sorted(res.scope, key=id_key):
        res.count["total"] += 1
        if identifier in res.covered:
            res.count["covered"] += 1
            res.lists["covered"].append(identifier)
        elif identifier in res.not_applicable:
            res.count["na"] += 1
            res.lists["na"].append(identifier)
        else:
            res.count["uncovered"] += 1
            if level_of(identifier) == "MUST":
                res.count["must"] += 1
                res.lists["must"].append(identifier)
            else:
                res.lists["should"].append(identifier)
    return res


def exit_code(res: Result, all_requirements: bool) -> int:
    if res.errors:
        return 1
    if not all_requirements and res.count["must"]:
        return 1
    return 0


def summary(res: Result) -> str:
    c = res.count
    return (
        f"{res.label}: {c['total']} requirements, {c['covered']} covered, {c['na']} not applicable, "
        f"{c['uncovered']} uncovered of which {c['must']} MUST"
    )


def _requirement_line(res: Result, identifier: str, with_origin: bool) -> str:
    text = one_line(public_text(res.requirements[identifier]))
    line = f"- `{identifier}`"
    if text:
        line += f" — {text}"
    if with_origin and res.origins.get(identifier):
        line += f" [{', '.join(sorted(res.origins[identifier]))}]"
    return line


MAX_PLACES = 3


def _places(items: list[citations.Citation]) -> str:
    """The first locations (sorted by file then line) and the total number of citations."""
    unique = sorted({(c.file, c.line) for c in items})
    seen = ", ".join(f"{f}:{n}" for f, n in unique[:MAX_PLACES])
    rest = len(unique) - MAX_PLACES
    return f"{len(unique)} citation(s): {seen}" + (f", … (+{rest})" if rest > 0 else "")


def render_report(res: Result, all_requirements: bool) -> str:
    c = res.count
    out = [f"# Traceability report — {res.label}", ""]

    out += [f"## {SECTIONS[0]}", ""]
    out += [
        f"- Requirements in scope: {c['total']}",
        f"- Covered: {c['covered']}",
        f"- Not applicable: {c['na']}",
        f"- Uncovered: {c['uncovered']} (of which {c['must']} MUST)",
        f"- Unexpanded references: {len(res.unexpanded)}",
        f"- Errors: {len(res.errors)}",
        f"- Verdict: {'failure' if exit_code(res, all_requirements) else 'success'}",
        "",
    ]

    for title, key in ((SECTIONS[1], "must"), (SECTIONS[2], "should")):
        out += [f"## {title}", ""]
        out += [_requirement_line(res, i, not all_requirements) for i in res.lists[key]] or ["none"]
        out.append("")

    out += [f"## {SECTIONS[3]}", ""]
    out += [
        f"- `{i}` — {_places_na(res.not_applicable[i])}" for i in res.lists["na"]
    ] or ["none"]
    out.append("")

    out += [f"## {SECTIONS[4]}", ""]
    out += [f"- `{i}` — {_places(res.covered[i])}" for i in res.lists["covered"]] or ["none"]
    out.append("")

    out += [f"## {SECTIONS[5]}", ""]
    code_only = [i for i in res.lists["must"] + res.lists["should"] if i in res.in_code]
    out += [f"- `{i}` — {_places(res.in_code[i])}" for i in sorted(code_only, key=id_key)] or ["none"]
    out.append("")

    out += [f"## {SECTIONS[6]}", ""]
    out += [f"- {r}" for r in sorted(res.unexpanded)] or ["none"]
    out.append("")

    out += [f"## {SECTIONS[7]}", ""]
    out += [f"- {e}" for e in sorted(res.errors)] or ["none"]
    out.append("")
    return "\n".join(out)


def _places_na(items: list[citations.Citation]) -> str:
    return "; ".join(
        f"{location(c)}: {one_line(c.reason)}" for c in sorted(items, key=lambda c: (c.file, c.line))
    )


# --- command line -------------------------------------------------------------------------------


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Requirement traceability report (WP012).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--jalon", help="milestone to check: J0 to J8")
    group.add_argument("--toutes", action="store_true", help="all the known requirements")
    parser.add_argument("--racine", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--sortie", type=Path, default=None, help="Markdown file to write")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)  # argparse exits with code 2 on a wrong usage
    try:
        milestone = None
        if args.jalon is not None:
            m = RE_MILESTONE.match(args.jalon.strip().upper())
            if not m:
                raise UsageError(f"malformed milestone: {args.jalon!r} (expected: J0 to J8)")
            milestone = int(m.group(1))
        res = build(Path(args.racine), milestone)
    except UsageError as e:
        print(f"rapport.py: {e}", file=sys.stderr)
        return 2

    text = render_report(res, args.toutes)
    if args.sortie is not None:
        args.sortie.parent.mkdir(parents=True, exist_ok=True)
        with open(args.sortie, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
    else:
        print(text)
    print(summary(res))
    for e in sorted(res.errors):
        print(f"error: {e}", file=sys.stderr)
    return exit_code(res, args.toutes)


if __name__ == "__main__":
    sys.exit(main())
