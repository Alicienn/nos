#!/usr/bin/env python3
"""Static check of the repository's GitHub Actions workflows (WP020).

Usage: verifier_workflows.py <workflows folder>   (ci.yml, nuit.yml and release.yml expected)

Text reading only (standard library, no YAML, no network). Comments (whole-line or end-of-line) are ignored.
One violation per line: `file<TAB>rule<TAB>detail`.

Exit codes: 0 compliant; 1 at least one violation; 2 usage or missing folder / file.

A command only counts if it is in a `run:` line of the **expected job**, outside an `echo` / `printf`
and outside a quoted string.

Rules (FIXED in the WP020 spec):
  job                the expected jobs of each workflow exist;
  command, sbom, signature
                     each command of the deliverables is in the expected job;
  inert              `continue-on-error: true`, `|| true`, `|| :`, `if: false` are forbidden;
  injection          no `${{ github.event.* }}`, `github.head_ref`, `inputs.*`... in a `run:` line;
  pinned-action      every third-party action is pinned to `vX.Y.Z` or to a 40-character SHA;
  trigger            never `pull_request_target`; expected triggers present;
  permissions        `permissions:` at workflow level, `contents: read` only (ci, nuit); release: `construire`
                     read-only;
  self-hosted        the `if:` of the self-hosted job rejects PRs from third-party repositories;
  secret             ci.yml and release.yml only read GITHUB_TOKEN; nuit.yml reads NOS_BENCH_* / NOS_SIM_*
                     only through the `env:` of the `avec-banc.sh` steps;
  pinned-tool        `cargo install` and `pip install` at an exact version, no `curl|wget ... | sh`;
  nightly, toolchain
                     the nightly toolchain carries a date; no `rustup default stable` or unpinned toolchain.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Dict, List, Optional, Tuple

FILES = ("ci.yml", "nuit.yml", "release.yml")
NIGHTLY_DATE = r"nightly-\d{4}-\d{2}-\d{2}"

EXPECTED_JOBS: Dict[str, Tuple[str, ...]] = {
    "ci.yml": (
        "format-lint",
        "tests",
        "couverture",
        "mutation",
        "fuzz-court",
        "python",
        "outils",
        "tracabilite",
        "scenarios-verifier",
        "mesures-petit",
    ),
    "nuit.yml": ("mutation-complete", "fuzz-long", "mesures-gros", "banc"),
    "release.yml": ("construire", "publier"),
}


def _literal(s: str) -> str:
    return re.escape(s)


R_FUZZ_BUILD = r"cargo \+" + NIGHTLY_DATE + r" fuzz build"
R_THRESHOLDS_MUT = r"python3 outils/ci/seuils\.py mutation \S*outcomes\.json"

# (job, rule, displayed label, regular expression, mode); mode "run" = run: lines of the job,
# "text" = the whole text of the job (release matrix).
Command = Tuple[str, str, str, str, str]
COMMANDS: Dict[str, List[Command]] = {
    "ci.yml": [
        ("format-lint", "command", "cargo fmt --all -- --check", _literal("cargo fmt --all -- --check"), "run"),
        (
            "format-lint",
            "command",
            "cargo clippy --workspace --all-targets -- -D warnings",
            _literal("cargo clippy --workspace --all-targets -- -D warnings"),
            "run",
        ),
        ("tests", "command", "outils/verif-rouge/tests_complets.sh --workspace", _literal("outils/verif-rouge/tests_complets.sh --workspace"), "run"),
        (
            "tests",
            "command",
            "outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests",
            _literal("outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests"),
            "run",
        ),
        ("tests", "command", "cargo test --workspace --doc", _literal("cargo test --workspace --doc"), "run"),
        (
            "couverture",
            "command",
            "cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json",
            _literal("cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json"),
            "run",
        ),
        (
            "couverture",
            "command",
            "python3 outils/ci/seuils.py couverture target/couverture.json",
            _literal("python3 outils/ci/seuils.py couverture target/couverture.json"),
            "run",
        ),
        (
            "mutation",
            "command",
            "cargo mutants --in-diff <diff> --test-tool=nextest --output target/mutants",
            r"cargo mutants --in-diff \S+ --test-tool=nextest --output target/mutants\b",
            "run",
        ),
        (
            "mutation",
            "command",
            "python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json",
            _literal("python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json"),
            "run",
        ),
        ("fuzz-court", "command", "cargo +nightly-YYYY-MM-DD fuzz build", R_FUZZ_BUILD, "run"),
        (
            "fuzz-court",
            "command",
            "cargo +nightly-YYYY-MM-DD fuzz run <target> target/fuzz-corpus/<target> -- -max_total_time=60",
            r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=60(?![0-9])",
            "run",
        ),
        ("fuzz-court", "command", "fuzz/fuzz_targets", _literal("fuzz/fuzz_targets"), "run"),
        ("python", "command", "python3 -m coverage run (Python coverage)", r"python3 -m coverage run", "run"),
        ("python", "command", "python3 outils/verif-rouge/mutation_python.py (mutmut)", _literal("python3 outils/verif-rouge/mutation_python.py"), "run"),
        ("outils", "command", "python3 -m pytest -q outils testbed/scripts", _literal("python3 -m pytest -q outils testbed/scripts"), "run"),
        ("outils", "command", "python3 outils/juridique/verifier_proprete.py", _literal("python3 outils/juridique/verifier_proprete.py"), "run"),
        ("outils", "command", "python3 outils/hooks/verifier_settings.py", _literal("python3 outils/hooks/verifier_settings.py"), "run"),
        (
            "outils",
            "command",
            "python3 outils/exigences/valider.py connaissances/exigences",
            _literal("python3 outils/exigences/valider.py connaissances/exigences"),
            "run",
        ),
        ("outils", "command", "python3 outils/exigences/extraire.py --verifier", _literal("python3 outils/exigences/extraire.py --verifier"), "run"),
        (
            "tracabilite",
            "command",
            "python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md",
            _literal("python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md"),
            "run",
        ),
        (
            "scenarios-verifier",
            "command",
            "cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout",
            _literal("cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout"),
            "run",
        ),
        ("mesures-petit", "command", "nos-bench --small --machine <name>", r"nos-bench --small --machine \S+", "run"),
    ],
    "nuit.yml": [
        (
            "mutation-complete",
            "command",
            "cargo mutants --workspace --test-tool=nextest --output target/mutants (without --in-diff)",
            r"cargo mutants(?![^\n]*--in-diff)[^\n]*--workspace[^\n]*--test-tool=nextest[^\n]*--output target/mutants",
            "run",
        ),
        ("mutation-complete", "command", "python3 outils/ci/seuils.py mutation <outcomes.json>", R_THRESHOLDS_MUT, "run"),
        ("fuzz-long", "command", "cargo +nightly-YYYY-MM-DD fuzz build", R_FUZZ_BUILD, "run"),
        (
            "fuzz-long",
            "command",
            "cargo +nightly-YYYY-MM-DD fuzz run <target> target/fuzz-corpus/<target> -- -max_total_time=600",
            r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=600\b",
            "run",
        ),
        ("fuzz-long", "command", "fuzz/fuzz_targets", _literal("fuzz/fuzz_targets"), "run"),
        ("mesures-gros", "command", "nos-bench --bulk --machine <name>", r"nos-bench --bulk --machine \S+", "run"),
        (
            "banc",
            "command",
            "testbed/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace",
            _literal("testbed/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace"),
            "run",
        ),
        (
            "banc",
            "command",
            "testbed/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout",
            _literal("testbed/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout"),
            "run",
        ),
    ],
    "release.yml": [
        ("construire", "command", "cargo build --release -p nos-server", r"cargo build --release\b.*-p nos-server\b", "run"),
        ("construire", "command", "x86_64-unknown-linux-gnu", _literal("x86_64-unknown-linux-gnu"), "text"),
        ("construire", "command", "aarch64-unknown-linux-gnu", _literal("aarch64-unknown-linux-gnu"), "text"),
        ("construire", "sbom", "CycloneDX or SPDX SBOM (cargo cyclonedx, syft...)", r"cargo[ -]cyclonedx|\bsyft\b|cargo[ -]sbom|spdx-sbom", "run"),
        ("publier", "command", "SHA256SUMS", _literal("SHA256SUMS"), "run"),
        ("publier", "signature", "signature of the binaries, the SBOM and the checksums (cosign sign-blob)", r"cosign sign-blob", "run"),
    ],
}

# Expected triggers: (label, regex on the multi-line text).
TRIGGERS: Dict[str, List[Tuple[str, str]]] = {
    "ci.yml": [("pull_request", r"(?m)^\s*pull_request:"), ("push", r"(?m)^\s*push:")],
    "nuit.yml": [
        ("schedule", r"(?m)^\s*schedule:"),
        ("cron", r"(?m)^\s*-\s*cron:"),
        ("workflow_dispatch", r"(?m)^\s*workflow_dispatch:"),
    ],
    "release.yml": [("push", r"(?m)^\s*push:"), ("tags", r"(?m)^\s*tags:"), ("tag v*", r"""['"]v\*['"]""")],
}

RE_USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)")
RE_PINNED = re.compile(r"@(v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?|[0-9a-f]{40})$")
RE_DOCKER_PINNED = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
RE_SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")
RE_ENV_SECRET = re.compile(r"^\s*[A-Z][A-Z0-9_]*:\s*\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}\s*$")
RE_SECRET_NIGHT = re.compile(r"^(NOS_BENCH_|NOS_SIM_)[A-Z0-9_]+$")
RE_SECRET_SHOWN = re.compile(r"(echo|printf|tee|>>|>\s)")
RE_EXPR = re.compile(r"\$\{\{(.*?)\}\}")
# Expressions allowed in a run: line (values set by the repository or the workflow, never by a third party).
RE_EXPR_SAFE = re.compile(r"^\s*(matrix\.[A-Za-z0-9_-]+|runner\.(os|arch)|github\.(workspace|repository|sha|run_id|run_number))\s*$")
RE_EXPR_DANGEROUS = re.compile(r"github\.(event\.|head_ref|base_ref|ref_name|actor)|inputs\.")
CONDITION_FORK ="github.event.pull_request.head.repo.full_name == github.repository"
CONDITION_PUSH = "github.event_name != 'pull_request'"

Line = Tuple[int, str]  # number (from 1), text


class Report:
    def __init__(self) -> None:
        self.lines: List[str] = []

    def add(self, file: str, rule: str, detail: str) -> None:
        self.lines.append(f"{file}\t{rule}\t{detail}")


# --------------------------------------------------------------------------- reading the text


def in_string(line: str, pos: int) -> bool:
    """True if the position is inside a quoted string of the line."""
    quote = None
    i = 0
    while i < pos:
        c = line[i]
        if c == "\\" and quote == '"':
            i += 2
            continue
        if quote:
            if c == quote:
                quote = None
        elif c in ("'", '"'):
            quote = c
        i += 1
    return quote is not None


def strip_comment(line: str) -> str:
    """Remove a `# ...` comment (whole-line or end-of-line) outside quotes."""
    for m in re.finditer(r"#", line):
        p = m.start()
        if (p == 0 or line[p - 1] in " \t") and not in_string(line, p):
            return line[:p].rstrip()
    return line.rstrip()


def clean(text: str) -> List[Line]:
    return [(i + 1, strip_comment(l)) for i, l in enumerate(text.splitlines())]


def indentation(text: str) -> int:
    return len(text) - len(text.lstrip(" "))


def split_jobs(lines: List[Line]) -> Dict[str, List[Line]]:
    """The `jobs:` section: job identifier -> lines (without the header)."""
    jobs: Dict[str, List[Line]] = {}
    inside, job_indent, current = False, None, None
    for no, l in lines:
        if not l.strip():
            continue
        ind = indentation(l)
        if ind == 0:
            inside = l.startswith("jobs:")
            current = None
            continue
        if not inside:
            continue
        if job_indent is None:
            job_indent = ind
        m = re.match(r"^\s*([A-Za-z0-9_-]+):\s*$", l)
        if ind == job_indent and m:
            current = m.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append((no, l))
    return jobs


Fields = Dict[str, Tuple[str, List[Line]]]  # key -> (inline value, nested lines)


def fields(lines: List[Line], indent: int) -> Fields:
    """Keys at level `indent` with their inline value and their nested lines."""
    out: Fields = {}
    current = None
    for no, l in lines:
        if not l.strip():
            continue
        ind = indentation(l)
        m = re.match(r"^\s*([A-Za-z0-9_.-]+):\s*(.*)$", l)
        if ind == indent and m:
            current = m.group(1)
            out[current] = (m.group(2).strip(), [])
        elif ind > indent and current is not None:
            out[current][1].append((no, l))
    return out


def job_fields(body: List[Line]) -> Fields:
    indents = [indentation(l) for _, l in body if l.strip()]
    return fields(body, min(indents)) if indents else {}


def steps_of(body: List[Line]) -> List[Fields]:
    """Steps of a job: one list of fields per step."""
    ch = job_fields(body)
    if "steps" not in ch:
        return []
    nested = ch["steps"][1]
    if not nested:
        return []
    item_indent = indentation(nested[0][1])
    items: List[List[Line]] = []
    for no, l in nested:
        if indentation(l) == item_indent and l.strip().startswith("- "):
            items.append([(no, " " * (item_indent + 2) + l.strip()[2:])])
        elif items:
            items[-1].append((no, l))
    return [fields(it, item_indent + 2) for it in items]


def run_lines(step: Fields) -> List[str]:
    """Logical lines (`\\` continuations joined) of the `run:` of a step."""
    if "run" not in step:
        return []
    value, nested = step["run"]
    raw = [value] if value and value[0] not in "|>" else [l.strip() for _, l in nested]
    logical: List[str] = []
    continuation = ""
    for l in raw:
        if l.endswith("\\"):
            continuation += l[:-1].rstrip() + " "
            continue
        logical.append(re.sub(r"[ \t]+", " ", continuation + l).strip())
        continuation = ""
    if continuation:
        logical.append(continuation.strip())
    return [l for l in logical if l]


def command_counted(pattern: str, line: str) -> bool:
    """The command is executed by the line: outside a quoted string and outside echo / printf."""
    for m in re.finditer(pattern, line):
        if in_string(line, m.start()):
            continue
        segment = re.split(r"&&|\|\||;|\||\(|\{|\bthen\b|\bdo\b", line[: m.start()])[-1].strip()
        if re.match(r"(echo|printf|:|#)(\s|$)", segment):
            continue
        return True
    return False


# --------------------------------------------------------------------------- rules


def permissions_block(value: str, nested: List[Line]):
    """Dict of the permissions of a block, or str if the value is inline."""
    if value:
        return value
    entries = {}
    for _, l in nested:
        k = re.match(r"^\s+([A-Za-z-]+):\s*(\S+)\s*$", l)
        if k:
            entries[k.group(1)] = k.group(2)
    return entries


def workflow_permissions(lines: List[Line]):
    """Workflow-level permissions: dict, str, or None if absent."""
    top = fields([(n, l) for n, l in lines], 0)
    if "permissions" not in top:
        return None
    value, nested = top["permissions"]
    return permissions_block(value, nested)


def check_file(name: str, text: str, r: Report) -> None:
    lines = clean(text)
    flat = "\n".join(l for _, l in lines)
    jobs = split_jobs(lines)
    steps_by_job = {jid: steps_of(body) for jid, body in jobs.items()}
    run_by_job = {jid: [l for e in steps for l in run_lines(e)] for jid, steps in steps_by_job.items()}
    all_run = [l for ls in run_by_job.values() for l in ls]

    # expected jobs
    for t in EXPECTED_JOBS.get(name, ()):
        if t not in jobs:
            r.add(name, "job", f"job missing: {t}")

    # commands in the expected job
    for job, rule, label, pattern, mode in COMMANDS.get(name, []):
        if job not in jobs:
            continue
        if mode == "text":
            ok = any(re.search(pattern, l) for _, l in jobs[job])
        else:
            ok = any(command_counted(pattern, l) for l in run_by_job[job])
        if not ok:
            r.add(name, rule, f"{'command' if rule == 'command' else rule} missing from job {job}: {label}")

    # triggers
    for label, pattern in TRIGGERS.get(name, []):
        if not re.search(pattern, flat):
            r.add(name, "trigger", f"trigger missing: {label}")
    if re.search(r"pull_request_target", flat):
        r.add(name, "trigger", "`pull_request_target` is forbidden")

    # steps or commands made inert
    for no, l in lines:
        if re.search(r"continue-on-error:\s*['\"]?(true|\$\{\{)", l):
            r.add(name, "inert", f"line {no}: continue-on-error forbidden: {l.strip()}")
        if re.match(r"^\s*(-\s+)?if:\s*['\"]?(\$\{\{\s*)?(false|0)\b", l):
            r.add(name, "inert", f"line {no}: condition always false: {l.strip()}")
    for l in all_run:
        if re.search(r"\|\|\s*(true|:|exit\s+0|echo\b)", l) or re.search(r";\s*(true|:)\s*$", l):
            r.add(name, "inert", f"failure masked (`|| true`, `|| :`, `|| echo`, `; true`): {l}")
        if re.search(r"\bif\s+(false|!\s*true|\[\s*0\s*\]|\[\s*1\s*-eq\s*0\s*\])\s*;\s*then\b", l):
            r.add(name, "inert", f"condition always false in a run:: {l}")

    # injection in the run: lines
    for l in all_run:
        for m in RE_EXPR.finditer(l):
            if not RE_EXPR_SAFE.match(m.group(1)):
                r.add(name, "injection", f"expression `${{{{{m.group(1)}}}}}` in a run: line (go through env:): {l}")

    # injection in the with: fields (e.g. the script: of an action)
    for steps in steps_by_job.values():
        for e in steps:
            if "with" not in e:
                continue
            for no, l in e["with"][1]:
                for m in RE_EXPR.finditer(l):
                    if RE_EXPR_DANGEROUS.search(m.group(1)):
                        r.add(name, "injection", f"line {no}: expression `${{{{{m.group(1)}}}}}` in with: (data a third party can control): {l.strip()}")

    # pinned actions
    for no, l in lines:
        m = RE_USES.match(l)
        if not m:
            continue
        target = m.group(1).strip("'\"")
        if target.startswith("./"):
            continue
        if target.startswith("docker://"):
            if not RE_DOCKER_PINNED.match(target):
                r.add(name, "pinned-action", f"image not pinned by digest: {target}")
            continue
        if not RE_PINNED.search(target):
            r.add(name, "pinned-action", f"action not pinned (exact version vX.Y.Z or 40-character SHA): {target}")
        if re.match(r"(dtolnay/rust-toolchain|actions-rs/toolchain|actions-rust-lang/setup-rust-toolchain)\b", target):
            r.add(name, "toolchain", f"the toolchain comes from rust-toolchain.toml, not from {target}")

    # permissions
    perms = workflow_permissions(lines)
    if perms is None:
        r.add(name, "permissions", "`permissions:` missing at workflow level")
    elif isinstance(perms, str):
        r.add(name, "permissions", f"`permissions: {perms}`: write an explicit block")
    elif name in ("ci.yml", "nuit.yml"):
        if perms != {"contents": "read"}:
            r.add(name, "permissions", f"only `contents: read` is allowed, found: {perms}")
    else:
        allowed_perms = {"contents": {"read", "write"}, "id-token": {"write"}}
        for k, v in perms.items():
            if k not in allowed_perms or v not in allowed_perms[k]:
                r.add(name, "permissions", f"permission not allowed for the release: {k}: {v}")
    if name in ("ci.yml", "nuit.yml"):
        for no, l in lines:
            if re.match(r"^\s+[A-Za-z-]+:\s*write(-all)?\s*$", l) or "write-all" in l:
                r.add(name, "permissions", f"write permission forbidden: {l.strip()}")
    if name == "release.yml":
        for jid, body in jobs.items():
            ch = job_fields(body)
            pj = permissions_block(*ch["permissions"]) if "permissions" in ch else None
            if jid == "construire" and pj != {"contents": "read"}:
                r.add(name, "permissions", f"the construire job must declare `permissions: contents: read` (found: {pj})")
            if jid == "publier" and (not isinstance(pj, dict) or pj.get("id-token") != "write"):
                r.add(name, "permissions", f"the publier job signs keylessly: it must declare `id-token: write` (found: {pj})")
            if jid != "construire" and isinstance(pj, dict):
                for k, v in pj.items():
                    if k not in ("contents", "id-token") or v not in ("read", "write"):
                        r.add(name, "permissions", f"permission not allowed in job {jid}: {k}: {v}")

    # self-hosted: the if: of the job rejects PRs from third-party repositories
    has_pr = bool(re.search(r"(?m)^\s*pull_request:", flat))
    for jid, body in jobs.items():
        ch = job_fields(body)
        runs_on = " ".join([ch.get("runs-on", ("", []))[0]] + [l for _, l in ch.get("runs-on", ("", []))[1]])
        if "${{" in runs_on and CONDITION_FORK not in ch.get("if", ("", []))[0]:
            for m in RE_EXPR.finditer(runs_on):
                if not re.match(r"^\s*matrix\.[A-Za-z0-9_-]+\s*$", m.group(1)):
                    r.add(name, "self-hosted", f"runs-on computed by an unguarded expression in job {jid}: {runs_on.strip()}")
        if "self-hosted" not in runs_on:
            continue
        if name == "release.yml":
            r.add(name, "self-hosted", f"job {jid} must not run on self-hosted")
        elif has_pr:
            cond = ch.get("if", ("", []))[0]
            if CONDITION_FORK not in cond or CONDITION_PUSH not in cond:
                r.add(
                    name,
                    "self-hosted",
                    f"the if: of the self-hosted job {jid} must contain `{CONDITION_PUSH} || {CONDITION_FORK}` (found: {cond or 'none'})",
                )

    # secrets
    if re.search(r"toJSON\(\s*secrets|secrets\s*\[|\$\{\{\s*secrets\s*\}\}", flat):
        r.add(name, "secret", "reading `secrets` as a whole is forbidden")
    allowed_lines = set()
    if name == "nuit.yml":
        for steps in steps_by_job.values():
            for e in steps:
                if any("avec-banc.sh" in l for l in run_lines(e)) and "env" in e:
                    allowed_lines.update(no for no, _ in e["env"][1])
    for no, l in lines:
        for m in RE_SECRET.finditer(l):
            secret = m.group(1)
            if secret == "GITHUB_TOKEN":
                continue
            if name != "nuit.yml" or not RE_SECRET_NIGHT.match(secret):
                r.add(name, "secret", f"secret forbidden in {name}: {secret}")
            elif not RE_ENV_SECRET.match(l):
                r.add(name, "secret", f"{secret} must be read through `env:` (NAME: ${{{{ secrets.{secret} }}}}): {l.strip()}")
            elif no not in allowed_lines:
                r.add(name, "secret", f"{secret} must be in the env: of a step that runs avec-banc.sh (line {no})")
        if name == "nuit.yml" and not RE_ENV_SECRET.match(l):
            if re.search(r"NOS_(BANC|SIM)_[A-Z0-9_]*(MOT_DE_PASSE|LICENCE|UTILISATEUR)", l) and RE_SECRET_SHOWN.search(l):
                r.add(name, "secret", f"testbed secret written or displayed: {l.strip()}")

    # tools at a fixed version, downloads, Rust toolchain
    for l in all_run:
        if re.search(r"\bcargo (\+\S+ )?install\b", l) and not re.search(r"--version[ =]\d+\.\d+\.\d+\b", l):
            r.add(name, "pinned-tool", f"`cargo install` without an exact --version: {l}")
        m = re.search(r"\bpip3? install\b(.*)$", l)
        if m:
            without_version = [x for x in m.group(1).split() if not x.startswith("-") and not re.fullmatch(r"[A-Za-z0-9_.-]+==\S+", x)]
            if without_version:
                r.add(name, "pinned-tool", f"`pip install` without an exact version (==) for {', '.join(without_version)}: {l}")
        if re.search(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", l):
            r.add(name, "pinned-tool", f"download executed without a check: {l}")
        if re.search(r"\brustup (default|update|override)\b", l) or re.search(r"\brustup toolchain install\s+(stable|beta|nightly(?!-\d))\b", l):
            r.add(name, "toolchain", f"Rust toolchain not pinned by rust-toolchain.toml: {l}")
        if re.search(r"\bcargo \+(stable|beta)\b", l):
            r.add(name, "toolchain", f"Rust toolchain not pinned: {l}")
    for no, l in lines:
        if re.search(r"\bnightly\b(?!-\d{4}-\d{2}-\d{2})", l):
            r.add(name, "nightly", f"nightly toolchain without a fixed date: {l.strip()}")
        if re.match(r"^\s*toolchain:\s*['\"]?(stable|beta|nightly)", l):
            r.add(name, "toolchain", f"Rust toolchain not pinned: {l.strip()}")


def main(argv: List[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    folder = argv[0]
    if not os.path.isdir(folder):
        print(f"verifier_workflows.py: folder missing: {folder}", file=sys.stderr)
        return 2
    r = Report()
    absent = []
    for name in FILES:
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            absent.append(name)
            continue
        with open(path, "r", encoding="utf-8") as f:
            check_file(name, f.read(), r)
    if absent:
        print(f"verifier_workflows.py: workflow missing: {', '.join(absent)}", file=sys.stderr)
        return 2
    for l in r.lines:
        print(l)
    if r.lines:
        print(f"FAILURE: {len(r.lines)} violation(s)")
        return 1
    print("OK: ci.yml, nuit.yml and release.yml are compliant.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
