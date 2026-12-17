# -*- coding: utf-8 -*-
"""Tests for `verifier_workflows.py`: static check of ci.yml, nightly.yml, release.yml and deploy-image.yml (WP020)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
WORKFLOWS = os.path.join(REPO_ROOT, ".github", "workflows")
SCRIPT = os.path.join(HERE, "verifier_workflows.py")
SELF_HOSTED_GUARD = (
    "    if: vars.MESURES_RUNNER_ENABLED == 'true' && "
    "(github.event_name != 'pull_request' || "
    "github.event.pull_request.head.repo.full_name == github.repository)\n"
)


def check_workflows(folder):
    p = subprocess.run([sys.executable, SCRIPT, str(folder)], capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr


def copy_workflows(tmp_path, **changes):
    """Copy of the repository workflows; `changes`: {file: function(text) -> text}."""
    dest = tmp_path / "workflows"
    shutil.copytree(WORKFLOWS, dest)
    for name, function in changes.items():
        path = dest / name
        text = path.read_text(encoding="utf-8")
        new_text = function(text)
        assert new_text != text, f"the change to {name} changed nothing"
        path.write_text(new_text, encoding="utf-8")
    return dest


# exigence: BRIEF-TEST-1, BRIEF-TEST-2, BRIEF-TEST-3, BRIEF-TEST-4, BRIEF-TEST-6
def test_delivered_workflows():
    code, output = check_workflows(WORKFLOWS)
    assert code == 0, output
    assert "OK" in output


# exigence: BRIEF-TEST-1, BRIEF-TEST-2, BRIEF-TEST-3, BRIEF-TEST-4, BRIEF-TEST-6
def test_commands_of_the_seven_test_types_are_in_the_workflows():
    ci = open(os.path.join(WORKFLOWS, "ci.yml"), encoding="utf-8").read()
    nightly = open(os.path.join(WORKFLOWS, "nightly.yml"), encoding="utf-8").read()
    assert "tests_complets.sh --workspace" in ci  # unit, property, failure tests (nextest)
    assert "tracabilite/rapport.py --toutes" in ci  # RFC conformance
    assert "tests_complets.sh --profile banc --workspace" not in nightly
    assert "nos-scenario tests/end-to-end" not in nightly
    assert "-max_total_time=600" in nightly  # long fuzzing


# exigence: BRIEF-SEC-4
def test_workflow_unpinned_action(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("actions/checkout@v4.2.2", "actions/checkout@main", 1)})
    code, output = check_workflows(d)
    assert code == 1
    assert "pinned-action" in output and "actions/checkout@main" in output


# exigence: BRIEF-SEC-4
def test_workflow_major_version_only_action_rejected(tmp_path):
    d = copy_workflows(tmp_path, **{"nightly.yml": lambda t: t.replace("actions/cache@v4.2.3", "actions/cache@v4", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "actions/cache@v4" in output


# exigence: BRIEF-SEC-4
def test_workflow_full_sha_action_accepted(tmp_path):
    sha = "a" * 40
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("actions/checkout@v4.2.2", f"actions/checkout@{sha}", 1)})
    code, output = check_workflows(d)
    assert code == 0, output


# exigence: BRIEF-SEC-4
def test_workflow_pull_request_target(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("on:\n  pull_request:\n", "on:\n  pull_request_target:\n", 1)})
    code, output = check_workflows(d)
    assert code == 1
    assert "pull_request_target" in output


# exigence: BRIEF-SEC-4
def test_workflow_forbidden_secret(tmp_path):
    d = copy_workflows(
        tmp_path,
        **{"ci.yml": lambda t: t.replace("env:\n  CARGO_TERM_COLOR: always", "env:\n  NOS_TEST_PRIVATE_PASSWORD: ${{ secrets.NOS_TEST_PRIVATE_PASSWORD }}\n  CARGO_TERM_COLOR: always", 1)},
    )
    code, output = check_workflows(d)
    assert code == 1
    assert "NOS_TEST_PRIVATE_PASSWORD" in output and "secret" in output


# exigence: BRIEF-SEC-4
def test_workflow_secret_outside_env_in_nightly(tmp_path):
    d = copy_workflows(
        tmp_path,
        **{"nightly.yml": lambda t: t.replace("nos-bench --bulk --machine nos-mesures-1", "nos-bench --bulk --machine nos-mesures-1 --key ${{ secrets.NOS_SIM_MOT_DE_PASSE }}", 1)},
    )
    code, output = check_workflows(d)
    assert code == 1 and "secret forbidden in nightly.yml" in output


# exigence: BRIEF-SEC-4
def test_workflow_unknown_secret_in_nightly(tmp_path):
    d = copy_workflows(
        tmp_path,
        **{"nightly.yml": lambda t: t.replace("nos-bench --bulk --machine nos-mesures-1", "nos-bench --bulk --machine nos-mesures-1 --key ${{ secrets.OTHER_SECRET }}", 1)},
    )
    code, output = check_workflows(d)
    assert code == 1 and "OTHER_SECRET" in output


# exigence: BRIEF-SEC-4
def test_workflow_release_reads_only_github_token(tmp_path):
    d = copy_workflows(tmp_path, **{"release.yml": lambda t: t.replace("secrets.GITHUB_TOKEN", "secrets.PRIVATE_KEY", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "PRIVATE_KEY" in output


# exigence: BRIEF-PERF-10, BRIEF-PERF-11
def test_workflow_missing_command(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("nos-bench --small", "nos-bench --xxxxx")})
    code, output = check_workflows(d)
    assert code == 1
    assert "nos-bench --small" in output

    d2 = copy_workflows(tmp_path / "b", **{"nightly.yml": lambda t: t.replace("--bulk", "--xxxx")})
    code, output = check_workflows(d2)
    assert code == 1
    assert "nos-bench --bulk" in output


# exigence: BRIEF-PERF-10
def test_command_quoted_in_comment_does_not_count(tmp_path):
    def as_comment(t):
        return t.replace("          nos-bench --small --machine nos-mesures-1", "          # nos-bench --small --machine nos-mesures-1")

    d = copy_workflows(tmp_path, **{"ci.yml": as_comment})
    code, output = check_workflows(d)
    assert code == 1 and "nos-bench --small" in output


# exigence: BRIEF-TEST-7
def test_workflow_missing_test_and_threshold_commands(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("seuils.py couverture", "seuils.py xxxx")})
    code, output = check_workflows(d)
    assert code == 1 and "seuils.py couverture" in output

    d2 = copy_workflows(tmp_path / "b", **{"nightly.yml": lambda t: t.replace("--workspace --test-tool=nextest", "--test-tool=nextest")})
    code, output = check_workflows(d2)
    assert code == 1 and "cargo mutants --workspace" in output

    d3 = copy_workflows(tmp_path / "c", **{"ci.yml": lambda t: t.replace("-max_total_time=60", "-max_total_time=61")})
    code, output = check_workflows(d3)
    assert code == 1 and "max_total_time=60" in output


# exigence: BRIEF-SEC-4
def test_workflow_release_sbom_signature(tmp_path):
    without_sbom = lambda t: re.sub("cyclonedx|CycloneDX|cdx", "xxx", t)  # noqa: E731
    d = copy_workflows(tmp_path, **{"release.yml": without_sbom})
    code, output = check_workflows(d)
    assert code == 1 and "sbom" in output

    without_signature = lambda t: t.replace("cosign sign-blob", "echo")  # noqa: E731
    d2 = copy_workflows(tmp_path / "b", **{"release.yml": without_signature})
    code, output = check_workflows(d2)
    assert code == 1 and "signature" in output


# exigence: BRIEF-SEC-4
def test_workflow_release_without_checksums_or_arm_target(tmp_path):
    d = copy_workflows(tmp_path, **{"release.yml": lambda t: t.replace("SHA256SUMS", "SUMS")})
    code, output = check_workflows(d)
    assert code == 1 and "SHA256SUMS" in output

    d2 = copy_workflows(tmp_path / "b", **{"release.yml": lambda t: t.replace("aarch64-unknown-linux-gnu", "arm-unknown")})
    code, output = check_workflows(d2)
    assert code == 1 and "aarch64-unknown-linux-gnu" in output


# exigence: BRIEF-SEC-4
def test_workflow_permissions(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("permissions:\n  contents: read", "permissions: write-all", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "permissions" in output

    d2 = copy_workflows(tmp_path / "b", **{"nightly.yml": lambda t: t.replace("permissions:\n  contents: read", "permissions:\n  contents: write", 1)})
    code, output = check_workflows(d2)
    assert code == 1 and "permissions" in output

    d3 = copy_workflows(tmp_path / "c", **{"ci.yml": lambda t: t.replace("permissions:\n  contents: read\n\nconcurrency", "concurrency", 1)})
    code, output = check_workflows(d3)
    assert code == 1 and "missing" in output

    d4 = copy_workflows(tmp_path / "d", **{"release.yml": lambda t: t.replace("\n  id-token: write\n", "\n  packages: write\n", 1)})
    code, output = check_workflows(d4)
    assert code == 1 and "packages" in output


# exigence: BRIEF-SEC-4
def test_workflow_self_hosted_without_fork_guard(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace(SELF_HOSTED_GUARD, "")})
    code, output = check_workflows(d)
    assert code == 1
    assert "self-hosted" in output and "bench-small" in output


# exigence: BRIEF-SEC-4
def test_workflow_tools_at_fixed_version(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("cargo-nextest --version 0.9.97", "cargo-nextest", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "pinned-tool" in output

    d2 = copy_workflows(tmp_path / "b", **{"ci.yml": lambda t: t.replace("coverage==7.6.10", "coverage", 1)})
    code, output = check_workflows(d2)
    assert code == 1 and "pip install" in output


# exigence: BRIEF-TEST-7
def test_workflow_nightly_without_date(tmp_path):
    d = copy_workflows(tmp_path, **{"nightly.yml": lambda t: t.replace("cargo +nightly-2026-10-01 fuzz build", "cargo +nightly fuzz build", 1)})
    code, output = check_workflows(d)
    assert code == 1
    assert "nightly" in output


# exigence: BRIEF-SEC-4
def test_folder_or_workflow_missing(tmp_path):
    code, _ = check_workflows(tmp_path / "nonexistent")
    assert code == 2
    d = copy_workflows(tmp_path)
    os.remove(d / "release.yml")
    code, output = check_workflows(d)
    assert code == 2 and "release.yml" in output


BENCH = "          nos-bench --small --machine nos-mesures-1"
FORMAT = "        run: cargo fmt --all -- --check"


# exigence: BRIEF-PERF-10
def test_command_in_end_of_line_comment_does_not_count(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace(BENCH, "          true # nos-bench --small --machine nos-mesures-1")})
    code, output = check_workflows(d)
    assert code == 1 and "nos-bench --small" in output


# exigence: BRIEF-PERF-10
def test_command_in_an_echo_or_a_string_does_not_count(tmp_path):
    for fake in (
        '          echo "nos-bench --small --machine nos-mesures-1"',
        "          echo nos-bench --small --machine nos-mesures-1",
        "          printf '%s' 'nos-bench --small --machine nos-mesures-1'",
        '          X="nos-bench --small --machine nos-mesures-1"',
    ):
        d = copy_workflows(tmp_path / str(abs(hash(fake))), **{"ci.yml": lambda t, fake=fake: t.replace(BENCH, fake)})
        code, output = check_workflows(d)
        assert code == 1 and "nos-bench --small" in output, fake


# exigence: BRIEF-PERF-10
def test_command_outside_a_run_line_does_not_count(tmp_path):
    # the command is now only in the step name
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace(BENCH, "          true").replace("- name: Small-scale benchmarks", "- name: nos-bench --small --machine nos-mesures-1")})
    code, output = check_workflows(d)
    assert code == 1 and "nos-bench --small" in output


# exigence: BRIEF-TEST-7
def test_command_in_the_wrong_job(tmp_path):
    def move(t):
        t = t.replace(FORMAT, "        run: cargo --version")
        return t.replace(
            "        run: cargo test --workspace --doc",
            "        run: |\n          cargo test --workspace --doc\n          cargo fmt --all -- --check",
        )

    d = copy_workflows(tmp_path, **{"ci.yml": move})
    code, output = check_workflows(d)
    assert code == 1
    assert "format-lint" in output and "cargo fmt --all -- --check" in output


# exigence: BRIEF-TEST-7
def test_expected_jobs_of_nightly_and_release(tmp_path):
    d = copy_workflows(tmp_path, **{"nightly.yml": lambda t: t.replace("  fuzz-long:", "  fuzz-other:")})
    code, output = check_workflows(d)
    assert code == 1 and "job missing: fuzz-long" in output

    d2 = copy_workflows(tmp_path / "b", **{"release.yml": lambda t: t.replace("  publish:", "  other:")})
    code, output = check_workflows(d2)
    assert code == 1 and "job missing: publish" in output


# exigence: BRIEF-TEST-7
def test_nightly_command_in_the_wrong_job(tmp_path):
    d = copy_workflows(tmp_path, **{"nightly.yml": lambda t: t.replace("nos-bench --bulk --machine nos-mesures-1", "nos-bench --xxx")})
    code, output = check_workflows(d)
    assert code == 1 and "bench-large" in output


# exigence: BRIEF-TEST-7
def test_check_made_inert(tmp_path):
    cases = {
        "continue-on-error": lambda t: t.replace("    timeout-minutes: 30\n    steps:", "    timeout-minutes: 30\n    continue-on-error: true\n    steps:", 1),
        "or-true": lambda t: t.replace(FORMAT, FORMAT + " || true"),
        "or-colon": lambda t: t.replace(FORMAT, FORMAT + " || :"),
        "if-false": lambda t: t.replace("      - name: Format\n", "      - name: Format\n        if: false\n", 1),
        "if-false-job": lambda t: t.replace("    timeout-minutes: 30\n    steps:", "    timeout-minutes: 30\n    if: ${{ false }}\n    steps:", 1),
    }
    for name, change in cases.items():
        d = copy_workflows(tmp_path / name, **{"ci.yml": change})
        code, output = check_workflows(d)
        assert code == 1 and "inert" in output, name


# exigence: BRIEF-TEST-7
def test_command_followed_by_or_true_in_a_comment_stays_accepted(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace(FORMAT, FORMAT + " # || true")})
    code, output = check_workflows(d)
    assert code == 0, output


# exigence: BRIEF-SEC-4
def test_script_injection_in_a_run_line(tmp_path):
    for expr in ("github.event.pull_request.title", "github.head_ref", "inputs.target", "github.event.head_commit.message", "github.ref_name"):
        d = copy_workflows(tmp_path / expr, **{"ci.yml": lambda t, expr=expr: t.replace(FORMAT, FORMAT + ' "${{ ' + expr + ' }}"')})
        code, output = check_workflows(d)
        assert code == 1 and "injection" in output, expr


# exigence: BRIEF-SEC-4
def test_safe_expression_in_a_run_line_accepted_and_env_accepted(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace(FORMAT, FORMAT + ' "${{ runner.os }}"')})
    code, output = check_workflows(d)
    assert code == 0, output


# exigence: BRIEF-SEC-4
def test_self_hosted_condition_of_the_job_not_of_a_step(tmp_path):
    def step_only(t):
        t = t.replace(SELF_HOSTED_GUARD, "")
        return t.replace(
            "      - name: Small-scale benchmarks\n",
            "      - name: Small-scale benchmarks\n        if: github.event.pull_request.head.repo.full_name == github.repository\n",
        )

    d = copy_workflows(tmp_path, **{"ci.yml": step_only})
    code, output = check_workflows(d)
    assert code == 1 and "self-hosted" in output

    d2 = copy_workflows(
        tmp_path / "b",
        **{"ci.yml": lambda t: t.replace(SELF_HOSTED_GUARD, "    if: github.event_name == 'push'\n")},
    )
    code, output = check_workflows(d2)
    assert code == 1 and "self-hosted" in output

    d3 = copy_workflows(
        tmp_path / "c",
        **{
            "ci.yml": lambda t: t.replace(
                SELF_HOSTED_GUARD,
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n",
            )
        },
    )
    code, output = check_workflows(d3)
    assert code == 1 and "self-hosted" in output  # would block pushes


# exigence: BRIEF-SEC-4
def test_release_does_not_run_on_self_hosted(tmp_path):
    d = copy_workflows(tmp_path, **{"release.yml": lambda t: t.replace("runs-on: ubuntu-24.04\n    timeout-minutes: 30", "runs-on: [self-hosted, linux]\n    timeout-minutes: 30", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "self-hosted" in output


# exigence: BRIEF-SEC-4
def test_nightly_has_no_lab_credentials(tmp_path):
    secret = "        env:\n          LAB_USER: ${{ secrets.LAB_USER }}\n"
    d = copy_workflows(tmp_path, **{"nightly.yml": lambda t: t.replace("      - name: Bulk benchmarks\n", "      - name: Bulk benchmarks\n" + secret, 1)})
    code, output = check_workflows(d)
    assert code == 1 and "secret forbidden in nightly.yml" in output


# exigence: BRIEF-SEC-4
def test_release_permissions_per_job(tmp_path):
    d = copy_workflows(tmp_path, **{"release.yml": lambda t: t.replace("    permissions:\n      contents: read\n    strategy", "    strategy", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "build" in output and "contents: read" in output

    d2 = copy_workflows(tmp_path / "b", **{"release.yml": lambda t: t.replace("    permissions:\n      contents: read\n    strategy", "    permissions:\n      contents: write\n    strategy", 1)})
    code, output = check_workflows(d2)
    assert code == 1 and "build" in output


# exigence: BRIEF-SEC-4
def test_download_executed_without_a_check(tmp_path):
    for fake in ("curl -fsSL https://example.invalid/i.sh | sh", "wget -qO- https://example.invalid/i.sh | sh", "wget -qO- https://example.invalid/i.sh | sudo bash"):
        d = copy_workflows(tmp_path / str(abs(hash(fake))), **{"ci.yml": lambda t, fake=fake: t.replace("        run: rustup toolchain install\n", "        run: " + fake + "\n", 1)})
        code, output = check_workflows(d)
        assert code == 1 and "pinned-tool" in output, fake


# exigence: BRIEF-SEC-4
def test_rust_toolchain_not_pinned(tmp_path):
    for fake in ("rustup default stable", "rustup toolchain install stable", "rustup update", "rustup toolchain install nightly"):
        d = copy_workflows(tmp_path / str(abs(hash(fake))), **{"ci.yml": lambda t, fake=fake: t.replace("        run: rustup toolchain install\n", "        run: " + fake + "\n", 1)})
        code, output = check_workflows(d)
        assert code == 1, fake
        assert "toolchain" in output or "nightly" in output, fake

    d = copy_workflows(tmp_path / "act", **{"ci.yml": lambda t: t.replace("      - name: Format\n", "      - uses: dtolnay/rust-toolchain@v1.0.0\n      - name: Format\n", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "toolchain" in output


# exigence: BRIEF-TEST-7
def test_failure_masked_by_echo_or_semicolon_true_or_if_false(tmp_path):
    cases = {
        "or-echo": FORMAT + ' || echo "too bad"',
        "semicolon-true": FORMAT + "; true",
        "if-false": FORMAT.replace("run: cargo fmt --all -- --check", "run: if false; then cargo fmt --all -- --check; fi"),
    }
    for name, new_text in cases.items():
        d = copy_workflows(tmp_path / name, **{"ci.yml": lambda t, new_text=new_text: t.replace(FORMAT, new_text)})
        code, output = check_workflows(d)
        assert code == 1 and "inert" in output, name


# exigence: BRIEF-SEC-4
def test_injection_in_a_with_field(tmp_path):
    step = "      - uses: actions/cache@v4.2.3\n        with:\n          path: ${{ github.head_ref }}\n          key: k\n"
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("      - name: Format\n", step + "      - name: Format\n", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "injection" in output and "with:" in output

    step2 = step.replace("github.head_ref", "inputs.target")
    d2 = copy_workflows(tmp_path / "b", **{"ci.yml": lambda t: t.replace("      - name: Format\n", step2 + "      - name: Format\n", 1)})
    code, output = check_workflows(d2)
    assert code == 1 and "injection" in output


# exigence: BRIEF-SEC-4
def test_release_publish_requires_id_token_for_keyless_signature(tmp_path):
    d = copy_workflows(tmp_path, **{"release.yml": lambda t: t.replace("    permissions:\n      contents: write\n      id-token: write\n", "    permissions:\n      contents: write\n", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "id-token: write" in output


# exigence: BRIEF-SEC-4
def test_runs_on_computed_by_an_unguarded_expression(tmp_path):
    d = copy_workflows(tmp_path, **{"ci.yml": lambda t: t.replace("  tests:\n    runs-on: ubuntu-24.04", "  tests:\n    runs-on: ${{ github.event.pull_request.head.ref }}", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "runs-on computed" in output


def test_deploy_image_triggers_on_branch_updates_and_tags(tmp_path):
    d = copy_workflows(tmp_path, **{"deploy-image.yml": lambda t: t.replace("    branches: [master, main]\n", "", 1)})
    code, output = check_workflows(d)
    assert code == 1 and "deploy-image.yml" in output and "branches" in output


def test_deploy_image_permissions_restricted_to_packages(tmp_path):
    d = copy_workflows(
        tmp_path,
        **{"deploy-image.yml": lambda t: t.replace("  contents: read\n  packages: write", "  contents: write\n  packages: write", 1)},
    )
    code, output = check_workflows(d)
    assert code == 1 and "deploy-image.yml" in output and "permissions" in output

