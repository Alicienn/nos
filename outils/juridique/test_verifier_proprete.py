"""Tests for the generic publication checker."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import verifier_proprete as checker


def write(root: Path, rel: str, content: str = "text\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_normal_project_text_is_allowed(tmp_path: Path) -> None:
    write(tmp_path, "src/module.rs", "pub fn value() -> u8 { 1 }\n")
    assert checker.check_file(tmp_path, "src/module.rs") is None


@pytest.mark.parametrize("rel", [".private/item.txt", ".private/nested/item.bin"])
def test_machine_local_root_is_rejected(tmp_path: Path, rel: str) -> None:
    write(tmp_path, rel)
    violation = checker.check_file(tmp_path, rel)
    assert violation is not None and violation[1] == "path-local"


@pytest.mark.parametrize("rel", ["artifact.jar", "output.bin", "bundle.tar.gz", "cache.pyc"])
def test_opaque_artifacts_require_review(tmp_path: Path, rel: str) -> None:
    write(tmp_path, rel)
    violation = checker.check_file(tmp_path, rel)
    assert violation is not None and violation[1] == "path-archive"


@pytest.mark.parametrize("rel", ["identity.pem", "identity.key", "identity.p12"])
def test_key_containers_are_rejected(tmp_path: Path, rel: str) -> None:
    write(tmp_path, rel)
    violation = checker.check_file(tmp_path, rel)
    assert violation is not None and violation[1] == "path-key"


def test_private_key_content_is_rejected(tmp_path: Path) -> None:
    marker = "-----BEGIN " + "PRIVATE KEY-----\n"
    write(tmp_path, "notes.txt", marker + "example\n")
    violation = checker.check_file(tmp_path, "notes.txt")
    assert violation is not None and violation[1] == "private-key"


def test_decompiler_output_is_rejected(tmp_path: Path) -> None:
    write(tmp_path, "generated.txt", "Decompiled by an example decompiler\n")
    violation = checker.check_file(tmp_path, "generated.txt")
    assert violation is not None and violation[1] == "decompilation-output"


def test_authorization_requires_a_justification(tmp_path: Path) -> None:
    write(tmp_path, "outils/juridique/autorisations.txt", "artifact.bin\n")
    with pytest.raises(checker.UsageError):
        checker.load_authorizations(tmp_path)


def test_reviewed_authorization_skips_a_path(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    write(tmp_path, "artifact.bin")
    write(tmp_path, "outils/juridique/autorisations.txt", "artifact.bin | reviewed fixture\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    assert checker.check_all(tmp_path, False) == []


def test_copy_review_uses_only_generic_local_root(tmp_path: Path) -> None:
    words = "one two three four five six seven eight nine ten eleven twelve"
    write(tmp_path, ".private/reference/source.txt", words + " thirteen\n")
    target = write(tmp_path, "review/target.txt", words + " different\n")
    violations = checker.check_copy(tmp_path, [str(target)])
    assert len(violations) == 1
    assert violations[0][1] == "copy-12-words"


def test_missing_local_reference_is_an_explicit_usage_error(tmp_path: Path) -> None:
    target = write(tmp_path, "review/target.txt")
    with pytest.raises(checker.UsageError, match="local reference material missing"):
        checker.check_copy(tmp_path, [str(target)])
