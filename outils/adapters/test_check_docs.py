"""Tests of the adapter documentation checker (WP1130)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent

_spec = importlib.util.spec_from_file_location("check_docs", HERE / "check_docs.py")
assert _spec is not None and _spec.loader is not None
check_docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_docs)

GOOD = "# Title\n\nThis page is written in plain English.\n\n```yaml\nname: example\nitems: [1, 2]\n```\n"


@pytest.fixture
def docs(tmp_path: Path) -> Path:
    for name in check_docs.DOCUMENTS:
        (tmp_path / name).write_text(GOOD, encoding="utf-8")
    return tmp_path


def messages(docs: Path, forbidden: Path | None = None) -> list[str]:
    return [str(p) for p in check_docs.check_docs(docs, forbidden if forbidden else docs / "none.txt")]


def test_good_documents_pass(docs: Path) -> None:
    assert messages(docs) == []
    assert check_docs.main([str(docs), "--forbidden", str(docs / "none.txt")]) == 0


def test_missing_file_is_reported(docs: Path) -> None:
    (docs / "security.md").unlink()
    found = messages(docs)
    assert len(found) == 1 and "security.md" in found[0] and "missing" in found[0]


def test_empty_file_is_reported(docs: Path) -> None:
    (docs / "protocol-v1.md").write_text("  \n", encoding="utf-8")
    assert any("empty" in m for m in messages(docs))


def test_bad_yaml_block_is_reported_with_its_line(docs: Path) -> None:
    (docs / "transactions.md").write_text("Intro\n\n```yaml\nkey: [unclosed\n```\n", encoding="utf-8")
    found = messages(docs)
    assert len(found) == 1 and "YAML" in found[0] and "transactions.md:4" in found[0]


def test_other_languages_blocks_are_not_loaded_as_yaml(docs: Path) -> None:
    (docs / "transactions.md").write_text("```python\nkey: [unclosed\n```\n\n```yml\na: 1\n```\n", encoding="utf-8")
    assert messages(docs) == []


def test_multi_document_yaml_loads(docs: Path) -> None:
    (docs / "transactions.md").write_text("```yaml\na: 1\n---\nb: 2\n```\n", encoding="utf-8")
    assert messages(docs) == []


def test_broken_relative_link_is_reported(docs: Path) -> None:
    (docs / "security.md").write_text("See [the guide](missing.md) now.\n", encoding="utf-8")
    found = messages(docs)
    assert len(found) == 1 and "broken link" in found[0] and "missing.md" in found[0]


def test_good_links_are_accepted(docs: Path) -> None:
    (docs / "security.md").write_text(
        "See [a](protocol-v1.md), [b](protocol-v1.md#section), [c](#local) and [d](https://example.org/x).\n",
        encoding="utf-8",
    )
    assert messages(docs) == []


def test_link_in_code_span_is_ignored(docs: Path) -> None:
    (docs / "security.md").write_text("Write `[text](nowhere.md)` like this.\n", encoding="utf-8")
    assert messages(docs) == []


@pytest.mark.parametrize("marker", ["TODO", "FIXME"])
def test_markers_are_reported(docs: Path, marker: str) -> None:
    (docs / "security.md").write_text(f"Text\n\n{marker}: finish this\n", encoding="utf-8")
    found = messages(docs)
    assert len(found) == 1 and "marker" in found[0] and "security.md:3" in found[0]


def test_forbidden_name_is_reported_whole_word_case_insensitive(docs: Path, tmp_path: Path) -> None:
    names = tmp_path / "names.txt"
    names.write_text("# a comment\n\nAcmeNet\n", encoding="utf-8")
    (docs / "security.md").write_text("We thank acmenet for this.\nAcmeNetwork is fine.\n", encoding="utf-8")
    found = messages(docs, names)
    assert len(found) == 1 and "security.md:1" in found[0] and "forbidden" in found[0]


def test_forbidden_name_is_also_found_in_code_blocks(docs: Path, tmp_path: Path) -> None:
    names = tmp_path / "names.txt"
    names.write_text("secretword\n", encoding="utf-8")
    (docs / "security.md").write_text("```text\nsecretword\n```\n", encoding="utf-8")
    assert len(messages(docs, names)) == 1


def test_empty_forbidden_file_forbids_nothing(docs: Path, tmp_path: Path) -> None:
    names = tmp_path / "names.txt"
    names.write_text("", encoding="utf-8")
    assert messages(docs, names) == []


def test_french_prose_is_reported(docs: Path) -> None:
    (docs / "security.md").write_text("Les adaptateurs sont dans le paquet avec une règle.\n", encoding="utf-8")
    found = messages(docs)
    assert len(found) == 1 and "French" in found[0]


def test_french_in_code_is_not_reported(docs: Path) -> None:
    (docs / "security.md").write_text(
        "Run `equipement r1 sync-from` first.\n\n```text\nles sont avec\n```\n", encoding="utf-8"
    )
    assert messages(docs) == []


def test_upper_case_acronyms_are_not_french(docs: Path) -> None:
    (docs / "security.md").write_text("Weak algorithms are MD5, SHA-1 and DES.\n", encoding="utf-8")
    assert messages(docs) == []


def test_main_exit_codes(docs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    none = str(docs / "none.txt")
    (docs / "security.md").write_text("TODO\n", encoding="utf-8")
    assert check_docs.main([str(docs), "--forbidden", none]) == 1
    assert "security.md:1" in capsys.readouterr().out
    assert check_docs.main([str(tmp_path / "absent"), "--forbidden", none]) == 2


def test_forbidden_list_ignores_comments_and_blank_lines(tmp_path: Path) -> None:
    names = tmp_path / "n.txt"
    names.write_text("one # trailing\n\n# only a comment\ntwo\n", encoding="utf-8")
    assert check_docs.load_forbidden(names) == ["one", "two"]
    assert check_docs.load_forbidden(tmp_path / "absent.txt") == []


def test_the_shipped_forbidden_file_holds_no_real_name_syntax_error() -> None:
    names = check_docs.load_forbidden(HERE / "forbidden_names.txt")
    assert all(name == name.strip() and name for name in names)


def test_repository_documents_pass() -> None:
    problems = check_docs.check_docs(REPOSITORY / "adapters" / "docs")
    assert [str(p) for p in problems] == []
