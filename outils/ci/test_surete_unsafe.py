"""Tests for surete_unsafe.py."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import surete_unsafe as su  # noqa: E402


def _tree(tmp_path, files):
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


def test_slashes_in_string_do_not_hide_unsafe(tmp_path):
    _tree(tmp_path, {"src/a.rs": 'fn f() { let _u = "http://x"; unsafe { g() } }\n'})
    faults = su.check(str(tmp_path / "src"), [str(tmp_path / "src/binding.rs")])
    assert len(faults) == 1 and "outside the binding file" in faults[0]


def test_unsafe_in_comments_and_strings_is_not_code(tmp_path):
    body = ('// unsafe here\n/* unsafe\n unsafe */\nfn f() { let _s = "unsafe"; let _r = r#"unsafe"#; '
            "let _c = 'a'; }\n")
    _tree(tmp_path, {"src/a.rs": body})
    assert su.check(str(tmp_path / "src"), []) == []


def test_same_file_name_elsewhere_is_rejected(tmp_path):
    ok = "// SAFETY: fine\nunsafe fn f() {}\n"
    _tree(tmp_path, {"src/binding.rs": ok, "src/sub/binding.rs": ok})
    faults = su.check(str(tmp_path / "src"), [str(tmp_path / "src/binding.rs")])
    assert len(faults) == 1 and "sub" in faults[0]


def test_allowed_file_needs_safety_comment(tmp_path):
    _tree(tmp_path, {"src/binding.rs": "unsafe fn f() {}\n"})
    faults = su.check(str(tmp_path / "src"), [str(tmp_path / "src/binding.rs")])
    assert len(faults) == 1 and "SAFETY" in faults[0]