"""Tests of rouge.sh, score_mutants.py, mutation_python.py, tests_en_attente.py and tests_complets.sh (WP004).

Each Rust test builds a Cargo mini-workspace in a temporary directory, with a `trial` crate whose public
function does `unimplemented!()`. Compilations share a session target directory.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import mutation_python  # noqa: E402
import rouge  # noqa: E402
import tests_complets  # noqa: E402
import tests_en_attente  # noqa: E402

ROUGE = TOOLS / "rouge.sh"
SCORE = TOOLS / "score_mutants.py"
PENDING = TOOLS / "tests_en_attente.py"
COMPLETE = TOOLS / "tests_complets.sh"


@pytest.fixture(scope="session")
def target(tmp_path_factory):
    return tmp_path_factory.mktemp("target")


class Workspace:
    """Cargo mini-workspace with the `trial` crate."""

    def __init__(self, root: Path, target: Path, proptest: bool = False):
        self.root = root
        self.env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_TERM_COLOR="never")
        (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n')
        crate = root / "crates" / "trial"
        (crate / "src").mkdir(parents=True)
        (crate / "tests").mkdir()
        dev = '\n[dev-dependencies]\nproptest = "1"\n' if proptest else ""
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "trial"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n' + dev
        )
        (crate / "src" / "lib.rs").write_text("pub fn red() -> u32 {\n    unimplemented!()\n}\n")

    def tests(self, name: str, content: str) -> None:
        (self.root / "crates" / "trial" / "tests" / f"{name}.rs").write_text(textwrap.dedent(content))

    def run(self, *args: str, script: Path = ROUGE):
        return subprocess.run(["bash", str(script), *args], cwd=self.root, env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def red(self, name: str = "target"):
        return self.run("-p", "trial", "--test", name)


@pytest.fixture
def workspace(tmp_path, target):
    return Workspace(tmp_path, target)


def output(p) -> str:
    return p.stdout + p.stderr


TWO_REDS = """\
    use trial::red;

    // exigence: BRIEF-TEST-1
    #[test]
    fn first() {
        assert_eq!(red(), 1);
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn second() {
        assert_eq!(red(), 2);
    }
"""


def test_all_red(workspace):
    workspace.tests("target", TWO_REDS)
    p = workspace.red()
    assert p.returncode == 0, output(p)


def test_one_green_test(workspace):
    workspace.tests("target", TWO_REDS.replace("assert_eq!(red(), 2);", "assert!(true);"))
    p = workspace.red()
    assert p.returncode == 1, output(p)
    assert "second" in p.stderr
    assert "first" not in p.stderr


def test_ignored_test(workspace):
    workspace.tests("target", TWO_REDS.replace("#[test]\n    fn second", "#[test]\n    #[ignore]\n    fn second"))
    p = workspace.red()
    assert p.returncode == 1, output(p)
    assert "second" in p.stderr


def test_does_not_compile(workspace):
    workspace.tests("target", TWO_REDS.replace("red()", "trial::missing()", 1))
    p = workspace.red()
    assert p.returncode == 2, output(p)


def test_missing_citation(workspace):
    workspace.tests("target", TWO_REDS.replace("    // exigence: BRIEF-TEST-1\n    #[test]\n    fn second",
                                               "    #[test]\n    fn second"))
    p = workspace.red()
    assert p.returncode == 3, output(p)
    assert "second" in p.stderr
    assert "first" not in p.stderr


def test_na_citation_accepted(workspace):
    workspace.tests("target", TWO_REDS.replace("// exigence: BRIEF-TEST-1",
                                               "// exigence-na: RFC6241-7.5-MUST-3 without SNMP"))
    p = workspace.red()
    assert p.returncode == 0, output(p)


def test_file_without_test(workspace):
    workspace.tests("target", "use trial::red;\n\nfn helper() -> u32 {\n    red()\n}\n")
    p = workspace.red()
    assert p.returncode == 1, output(p)


def test_proptest(tmp_path, target):
    e = Workspace(tmp_path, target, proptest=True)
    e.tests("target", """\
        use trial::red;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig { failure_persistence: None, cases: 4, ..ProptestConfig::default() })]

            // exigence: BRIEF-TEST-2
            #[test]
            fn property(x in 0u32..10) {
                prop_assert_eq!(red(), x);
            }
        }
    """)
    p = e.red()
    assert p.returncode == 0, output(p)


def test_usage(workspace):
    assert workspace.run().returncode == 4
    assert workspace.run("--test", "target").returncode == 4
    assert workspace.run("-p", "trial").returncode == 4
    assert workspace.run("-p", "trial", "--test", "target", "--gizmo").returncode == 4


def test_several_tests_largest_code(workspace):
    workspace.tests("target", TWO_REDS)
    workspace.tests("weak", TWO_REDS.replace("assert_eq!(red(), 2);", "assert!(true);"))
    p = workspace.run("-p", "trial", "--test", "target", "--test", "weak")
    assert p.returncode == 1, output(p)


def test_abrupt_stop(workspace):
    """A test that kills the process: fewer results than announced tests, code 1."""
    workspace.tests("target", """\
        use trial::red;

        // exigence: BRIEF-TEST-1
        #[test]
        fn fast() {
            assert_eq!(red(), 1);
        }

        // exigence: BRIEF-TEST-1
        #[test]
        fn abrupt() {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::process::abort();
        }
    """)
    p = workspace.red()
    assert p.returncode == 1, output(p)
    assert "interrupted" in p.stderr


def test_should_panic_that_panics_is_too_weak(workspace):
    workspace.tests("target", """\
        use trial::red;

        // exigence: BRIEF-TEST-1
        #[test]
        #[should_panic]
        fn panics() {
            red();
        }
    """)
    p = workspace.red()
    assert p.returncode == 1, output(p)
    assert "panics" in p.stderr


def test_should_panic_with_wrong_message_is_red(workspace):
    workspace.tests("target", """\
        use trial::red;

        // exigence: BRIEF-TEST-1
        #[test]
        #[should_panic(expected = "other message")]
        fn wrong_message() {
            red();
        }
    """)
    p = workspace.red()
    assert p.returncode == 0, output(p)


# ------------------------------------------------------------------ Python mode


def py_file(directory: Path, content: str) -> Path:
    f = directory / "test_trial.py"
    f.write_text(textwrap.dedent(content))
    return f


def run_py(directory: Path, file: Path):
    return subprocess.run(["bash", str(ROUGE), "--py", str(file)], cwd=directory, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def test_py_red(tmp_path):
    f = py_file(tmp_path, """\
        # exigence: BRIEF-TEST-1
        def test_a():
            assert False

        def test_b():
            # exigence: BRIEF-TEST-1
            raise RuntimeError("red")
    """)
    p = run_py(tmp_path, f)
    assert p.returncode == 0, output(p)


def test_py_green(tmp_path):
    f = py_file(tmp_path, """\
        # exigence: BRIEF-TEST-1
        def test_a():
            assert False

        # exigence: BRIEF-TEST-1
        def test_b():
            assert True
    """)
    p = run_py(tmp_path, f)
    assert p.returncode == 1, output(p)
    assert "test_b" in p.stderr


def test_py_missing_citation(tmp_path):
    f = py_file(tmp_path, "def test_a():\n    assert False\n")
    p = run_py(tmp_path, f)
    assert p.returncode == 3, output(p)
    assert "test_a" in p.stderr


def test_py_does_not_compile(tmp_path):
    f = py_file(tmp_path, "def test_a(:\n")
    assert run_py(tmp_path, f).returncode == 2


def test_py_xfail_is_too_weak(tmp_path):
    f = py_file(tmp_path, """\
        import pytest

        # exigence: BRIEF-TEST-1
        @pytest.mark.xfail(reason="expected")
        def test_a():
            assert False
    """)
    p = run_py(tmp_path, f)
    assert p.returncode == 1, output(p)
    assert "test_a" in p.stderr


def test_py_skipped_is_too_weak(tmp_path):
    f = py_file(tmp_path, """\
        import pytest

        # exigence: BRIEF-TEST-1
        @pytest.mark.skip(reason="no")
        def test_a():
            assert False
    """)
    assert run_py(tmp_path, f).returncode == 1


# ------------------------------------------------------------------ Rust file analysis


def test_braces_in_strings_and_comments():
    src = textwrap.dedent('''\
        // exigence: BRIEF-TEST-1
        #[test]
        fn a() {
            let _s = "} { }";
            let _c = '}';
            let _r = r#"}"#;
            /* } */
            assert!(false);
        }

        #[test]
        fn b() {
            assert!(false);
        }
    ''')
    assert rouge.rust_tests_without_citation(src) == ["b"]


def test_citation_does_not_spill_onto_next_test():
    src = textwrap.dedent("""\
        #[test]
        fn a() {
            // exigence: BRIEF-TEST-1
            assert!(false);
        }
        #[test]
        fn b() {
            assert!(false);
        }
    """)
    assert rouge.rust_tests_without_citation(src) == ["b"]


def test_citation_in_body_and_tokio():
    src = textwrap.dedent("""\
        #[tokio::test(flavor = "multi_thread")]
        async fn a() {
            // exigence: RFC6241-7.2-MUST-3, BRIEF-TEST-1
            assert!(false);
        }
    """)
    assert rouge.rust_tests_without_citation(src) == []


def test_citation_on_previous_closing_brace_line_rejected():
    src = "#[test]\nfn a() {\n    // exigence: BRIEF-TEST-1\n} // exigence: BRIEF-TEST-1\n#[test]\nfn b() {}\n"
    assert rouge.rust_tests_without_citation(src) == ["b"]


def test_malformed_citation_rejected():
    src = "// exigence:\n#[test]\nfn a() {}\n// exigence-na: BRIEF-TEST-1\n#[test]\nfn b() {}\n"
    assert rouge.rust_tests_without_citation(src) == ["a", "b"]


# ------------------------------------------------------------------ score_mutants


def fake_mutants(directory: Path, caught: int, timeout: int, missed: int, unviable: int = 3) -> Path:
    out = directory / "mutants.out"
    out.mkdir(parents=True)
    for name, n in (("caught", caught), ("timeout", timeout), ("missed", missed), ("unviable", unviable)):
        (out / f"{name}.txt").write_text("".join(f"src/x.rs:{i}:1: replace f\n" for i in range(n)))
    return directory


def score(directory: Path, threshold: str):
    return subprocess.run([sys.executable, str(SCORE), str(directory), threshold], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def test_score_mutants(tmp_path):
    d = fake_mutants(tmp_path / "a", caught=7, timeout=1, missed=2)
    p = score(d, "80")
    assert p.returncode == 0, output(p)
    assert "mutants killed: 8 / 10" in p.stdout
    assert score(d, "90").returncode == 1
    assert score(tmp_path / "absent", "80").returncode == 2
    empty = fake_mutants(tmp_path / "b", 0, 0, 0)
    assert score(empty, "80").returncode == 1


def test_score_mutants_threshold_out_of_bounds(tmp_path):
    d = fake_mutants(tmp_path / "a", caught=10, timeout=0, missed=0)
    assert score(d, "100").returncode == 0
    assert score(d, "0").returncode == 0
    for threshold in ("101", "-1", "1000"):
        assert score(d, threshold).returncode == 2, threshold
    assert score(d, "abc").returncode == 4


def test_score_mutants_usage(tmp_path):
    p = subprocess.run([sys.executable, str(SCORE)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 4


# ------------------------------------------------------------------ mutation_python


def test_mutation_python_classification():
    tests, sources = mutation_python.classify(
        ["a/python/tests", "a/python/ncs/x.py", "a/python/tests/test_x.py", "a/python/ncs/y_test.py", "b/conftest.py"])
    assert sources == ["a/python/ncs/x.py"]
    assert len(tests) == 4


def test_mutation_python_counting():
    out = textwrap.dedent("""\
        Legend for output:
            ncs.x.x_f__mutmut_1: killed
            ncs.x.x_f__mutmut_2: survived
            ncs.x.x_f__mutmut_3: timeout
            ncs.x.x_f__mutmut_4: no tests
            ncs.x.x_f__mutmut_5: skipped
    """)
    counts = mutation_python.parse_output(out)
    assert mutation_python.killed_and_total(counts) == (2, 4)
    from fractions import Fraction
    assert mutation_python.verdict(2, 4, Fraction(50)) == 0
    assert mutation_python.verdict(2, 4, Fraction(51)) == 1
    assert mutation_python.verdict(0, 0, Fraction(0)) == 1


def test_mutation_python_unchecked_counts_as_missed():
    out = textwrap.dedent("""\
        ncs.x.x_f__mutmut_1: killed
        ncs.x.x_f__mutmut_2: not checked
        ncs.x.x_f__mutmut_3: check was interrupted by user
        ncs.x.x_f__mutmut_4: killed
    """)
    assert mutation_python.killed_and_total(mutation_python.parse_output(out)) == (2, 4)


def test_mutation_python_with_fake_mutmut(tmp_path):
    """A fake `mutmut` module replays the output format: the whole chain (copy, config, counting) runs."""
    fake = tmp_path / "fake"
    (fake / "mutmut").mkdir(parents=True)
    (fake / "mutmut" / "__init__.py").write_text("")
    (fake / "mutmut" / "__main__.py").write_text(textwrap.dedent("""\
        import os, sys
        if sys.argv[1] == "run":
            assert os.path.isfile("pyproject.toml") and os.path.isfile("ncs/x.py")
        else:
            print("    ncs.x.x_f__mutmut_1: killed")
            print("    ncs.x.x_f__mutmut_2: killed")
            print("    ncs.x.x_f__mutmut_3: survived")
    """))
    repo = tmp_path / "repo"
    (repo / "py" / "ncs").mkdir(parents=True)
    (repo / "py" / "tests").mkdir()
    (repo / "py" / "ncs" / "x.py").write_text("def f():\n    return 1\n")
    (repo / "py" / "tests" / "test_x.py").write_text("def test_f():\n    pass\n")
    env = dict(os.environ, PYTHONPATH=str(fake))
    args = [sys.executable, str(TOOLS / "mutation_python.py"), "--tests", "py/tests", "py/ncs/x.py", "--seuil"]
    p = subprocess.run(args + ["60"], cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, output(p)
    assert "mutants killed: 2 / 3" in p.stdout
    p = subprocess.run(args + ["70"], cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 1, output(p)
    assert not list((repo / "target").glob("mutation-python-*"))


# ------------------------------------------------------------------ nextest profiles


def test_nextest_banc_profiles(tmp_path, target):
    """The default profile excludes the banc_* binaries, the banc profile runs them."""
    e = Workspace(tmp_path, target)
    # nextest refuses a binary filter that matches nothing: we reproduce the nos-store bench.
    store = tmp_path / "crates" / "nos-store"
    (store / "benches").mkdir(parents=True)
    (store / "src").mkdir()
    (store / "src" / "lib.rs").write_text("")
    (store / "benches" / "storage.rs").write_text("fn main() {}\n")
    (store / "Cargo.toml").write_text('[package]\nname = "nos-store"\nversion = "0.0.0"\nedition = "2024"\n'
                                      'publish = false\n\n[[bench]]\nname = "storage"\nharness = false\n')
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "nextest.toml").write_text((TOOLS.parents[1] / ".config" / "nextest.toml").read_text())
    e.tests("banc_red", "#[test]\nfn banc() {\n    assert_eq!(trial::red(), 1);\n}\n")
    e.tests("normal", "#[test]\nfn passes() {\n    assert_eq!(1 + 1, 2);\n}\n")
    default = subprocess.run(["cargo", "nextest", "run", "--workspace", "--no-tests=pass"], cwd=tmp_path, env=e.env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert default.returncode == 0, output(default)
    banc = subprocess.run(["cargo", "nextest", "run", "--workspace", "--profile", "banc", "--no-tests=pass"],
                          cwd=tmp_path, env=e.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert banc.returncode != 0, output(banc)
    assert "banc_red" in output(banc)


# ------------------------------------------------------------------ tests_en_attente / tests_complets


def package(repo: Path, name: str, ident: str, locked: list) -> None:
    d = repo / "agentwork" / "packages"
    d.mkdir(parents=True, exist_ok=True)
    lt = "locked_tests:\n" + "".join(f"  - {t}\n" for t in locked) if locked else "locked_tests: []\n"
    (d / name).write_text(f"---\nid: {ident}\nkind: implementation\ntier: code\n{lt}---\n# {ident}\n")


def report(repo: Path, name: str) -> None:
    d = repo / "agentwork" / "reports"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("report\n")


def dummy_repo(repo: Path) -> Path:
    package(repo, "WP900-code.md", "WP900", ["crates/trial/tests/target.rs", "crates/trial/python/tests/test_c.py"])
    package(repo, "WP900T-tests.md", "WP900T", [])
    package(repo, "WP901-without-t.md", "WP901", ["crates/trial/tests/other.rs"])
    report(repo, "wp900t.md")
    return repo


def pending_list(repo: Path) -> list:
    p = subprocess.run([sys.executable, str(PENDING), "--racine", str(repo)], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, output(p)
    text = (repo / "outils" / "ci" / "tests_en_attente.txt").read_text()
    return text.split()


def test_pending_tests(tmp_path):
    repo = dummy_repo(tmp_path)
    assert pending_list(repo) == ["crates/trial/tests/target.rs", "crates/trial/python/tests/test_c.py"]
    report(repo, "wp900.md")
    assert pending_list(repo) == []


def test_pending_tests_without_t_report(tmp_path):
    repo = dummy_repo(tmp_path)
    (repo / "agentwork" / "reports" / "wp900t.md").unlink()
    assert pending_list(repo) == []


def test_pending_snapshot_fallback(tmp_path):
    snapshot = tmp_path / "outils" / "verif-rouge" / "tests_en_attente.txt"
    snapshot.parent.mkdir(parents=True)
    snapshot.write_text("tests/example.rs\n", encoding="utf-8")
    assert tests_en_attente.compute(str(tmp_path)) == ["tests/example.rs"]


def test_pending_snapshot_matches_local_notes():
    root = Path(__file__).resolve().parents[2]
    snapshot = root / "outils" / "verif-rouge" / "tests_en_attente.txt"
    assert snapshot.read_text(encoding="utf-8").splitlines() == tests_en_attente.compute(str(root))


def test_complete_nonexistent_file_ignored(tmp_path):
    """A typo in a locked_tests must not produce a binary_id that nextest would reject."""
    repo = dummy_repo(tmp_path)
    assert tests_complets.filtre_nextest(["crates/trial/tests/target.rs"], str(repo)) is None
    (repo / "crates" / "trial" / "tests").mkdir(parents=True)
    (repo / "crates" / "trial" / "tests" / "target.rs").write_text("")
    assert tests_complets.filtre_nextest(["crates/trial/tests/target.rs", "crates/trial/tests/typo.rs"],
                                         str(repo)) == "not (binary_id(trial::target))"
    p = subprocess.run(["bash", str(COMPLETE), "--dry-run", "-p", "trial"], cwd=repo, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert "typo" not in p.stdout


def test_complete_filter(tmp_path):
    repo = dummy_repo(tmp_path)
    (repo / "crates" / "trial" / "tests").mkdir(parents=True)
    (repo / "crates" / "trial" / "tests" / "target.rs").write_text("")
    p = subprocess.run(["bash", str(COMPLETE), "--dry-run", "-p", "trial"], cwd=repo, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, output(p)
    assert "not (binary_id(trial::target))" in p.stdout
    assert "--no-tests=pass" in p.stdout
    p = subprocess.run(["bash", str(COMPLETE), "--dry-run", "--py", "crates/trial/python/tests"], cwd=repo,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "--ignore=crates/trial/python/tests/test_c.py" in p.stdout
    assert "--ignore=crates/trial/tests/target.rs" not in p.stdout


def test_complete_without_pending_no_filter(tmp_path):
    assert tests_complets.rust_command(["--workspace"], []) == ["cargo", "nextest", "run", "--workspace",
                                                                "--no-tests=pass"]


def test_complete_execution(tmp_path, target):
    """The filter is accepted by nextest: the pending red test is excluded, the green one runs."""
    e = Workspace(tmp_path, target)
    dummy_repo(tmp_path)
    e.tests("target", TWO_REDS)
    e.tests("green", "#[test]\nfn passes() {\n    assert_eq!(1 + 1, 2);\n}\n")
    p = e.run("-p", "trial", script=COMPLETE)
    assert p.returncode == 0, output(p)
    assert "passes" in output(p)
    assert "first" not in output(p)
    # without the pending list, the red test would make the command fail
    (tmp_path / "agentwork" / "reports" / "wp900.md").parent.mkdir(exist_ok=True)
    report(tmp_path, "wp900.md")
    assert e.run("-p", "trial", script=COMPLETE).returncode != 0


def test_machine_pending_excluded_by_test(tmp_path):
    # exigence: BRIEF-TEST-1
    (tmp_path / "crates" / "trial" / "tests").mkdir(parents=True)
    (tmp_path / "crates" / "trial" / "tests" / "slow.rs").write_text("", encoding="utf-8")
    lst = tmp_path / "pending.txt"
    lst.write_text("# comment\ncrates/trial/tests/slow.rs::too_slow   # reason\n\n"
                   "crates/absent/tests/x.rs::y\n", encoding="utf-8")
    entries = tests_complets.tests_attente_machine(str(lst))
    assert entries == ["crates/trial/tests/slow.rs::too_slow", "crates/absent/tests/x.rs::y"]
    cmd = tests_complets.rust_command(["--workspace"], [], str(tmp_path), entries)
    assert cmd[-2:] == ["-E", "not ((binary_id(trial::slow) & test(=too_slow)))"]


def test_machine_pending_repo_file():
    # exigence: BRIEF-TEST-1
    entries = tests_complets.tests_attente_machine()
    assert "crates/nos-testkit/tests/sim_fleet.rs::fleet_thousand" in entries
