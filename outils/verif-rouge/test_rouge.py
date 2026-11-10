"""Tests de rouge.sh, score_mutants.py, mutation_python.py, tests_en_attente.py et tests_complets.sh (WP004).

Chaque test Rust fabrique un mini-workspace Cargo dans un dossier temporaire, avec une crate `essai` dont une
fonction publique fait `unimplemented!()`. Les compilations partagent un dossier cible de session.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

OUTILS = Path(__file__).resolve().parent
sys.path.insert(0, str(OUTILS))

import mutation_python  # noqa: E402
import rouge  # noqa: E402
import tests_complets  # noqa: E402

ROUGE = OUTILS / "rouge.sh"
SCORE = OUTILS / "score_mutants.py"
ATTENTE = OUTILS / "tests_en_attente.py"
COMPLETS = OUTILS / "tests_complets.sh"


@pytest.fixture(scope="session")
def cible(tmp_path_factory):
    return tmp_path_factory.mktemp("cible")


class Espace:
    """Mini-workspace Cargo avec la crate `essai`."""

    def __init__(self, racine: Path, cible: Path, proptest: bool = False):
        self.racine = racine
        self.env = dict(os.environ, CARGO_TARGET_DIR=str(cible), CARGO_TERM_COLOR="never")
        (racine / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n')
        crate = racine / "crates" / "essai"
        (crate / "src").mkdir(parents=True)
        (crate / "tests").mkdir()
        dev = '\n[dev-dependencies]\nproptest = "1"\n' if proptest else ""
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "essai"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n' + dev
        )
        (crate / "src" / "lib.rs").write_text("pub fn rouge() -> u32 {\n    unimplemented!()\n}\n")

    def tests(self, nom: str, contenu: str) -> None:
        (self.racine / "crates" / "essai" / "tests" / f"{nom}.rs").write_text(textwrap.dedent(contenu))

    def lancer(self, *args: str, script: Path = ROUGE):
        return subprocess.run(["bash", str(script), *args], cwd=self.racine, env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def rouge(self, nom: str = "cible"):
        return self.lancer("-p", "essai", "--test", nom)


@pytest.fixture
def espace(tmp_path, cible):
    return Espace(tmp_path, cible)


def sortie(p) -> str:
    return p.stdout + p.stderr


DEUX_ROUGES = """\
    use essai::rouge;

    // exigence: BRIEF-TEST-1
    #[test]
    fn premier() {
        assert_eq!(rouge(), 1);
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn second() {
        assert_eq!(rouge(), 2);
    }
"""


def test_tous_rouges(espace):
    espace.tests("cible", DEUX_ROUGES)
    p = espace.rouge()
    assert p.returncode == 0, sortie(p)


def test_un_test_vert(espace):
    espace.tests("cible", DEUX_ROUGES.replace("assert_eq!(rouge(), 2);", "assert!(true);"))
    p = espace.rouge()
    assert p.returncode == 1, sortie(p)
    assert "second" in p.stderr
    assert "premier" not in p.stderr


def test_test_ignore(espace):
    espace.tests("cible", DEUX_ROUGES.replace("#[test]\n    fn second", "#[test]\n    #[ignore]\n    fn second"))
    p = espace.rouge()
    assert p.returncode == 1, sortie(p)
    assert "second" in p.stderr


def test_ne_compile_pas(espace):
    espace.tests("cible", DEUX_ROUGES.replace("rouge()", "essai::inexistante()", 1))
    p = espace.rouge()
    assert p.returncode == 2, sortie(p)


def test_citation_manquante(espace):
    espace.tests("cible", DEUX_ROUGES.replace("    // exigence: BRIEF-TEST-1\n    #[test]\n    fn second",
                                              "    #[test]\n    fn second"))
    p = espace.rouge()
    assert p.returncode == 3, sortie(p)
    assert "second" in p.stderr
    assert "premier" not in p.stderr


def test_citation_na_acceptee(espace):
    espace.tests("cible", DEUX_ROUGES.replace("// exigence: BRIEF-TEST-1",
                                              "// exigence-na: RFC6241-7.5-MUST-3 sans SNMP"))
    p = espace.rouge()
    assert p.returncode == 0, sortie(p)


def test_fichier_sans_test(espace):
    espace.tests("cible", "use essai::rouge;\n\nfn aide() -> u32 {\n    rouge()\n}\n")
    p = espace.rouge()
    assert p.returncode == 1, sortie(p)


def test_proptest(tmp_path, cible):
    e = Espace(tmp_path, cible, proptest=True)
    e.tests("cible", """\
        use essai::rouge;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig { failure_persistence: None, cases: 4, ..ProptestConfig::default() })]

            // exigence: BRIEF-TEST-2
            #[test]
            fn propriete(x in 0u32..10) {
                prop_assert_eq!(rouge(), x);
            }
        }
    """)
    p = e.rouge()
    assert p.returncode == 0, sortie(p)


def test_usage(espace):
    assert espace.lancer().returncode == 4
    assert espace.lancer("--test", "cible").returncode == 4
    assert espace.lancer("-p", "essai").returncode == 4
    assert espace.lancer("-p", "essai", "--test", "cible", "--bidule").returncode == 4


def test_plusieurs_tests_code_le_plus_grand(espace):
    espace.tests("cible", DEUX_ROUGES)
    espace.tests("faible", DEUX_ROUGES.replace("assert_eq!(rouge(), 2);", "assert!(true);"))
    p = espace.lancer("-p", "essai", "--test", "cible", "--test", "faible")
    assert p.returncode == 1, sortie(p)


def test_arret_brutal(espace):
    """Un test qui tue le processus : moins de résultats que de tests annoncés, code 1."""
    espace.tests("cible", """\
        use essai::rouge;

        // exigence: BRIEF-TEST-1
        #[test]
        fn rapide() {
            assert_eq!(rouge(), 1);
        }

        // exigence: BRIEF-TEST-1
        #[test]
        fn brutal() {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::process::abort();
        }
    """)
    p = espace.rouge()
    assert p.returncode == 1, sortie(p)
    assert "interrompue" in p.stderr


def test_should_panic_qui_panique_est_trop_faible(espace):
    espace.tests("cible", """\
        use essai::rouge;

        // exigence: BRIEF-TEST-1
        #[test]
        #[should_panic]
        fn panique() {
            rouge();
        }
    """)
    p = espace.rouge()
    assert p.returncode == 1, sortie(p)
    assert "panique" in p.stderr


def test_should_panic_avec_mauvais_message_est_rouge(espace):
    espace.tests("cible", """\
        use essai::rouge;

        // exigence: BRIEF-TEST-1
        #[test]
        #[should_panic(expected = "autre message")]
        fn mauvais_message() {
            rouge();
        }
    """)
    p = espace.rouge()
    assert p.returncode == 0, sortie(p)


# ------------------------------------------------------------------ mode Python


def fichier_py(dossier: Path, contenu: str) -> Path:
    f = dossier / "test_essai.py"
    f.write_text(textwrap.dedent(contenu))
    return f


def lancer_py(dossier: Path, fichier: Path):
    return subprocess.run(["bash", str(ROUGE), "--py", str(fichier)], cwd=dossier, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def test_py_rouge(tmp_path):
    f = fichier_py(tmp_path, """\
        # exigence: BRIEF-TEST-1
        def test_a():
            assert False

        def test_b():
            # exigence: BRIEF-TEST-1
            raise RuntimeError("rouge")
    """)
    p = lancer_py(tmp_path, f)
    assert p.returncode == 0, sortie(p)


def test_py_vert(tmp_path):
    f = fichier_py(tmp_path, """\
        # exigence: BRIEF-TEST-1
        def test_a():
            assert False

        # exigence: BRIEF-TEST-1
        def test_b():
            assert True
    """)
    p = lancer_py(tmp_path, f)
    assert p.returncode == 1, sortie(p)
    assert "test_b" in p.stderr


def test_py_citation_manquante(tmp_path):
    f = fichier_py(tmp_path, "def test_a():\n    assert False\n")
    p = lancer_py(tmp_path, f)
    assert p.returncode == 3, sortie(p)
    assert "test_a" in p.stderr


def test_py_ne_compile_pas(tmp_path):
    f = fichier_py(tmp_path, "def test_a(:\n")
    assert lancer_py(tmp_path, f).returncode == 2


def test_py_xfail_est_trop_faible(tmp_path):
    f = fichier_py(tmp_path, """\
        import pytest

        # exigence: BRIEF-TEST-1
        @pytest.mark.xfail(reason="attendu")
        def test_a():
            assert False
    """)
    p = lancer_py(tmp_path, f)
    assert p.returncode == 1, sortie(p)
    assert "test_a" in p.stderr


def test_py_sauté_est_trop_faible(tmp_path):
    f = fichier_py(tmp_path, """\
        import pytest

        # exigence: BRIEF-TEST-1
        @pytest.mark.skip(reason="non")
        def test_a():
            assert False
    """)
    assert lancer_py(tmp_path, f).returncode == 1


# ------------------------------------------------------------------ analyse des fichiers Rust


def test_accolades_dans_les_chaines_et_commentaires():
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
    assert rouge.tests_sans_citation_rust(src) == ["b"]


def test_citation_ne_deborde_pas_sur_le_test_suivant():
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
    assert rouge.tests_sans_citation_rust(src) == ["b"]


def test_citation_dans_le_corps_et_tokio():
    src = textwrap.dedent("""\
        #[tokio::test(flavor = "multi_thread")]
        async fn a() {
            // exigence: RFC6241-7.2-MUST-3, BRIEF-TEST-1
            assert!(false);
        }
    """)
    assert rouge.tests_sans_citation_rust(src) == []


def test_citation_sur_la_ligne_du_accolade_precedent_refusee():
    src = "#[test]\nfn a() {\n    // exigence: BRIEF-TEST-1\n} // exigence: BRIEF-TEST-1\n#[test]\nfn b() {}\n"
    assert rouge.tests_sans_citation_rust(src) == ["b"]


def test_citation_mal_formee_refusee():
    src = "// exigence:\n#[test]\nfn a() {}\n// exigence-na: BRIEF-TEST-1\n#[test]\nfn b() {}\n"
    assert rouge.tests_sans_citation_rust(src) == ["a", "b"]


# ------------------------------------------------------------------ score_mutants


def faux_mutants(dossier: Path, caught: int, timeout: int, missed: int, unviable: int = 3) -> Path:
    sortie_ = dossier / "mutants.out"
    sortie_.mkdir(parents=True)
    for nom, n in (("caught", caught), ("timeout", timeout), ("missed", missed), ("unviable", unviable)):
        (sortie_ / f"{nom}.txt").write_text("".join(f"src/x.rs:{i}:1: remplace f\n" for i in range(n)))
    return dossier


def score(dossier: Path, seuil: str):
    return subprocess.run([sys.executable, str(SCORE), str(dossier), seuil], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def test_score_mutants(tmp_path):
    d = faux_mutants(tmp_path / "a", caught=7, timeout=1, missed=2)
    p = score(d, "80")
    assert p.returncode == 0, sortie(p)
    assert "mutants tués : 8 / 10" in p.stdout
    assert score(d, "90").returncode == 1
    assert score(tmp_path / "absent", "80").returncode == 2
    vide = faux_mutants(tmp_path / "b", 0, 0, 0)
    assert score(vide, "80").returncode == 1


def test_score_mutants_seuil_hors_bornes(tmp_path):
    d = faux_mutants(tmp_path / "a", caught=10, timeout=0, missed=0)
    assert score(d, "100").returncode == 0
    assert score(d, "0").returncode == 0
    for seuil in ("101", "-1", "1000"):
        assert score(d, seuil).returncode == 2, seuil
    assert score(d, "abc").returncode == 4


def test_score_mutants_usage(tmp_path):
    p = subprocess.run([sys.executable, str(SCORE)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 4


# ------------------------------------------------------------------ mutation_python


def test_mutation_python_classement():
    tests, sources = mutation_python.classer(
        ["a/python/tests", "a/python/ncs/x.py", "a/python/tests/test_x.py", "a/python/ncs/y_test.py", "b/conftest.py"])
    assert sources == ["a/python/ncs/x.py"]
    assert len(tests) == 4


def test_mutation_python_comptage():
    sortie_ = textwrap.dedent("""\
        Legend for output:
            ncs.x.x_f__mutmut_1: killed
            ncs.x.x_f__mutmut_2: survived
            ncs.x.x_f__mutmut_3: timeout
            ncs.x.x_f__mutmut_4: no tests
            ncs.x.x_f__mutmut_5: skipped
    """)
    compte = mutation_python.analyser_sortie(sortie_)
    assert mutation_python.tues_et_total(compte) == (2, 4)
    from fractions import Fraction
    assert mutation_python.verdict(2, 4, Fraction(50)) == 0
    assert mutation_python.verdict(2, 4, Fraction(51)) == 1
    assert mutation_python.verdict(0, 0, Fraction(0)) == 1


def test_mutation_python_non_verifie_compte_comme_manque():
    sortie_ = textwrap.dedent("""\
        ncs.x.x_f__mutmut_1: killed
        ncs.x.x_f__mutmut_2: not checked
        ncs.x.x_f__mutmut_3: check was interrupted by user
        ncs.x.x_f__mutmut_4: killed
    """)
    assert mutation_python.tues_et_total(mutation_python.analyser_sortie(sortie_)) == (2, 4)


def test_mutation_python_avec_faux_mutmut(tmp_path):
    """Un faux module `mutmut` rejoue le format de sortie : la chaîne complète (copie, config, comptage) tourne."""
    faux = tmp_path / "faux"
    (faux / "mutmut").mkdir(parents=True)
    (faux / "mutmut" / "__init__.py").write_text("")
    (faux / "mutmut" / "__main__.py").write_text(textwrap.dedent("""\
        import os, sys
        if sys.argv[1] == "run":
            assert os.path.isfile("pyproject.toml") and os.path.isfile("ncs/x.py")
        else:
            print("    ncs.x.x_f__mutmut_1: killed")
            print("    ncs.x.x_f__mutmut_2: killed")
            print("    ncs.x.x_f__mutmut_3: survived")
    """))
    depot = tmp_path / "depot"
    (depot / "py" / "ncs").mkdir(parents=True)
    (depot / "py" / "tests").mkdir()
    (depot / "py" / "ncs" / "x.py").write_text("def f():\n    return 1\n")
    (depot / "py" / "tests" / "test_x.py").write_text("def test_f():\n    pass\n")
    env = dict(os.environ, PYTHONPATH=str(faux))
    args = [sys.executable, str(OUTILS / "mutation_python.py"), "--tests", "py/tests", "py/ncs/x.py", "--seuil"]
    p = subprocess.run(args + ["60"], cwd=depot, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, sortie(p)
    assert "mutants tués : 2 / 3" in p.stdout
    p = subprocess.run(args + ["70"], cwd=depot, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode == 1, sortie(p)
    assert not list((depot / "target").glob("mutation-python-*"))


# ------------------------------------------------------------------ profils nextest


def test_profils_nextest_banc(tmp_path, cible):
    """Le profil par défaut exclut les binaires banc_*, le profil banc les lance."""
    e = Espace(tmp_path, cible)
    # nextest refuse un filtre de binaire qui ne correspond à rien : on reproduit le banc de nos-store.
    store = tmp_path / "crates" / "nos-store"
    (store / "benches").mkdir(parents=True)
    (store / "src").mkdir()
    (store / "src" / "lib.rs").write_text("")
    (store / "benches" / "stockage.rs").write_text("fn main() {}\n")
    (store / "Cargo.toml").write_text('[package]\nname = "nos-store"\nversion = "0.0.0"\nedition = "2024"\n'
                                      'publish = false\n\n[[bench]]\nname = "stockage"\nharness = false\n')
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "nextest.toml").write_text((OUTILS.parents[1] / ".config" / "nextest.toml").read_text())
    e.tests("banc_rouge", "#[test]\nfn banc() {\n    assert_eq!(essai::rouge(), 1);\n}\n")
    e.tests("normal", "#[test]\nfn passe() {\n    assert_eq!(1 + 1, 2);\n}\n")
    defaut = subprocess.run(["cargo", "nextest", "run", "--workspace", "--no-tests=pass"], cwd=tmp_path, env=e.env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert defaut.returncode == 0, sortie(defaut)
    banc = subprocess.run(["cargo", "nextest", "run", "--workspace", "--profile", "banc", "--no-tests=pass"],
                          cwd=tmp_path, env=e.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert banc.returncode != 0, sortie(banc)
    assert "banc_rouge" in sortie(banc)


# ------------------------------------------------------------------ tests_en_attente / tests_complets


def paquet(depot: Path, nom: str, ident: str, locked: list) -> None:
    d = depot / "agentwork" / "packages"
    d.mkdir(parents=True, exist_ok=True)
    lt = "locked_tests:\n" + "".join(f"  - {t}\n" for t in locked) if locked else "locked_tests: []\n"
    (d / nom).write_text(f"---\nid: {ident}\nkind: implementation\ntier: code\n{lt}---\n# {ident}\n")


def rapport(depot: Path, nom: str) -> None:
    d = depot / "agentwork" / "reports"
    d.mkdir(parents=True, exist_ok=True)
    (d / nom).write_text("rapport\n")


def depot_factice(depot: Path) -> Path:
    paquet(depot, "WP900-code.md", "WP900", ["crates/essai/tests/cible.rs", "crates/essai/python/tests/test_c.py"])
    paquet(depot, "WP900T-tests.md", "WP900T", [])
    paquet(depot, "WP901-sans-t.md", "WP901", ["crates/essai/tests/autre.rs"])
    rapport(depot, "wp900t.md")
    return depot


def liste_attente(depot: Path) -> list:
    p = subprocess.run([sys.executable, str(ATTENTE), "--racine", str(depot)], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, sortie(p)
    texte = (depot / "outils" / "ci" / "tests_en_attente.txt").read_text()
    return texte.split()


def test_tests_en_attente(tmp_path):
    depot = depot_factice(tmp_path)
    assert liste_attente(depot) == ["crates/essai/tests/cible.rs", "crates/essai/python/tests/test_c.py"]
    rapport(depot, "wp900.md")
    assert liste_attente(depot) == []


def test_tests_en_attente_sans_rapport_du_t(tmp_path):
    depot = depot_factice(tmp_path)
    (depot / "agentwork" / "reports" / "wp900t.md").unlink()
    assert liste_attente(depot) == []


def test_tests_complets_fichier_inexistant_ignore(tmp_path):
    """Une faute de frappe dans un locked_tests ne doit pas produire un binary_id que nextest rejetterait."""
    depot = depot_factice(tmp_path)
    assert tests_complets.filtre_nextest(["crates/essai/tests/cible.rs"], str(depot)) is None
    (depot / "crates" / "essai" / "tests").mkdir(parents=True)
    (depot / "crates" / "essai" / "tests" / "cible.rs").write_text("")
    assert tests_complets.filtre_nextest(["crates/essai/tests/cible.rs", "crates/essai/tests/typo.rs"],
                                         str(depot)) == "not (binary_id(essai::cible))"
    p = subprocess.run(["bash", str(COMPLETS), "--dry-run", "-p", "essai"], cwd=depot, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert "typo" not in p.stdout


def test_tests_complets_filtre(tmp_path):
    depot = depot_factice(tmp_path)
    (depot / "crates" / "essai" / "tests").mkdir(parents=True)
    (depot / "crates" / "essai" / "tests" / "cible.rs").write_text("")
    p = subprocess.run(["bash", str(COMPLETS), "--dry-run", "-p", "essai"], cwd=depot, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    assert p.returncode == 0, sortie(p)
    assert "not (binary_id(essai::cible))" in p.stdout
    assert "--no-tests=pass" in p.stdout
    p = subprocess.run(["bash", str(COMPLETS), "--dry-run", "--py", "crates/essai/python/tests"], cwd=depot,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "--ignore=crates/essai/python/tests/test_c.py" in p.stdout
    assert "--ignore=crates/essai/tests/cible.rs" not in p.stdout


def test_tests_complets_sans_attente_pas_de_filtre(tmp_path):
    assert tests_complets.commande_rust(["--workspace"], []) == ["cargo", "nextest", "run", "--workspace",
                                                                 "--no-tests=pass"]


def test_tests_complets_execution(tmp_path, cible):
    """Le filtre est accepté par nextest : le test rouge en attente est exclu, le vert tourne."""
    e = Espace(tmp_path, cible)
    depot_factice(tmp_path)
    e.tests("cible", DEUX_ROUGES)
    e.tests("vert", "#[test]\nfn passe() {\n    assert_eq!(1 + 1, 2);\n}\n")
    p = e.lancer("-p", "essai", script=COMPLETS)
    assert p.returncode == 0, sortie(p)
    assert "passe" in sortie(p)
    assert "premier" not in sortie(p)
    # sans la liste d'attente, le test rouge ferait échouer la commande
    (tmp_path / "agentwork" / "reports" / "wp900.md").parent.mkdir(exist_ok=True)
    rapport(tmp_path, "wp900.md")
    assert e.lancer("-p", "essai", script=COMPLETS).returncode != 0


def test_tests_attente_machine_exclus_par_test(tmp_path):
    # exigence: BRIEF-TEST-1
    (tmp_path / "crates" / "essai" / "tests").mkdir(parents=True)
    (tmp_path / "crates" / "essai" / "tests" / "lent.rs").write_text("", encoding="utf-8")
    liste = tmp_path / "attente.txt"
    liste.write_text("# commentaire\ncrates/essai/tests/lent.rs::trop_lent   # raison\n\n"
                     "crates/absent/tests/x.rs::y\n", encoding="utf-8")
    entrees = tests_complets.tests_attente_machine(str(liste))
    assert entrees == ["crates/essai/tests/lent.rs::trop_lent", "crates/absent/tests/x.rs::y"]
    cmd = tests_complets.commande_rust(["--workspace"], [], str(tmp_path), entrees)
    assert cmd[-2:] == ["-E", "not ((binary_id(essai::lent) & test(=trop_lent)))"]


def test_tests_attente_machine_fichier_du_depot():
    # exigence: BRIEF-TEST-1
    entrees = tests_complets.tests_attente_machine()
    assert "crates/nos-testkit/tests/sim_flotte.rs::flotte_mille" in entrees
