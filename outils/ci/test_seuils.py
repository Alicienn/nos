# -*- coding: utf-8 -*-
"""Tests de `seuils.py` : seuils de couverture et de mutation par crate (WP020)."""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import seuils  # noqa: E402


def _ecrire_json(chemin, obj):
    chemin.write_text(json.dumps(obj), encoding="utf-8")
    return str(chemin)


def couverture(tmp_path, crates):
    """JSON llvm-cov factice. `crates` : {fichier relatif: (lignes, couvertes)}."""
    fichiers = [
        {"filename": f"/work/depot/{nom}", "summary": {"lines": {"count": t, "covered": c, "percent": 0.0}}}
        for nom, (t, c) in crates.items()
    ]
    return _ecrire_json(tmp_path / "couverture.json", {"type": "llvm.coverage.json.export", "version": "2.0.1", "data": [{"files": fichiers}]})


def mutants(tmp_path, resultats):
    """`outcomes.json` factice. `resultats` : liste de (fichier relatif, résumé) ; ajoute la ligne Baseline."""
    outcomes = [{"scenario": "Baseline", "summary": "Success"}]
    for fichier, resume in resultats:
        outcomes.append({"scenario": {"Mutant": {"name": "x", "file": fichier, "function": None}}, "summary": resume})
    return _ecrire_json(tmp_path / "outcomes.json", {"outcomes": outcomes})


def lot(fichier, tues=0, manques=0, delais=0, non_viables=0):
    return (
        [(fichier, "CaughtMutant")] * tues
        + [(fichier, "MissedMutant")] * manques
        + [(fichier, "Timeout")] * delais
        + [(fichier, "Unviable")] * non_viables
    )


RACINE = "/work/depot"


def lancer(capsys, *args):
    args = list(args)
    if args and args[0] in ("couverture", "mutation"):
        args += ["--racine", RACINE]  # les chemins absolus du JSON de couverture sont sous cette racine
    code = seuils.main(args)
    sortie = capsys.readouterr()
    return code, sortie.out, sortie.err


# exigence: BRIEF-TEST-9
def test_couverture_par_crate(tmp_path, capsys):
    f = couverture(tmp_path, {"crates/nos-data/src/lib.rs": (1000, 860), "crates/nos-yang/src/lib.rs": (1000, 760)})
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 0
    assert "nos-data" in out and "nos-yang" in out
    assert "86.0 %" in out and "76.0 %" in out


# exigence: BRIEF-TEST-9
def test_couverture_coeur_sous_seuil(tmp_path, capsys):
    f = couverture(tmp_path, {"crates/nos-txn/src/lib.rs": (1000, 849), "crates/nos-data/src/lib.rs": (1000, 900)})
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 1
    assert "ECHEC" in out and "nos-txn" in out.split("ECHEC")[1]
    assert "nos-data" not in out.split("ECHEC")[1]


# exigence: BRIEF-TEST-9
def test_couverture_autre_sous_seuil(tmp_path, capsys):
    f = couverture(tmp_path, {"crates/nos-store/src/lib.rs": (1000, 749)})
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 1
    assert "nos-store" in out.split("ECHEC")[1]


# exigence: BRIEF-TEST-9
def test_couverture_limites(tmp_path, capsys):
    f = couverture(tmp_path, {"crates/nos-services/src/lib.rs": (1000, 850), "crates/nos-north/src/lib.rs": (1000, 750)})
    code, _, _ = lancer(capsys, "couverture", f)
    assert code == 0


# exigence: BRIEF-TEST-9
def test_couverture_somme_des_fichiers_d_une_crate(tmp_path, capsys):
    # 90 % + 80 % de deux fichiers de même taille = 85 % pour la crate ; un seul fichier à 80 % ne compte pas seul.
    f = couverture(tmp_path, {"crates/nos-data/src/a.rs": (100, 90), "crates/nos-data/src/b/c.rs": (100, 80)})
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 0
    assert "170 / 200" in out


# exigence: BRIEF-TEST-9
def test_couverture_ignore_les_fichiers_hors_src_et_les_crates_sans_ligne(tmp_path, capsys):
    f = couverture(
        tmp_path,
        {
            "crates/nos-txn/tests/essai.rs": (100, 0),
            "fuzz/fuzz_targets/fuzz_xml.rs": (100, 0),
            "crates/nos-yang/src/vide.rs": (0, 0),
        },
    )
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 0
    assert "nos-txn" not in out
    assert "non mesurée" in out


# exigence: BRIEF-TEST-7
def test_mutation_par_crate(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", tues=80, manques=20) + lot("crates/nos-connect/src/b.rs", tues=70, manques=30))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out and "70 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_sous_seuil(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-services/src/a.rs", tues=79, manques=21) + lot("crates/nos-testkit/src/b.rs", tues=69, manques=31))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 1
    fautives = out.split("ECHEC")[1]
    assert "nos-services" in fautives and "nos-testkit" in fautives


# exigence: BRIEF-TEST-7
def test_mutation_delais_comptes(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-txn/src/a.rs", tues=75, delais=5, manques=20))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_non_viables_exclus(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", tues=80, manques=20, non_viables=10))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0  # 80 / 110 serait sous le seuil de 80 % si les non viables comptaient
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_crate_sans_mutant_viable_non_mesuree(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", non_viables=10))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0
    assert "non mesurée" in out


# exigence: BRIEF-TEST-7
def test_mutation_fichier_de_securite_au_seuil_du_coeur(tmp_path, capsys):
    # nos-north est une crate « autres » (70 %) : 75 % passe pour la crate, mais tls.rs doit atteindre 80 %.
    f = mutants(tmp_path, lot("crates/nos-north/src/tls.rs", tues=75, manques=25) + lot("crates/nos-north/src/autre.rs", tues=100))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 1
    assert "nos-north/src/tls.rs" in out.split("ECHEC")[1]
    assert "nos-north " in out  # la crate elle-même est à 87,5 % : seul le fichier est fautif
    assert "nos-north," not in out.split("ECHEC")[1]


# exigence: BRIEF-TEST-7
def test_mutation_replication_au_seuil_du_coeur(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-store/src/replication/raft.rs", tues=79, manques=21) + lot("crates/nos-store/src/autre.rs", tues=100))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 1
    assert "nos-store/src/replication/**" in out.split("ECHEC")[1]

    f2 = mutants(tmp_path, lot("crates/nos-store/src/replication/raft.rs", tues=80, manques=20))
    code, _, _ = lancer(capsys, "mutation", f2)
    assert code == 0


# exigence: BRIEF-TEST-7
def test_mutation_python_de_nos_compat_aux_seuils_de_nos_compat(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-compat/python/ncs/maapi.py", tues=70, manques=30))
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0
    assert "nos-compat" in out
    f2 = mutants(tmp_path, lot("crates/nos-compat/python/ncs/maapi.py", tues=69, manques=31))
    code, out, _ = lancer(capsys, "mutation", f2)
    assert code == 1


# exigence: BRIEF-TEST-7
def test_seuils_lus_dans_project_yaml(tmp_path, capsys):
    config = tmp_path / "project.yaml"
    config.write_text(
        "seuils:\n"
        "  crates_coeur: [nos-data, nos-txn, nos-services]\n"
        "  mutation_coeur: 0.9\n"
        "  mutation_autres: 0.70\n"
        "  couverture_lignes_coeur: 0.85\n"
        "  couverture_lignes_autres: 0.75\n"
        "  recul_mesures_max: 0.05\n",
        encoding="utf-8",
    )
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", tues=85, manques=15))
    code, out, _ = lancer(capsys, "mutation", f, "--config", str(config))
    assert code == 1
    assert "nos-data" in out.split("ECHEC")[1]
    # avec le fichier du dépôt (80 %), le même taux de 85 % passe
    code, _, _ = lancer(capsys, "mutation", f)
    assert code == 0


# exigence: BRIEF-TEST-9
def test_liste_des_crates_du_coeur_lue_dans_project_yaml(tmp_path, capsys):
    config = tmp_path / "project.yaml"
    config.write_text(
        "seuils:\n"
        "  crates_coeur: [nos-store]\n"
        "  mutation_coeur: 0.80\n"
        "  mutation_autres: 0.70\n"
        "  couverture_lignes_coeur: 0.85\n"
        "  couverture_lignes_autres: 0.75\n",
        encoding="utf-8",
    )
    f = couverture(tmp_path, {"crates/nos-store/src/lib.rs": (1000, 800), "crates/nos-txn/src/lib.rs": (1000, 800)})
    code, out, _ = lancer(capsys, "couverture", f, "--config", str(config))
    assert code == 1
    fautives = out.split("ECHEC")[1]
    assert "nos-store" in fautives and "nos-txn" not in fautives


# exigence: BRIEF-TEST-7
def test_seuil_affiche_le_pourcentage_de_la_crate(capsys):
    code, out, _ = lancer(capsys, "seuil", "couverture", "nos-compat")
    assert (code, out.strip()) == (0, "75")
    code, out, _ = lancer(capsys, "seuil", "mutation", "nos-txn")
    assert (code, out.strip()) == (0, "80")
    code, out, _ = lancer(capsys, "seuil", "mutation", "nos-compat")
    assert (code, out.strip()) == (0, "70")


# exigence: BRIEF-TEST-7
@pytest.mark.parametrize("genre", ["couverture", "mutation"])
def test_entree_illisible(tmp_path, capsys, genre):
    code, _, err = lancer(capsys, genre, str(tmp_path / "absent.json"))
    assert code == 2 and "illisible" in err

    casse = tmp_path / "casse.json"
    casse.write_text("{ pas du json", encoding="utf-8")
    code, _, err = lancer(capsys, genre, str(casse))
    assert code == 2 and "JSON invalide" in err

    autre = tmp_path / "autre.json"
    autre.write_text("[]", encoding="utf-8")
    code, _, _ = lancer(capsys, genre, str(autre))
    assert code == 2


# exigence: BRIEF-TEST-7
def test_configuration_illisible_ou_incomplete(tmp_path, capsys):
    f = couverture(tmp_path, {"crates/nos-data/src/lib.rs": (10, 10)})
    code, _, err = lancer(capsys, "couverture", f, "--config", str(tmp_path / "absent.yaml"))
    assert code == 2 and "configuration" in err

    incomplete = tmp_path / "incomplete.yaml"
    incomplete.write_text("seuils:\n  crates_coeur: [nos-data]\n", encoding="utf-8")
    code, _, err = lancer(capsys, "couverture", f, "--config", str(incomplete))
    assert code == 2 and "mutation_coeur" in err


# exigence: BRIEF-TEST-7
def test_usage(capsys):
    code, _, _ = lancer(capsys)
    assert code == 2
    code, _, _ = lancer(capsys, "inconnu", "x.json")
    assert code == 2
    code, _, _ = lancer(capsys, "couverture")
    assert code == 2


# exigence: BRIEF-TEST-9
def test_couverture_ignore_les_fichiers_hors_du_depot(tmp_path, capsys):
    f = couverture(
        tmp_path,
        {
            "crates/nos-data/src/lib.rs": (1000, 900),
        },
    )
    doc = json.loads(open(f, encoding="utf-8").read())
    doc["data"][0]["files"] += [
        {"filename": "/home/ci/.cargo/registry/src/index/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
        {"filename": "/work/autre-depot/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
        {"filename": "/work/depot/../x/crates/nos-data/src/lib.rs", "summary": {"lines": {"count": 1000, "covered": 0}}},
    ]
    open(f, "w", encoding="utf-8").write(json.dumps(doc))
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 0
    assert "900 / 1000" in out


# exigence: BRIEF-TEST-7
def test_mutation_ignore_les_chemins_hors_du_depot_ou_non_ancres(tmp_path, capsys):
    f = mutants(
        tmp_path,
        lot("crates/nos-data/src/a.rs", tues=80, manques=20)
        + lot("/home/ci/.cargo/registry/src/index/crates/nos-data/src/b.rs", manques=50)
        + lot("vendor/crates/nos-data/src/c.rs", manques=50),
    )
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_avertit_d_un_resume_inconnu_ou_failure(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", tues=80, manques=20) + [("crates/nos-data/src/a.rs", "Failure"), ("crates/nos-data/src/a.rs", "Inattendu")])
    code, out, err = lancer(capsys, "mutation", f)
    assert code == 0  # ignorés du calcul, mais signalés
    assert "AVERTISSEMENT" in err and "Failure" in err and "Inattendu" in err
    assert "80 / 100" in out


# exigence: BRIEF-TEST-7
def test_mutation_sans_avertissement_quand_tous_les_resumes_sont_connus(tmp_path, capsys):
    f = mutants(tmp_path, lot("crates/nos-data/src/a.rs", tues=8, manques=2, delais=1, non_viables=3))
    _, _, err = lancer(capsys, "mutation", f)
    assert "AVERTISSEMENT" not in err


# exigence: BRIEF-TEST-7
def test_mutation_sans_mutant_du_tout_est_non_mesuree(tmp_path, capsys):
    f = mutants(tmp_path, [])
    code, out, _ = lancer(capsys, "mutation", f)
    assert code == 0 and "OK" in out


# exigence: BRIEF-TEST-9
def test_couverture_aucun_fichier_attribue_donne_code_2(tmp_path, capsys):
    # --racine fausse : tous les fichiers sont écartés ; « OK » serait une fausse assurance
    f = couverture(tmp_path, {"crates/nos-data/src/lib.rs": (1000, 10), "crates/nos-txn/src/lib.rs": (1000, 10)})
    code = seuils.main(["couverture", f, "--racine", "/ailleurs"])
    sortie = capsys.readouterr()
    assert code == 2
    assert "OK" not in sortie.out
    assert "2 fichier(s)" in sortie.err and "2 écarté(s)" in sortie.err and "--racine" in sortie.err


# exigence: BRIEF-TEST-9
def test_couverture_fichiers_hors_crates_donne_code_2(tmp_path, capsys):
    f = couverture(tmp_path, {"fuzz/fuzz_targets/fuzz_xml.rs": (100, 0), "crates/nos-txn/tests/essai.rs": (100, 0)})
    code, out, err = lancer(capsys, "couverture", f)
    assert code == 2 and "OK" not in out
    assert "aucun n'est attribué" in err


# exigence: BRIEF-TEST-9
def test_couverture_sans_aucun_fichier_reste_non_mesuree(tmp_path, capsys):
    f = couverture(tmp_path, {})
    code, out, _ = lancer(capsys, "couverture", f)
    assert code == 0 and "OK" in out


# exigence: BRIEF-TEST-7
def test_mutation_aucun_mutant_attribue_donne_code_2(tmp_path, capsys):
    f = mutants(tmp_path, lot("/home/ci/.cargo/registry/src/index/crates/nos-data/src/b.rs", tues=50) + lot("vendor/x.rs", tues=5))
    code, out, err = lancer(capsys, "mutation", f)
    assert code == 2 and "OK" not in out
    assert "55 fichier(s) ou mutant(s)" in err or "écarté(s)" in err
    assert "écarté" in err
