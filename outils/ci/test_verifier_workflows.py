# -*- coding: utf-8 -*-
"""Tests de `verifier_workflows.py` : contrôle statique de ci.yml, nuit.yml et release.yml (WP020)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
DEPOT = os.path.abspath(os.path.join(ICI, "..", ".."))
WORKFLOWS = os.path.join(DEPOT, ".github", "workflows")
SCRIPT = os.path.join(ICI, "verifier_workflows.py")


def verifier(dossier):
    p = subprocess.run([sys.executable, SCRIPT, str(dossier)], capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr


def copie(tmp_path, **modifs):
    """Copie des workflows du dépôt ; `modifs` : {fichier: fonction(texte) -> texte}."""
    dest = tmp_path / "workflows"
    shutil.copytree(WORKFLOWS, dest)
    for nom, fonction in modifs.items():
        chemin = dest / nom
        texte = chemin.read_text(encoding="utf-8")
        nouveau = fonction(texte)
        assert nouveau != texte, f"la modification de {nom} n'a rien changé"
        chemin.write_text(nouveau, encoding="utf-8")
    return dest


# exigence: BRIEF-TEST-1, BRIEF-TEST-2, BRIEF-TEST-3, BRIEF-TEST-4, BRIEF-TEST-5, BRIEF-TEST-6
def test_workflows_livres():
    code, sortie = verifier(WORKFLOWS)
    assert code == 0, sortie
    assert "OK" in sortie


# exigence: BRIEF-TEST-1, BRIEF-TEST-2, BRIEF-TEST-3, BRIEF-TEST-4, BRIEF-TEST-5, BRIEF-TEST-6
def test_les_commandes_des_sept_types_de_tests_sont_dans_les_workflows():
    ci = open(os.path.join(WORKFLOWS, "ci.yml"), encoding="utf-8").read()
    nuit = open(os.path.join(WORKFLOWS, "nuit.yml"), encoding="utf-8").read()
    assert "tests_complets.sh --workspace" in ci  # unitaires, propriétés, pannes (nextest)
    assert "tracabilite/rapport.py --toutes" in ci  # conformité RFC
    assert "tests_complets.sh --profile banc --workspace" in nuit  # équipements de référence
    assert "-max_total_time=600" in nuit  # fuzzing long


# exigence: BRIEF-SEC-4
def test_workflow_action_non_epinglee(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("actions/checkout@v4.2.2", "actions/checkout@main", 1)})
    code, sortie = verifier(d)
    assert code == 1
    assert "action-epinglee" in sortie and "actions/checkout@main" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_action_version_majeure_seule_refusee(tmp_path):
    d = copie(tmp_path, **{"nuit.yml": lambda t: t.replace("actions/cache@v4.2.3", "actions/cache@v4", 1)})
    code, sortie = verifier(d)
    assert code == 1 and "actions/cache@v4" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_action_sha_complet_accepte(tmp_path):
    sha = "a" * 40
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("actions/checkout@v4.2.2", f"actions/checkout@{sha}", 1)})
    code, sortie = verifier(d)
    assert code == 0, sortie


# exigence: BRIEF-SEC-4
def test_workflow_pull_request_target(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("on:\n  pull_request:\n", "on:\n  pull_request_target:\n", 1)})
    code, sortie = verifier(d)
    assert code == 1
    assert "pull_request_target" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_secret_interdit(tmp_path):
    d = copie(
        tmp_path,
    )
    code, sortie = verifier(d)
    assert code == 1


# exigence: BRIEF-SEC-4
def test_workflow_secret_hors_env_dans_nuit(tmp_path):
    d = copie(
        tmp_path,
        **{"nuit.yml": lambda t: t.replace("nos-bench --gros --machine nos-mesures-1", "nos-bench --gros --machine nos-mesures-1 --cle ${{ secrets.NOS_SIM_MOT_DE_PASSE }}", 1)},
    )
    code, sortie = verifier(d)
    assert code == 1 and "env:" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_secret_inconnu_dans_nuit(tmp_path):
    d = copie(tmp_path, **{"nuit.yml": lambda t: t.replace("secrets.NOS_SIM_UTILISATEUR", "secrets.AUTRE_SECRET", 1)})
    code, sortie = verifier(d)
    assert code == 1 and "AUTRE_SECRET" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_release_ne_lit_que_github_token(tmp_path):
    d = copie(tmp_path, **{"release.yml": lambda t: t.replace("secrets.GITHUB_TOKEN", "secrets.CLE_PRIVEE", 1)})
    code, sortie = verifier(d)
    assert code == 1 and "CLE_PRIVEE" in sortie


# exigence: BRIEF-PERF-10, BRIEF-PERF-11
def test_workflow_commande_manquante(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("nos-bench --petit", "nos-bench --xxxxx")})
    code, sortie = verifier(d)
    assert code == 1
    assert "nos-bench --petit" in sortie

    d2 = copie(tmp_path / "b", **{"nuit.yml": lambda t: t.replace("--gros", "--xxxx")})
    code, sortie = verifier(d2)
    assert code == 1
    assert "nos-bench --gros" in sortie


# exigence: BRIEF-PERF-10
def test_commande_citee_en_commentaire_ne_compte_pas(tmp_path):
    def en_commentaire(t):
        return t.replace("          nos-bench --petit --machine nos-mesures-1", "          # nos-bench --petit --machine nos-mesures-1")

    d = copie(tmp_path, **{"ci.yml": en_commentaire})
    code, sortie = verifier(d)
    assert code == 1 and "nos-bench --petit" in sortie


# exigence: BRIEF-TEST-7
def test_workflow_commandes_de_tests_et_de_seuils_manquantes(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("seuils.py couverture", "seuils.py xxxx")})
    code, sortie = verifier(d)
    assert code == 1 and "seuils.py couverture" in sortie

    d2 = copie(tmp_path / "b", **{"nuit.yml": lambda t: t.replace("--workspace --test-tool=nextest", "--test-tool=nextest")})
    code, sortie = verifier(d2)
    assert code == 1 and "cargo mutants --workspace" in sortie

    d3 = copie(tmp_path / "c", **{"ci.yml": lambda t: t.replace("-max_total_time=60", "-max_total_time=61")})
    code, sortie = verifier(d3)
    assert code == 1 and "max_total_time=60" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_release_sbom_signature(tmp_path):
    sans_sbom = lambda t: re.sub("cyclonedx|CycloneDX|cdx", "xxx", t)  # noqa: E731
    d = copie(tmp_path, **{"release.yml": sans_sbom})
    code, sortie = verifier(d)
    assert code == 1 and "sbom" in sortie

    sans_signature = lambda t: t.replace("cosign sign-blob", "echo")  # noqa: E731
    d2 = copie(tmp_path / "b", **{"release.yml": sans_signature})
    code, sortie = verifier(d2)
    assert code == 1 and "signature" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_release_sans_sommes_ni_cible_arm(tmp_path):
    d = copie(tmp_path, **{"release.yml": lambda t: t.replace("SHA256SUMS", "SOMMES")})
    code, sortie = verifier(d)
    assert code == 1 and "SHA256SUMS" in sortie

    d2 = copie(tmp_path / "b", **{"release.yml": lambda t: t.replace("aarch64-unknown-linux-gnu", "arm-inconnue")})
    code, sortie = verifier(d2)
    assert code == 1 and "aarch64-unknown-linux-gnu" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_permissions(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("permissions:\n  contents: read", "permissions: write-all", 1)})
    code, sortie = verifier(d)
    assert code == 1 and "permissions" in sortie

    d2 = copie(tmp_path / "b", **{"nuit.yml": lambda t: t.replace("permissions:\n  contents: read", "permissions:\n  contents: write", 1)})
    code, sortie = verifier(d2)
    assert code == 1 and "permissions" in sortie

    d3 = copie(tmp_path / "c", **{"ci.yml": lambda t: t.replace("permissions:\n  contents: read\n\nconcurrency", "concurrency", 1)})
    code, sortie = verifier(d3)
    assert code == 1 and "absent" in sortie

    d4 = copie(tmp_path / "d", **{"release.yml": lambda t: t.replace("\n  id-token: write\n", "\n  packages: write\n", 1)})
    code, sortie = verifier(d4)
    assert code == 1 and "packages" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_self_hosted_sans_garde_contre_les_forks(tmp_path):
    garde = "    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository\n"
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace(garde, "")})
    code, sortie = verifier(d)
    assert code == 1
    assert "self-hosted" in sortie and "mesures-petit" in sortie


# exigence: BRIEF-SEC-4
def test_workflow_outils_a_version_fixe(tmp_path):
    d = copie(tmp_path, **{"ci.yml": lambda t: t.replace("cargo-nextest --version 0.9.97", "cargo-nextest", 1)})
    code, sortie = verifier(d)
    assert code == 1 and "outil-epingle" in sortie

    d2 = copie(tmp_path / "b", **{"ci.yml": lambda t: t.replace("coverage==7.6.10", "coverage", 1)})
    code, sortie = verifier(d2)
    assert code == 1 and "pip install" in sortie


# exigence: BRIEF-TEST-7
def test_workflow_nightly_sans_date(tmp_path):
    d = copie(tmp_path, **{"nuit.yml": lambda t: t.replace("cargo +nightly-2026-10-01 fuzz build", "cargo +nightly fuzz build", 1)})
    code, sortie = verifier(d)
    assert code == 1
    assert "nightly" in sortie


# exigence: BRIEF-SEC-4
def test_dossier_ou_workflow_absent(tmp_path):
    code, _ = verifier(tmp_path / "inexistant")
    assert code == 2
    d = copie(tmp_path)
    os.remove(d / "release.yml")
    code, sortie = verifier(d)
    assert code == 2 and "release.yml" in sortie
