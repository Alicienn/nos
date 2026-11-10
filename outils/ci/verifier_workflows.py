#!/usr/bin/env python3
"""Contrôle statique des workflows GitHub Actions du dépôt (WP020).

Usage : verifier_workflows.py <dossier des workflows>   (ci.yml, nuit.yml et release.yml attendus)

Lecture de texte seulement (bibliothèque standard, aucun YAML, aucun réseau). Les lignes de commentaire sont
ignorées. Une violation par ligne : `fichier<TAB>règle<TAB>détail`.

Codes de sortie : 0 conforme ; 1 au moins une violation ; 2 usage ou dossier / fichier absent.

Règles (FIXÉ dans la spec WP020) :
  commande           chaque commande des livrables apparaît dans le workflow indiqué ;
  tache              les tâches de ci.yml existent ;
  action-epinglee    toute action tierce est épinglée à `vX.Y.Z` ou à un SHA de 40 caractères ;
  declencheur        jamais `pull_request_target` ; déclencheurs attendus présents ;
  permissions        `permissions:` au niveau du workflow, `contents: read` seul (ci, nuit) ;
  self-hosted        les tâches self-hosted de ci.yml refusent les PR de dépôts tiers ;
  secret             ci.yml et release.yml ne lisent que GITHUB_TOKEN ; nuit.yml lit NOS_BANC_* / NOS_SIM_*
                     seulement par `env:` ;
  outil-epingle      `cargo install` et `pip install` à version exacte, pas de `curl | sh` ;
  nightly            la chaîne nightly porte une date ;
  sbom, signature    release.yml produit un SBOM, SHA256SUMS et signe.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Dict, List, Tuple

FICHIERS = ("ci.yml", "nuit.yml", "release.yml")
NIGHTLY_DATE = r"nightly-\d{4}-\d{2}-\d{2}"

TACHES_CI = (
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
)


def _lit(s: str) -> str:
    return re.escape(s)


# (étiquette affichée, expression régulière) par fichier, sur le texte normalisé.
COMMANDES: Dict[str, List[Tuple[str, str]]] = {
    "ci.yml": [
        ("cargo fmt --all -- --check", _lit("cargo fmt --all -- --check")),
        ("cargo clippy --workspace --all-targets -- -D warnings", _lit("cargo clippy --workspace --all-targets -- -D warnings")),
        ("outils/verif-rouge/tests_complets.sh --workspace", _lit("outils/verif-rouge/tests_complets.sh --workspace")),
        (
            "outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests",
            _lit("outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests"),
        ),
        ("cargo test --workspace --doc", _lit("cargo test --workspace --doc")),
        (
            "cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json",
            _lit("cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json"),
        ),
        ("python3 outils/ci/seuils.py couverture target/couverture.json", _lit("python3 outils/ci/seuils.py couverture target/couverture.json")),
        (
            "cargo mutants --in-diff <diff> --test-tool=nextest --output target/mutants",
            r"cargo mutants --in-diff \S+ --test-tool=nextest --output target/mutants\b",
        ),
        (
            "python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json",
            _lit("python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json"),
        ),
        ("cargo +nightly-AAAA-MM-JJ fuzz build", r"cargo \+" + NIGHTLY_DATE + r" fuzz build"),
        ("cargo +nightly-AAAA-MM-JJ fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=60", r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=60(?![0-9])"),
        ("fuzz/fuzz_targets", _lit("fuzz/fuzz_targets")),
        ("python3 -m coverage (tâche python)", r"python3 -m coverage run"),
        ("mutmut (outils/verif-rouge/mutation_python.py)", _lit("python3 outils/verif-rouge/mutation_python.py")),
        ("python3 -m pytest -q outils banc/scripts", _lit("python3 -m pytest -q outils banc/scripts")),
        ("python3 outils/juridique/verifier_proprete.py", _lit("python3 outils/juridique/verifier_proprete.py")),
        ("python3 outils/hooks/verifier_settings.py", _lit("python3 outils/hooks/verifier_settings.py")),
        ("python3 outils/exigences/valider.py connaissances/exigences", _lit("python3 outils/exigences/valider.py connaissances/exigences")),
        ("python3 outils/exigences/extraire.py --verifier", _lit("python3 outils/exigences/extraire.py --verifier")),
        (
            "python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md",
            _lit("python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md"),
        ),
        (
            "cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout",
            _lit("cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout"),
        ),
        ("nos-bench --petit --machine <nom>", r"nos-bench --petit --machine \S+"),
    ],
    "nuit.yml": [
        (
            "cargo mutants --workspace --test-tool=nextest --output target/mutants (sans --in-diff)",
            r"cargo mutants(?![^\n]*--in-diff)[^\n]*--workspace[^\n]*--test-tool=nextest[^\n]*--output target/mutants",
        ),
        ("python3 outils/ci/seuils.py mutation <outcomes.json>", r"python3 outils/ci/seuils\.py mutation \S*outcomes\.json"),
        ("cargo +nightly-AAAA-MM-JJ fuzz build", r"cargo \+" + NIGHTLY_DATE + r" fuzz build"),
        ("cargo +nightly-AAAA-MM-JJ fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=600", r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=600\b"),
        ("fuzz/fuzz_targets", _lit("fuzz/fuzz_targets")),
        ("nos-bench --gros --machine <nom>", r"nos-bench --gros --machine \S+"),
        (
            "banc/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace",
            _lit("banc/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace"),
        ),
        ("banc/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout", _lit("banc/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout")),
    ],
    "release.yml": [
        ("cargo build --release -p nos-server", r"cargo build --release\b.*-p nos-server\b"),
        ("x86_64-unknown-linux-gnu", _lit("x86_64-unknown-linux-gnu")),
        ("aarch64-unknown-linux-gnu", _lit("aarch64-unknown-linux-gnu")),
        ("SHA256SUMS", _lit("SHA256SUMS")),
    ],
}

# Déclencheurs attendus : (étiquette, regex sur le texte normalisé multi-lignes).
DECLENCHEURS: Dict[str, List[Tuple[str, str]]] = {
    "ci.yml": [("pull_request", r"(?m)^\s*pull_request:"), ("push", r"(?m)^\s*push:")],
    "nuit.yml": [
        ("schedule", r"(?m)^\s*schedule:"),
        ("cron", r"(?m)^\s*-\s*cron:"),
        ("workflow_dispatch", r"(?m)^\s*workflow_dispatch:"),
    ],
    "release.yml": [("push", r"(?m)^\s*push:"), ("tags", r"(?m)^\s*tags:"), ("étiquette v*", r"""['"]v\*['"]""")],
}

RE_USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)")
RE_EPINGLE = re.compile(r"@(v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?|[0-9a-f]{40})$")
RE_DOCKER_EPINGLE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
RE_SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")
RE_ENV_SECRET = re.compile(r"^\s*[A-Z][A-Z0-9_]*:\s*\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}\s*$")
RE_SECRET_NUIT = re.compile(r"^(NOS_BANC_|NOS_SIM_)[A-Z0-9_]+$")
RE_SECRET_AFFICHE = re.compile(r"(echo|printf|tee|>>|>\s)")


class Rapport:
    def __init__(self) -> None:
        self.lignes: List[str] = []

    def ajouter(self, fichier: str, regle: str, detail: str) -> None:
        self.lignes.append(f"{fichier}\t{regle}\t{detail}")


def sans_commentaires(texte: str) -> List[str]:
    """Lignes sans les commentaires entiers (`# ...`)."""
    return [l for l in texte.splitlines() if not l.lstrip().startswith("#")]


def normaliser(lignes: List[str]) -> str:
    """Joint les continuations `\\` et réduit les blancs : une commande sur une ligne."""
    texte = "\n".join(lignes)
    texte = re.sub(r"\\\n\s*", " ", texte)
    return re.sub(r"[ \t]+", " ", texte)


def blocs_jobs(lignes: List[str]) -> Dict[str, List[str]]:
    """Découpe la section `jobs:` : identifiant de tâche -> lignes."""
    jobs: Dict[str, List[str]] = {}
    dans, indent_job, courant = False, None, None
    for l in lignes:
        if not l.strip():
            continue
        indent = len(l) - len(l.lstrip(" "))
        if indent == 0:
            dans = l.startswith("jobs:")
            courant = None
            continue
        if not dans:
            continue
        if indent_job is None:
            indent_job = indent
        m = re.match(r"^\s*([A-Za-z0-9_-]+):\s*$", l)
        if indent == indent_job and m:
            courant = m.group(1)
            jobs[courant] = []
        elif courant is not None:
            jobs[courant].append(l)
    return jobs


def permissions_niveau_workflow(lignes: List[str]):
    """Entrées de `permissions:` en colonne 0 : dict, ou None si absent, ou str si valeur en ligne."""
    for i, l in enumerate(lignes):
        m = re.match(r"^permissions:\s*(.*)$", l)
        if not m:
            continue
        if m.group(1).strip():
            return m.group(1).strip()
        entrees = {}
        for suite in lignes[i + 1 :]:
            if not suite.strip():
                continue
            if not suite.startswith(" "):
                break
            k = re.match(r"^\s+([A-Za-z-]+):\s*(\S+)\s*$", suite)
            if k:
                entrees[k.group(1)] = k.group(2)
        return entrees
    return None


def verifier_fichier(nom: str, texte: str, r: Rapport) -> None:
    lignes = sans_commentaires(texte)
    plat = normaliser(lignes)

    # commandes
    for etiquette, motif in COMMANDES.get(nom, []):
        if not re.search(motif, plat):
            r.ajouter(nom, "commande", f"commande absente : {etiquette}")

    # déclencheurs
    for etiquette, motif in DECLENCHEURS.get(nom, []):
        if not re.search(motif, plat):
            r.ajouter(nom, "declencheur", f"déclencheur absent : {etiquette}")
    if re.search(r"pull_request_target", plat):
        r.ajouter(nom, "declencheur", "`pull_request_target` est interdit")

    # tâches de ci.yml
    jobs = blocs_jobs(lignes)
    if nom == "ci.yml":
        for t in TACHES_CI:
            if t not in jobs:
                r.ajouter(nom, "tache", f"tâche absente : {t}")

    # actions épinglées
    for l in lignes:
        m = RE_USES.match(l)
        if not m:
            continue
        cible = m.group(1).strip("'\"")
        if cible.startswith("./"):
            continue
        if cible.startswith("docker://"):
            if not RE_DOCKER_EPINGLE.match(cible):
                r.ajouter(nom, "action-epinglee", f"image non épinglée par empreinte : {cible}")
            continue
        if not RE_EPINGLE.search(cible):
            r.ajouter(nom, "action-epinglee", f"action non épinglée (version exacte vX.Y.Z ou SHA de 40 caractères) : {cible}")

    # permissions
    perms = permissions_niveau_workflow(lignes)
    if perms is None:
        r.ajouter(nom, "permissions", "`permissions:` absent au niveau du workflow")
    elif isinstance(perms, str):
        r.ajouter(nom, "permissions", f"`permissions: {perms}` : écrire un bloc explicite")
    elif nom in ("ci.yml", "nuit.yml"):
        if perms != {"contents": "read"}:
            r.ajouter(nom, "permissions", f"seul `contents: read` est permis, trouvé : {perms}")
    else:
        permis = {"contents": {"read", "write"}, "id-token": {"write"}}
        for k, v in perms.items():
            if k not in permis or v not in permis[k]:
                r.ajouter(nom, "permissions", f"permission non permise pour la release : {k}: {v}")
    if nom in ("ci.yml", "nuit.yml"):
        for l in lignes:
            if re.match(r"^\s+[A-Za-z-]+:\s*write(-all)?\s*$", l) or "write-all" in l:
                r.ajouter(nom, "permissions", f"permission d'écriture interdite : {l.strip()}")

    # self-hosted
    if nom == "ci.yml":
        for jid, corps in jobs.items():
            bloc = "\n".join(corps)
            if "self-hosted" in bloc and "github.event.pull_request.head.repo.full_name" not in bloc:
                r.ajouter(nom, "self-hosted", f"la tâche {jid} tourne sur self-hosted sans condition sur github.event.pull_request.head.repo.full_name")

    # secrets
    if re.search(r"toJSON\(\s*secrets|secrets\s*\[|\$\{\{\s*secrets\s*\}\}", plat):
        r.ajouter(nom, "secret", "lecture globale de `secrets` interdite")
    for l in lignes:
        for m in RE_SECRET.finditer(l):
            secret = m.group(1)
            if secret == "GITHUB_TOKEN":
                continue
            if nom != "nuit.yml" or not RE_SECRET_NUIT.match(secret):
                r.ajouter(nom, "secret", f"secret interdit dans {nom} : {secret}")
            elif not RE_ENV_SECRET.match(l):
                r.ajouter(nom, "secret", f"{secret} doit être lu par `env:` (NOM: ${{{{ secrets.{secret} }}}}) : {l.strip()}")
        if nom == "nuit.yml" and not RE_ENV_SECRET.match(l):
            if re.search(r"NOS_(BANC|SIM)_[A-Z0-9_]*(MOT_DE_PASSE|LICENCE|UTILISATEUR)", l) and RE_SECRET_AFFICHE.search(l):
                r.ajouter(nom, "secret", f"secret du banc écrit ou affiché : {l.strip()}")

    # outils à version fixe (commandes jugées sur le texte normalisé : une commande par ligne)
    for l in plat.splitlines():
        if re.search(r"\bcargo (\+\S+ )?install\b", l) and not re.search(r"--version[ =]\d+\.\d+\.\d+\b", l):
            r.ajouter(nom, "outil-epingle", f"`cargo install` sans --version exacte : {l.strip()}")
        m = re.search(r"\bpip3? install\b(.*)$", l)
        if m:
            sans_version = [x for x in m.group(1).split() if not x.startswith("-") and not re.fullmatch(r"[A-Za-z0-9_.-]+==\S+", x)]
            if sans_version:
                r.ajouter(nom, "outil-epingle", f"`pip install` sans version exacte (==) pour {', '.join(sans_version)} : {l.strip()}")
        if re.search(r"curl[^|]*\|\s*(ba|z)?sh", l):
            r.ajouter(nom, "outil-epingle", f"téléchargement exécuté sans contrôle : {l.strip()}")

    # nightly daté
    for l in lignes:
        if re.search(r"\bnightly\b(?!-\d{4}-\d{2}-\d{2})", l):
            r.ajouter(nom, "nightly", f"chaîne nightly sans date fixe : {l.strip()}")

    # release : SBOM, signature
    if nom == "release.yml":
        if not re.search(r"cyclonedx|spdx", plat, re.IGNORECASE):
            r.ajouter(nom, "sbom", "aucune étape de SBOM (CycloneDX ou SPDX)")
        if not re.search(r"cosign sign-blob|gpg .*--detach-sign|minisign -S", plat):
            r.ajouter(nom, "signature", "aucune étape de signature (cosign sign-blob, gpg --detach-sign ou minisign)")
        elif re.search(r"cosign sign-blob", plat) and not (isinstance(perms, dict) and perms.get("id-token") == "write"):
            if "COSIGN_PRIVATE_KEY" not in plat:
                r.ajouter(nom, "signature", "signature sans clé : `id-token: write` est requis au niveau du workflow")


def main(argv: List[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    dossier = argv[0]
    if not os.path.isdir(dossier):
        print(f"verifier_workflows.py : dossier absent : {dossier}", file=sys.stderr)
        return 2
    r = Rapport()
    absents = []
    for nom in FICHIERS:
        chemin = os.path.join(dossier, nom)
        if not os.path.isfile(chemin):
            absents.append(nom)
            continue
        with open(chemin, "r", encoding="utf-8") as f:
            verifier_fichier(nom, f.read(), r)
    if absents:
        print(f"verifier_workflows.py : workflow absent : {', '.join(absents)}", file=sys.stderr)
        return 2
    for l in r.lignes:
        print(l)
    if r.lignes:
        print(f"ECHEC : {len(r.lignes)} violation(s)")
        return 1
    print("OK : ci.yml, nuit.yml et release.yml sont conformes.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
