#!/usr/bin/env python3
"""Contrôle statique des workflows GitHub Actions du dépôt (WP020).

Usage : verifier_workflows.py <dossier des workflows>   (ci.yml, nuit.yml et release.yml attendus)

Lecture de texte seulement (bibliothèque standard, aucun YAML, aucun réseau). Les commentaires (de ligne entière
ou de fin de ligne) sont ignorés. Une violation par ligne : `fichier<TAB>règle<TAB>détail`.

Codes de sortie : 0 conforme ; 1 au moins une violation ; 2 usage ou dossier / fichier absent.

Une commande n'est comptée que si elle est dans une ligne `run:` de la **tâche prévue**, hors d'un `echo` / `printf`
et hors d'une chaîne entre guillemets.

Règles (FIXÉ dans la spec WP020) :
  tache              les tâches attendues de chaque workflow existent ;
  commande, sbom, signature
                     chaque commande des livrables est dans la tâche prévue ;
  inerte             `continue-on-error: true`, `|| true`, `|| :`, `if: false` sont interdits ;
  injection          pas de `${{ github.event.* }}`, `github.head_ref`, `inputs.*`... dans une ligne `run:` ;
  action-epinglee    toute action tierce est épinglée à `vX.Y.Z` ou à un SHA de 40 caractères ;
  declencheur        jamais `pull_request_target` ; déclencheurs attendus présents ;
  permissions        `permissions:` au niveau du workflow, `contents: read` seul (ci, nuit) ; release : `construire`
                     en lecture seule ;
  self-hosted        le `if:` de la tâche self-hosted refuse les PR de dépôts tiers ;
  secret             ci.yml et release.yml ne lisent que GITHUB_TOKEN ; nuit.yml lit NOS_BANC_* / NOS_SIM_*
                     seulement par `env:` des étapes `avec-banc.sh` ;
  outil-epingle      `cargo install` et `pip install` à version exacte, pas de `curl|wget ... | sh` ;
  nightly, boite-a-outils
                     la chaîne nightly porte une date ; pas de `rustup default stable` ni de chaîne non fixée.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Dict, List, Optional, Tuple

FICHIERS = ("ci.yml", "nuit.yml", "release.yml")
NIGHTLY_DATE = r"nightly-\d{4}-\d{2}-\d{2}"

TACHES: Dict[str, Tuple[str, ...]] = {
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


def _lit(s: str) -> str:
    return re.escape(s)


R_FUZZ_BUILD = r"cargo \+" + NIGHTLY_DATE + r" fuzz build"
R_SEUILS_MUT = r"python3 outils/ci/seuils\.py mutation \S*outcomes\.json"

# (tâche, règle, étiquette affichée, expression régulière, mode) ; mode « run » = lignes run: de la tâche,
# « texte » = tout le texte de la tâche (matrice de release).
Commande = Tuple[str, str, str, str, str]
COMMANDES: Dict[str, List[Commande]] = {
    "ci.yml": [
        ("format-lint", "commande", "cargo fmt --all -- --check", _lit("cargo fmt --all -- --check"), "run"),
        (
            "format-lint",
            "commande",
            "cargo clippy --workspace --all-targets -- -D warnings",
            _lit("cargo clippy --workspace --all-targets -- -D warnings"),
            "run",
        ),
        ("tests", "commande", "outils/verif-rouge/tests_complets.sh --workspace", _lit("outils/verif-rouge/tests_complets.sh --workspace"), "run"),
        (
            "tests",
            "commande",
            "outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests",
            _lit("outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests"),
            "run",
        ),
        ("tests", "commande", "cargo test --workspace --doc", _lit("cargo test --workspace --doc"), "run"),
        (
            "couverture",
            "commande",
            "cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json",
            _lit("cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json"),
            "run",
        ),
        (
            "couverture",
            "commande",
            "python3 outils/ci/seuils.py couverture target/couverture.json",
            _lit("python3 outils/ci/seuils.py couverture target/couverture.json"),
            "run",
        ),
        (
            "mutation",
            "commande",
            "cargo mutants --in-diff <diff> --test-tool=nextest --output target/mutants",
            r"cargo mutants --in-diff \S+ --test-tool=nextest --output target/mutants\b",
            "run",
        ),
        (
            "mutation",
            "commande",
            "python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json",
            _lit("python3 outils/ci/seuils.py mutation target/mutants/mutants.out/outcomes.json"),
            "run",
        ),
        ("fuzz-court", "commande", "cargo +nightly-AAAA-MM-JJ fuzz build", R_FUZZ_BUILD, "run"),
        (
            "fuzz-court",
            "commande",
            "cargo +nightly-AAAA-MM-JJ fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=60",
            r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=60(?![0-9])",
            "run",
        ),
        ("fuzz-court", "commande", "fuzz/fuzz_targets", _lit("fuzz/fuzz_targets"), "run"),
        ("python", "commande", "python3 -m coverage run (couverture Python)", r"python3 -m coverage run", "run"),
        ("python", "commande", "python3 outils/verif-rouge/mutation_python.py (mutmut)", _lit("python3 outils/verif-rouge/mutation_python.py"), "run"),
        ("outils", "commande", "python3 -m pytest -q outils banc/scripts", _lit("python3 -m pytest -q outils banc/scripts"), "run"),
        ("outils", "commande", "python3 outils/juridique/verifier_proprete.py", _lit("python3 outils/juridique/verifier_proprete.py"), "run"),
        ("outils", "commande", "python3 outils/hooks/verifier_settings.py", _lit("python3 outils/hooks/verifier_settings.py"), "run"),
        (
            "outils",
            "commande",
            "python3 outils/exigences/valider.py connaissances/exigences",
            _lit("python3 outils/exigences/valider.py connaissances/exigences"),
            "run",
        ),
        ("outils", "commande", "python3 outils/exigences/extraire.py --verifier", _lit("python3 outils/exigences/extraire.py --verifier"), "run"),
        (
            "tracabilite",
            "commande",
            "python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md",
            _lit("python3 outils/tracabilite/rapport.py --toutes --sortie target/tracabilite.md"),
            "run",
        ),
        (
            "scenarios-verifier",
            "commande",
            "cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout",
            _lit("cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout"),
            "run",
        ),
        ("mesures-petit", "commande", "nos-bench --petit --machine <nom>", r"nos-bench --petit --machine \S+", "run"),
    ],
    "nuit.yml": [
        (
            "mutation-complete",
            "commande",
            "cargo mutants --workspace --test-tool=nextest --output target/mutants (sans --in-diff)",
            r"cargo mutants(?![^\n]*--in-diff)[^\n]*--workspace[^\n]*--test-tool=nextest[^\n]*--output target/mutants",
            "run",
        ),
        ("mutation-complete", "commande", "python3 outils/ci/seuils.py mutation <outcomes.json>", R_SEUILS_MUT, "run"),
        ("fuzz-long", "commande", "cargo +nightly-AAAA-MM-JJ fuzz build", R_FUZZ_BUILD, "run"),
        (
            "fuzz-long",
            "commande",
            "cargo +nightly-AAAA-MM-JJ fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=600",
            r"cargo \+" + NIGHTLY_DATE + r" fuzz run \S+ \S*target/fuzz-corpus/\S+ -- -max_total_time=600\b",
            "run",
        ),
        ("fuzz-long", "commande", "fuzz/fuzz_targets", _lit("fuzz/fuzz_targets"), "run"),
        ("mesures-gros", "commande", "nos-bench --gros --machine <nom>", r"nos-bench --gros --machine \S+", "run"),
        (
            "banc",
            "commande",
            "banc/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace",
            _lit("banc/scripts/avec-banc.sh j0-sim -- outils/verif-rouge/tests_complets.sh --profile banc --workspace"),
            "run",
        ),
        (
            "banc",
            "commande",
            "banc/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout",
            _lit("banc/scripts/avec-banc.sh j0-sim -- nos-scenario tests/bout-en-bout"),
            "run",
        ),
    ],
    "release.yml": [
        ("construire", "commande", "cargo build --release -p nos-server", r"cargo build --release\b.*-p nos-server\b", "run"),
        ("construire", "commande", "x86_64-unknown-linux-gnu", _lit("x86_64-unknown-linux-gnu"), "texte"),
        ("construire", "commande", "aarch64-unknown-linux-gnu", _lit("aarch64-unknown-linux-gnu"), "texte"),
        ("construire", "sbom", "SBOM CycloneDX ou SPDX (cargo cyclonedx, syft...)", r"cargo[ -]cyclonedx|\bsyft\b|cargo[ -]sbom|spdx-sbom", "run"),
        ("publier", "commande", "SHA256SUMS", _lit("SHA256SUMS"), "run"),
        ("publier", "signature", "signature des binaires, du SBOM et des sommes (cosign sign-blob)", r"cosign sign-blob", "run"),
    ],
}

# Déclencheurs attendus : (étiquette, regex sur le texte multi-lignes).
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
RE_EXPR = re.compile(r"\$\{\{(.*?)\}\}")
# Expressions permises dans une ligne run: (valeurs fixées par le dépôt ou par le workflow, jamais par un tiers).
RE_EXPR_SURE = re.compile(r"^\s*(matrix\.[A-Za-z0-9_-]+|runner\.(os|arch)|github\.(workspace|repository|sha|run_id|run_number))\s*$")
RE_EXPR_DANGEREUSE = re.compile(r"github\.(event\.|head_ref|base_ref|ref_name|actor)|inputs\.")
CONDITION_FORK ="github.event.pull_request.head.repo.full_name == github.repository"
CONDITION_PUSH = "github.event_name != 'pull_request'"

Ligne = Tuple[int, str]  # numéro (à partir de 1), texte


class Rapport:
    def __init__(self) -> None:
        self.lignes: List[str] = []

    def ajouter(self, fichier: str, regle: str, detail: str) -> None:
        self.lignes.append(f"{fichier}\t{regle}\t{detail}")


# --------------------------------------------------------------------------- lecture du texte


def en_chaine(ligne: str, pos: int) -> bool:
    """Vrai si la position est à l'intérieur d'une chaîne entre guillemets de la ligne."""
    quote = None
    i = 0
    while i < pos:
        c = ligne[i]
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


def sans_commentaire(ligne: str) -> str:
    """Retire un commentaire `# ...` (de ligne entière ou de fin de ligne) hors guillemets."""
    for m in re.finditer(r"#", ligne):
        p = m.start()
        if (p == 0 or ligne[p - 1] in " \t") and not en_chaine(ligne, p):
            return ligne[:p].rstrip()
    return ligne.rstrip()


def nettoyer(texte: str) -> List[Ligne]:
    return [(i + 1, sans_commentaire(l)) for i, l in enumerate(texte.splitlines())]


def indentation(texte: str) -> int:
    return len(texte) - len(texte.lstrip(" "))


def decouper_jobs(lignes: List[Ligne]) -> Dict[str, List[Ligne]]:
    """Section `jobs:` : identifiant de tâche -> lignes (sans l'entête)."""
    jobs: Dict[str, List[Ligne]] = {}
    dans, indent_job, courant = False, None, None
    for no, l in lignes:
        if not l.strip():
            continue
        ind = indentation(l)
        if ind == 0:
            dans = l.startswith("jobs:")
            courant = None
            continue
        if not dans:
            continue
        if indent_job is None:
            indent_job = ind
        m = re.match(r"^\s*([A-Za-z0-9_-]+):\s*$", l)
        if ind == indent_job and m:
            courant = m.group(1)
            jobs[courant] = []
        elif courant is not None:
            jobs[courant].append((no, l))
    return jobs


Champs = Dict[str, Tuple[str, List[Ligne]]]  # clé -> (valeur sur la ligne, lignes imbriquées)


def champs(lignes: List[Ligne], indent: int) -> Champs:
    """Clés de niveau `indent` avec leur valeur en ligne et leurs lignes imbriquées."""
    out: Champs = {}
    courant = None
    for no, l in lignes:
        if not l.strip():
            continue
        ind = indentation(l)
        m = re.match(r"^\s*([A-Za-z0-9_.-]+):\s*(.*)$", l)
        if ind == indent and m:
            courant = m.group(1)
            out[courant] = (m.group(2).strip(), [])
        elif ind > indent and courant is not None:
            out[courant][1].append((no, l))
    return out


def champs_tache(corps: List[Ligne]) -> Champs:
    indents = [indentation(l) for _, l in corps if l.strip()]
    return champs(corps, min(indents)) if indents else {}


def etapes_de(corps: List[Ligne]) -> List[Champs]:
    """Étapes d'une tâche : une liste de champs par étape."""
    ch = champs_tache(corps)
    if "steps" not in ch:
        return []
    sous = ch["steps"][1]
    if not sous:
        return []
    item_indent = indentation(sous[0][1])
    items: List[List[Ligne]] = []
    for no, l in sous:
        if indentation(l) == item_indent and l.strip().startswith("- "):
            items.append([(no, " " * (item_indent + 2) + l.strip()[2:])])
        elif items:
            items[-1].append((no, l))
    return [champs(it, item_indent + 2) for it in items]


def lignes_run(etape: Champs) -> List[str]:
    """Lignes logiques (continuations `\\` jointes) du `run:` d'une étape."""
    if "run" not in etape:
        return []
    valeur, sous = etape["run"]
    brutes = [valeur] if valeur and valeur[0] not in "|>" else [l.strip() for _, l in sous]
    logiques: List[str] = []
    suite = ""
    for l in brutes:
        if l.endswith("\\"):
            suite += l[:-1].rstrip() + " "
            continue
        logiques.append(re.sub(r"[ \t]+", " ", suite + l).strip())
        suite = ""
    if suite:
        logiques.append(suite.strip())
    return [l for l in logiques if l]


def commande_comptee(motif: str, ligne: str) -> bool:
    """La commande est exécutée par la ligne : hors chaîne entre guillemets et hors echo / printf."""
    for m in re.finditer(motif, ligne):
        if en_chaine(ligne, m.start()):
            continue
        segment = re.split(r"&&|\|\||;|\||\(|\{|\bthen\b|\bdo\b", ligne[: m.start()])[-1].strip()
        if re.match(r"(echo|printf|:|#)(\s|$)", segment):
            continue
        return True
    return False


# --------------------------------------------------------------------------- règles


def permissions_bloc(valeur: str, sous: List[Ligne]):
    """dict des permissions d'un bloc, ou str si valeur en ligne."""
    if valeur:
        return valeur
    entrees = {}
    for _, l in sous:
        k = re.match(r"^\s+([A-Za-z-]+):\s*(\S+)\s*$", l)
        if k:
            entrees[k.group(1)] = k.group(2)
    return entrees


def permissions_workflow(lignes: List[Ligne]):
    """Permissions de niveau workflow : dict, str, ou None si absent."""
    haut = champs([(n, l) for n, l in lignes], 0)
    if "permissions" not in haut:
        return None
    valeur, sous = haut["permissions"]
    return permissions_bloc(valeur, sous)


def verifier_fichier(nom: str, texte: str, r: Rapport) -> None:
    lignes = nettoyer(texte)
    plat = "\n".join(l for _, l in lignes)
    jobs = decouper_jobs(lignes)
    etapes_par_tache = {jid: etapes_de(corps) for jid, corps in jobs.items()}
    run_par_tache = {jid: [l for e in es for l in lignes_run(e)] for jid, es in etapes_par_tache.items()}
    tous_run = [l for ls in run_par_tache.values() for l in ls]

    # tâches attendues
    for t in TACHES.get(nom, ()):
        if t not in jobs:
            r.ajouter(nom, "tache", f"tâche absente : {t}")

    # commandes dans la tâche prévue
    for tache, regle, etiquette, motif, mode in COMMANDES.get(nom, []):
        if tache not in jobs:
            continue
        if mode == "texte":
            ok = any(re.search(motif, l) for _, l in jobs[tache])
        else:
            ok = any(commande_comptee(motif, l) for l in run_par_tache[tache])
        if not ok:
            r.ajouter(nom, regle, f"{'commande' if regle == 'commande' else regle} absente de la tâche {tache} : {etiquette}")

    # déclencheurs
    for etiquette, motif in DECLENCHEURS.get(nom, []):
        if not re.search(motif, plat):
            r.ajouter(nom, "declencheur", f"déclencheur absent : {etiquette}")
    if re.search(r"pull_request_target", plat):
        r.ajouter(nom, "declencheur", "`pull_request_target` est interdit")

    # étapes ou commandes rendues inertes
    for no, l in lignes:
        if re.search(r"continue-on-error:\s*['\"]?(true|\$\{\{)", l):
            r.ajouter(nom, "inerte", f"ligne {no} : continue-on-error interdit : {l.strip()}")
        if re.match(r"^\s*(-\s+)?if:\s*['\"]?(\$\{\{\s*)?(false|0)\b", l):
            r.ajouter(nom, "inerte", f"ligne {no} : condition toujours fausse : {l.strip()}")
    for l in tous_run:
        if re.search(r"\|\|\s*(true|:|exit\s+0|echo\b)", l) or re.search(r";\s*(true|:)\s*$", l):
            r.ajouter(nom, "inerte", f"échec masqué (`|| true`, `|| :`, `|| echo`, `; true`) : {l}")
        if re.search(r"\bif\s+(false|!\s*true|\[\s*0\s*\]|\[\s*1\s*-eq\s*0\s*\])\s*;\s*then\b", l):
            r.ajouter(nom, "inerte", f"condition toujours fausse dans un run: : {l}")

    # injection dans les lignes run:
    for l in tous_run:
        for m in RE_EXPR.finditer(l):
            if not RE_EXPR_SURE.match(m.group(1)):
                r.ajouter(nom, "injection", f"expression `${{{{{m.group(1)}}}}}` dans une ligne run: (passer par env:) : {l}")

    # injection dans les champs with: (ex. script: d'une action)
    for es in etapes_par_tache.values():
        for e in es:
            if "with" not in e:
                continue
            for no, l in e["with"][1]:
                for m in RE_EXPR.finditer(l):
                    if RE_EXPR_DANGEREUSE.search(m.group(1)):
                        r.ajouter(nom, "injection", f"ligne {no} : expression `${{{{{m.group(1)}}}}}` dans with: (donnée contrôlable par un tiers) : {l.strip()}")

    # actions épinglées
    for no, l in lignes:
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
        if re.match(r"(dtolnay/rust-toolchain|actions-rs/toolchain|actions-rust-lang/setup-rust-toolchain)\b", cible):
            r.ajouter(nom, "boite-a-outils", f"la boîte à outils vient de rust-toolchain.toml, pas de {cible}")

    # permissions
    perms = permissions_workflow(lignes)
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
        for no, l in lignes:
            if re.match(r"^\s+[A-Za-z-]+:\s*write(-all)?\s*$", l) or "write-all" in l:
                r.ajouter(nom, "permissions", f"permission d'écriture interdite : {l.strip()}")
    if nom == "release.yml":
        for jid, corps in jobs.items():
            ch = champs_tache(corps)
            pj = permissions_bloc(*ch["permissions"]) if "permissions" in ch else None
            if jid == "construire" and pj != {"contents": "read"}:
                r.ajouter(nom, "permissions", f"la tâche construire doit déclarer `permissions: contents: read` (trouvé : {pj})")
            if jid == "publier" and (not isinstance(pj, dict) or pj.get("id-token") != "write"):
                r.ajouter(nom, "permissions", f"la tâche publier signe sans clé : elle doit déclarer `id-token: write` (trouvé : {pj})")
            if jid != "construire" and isinstance(pj, dict):
                for k, v in pj.items():
                    if k not in ("contents", "id-token") or v not in ("read", "write"):
                        r.ajouter(nom, "permissions", f"permission non permise dans la tâche {jid} : {k}: {v}")

    # self-hosted : le if: de la tâche refuse les PR de dépôts tiers
    a_pr = bool(re.search(r"(?m)^\s*pull_request:", plat))
    for jid, corps in jobs.items():
        ch = champs_tache(corps)
        runs_on = " ".join([ch.get("runs-on", ("", []))[0]] + [l for _, l in ch.get("runs-on", ("", []))[1]])
        if "${{" in runs_on and CONDITION_FORK not in ch.get("if", ("", []))[0]:
            for m in RE_EXPR.finditer(runs_on):
                if not re.match(r"^\s*matrix\.[A-Za-z0-9_-]+\s*$", m.group(1)):
                    r.ajouter(nom, "self-hosted", f"runs-on calculé par une expression sans garde dans la tâche {jid} : {runs_on.strip()}")
        if "self-hosted" not in runs_on:
            continue
        if nom == "release.yml":
            r.ajouter(nom, "self-hosted", f"la tâche {jid} ne doit pas tourner sur self-hosted")
        elif a_pr:
            cond = ch.get("if", ("", []))[0]
            if CONDITION_FORK not in cond or CONDITION_PUSH not in cond:
                r.ajouter(
                    nom,
                    "self-hosted",
                    f"le if: de la tâche self-hosted {jid} doit contenir `{CONDITION_PUSH} || {CONDITION_FORK}` (trouvé : {cond or 'aucun'})",
                )

    # secrets
    if re.search(r"toJSON\(\s*secrets|secrets\s*\[|\$\{\{\s*secrets\s*\}\}", plat):
        r.ajouter(nom, "secret", "lecture globale de `secrets` interdite")
    autorisees = set()
    if nom == "nuit.yml":
        for es in etapes_par_tache.values():
            for e in es:
                if any("avec-banc.sh" in l for l in lignes_run(e)) and "env" in e:
                    autorisees.update(no for no, _ in e["env"][1])
    for no, l in lignes:
        for m in RE_SECRET.finditer(l):
            secret = m.group(1)
            if secret == "GITHUB_TOKEN":
                continue
            if nom != "nuit.yml" or not RE_SECRET_NUIT.match(secret):
                r.ajouter(nom, "secret", f"secret interdit dans {nom} : {secret}")
            elif not RE_ENV_SECRET.match(l):
                r.ajouter(nom, "secret", f"{secret} doit être lu par `env:` (NOM: ${{{{ secrets.{secret} }}}}) : {l.strip()}")
            elif no not in autorisees:
                r.ajouter(nom, "secret", f"{secret} doit être dans le env: d'une étape qui lance avec-banc.sh (ligne {no})")
        if nom == "nuit.yml" and not RE_ENV_SECRET.match(l):
            if re.search(r"NOS_(BANC|SIM)_[A-Z0-9_]*(MOT_DE_PASSE|LICENCE|UTILISATEUR)", l) and RE_SECRET_AFFICHE.search(l):
                r.ajouter(nom, "secret", f"secret du banc écrit ou affiché : {l.strip()}")

    # outils à version fixe, téléchargements, boîte à outils Rust
    for l in tous_run:
        if re.search(r"\bcargo (\+\S+ )?install\b", l) and not re.search(r"--version[ =]\d+\.\d+\.\d+\b", l):
            r.ajouter(nom, "outil-epingle", f"`cargo install` sans --version exacte : {l}")
        m = re.search(r"\bpip3? install\b(.*)$", l)
        if m:
            sans_version = [x for x in m.group(1).split() if not x.startswith("-") and not re.fullmatch(r"[A-Za-z0-9_.-]+==\S+", x)]
            if sans_version:
                r.ajouter(nom, "outil-epingle", f"`pip install` sans version exacte (==) pour {', '.join(sans_version)} : {l}")
        if re.search(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", l):
            r.ajouter(nom, "outil-epingle", f"téléchargement exécuté sans contrôle : {l}")
        if re.search(r"\brustup (default|update|override)\b", l) or re.search(r"\brustup toolchain install\s+(stable|beta|nightly(?!-\d))\b", l):
            r.ajouter(nom, "boite-a-outils", f"chaîne Rust non fixée par rust-toolchain.toml : {l}")
        if re.search(r"\bcargo \+(stable|beta)\b", l):
            r.ajouter(nom, "boite-a-outils", f"chaîne Rust non fixée : {l}")
    for no, l in lignes:
        if re.search(r"\bnightly\b(?!-\d{4}-\d{2}-\d{2})", l):
            r.ajouter(nom, "nightly", f"chaîne nightly sans date fixe : {l.strip()}")
        if re.match(r"^\s*toolchain:\s*['\"]?(stable|beta|nightly)", l):
            r.ajouter(nom, "boite-a-outils", f"chaîne Rust non fixée : {l.strip()}")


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
