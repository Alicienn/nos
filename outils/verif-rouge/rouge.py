"""Contrôle « le test compile et échoue » (moteur de rouge.sh, WP004).

Usage :
  rouge.sh -p <crate> --test <nom> [--test <nom>...]
  rouge.sh --py <fichier.py>

Codes de sortie : 0 tout est rouge ; 1 un test passe, est ignoré, ou il n'y a aucun test ; 2 ne compile pas
(ou erreur de syntaxe Python) ; 3 citation d'exigence manquante ; 4 erreur d'usage.
"""

from __future__ import annotations

import ast
import bisect
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import List, Optional, Tuple

USAGE = (
    "usage : rouge.sh -p <crate> --test <nom> [--test <nom>...]\n"
    "        rouge.sh --py <fichier.py>"
)

RE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*(?:-[A-Za-z0-9_.]+)*$")
RE_CITATION_RUST = re.compile(r"//[/!]?[ \t]*exigence(-na)?[ \t]*:[ \t]*(.*)$")
RE_CITATION_PY = re.compile(r"#[ \t]*exigence(-na)?[ \t]*:[ \t]*(.*)$")
RE_ATTR_TEST = re.compile(r"#\[\s*(?:::\s*)?(?:tokio\s*::\s*)?test\b[^\]]*\]")
RE_FN = re.compile(r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)")
RE_RAW = re.compile(r'b?r(#*)"')
RE_RESULTAT = re.compile(r"^test (\S.*?) \.\.\. (ok|FAILED|ignored)\b", re.MULTILINE)
RE_RUNNING = re.compile(r"^running (\d+) tests?$", re.MULTILINE)


# ---------------------------------------------------------------- citations


def citation_valide(texte: str, na: bool) -> bool:
    """Vrai si le texte après « exigence: » (ou « exigence-na: ») est bien formé."""
    texte = texte.strip()
    if not texte:
        return False
    if na:
        mots = texte.split(None, 1)
        return len(mots) == 2 and bool(RE_ID.match(mots[0].rstrip(",")))
    ids = [i.strip() for i in texte.split(",")]
    return all(i and RE_ID.match(i) for i in ids)


def a_citation(lignes: List[str], debut: int, fin: int, python: bool = False) -> bool:
    """Cherche une citation valide dans les lignes debut..fin (numéros à partir de 1, bornes comprises)."""
    motif = RE_CITATION_PY if python else RE_CITATION_RUST
    for n in range(max(debut, 1), min(fin, len(lignes)) + 1):
        m = motif.search(lignes[n - 1])
        if m and citation_valide(m.group(2), bool(m.group(1))):
            return True
    return False


# ---------------------------------------------------------------- Rust : analyse du fichier


def masquer(src: str) -> str:
    """Remplace commentaires et contenus de chaînes ou de caractères par des espaces (mêmes positions)."""
    out = list(src)
    n = len(src)

    def blanc(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blanc(i, j)
            i = j
        elif src.startswith("/*", i):
            prof, j = 1, i + 2
            while j < n and prof:
                if src.startswith("/*", j):
                    prof += 1
                    j += 2
                elif src.startswith("*/", j):
                    prof -= 1
                    j += 2
                else:
                    j += 1
            blanc(i, j)
            i = j
        elif c in "br" and not (i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")) and RE_RAW.match(src, i):
            m = RE_RAW.match(src, i)
            assert m is not None
            fin = '"' + m.group(1)
            j = src.find(fin, m.end())
            j = n if j < 0 else j + len(fin)
            blanc(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blanc(i, j + 1)
            i = j + 1
        elif c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = src.find("'", i + 3)
                j = n if j < 0 else j + 1
                blanc(i, j)
                i = j
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "'":
                blanc(i, i + 3)
                i += 3
            else:
                i += 1  # durée de vie
        else:
            i += 1
    return "".join(out)


def _apparier(masque: str, debut: int, ouvrant: str, fermant: str) -> int:
    """Position du fermant qui correspond à l'ouvrant en `debut`, ou -1."""
    prof = 0
    for k in range(debut, len(masque)):
        ch = masque[k]
        if ch == ouvrant:
            prof += 1
        elif ch == fermant:
            prof -= 1
            if prof == 0:
                return k
    return -1


def fonctions_de_test_rust(src: str) -> List[Tuple[str, int, int]]:
    """Rend (nom, ligne de l'attribut, ligne de fin du corps) de chaque test du fichier.

    Couvre `#[test]`, `#[tokio::test]` et les fonctions d'un bloc `proptest!` (elles portent `#[test]`).
    """
    masque = masquer(src)
    debuts = [0]
    for m in re.finditer("\n", src):
        debuts.append(m.end())

    def ligne(pos: int) -> int:
        return bisect.bisect_right(debuts, pos)

    resultat: List[Tuple[str, int, int]] = []
    for attr in RE_ATTR_TEST.finditer(masque):
        f = RE_FN.match(masque, attr.end())
        if not f:
            continue
        ouv = masque.find("(", f.end())
        if ouv < 0:
            continue
        ferm = _apparier(masque, ouv, "(", ")")
        if ferm < 0:
            continue
        m = re.compile(r"[{;]").search(masque, ferm)
        if not m or m.group() == ";":
            continue
        fin = _apparier(masque, m.start(), "{", "}")
        if fin < 0:
            fin = len(masque) - 1
        resultat.append((f.group(1), ligne(attr.start()), ligne(fin)))
    return resultat


def tests_sans_citation_rust(src: str) -> List[str]:
    """Noms des tests qui n'ont aucune citation valide (5 lignes avant l'attribut, ou dans le corps)."""
    lignes = src.split("\n")
    manquants: List[str] = []
    fin_precedente = 0
    for nom, debut, fin in fonctions_de_test_rust(src):
        lo = max(debut - 5, fin_precedente + 1)
        if not a_citation(lignes, lo, fin):
            manquants.append(nom)
        fin_precedente = fin
    return manquants


# ---------------------------------------------------------------- Rust : exécution


def _lancer(cmd: List[str], capture: bool = False) -> subprocess.CompletedProcess:
    if capture:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    return subprocess.run(cmd)


def fichier_de_test(crate: str, nom: str) -> Optional[str]:
    """Chemin du fichier tests/<nom>.rs de la crate, d'après `cargo metadata`."""
    p = _lancer(["cargo", "metadata", "--no-deps", "--format-version", "1"], capture=True)
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
        except ValueError:
            data = {}
        for pkg in data.get("packages", []):
            if pkg.get("name") != crate:
                continue
            for t in pkg.get("targets", []):
                if "test" in t.get("kind", []) and t.get("name") == nom:
                    return t.get("src_path")
            return os.path.join(os.path.dirname(pkg.get("manifest_path", "")), "tests", nom + ".rs")
    chemin = os.path.join("crates", crate, "tests", nom + ".rs")
    return chemin if os.path.isfile(chemin) else None


def rouge_rust(crate: str, nom: str) -> int:
    print(f"== rouge : {crate} / {nom}")
    # (a) compile ?
    if _lancer(["cargo", "test", "-p", crate, "--test", nom, "--no-run"]).returncode != 0:
        print(f"rouge : {nom} ne compile pas (code 2)", file=sys.stderr)
        return 2
    # (b) citations
    chemin = fichier_de_test(crate, nom)
    if chemin is None or not os.path.isfile(chemin):
        print(f"rouge : fichier de tests introuvable pour {nom}", file=sys.stderr)
        return 2
    with open(chemin, encoding="utf-8") as f:
        src = f.read()
    manquants = tests_sans_citation_rust(src)
    if manquants:
        print("rouge : tests sans citation « // exigence: <ID> » (ou « // exigence-na: <ID> <raison> ») :",
              file=sys.stderr)
        for t in manquants:
            print(f"  - {t}", file=sys.stderr)
        return 3
    # (c) tous rouges ?
    p = _lancer(["cargo", "test", "-p", crate, "--test", nom, "--no-fail-fast"], capture=True)
    sys.stdout.write(p.stdout)
    sys.stderr.write(p.stderr)
    resultats = RE_RESULTAT.findall(p.stdout)
    annonces = sum(int(x) for x in RE_RUNNING.findall(p.stdout))
    if not resultats:
        print(f"rouge : {nom} ne contient aucun test (code 1)", file=sys.stderr)
        return 1
    if annonces != len(resultats):
        print(f"rouge : exécution interrompue ({len(resultats)} résultats pour {annonces} tests annoncés) (code 1)",
              file=sys.stderr)
        return 1
    trop_faibles = [nom_t for nom_t, etat, *_ in resultats if etat in ("ok", "ignored")]
    if trop_faibles:
        print("rouge : test trop faible ou ignoré :", file=sys.stderr)
        for t in trop_faibles:
            print(f"  - {t}", file=sys.stderr)
        return 1
    print(f"rouge : {len(resultats)} test(s), tous rouges")
    return 0


# ---------------------------------------------------------------- Python


def tests_python(src: str) -> List[Tuple[str, int, int]]:
    """(nom, première ligne avec décorateurs, dernière ligne) de chaque fonction test_* du fichier."""
    arbre = ast.parse(src)
    res: List[Tuple[str, int, int]] = []
    for node in ast.walk(arbre):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            debut = min([node.lineno] + [d.lineno for d in node.decorator_list])
            res.append((node.name, debut, node.end_lineno or node.lineno))
    res.sort(key=lambda t: t[1])
    return res


def tests_sans_citation_python(src: str) -> List[str]:
    """Noms des fonctions test_* sans « # exigence: » valide (5 lignes avant, ou dans le corps)."""
    lignes = src.split("\n")
    manquants: List[str] = []
    fin_precedente = 0
    for nom, debut, fin in tests_python(src):
        lo = max(debut - 5, fin_precedente + 1)
        if not a_citation(lignes, lo, fin, python=True):
            manquants.append(nom)
        fin_precedente = max(fin_precedente, fin)
    return manquants


def rouge_python(fichier: str) -> int:
    print(f"== rouge (python) : {fichier}")
    if subprocess.run([sys.executable, "-m", "py_compile", fichier]).returncode != 0:
        print(f"rouge : {fichier} ne compile pas (code 2)", file=sys.stderr)
        return 2
    with open(fichier, encoding="utf-8") as f:
        src = f.read()
    manquants = tests_sans_citation_python(src)
    if manquants:
        print("rouge : tests sans citation « # exigence: <ID> » (ou « # exigence-na: <ID> <raison> ») :",
              file=sys.stderr)
        for t in manquants:
            print(f"  - {t}", file=sys.stderr)
        return 3
    with tempfile.TemporaryDirectory() as tmp:
        xml = os.path.join(tmp, "rapport.xml")
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}",
                            fichier], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        sys.stdout.write(p.stdout)
        if not os.path.isfile(xml):
            print("rouge : pytest n'a produit aucun rapport (code 1)", file=sys.stderr)
            return 1
        cas = list(ET.parse(xml).getroot().iter("testcase"))
    if not cas:
        print(f"rouge : {fichier} ne contient aucun test (code 1)", file=sys.stderr)
        return 1
    trop_faibles: List[str] = []
    for c in cas:
        nom = c.get("name", "?")
        erreur_collecte = any("collection failure" in (e.get("message") or "") for e in c.findall("error"))
        if erreur_collecte:
            print(f"rouge : erreur de collecte, aucun test exécuté ({nom}) (code 1)", file=sys.stderr)
            return 1
        if c.find("failure") is None and c.find("error") is None:
            trop_faibles.append(nom)  # passe ou sauté
    if trop_faibles:
        print("rouge : test trop faible ou sauté :", file=sys.stderr)
        for t in trop_faibles:
            print(f"  - {t}", file=sys.stderr)
        return 1
    print(f"rouge : {len(cas)} test(s), tous rouges")
    return 0


# ---------------------------------------------------------------- usage


def main(argv: List[str]) -> int:
    crate: Optional[str] = None
    tests: List[str] = []
    py: Optional[str] = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--package", "--test", "--py"):
            if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                print(f"rouge : {a} demande une valeur\n{USAGE}", file=sys.stderr)
                return 4
            v = argv[i + 1]
            if a in ("-p", "--package"):
                crate = v
            elif a == "--test":
                tests.append(v)
            else:
                py = v
            i += 2
        else:
            print(f"rouge : argument inconnu : {a}\n{USAGE}", file=sys.stderr)
            return 4
    if py is not None:
        if crate is not None or tests:
            print(f"rouge : --py ne se combine pas avec -p / --test\n{USAGE}", file=sys.stderr)
            return 4
        return rouge_python(py)
    if crate is None or not tests:
        print(USAGE, file=sys.stderr)
        return 4
    return max(rouge_rust(crate, t) for t in tests)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
