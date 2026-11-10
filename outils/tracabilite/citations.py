"""Collecte des citations d'exigences dans le dépôt (WP012).

Une citation est un commentaire de début de ligne :

- Rust    : ``//`` suivi de ``exigence: <ID>[, <ID>...]`` ou de ``exigence-na: <ID> <raison>`` ;
- Python  : même chose avec ``#`` ;
- scénario YAML : la liste ``exigences:`` en tête de fichier (colonne 0) et les commentaires ``#``.

Seuls les commentaires qui commencent la ligne (après les blancs) comptent : un texte de ce genre dans une
chaîne de caractères n'est jamais une citation. Ce module ne contrôle pas les identifiants (c'est le rôle de
``rapport.py``) ; il renvoie ce qu'il a lu, avec fichier et ligne. Bibliothèque standard seulement.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Iterable, NamedTuple

EXIGENCE = "exigence"
EXIGENCE_NA = "exigence-na"
SANS_EXIGENCE = "sans-exigence"  # « aucune exigence » écrit hors de `outils/` : erreur
# Valeurs qui disent « ce test ne couvre aucune exigence » (usage existant dans les tests de WP003) ;
# admises seulement dans les fichiers sous `outils/`.
AUCUNE = {"—", "–", "-", "aucune"}


def est_test(fichier: str) -> bool:
    """Vrai si une citation dans ce fichier (chemin relatif) vaut couverture : un test, pas du code de production.

    Couvrent : `crates/**/tests/**`, `fuzz/**`, `tests/bout-en-bout/**`, `outils/**/test_*.py` et
    `crates/nos-compat/python/tests/**`. Tout `crates/**/src/**` est du code de production (les modules
    `#[cfg(test)]` de `src/` ne sont pas distingués).
    """
    if "/src/" in fichier:
        return False
    return fichier.startswith(("crates/", "fuzz/", "tests/", "outils/"))

# Emplacements des citations, relatifs à la racine du dépôt (FIXÉ par la spec de WP012).
MOTIFS = {
    "rust": ["crates/**/tests/**/*.rs", "crates/**/src/**/*.rs", "fuzz/fuzz_targets/*.rs"],
    "python": ["outils/**/test_*.py", "crates/nos-compat/python/tests/**/*.py"],
    "yaml": ["tests/bout-en-bout/**/*.yaml"],
}

_MARQUE = {"rust": r"//[/!]*", "python": r"#", "yaml": r"#"}
_RE_COMMENTAIRE = {
    sorte: re.compile(rf"^\s*{marque}\s*exigence(-na)?\s*:\s*(.*?)\s*$") for sorte, marque in _MARQUE.items()
}
_RE_CLE_EXIGENCES = re.compile(r"^exigences:\s*(.*?)\s*$")
_RE_ELEMENT_BLOC = re.compile(r"^\s+-\s*(.*?)\s*$")


class Citation(NamedTuple):
    """Une citation relevée : identifiant (ou référence), sorte, emplacement et raison (``exigence-na``)."""

    id: str
    sorte: str  # EXIGENCE ou EXIGENCE_NA
    fichier: str  # chemin relatif à la racine, séparateur « / »
    ligne: int
    raison: str = ""


def charger_ids():
    """Charge ``outils/exigences/ids.py`` par son chemin (module partagé de WP009, jamais recopié)."""
    nom = "nos_exigences_ids"
    if nom in sys.modules:
        return sys.modules[nom]
    chemin = Path(__file__).resolve().parent.parent / "exigences" / "ids.py"
    spec = importlib.util.spec_from_file_location(nom, chemin)
    if spec is None or spec.loader is None:  # pragma: no cover - dépôt incomplet
        raise ImportError(f"ids.py introuvable : {chemin}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[nom] = module  # nécessaire aux dataclasses du module
    spec.loader.exec_module(module)
    return module


def _sans_commentaire(texte: str) -> str:
    return re.sub(r"\s+#.*$", "", texte).strip()


def _nettoyer(element: str) -> str:
    return element.strip().strip("'\"").strip()


def liste_exigences(lignes: list[str]) -> tuple[int, list[str]] | None:
    """Lit le champ ``exigences:`` (colonne 0) d'une liste de lignes : forme ``[a, b]`` ou liste à tirets.

    Renvoie ``(numéro de ligne, éléments)`` pour la première occurrence, ou ``None`` s'il n'y en a pas.
    """
    for i, ligne in enumerate(lignes):
        m = _RE_CLE_EXIGENCES.match(ligne)
        if not m:
            continue
        reste = _sans_commentaire(m.group(1))
        if reste.startswith("["):
            tampon = reste
            j = i
            while "]" not in tampon and j + 1 < len(lignes):
                j += 1
                tampon += " " + _sans_commentaire(lignes[j])
            interieur = tampon[1 : tampon.index("]")] if "]" in tampon else tampon[1:]
            elements = [_nettoyer(e) for e in interieur.split(",")]
            return i + 1, [e for e in elements if e]
        if reste == "":
            elements = []
            j = i + 1
            while j < len(lignes):
                mb = _RE_ELEMENT_BLOC.match(lignes[j])
                if not mb:
                    if lignes[j].strip() == "" or lignes[j].lstrip().startswith("#"):
                        j += 1
                        continue
                    break
                elements.append(_nettoyer(_sans_commentaire(mb.group(1))))
                j += 1
            return i + 1, [e for e in elements if e]
        return i + 1, [_nettoyer(reste)]
    return None


def citations_des_lignes(lignes: Iterable[str], sorte_fichier: str, fichier: str) -> list[Citation]:
    """Relève les citations d'un fichier déjà lu ligne par ligne (``sorte_fichier`` : rust, python, yaml)."""
    lignes = list(lignes)
    trouvees: list[Citation] = []
    motif = _RE_COMMENTAIRE[sorte_fichier]
    for no, ligne in enumerate(lignes, start=1):
        m = motif.match(ligne)
        if not m:
            continue
        valeur = m.group(2)
        if valeur in AUCUNE:  # « aucune exigence » écrit explicitement
            if not fichier.startswith("outils/"):  # admis seulement dans les outils
                trouvees.append(Citation("", SANS_EXIGENCE, fichier, no))
            continue
        if m.group(1):  # exigence-na: <ID> <raison>
            morceaux = valeur.split(None, 1)
            identifiant = morceaux[0] if morceaux else ""
            raison = morceaux[1].strip() if len(morceaux) > 1 else ""
            trouvees.append(Citation(identifiant, EXIGENCE_NA, fichier, no, raison))
        else:
            identifiants = [e for e in re.split(r"[,\s]+", valeur) if e]
            if not identifiants:
                trouvees.append(Citation("", EXIGENCE, fichier, no))
            for identifiant in identifiants:
                trouvees.append(Citation(identifiant, EXIGENCE, fichier, no))
    if sorte_fichier == "yaml":
        entete = liste_exigences(lignes)
        if entete is not None:
            no, elements = entete  # `exigences: []` ne donne aucune citation, sans erreur
            for identifiant in elements:
                trouvees.append(Citation(identifiant, EXIGENCE, fichier, no))
    return trouvees


def fichiers_a_lire(racine: Path) -> list[tuple[Path, str]]:
    """Fichiers qui portent des citations, triés, sans doublon : ``[(chemin, sorte)]``."""
    racine = Path(racine)
    vus: set[Path] = set()
    resultat: list[tuple[Path, str]] = []
    for sorte, motifs in MOTIFS.items():
        for motif in motifs:
            for chemin in sorted(racine.glob(motif)):
                if chemin.is_file() and chemin not in vus:
                    vus.add(chemin)
                    resultat.append((chemin, sorte))
    resultat.sort(key=lambda t: t[0].relative_to(racine).as_posix())
    return resultat


def collecter(racine: Path) -> list[Citation]:
    """Toutes les citations du dépôt, dans l'ordre (fichier, ligne). Un fichier illisible est ignoré."""
    racine = Path(racine)
    toutes: list[Citation] = []
    for chemin, sorte in fichiers_a_lire(racine):
        relatif = chemin.relative_to(racine).as_posix()
        try:
            with open(chemin, encoding="utf-8", errors="replace") as flux:
                toutes += citations_des_lignes(flux, sorte, relatif)
        except OSError:
            continue
    return toutes
