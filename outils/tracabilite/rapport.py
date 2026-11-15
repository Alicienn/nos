#!/usr/bin/env python3
"""Rapport de traçabilité des exigences (WP012).

    rapport.py --jalon J<N> [--racine <dossier>] [--sortie <fichier.md>]
    rapport.py --toutes     [--racine <dossier>] [--sortie <fichier.md>]

Calcule le périmètre d'un jalon (exigences citées par les specs ``agentwork/packages/WP<N>*.md``), le compare
aux citations des tests et des scénarios, écrit un rapport Markdown déterministe et affiche un résumé.
Codes de sortie : 0 tout va bien ; 1 un MUST du périmètre n'est couvert par aucun test, ou une erreur de
citation ; 2 erreur d'usage. Bibliothèque standard seulement ; réutilise ``outils/exigences/ids.py``.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import citations  # noqa: E402

ids = citations.charger_ids()

RE_JALON = re.compile(r"^J([0-8])$")
RE_SPEC = re.compile(r"^WP(\d)")
RE_JALON_NSO = re.compile(r"^J(\d)$")
RUBRIQUES = (
    "Résumé",
    "Non couvertes MUST",
    "Non couvertes SHOULD",
    "Non applicables",
    "Couvertes",
    "Citées seulement dans le code, sans test",
    "Références non développées",
    "Erreurs",
)


class Usage(Exception):
    """Erreur d'usage (code 2)."""


class Resultat:
    """Tout ce que le rapport affiche."""

    def __init__(self, etiquette: str):
        self.etiquette = etiquette
        self.portee: set[str] = set()
        self.origines: dict[str, set[str]] = {}  # id -> specs qui le citent
        self.exigences: dict = {}  # id -> ids.Exigence
        self.couvertes: dict[str, list[citations.Citation]] = {}
        self.non_applicables: dict[str, list[citations.Citation]] = {}
        self.dans_le_code: dict[str, list[citations.Citation]] = {}  # citées seulement dans crates/**/src
        self.non_developpees: set[str] = set()
        self.erreurs: set[str] = set()
        self.compte = {"total": 0, "couvertes": 0, "na": 0, "non_couvertes": 0, "must": 0}
        self.listes: dict[str, list[str]] = {k: [] for k in ("must", "should", "na", "couvertes")}


# --- niveau, tri, texte -------------------------------------------------------------------------


def niveau(identifiant: str) -> str:
    info = ids.parse_id(identifiant)
    return info.niveau if info.kind in ("rfc", "gnmi") else "MUST"


def cle_id(identifiant: str) -> tuple:
    """Clé de tri uniforme : RFC, gNMI, brief, puis NSO, avec sections et rangs ordonnés."""
    info = ids.parse_id(identifiant)
    ordre = {"rfc": 0, "gnmi": 1, "brief": 2, "nso": 3}[info.kind]
    if info.kind == "rfc":
        return (ordre, int(info.groupe), "", ids.cle_section(info.section), info.niveau, "", info.rang)
    if info.kind == "gnmi":
        return (ordre, 0, "", ids.cle_section(info.section), info.niveau, "", info.rang)
    return (ordre, 0, info.groupe, (0, "", ()), "", info.sujet, info.rang)


def texte_public(exigence) -> str:
    """Texte public RFC ou brief ; chaîne vide pour gNMI et NSO (rapport sur les identifiants)."""
    if exigence.kind == "rfc":
        return exigence.champs.get("texte", "")
    if exigence.kind == "brief":
        return exigence.champs.get("exigence", "")
    return ""


def une_ligne(texte: str) -> str:
    return " ".join(texte.split())


def emplacement(c: citations.Citation) -> str:
    return f"{c.fichier}:{c.ligne}"


# --- lecture du dépôt ---------------------------------------------------------------------------


def charger_exigences(racine: Path, res: Resultat) -> list[str]:
    dossier = racine / "connaissances" / "exigences"
    if not dossier.is_dir():
        raise Usage(f"dossier d'exigences absent : {dossier}")
    exigences, problemes = ids.charger_avec_problemes(dossier)
    for p in problemes:
        try:
            nom = Path(p.fichier).relative_to(racine).as_posix()
        except ValueError:
            nom = str(p.fichier)
        res.erreurs.add(f"{nom}:{p.ligne}: fichier d'exigences : {p.raison}")
    for e in exigences:
        res.exigences.setdefault(e.id, e)
        if e.kind == "nso":
            valeur = e.champs.get("jalon", "").strip()
            if not (re.fullmatch(r"J[1-8]", valeur) or valeur == "après v1.0"):
                try:
                    nom = Path(e.fichier).relative_to(racine).as_posix()
                except ValueError:
                    nom = str(e.fichier)
                res.erreurs.add(f"{nom}:{e.ligne}: jalon NSO invalide pour {e.id} : {valeur!r} (J1 à J8 ou « après v1.0 »)")
    return list(res.exigences)


def classer_citations(toutes: list[citations.Citation], res: Resultat) -> None:
    """Contrôle chaque citation et range les bonnes dans ``couvertes`` et ``non_applicables``."""
    groupes = (ids.RE_REF_RFC, ids.RE_REF_BRIEF_THEME, ids.RE_REF_BRIEF_INTERVALLE, ids.RE_REF_NSO, ids.RE_REF_GNMI)
    for c in toutes:
        lieu = emplacement(c)
        if c.sorte == citations.SANS_EXIGENCE:
            res.erreurs.add(f"{lieu}: citation sans exigence (« aucune exigence » n'est admis que sous outils/)")
        elif c.id == "":
            res.erreurs.add(f"{lieu}: citation vide ({c.sorte}: sans identifiant)")
        elif ids.est_valide(c.id):
            if c.id not in res.exigences:
                res.erreurs.add(f"{lieu}: identifiant inconnu : {c.id}")
            elif c.sorte == citations.EXIGENCE_NA:
                if c.raison.strip() == "":
                    res.erreurs.add(f"{lieu}: exigence-na sans raison : {c.id}")
                else:
                    res.non_applicables.setdefault(c.id, []).append(c)
            elif citations.est_test(c.fichier):
                res.couvertes.setdefault(c.id, []).append(c)
            else:  # code de production : ne couvre pas
                res.dans_le_code.setdefault(c.id, []).append(c)
        elif any(g.fullmatch(c.id) for g in groupes):
            res.erreurs.add(f"{lieu}: citation trop large : {c.id} (citer un identifiant précis)")
        else:
            res.erreurs.add(f"{lieu}: identifiant invalide : {c.id}")


def jalon_nso(exigence) -> int | None:
    m = RE_JALON_NSO.match(exigence.champs.get("jalon", "").strip())
    return int(m.group(1)) if m else None  # « après v1.0 » : hors de tout jalon


def porter(racine: Path, jalon: int, connus: list[str], res: Resultat) -> None:
    """Périmètre du jalon : références des en-têtes des specs ``WP<jalon>*.md``, développées."""
    specs_du_jalon = 0
    specs_avec_liste = 0
    for chemin in sorted((racine / "agentwork" / "packages").glob("WP*.md")):
        m = RE_SPEC.match(chemin.name)
        if not m or int(m.group(1)) != jalon:
            continue
        specs_du_jalon += 1
        nom_wp = chemin.name.split("-", 1)[0]
        relatif = chemin.relative_to(racine).as_posix()
        try:
            lignes = chemin.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            res.erreurs.add(f"{relatif}:1: spec illisible : {e}")
            continue
        if not lignes or lignes[0].strip() != "---":
            continue
        fin = next((i for i in range(1, len(lignes)) if lignes[i].strip() == "---"), len(lignes))
        trouve = citations.liste_exigences(lignes[1:fin])
        if trouve is None:
            continue
        specs_avec_liste += 1
        no, refs = trouve
        no += 1
        for ref in refs:
            try:
                developpe = ids.developper(ref, connus)
            except ids.ErreurId as e:
                if str(e).startswith("aucune exigence pour"):
                    res.non_developpees.add(f"{ref} (section ou intervalle sans MUST ni SHOULD, {nom_wp})")
                else:
                    res.erreurs.add(f"{relatif}:{no}: référence de spec non résolue : {ref} ({e})")
                continue
            if not developpe:
                res.non_developpees.add(f"{ref} (non développée, {nom_wp})")
                continue
            if not ids.est_valide(ref) and ids.RE_REF_NSO.fullmatch(ref):
                developpe = [i for i in developpe if (j := jalon_nso(res.exigences[i])) is not None and j <= jalon]
            for i in developpe:
                res.portee.add(i)
                res.origines.setdefault(i, set()).add(nom_wp)
    if specs_du_jalon == 0:
        res.erreurs.add(f"agentwork/packages: périmètre vide : aucune spec WP{jalon}*.md pour J{jalon}")
    elif specs_avec_liste == 0:
        res.erreurs.add(
            f"agentwork/packages: périmètre vide : aucune des {specs_du_jalon} specs de J{jalon} "
            "n'a de champ exigences:"
        )


# --- calcul et écriture -------------------------------------------------------------------------


def construire(racine: Path, jalon: int | None) -> Resultat:
    res = Resultat("toutes les exigences" if jalon is None else f"J{jalon}")
    connus = charger_exigences(racine, res)
    classer_citations(citations.collecter(racine), res)
    if jalon is None:
        res.portee = set(connus)
    else:
        porter(racine, jalon, connus, res)

    for identifiant in sorted(res.portee, key=cle_id):
        res.compte["total"] += 1
        if identifiant in res.couvertes:
            res.compte["couvertes"] += 1
            res.listes["couvertes"].append(identifiant)
        elif identifiant in res.non_applicables:
            res.compte["na"] += 1
            res.listes["na"].append(identifiant)
        else:
            res.compte["non_couvertes"] += 1
            if niveau(identifiant) == "MUST":
                res.compte["must"] += 1
                res.listes["must"].append(identifiant)
            else:
                res.listes["should"].append(identifiant)
    return res


def code_de_sortie(res: Resultat, toutes: bool) -> int:
    if res.erreurs:
        return 1
    if not toutes and res.compte["must"]:
        return 1
    return 0


def resume(res: Resultat) -> str:
    c = res.compte
    return (
        f"{res.etiquette} : {c['total']} exigences, {c['couvertes']} couvertes, {c['na']} non applicables, "
        f"{c['non_couvertes']} non couvertes dont {c['must']} MUST"
    )


def _ligne_exigence(res: Resultat, identifiant: str, avec_origine: bool) -> str:
    texte = une_ligne(texte_public(res.exigences[identifiant]))
    ligne = f"- `{identifiant}`"
    if texte:
        ligne += f" — {texte}"
    if avec_origine and res.origines.get(identifiant):
        ligne += f" [{', '.join(sorted(res.origines[identifiant]))}]"
    return ligne


MAX_LIEUX = 3


def _lieux(liste: list[citations.Citation]) -> str:
    """Les premiers emplacements (triés par fichier puis ligne) et le nombre total de citations."""
    uniques = sorted({(c.fichier, c.ligne) for c in liste})
    vus = ", ".join(f"{f}:{n}" for f, n in uniques[:MAX_LIEUX])
    reste = len(uniques) - MAX_LIEUX
    return f"{len(uniques)} citation(s) : {vus}" + (f", … (+{reste})" if reste > 0 else "")


def ecrire(res: Resultat, toutes: bool) -> str:
    c = res.compte
    out = [f"# Rapport de traçabilité — {res.etiquette}", ""]

    out += [f"## {RUBRIQUES[0]}", ""]
    out += [
        f"- Exigences du périmètre : {c['total']}",
        f"- Couvertes : {c['couvertes']}",
        f"- Non applicables : {c['na']}",
        f"- Non couvertes : {c['non_couvertes']} (dont {c['must']} MUST)",
        f"- Références non développées : {len(res.non_developpees)}",
        f"- Erreurs : {len(res.erreurs)}",
        f"- Verdict : {'échec' if code_de_sortie(res, toutes) else 'réussite'}",
        "",
    ]

    for titre, cle in ((RUBRIQUES[1], "must"), (RUBRIQUES[2], "should")):
        out += [f"## {titre}", ""]
        out += [_ligne_exigence(res, i, not toutes) for i in res.listes[cle]] or ["aucune"]
        out.append("")

    out += [f"## {RUBRIQUES[3]}", ""]
    out += [
        f"- `{i}` — {_lieux_na(res.non_applicables[i])}" for i in res.listes["na"]
    ] or ["aucune"]
    out.append("")

    out += [f"## {RUBRIQUES[4]}", ""]
    out += [f"- `{i}` — {_lieux(res.couvertes[i])}" for i in res.listes["couvertes"]] or ["aucune"]
    out.append("")

    out += [f"## {RUBRIQUES[5]}", ""]
    code_seul = [i for i in res.listes["must"] + res.listes["should"] if i in res.dans_le_code]
    out += [f"- `{i}` — {_lieux(res.dans_le_code[i])}" for i in sorted(code_seul, key=cle_id)] or ["aucune"]
    out.append("")

    out += [f"## {RUBRIQUES[6]}", ""]
    out += [f"- {r}" for r in sorted(res.non_developpees)] or ["aucune"]
    out.append("")

    out += [f"## {RUBRIQUES[7]}", ""]
    out += [f"- {e}" for e in sorted(res.erreurs)] or ["aucune"]
    out.append("")
    return "\n".join(out)


def _lieux_na(liste: list[citations.Citation]) -> str:
    return "; ".join(
        f"{emplacement(c)} : {une_ligne(c.raison)}" for c in sorted(liste, key=lambda c: (c.fichier, c.ligne))
    )


# --- ligne de commande --------------------------------------------------------------------------


def lire_arguments(argv: list[str] | None) -> argparse.Namespace:
    parseur = argparse.ArgumentParser(description="Rapport de traçabilité des exigences (WP012).")
    groupe = parseur.add_mutually_exclusive_group(required=True)
    groupe.add_argument("--jalon", help="jalon à contrôler : J0 à J8")
    groupe.add_argument("--toutes", action="store_true", help="toutes les exigences connues")
    parseur.add_argument("--racine", type=Path, default=Path(__file__).resolve().parents[2])
    parseur.add_argument("--sortie", type=Path, default=None, help="fichier Markdown à écrire")
    return parseur.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = lire_arguments(argv)  # argparse sort avec le code 2 sur un usage erroné
    try:
        jalon = None
        if args.jalon is not None:
            m = RE_JALON.match(args.jalon.strip().upper())
            if not m:
                raise Usage(f"jalon mal formé : {args.jalon!r} (attendu : J0 à J8)")
            jalon = int(m.group(1))
        res = construire(Path(args.racine), jalon)
    except Usage as e:
        print(f"rapport.py : {e}", file=sys.stderr)
        return 2

    texte = ecrire(res, args.toutes)
    if args.sortie is not None:
        args.sortie.parent.mkdir(parents=True, exist_ok=True)
        with open(args.sortie, "w", encoding="utf-8", newline="\n") as flux:
            flux.write(texte)
    else:
        print(texte)
    print(resume(res))
    for e in sorted(res.erreurs):
        print(f"erreur : {e}", file=sys.stderr)
    return code_de_sortie(res, args.toutes)


if __name__ == "__main__":
    sys.exit(main())
