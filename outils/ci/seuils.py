#!/usr/bin/env python3
"""Seuils de couverture et de mutation par crate (WP020).

Usage :
  seuils.py couverture <llvm-cov.json> [--config <project.yaml>]
  seuils.py mutation <outcomes.json> [--config <project.yaml>]
  seuils.py seuil <couverture|mutation> <crate> [--config <project.yaml>]
Option commune : --racine <dossier> (racine du dépôt, défaut : dossier courant). Seuls les fichiers
`crates/<crate>/src/**` et `crates/<crate>/python/ncs/**` **sous cette racine** comptent ; le reste est ignoré.

Les seuils viennent de la section `seuils` de agentwork/config/project.yaml (lue avec agentwork/awlib/config.py),
jamais du code. Bibliothèque standard seulement.

Codes de sortie : 0 chaque crate atteint son seuil ; 1 au moins une crate est sous son seuil (elle est nommée) ;
2 entrée illisible (fichier absent, JSON cassé, configuration incomplète, usage).

Une crate sans ligne mesurable (couverture) ou sans mutant viable (mutation) est « non mesurée » : pas d'échec.
"""

from __future__ import annotations

import json
import os
import re
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ICI = os.path.dirname(os.path.abspath(__file__))
DEPOT = os.path.abspath(os.path.join(ICI, "..", ".."))
CONFIG_PAR_DEFAUT = os.path.join(DEPOT, "agentwork", "config", "project.yaml")

# Fichiers de sécurité et de réplication, jugés au seuil de mutation du cœur (CATALOGUE / WP020).
# Un motif se termine par « / » pour désigner un dossier entier.
FICHIERS_SENSIBLES = (
    "nos-north/src/tls.rs",
    "nos-north/src/nacm.rs",
    "nos-north/src/utilisateurs.rs",
    "nos-devices/src/identifiants.rs",
    "nos-store/src/replication/",
)

RE_FICHIER_CRATE = re.compile(r"^crates/([^/]+)/(src/.*|python/ncs/.*)$")


class ErreurEntree(Exception):
    """Entrée ou configuration illisible (code 2)."""


# --------------------------------------------------------------------------- configuration


def _charger_awlib():
    sys.path.insert(0, os.path.join(DEPOT, "agentwork"))
    try:
        from awlib import config as awconfig  # type: ignore
    finally:
        sys.path.pop(0)
    return awconfig


def charger_seuils(chemin: str) -> Dict[str, Any]:
    """Section `seuils` de project.yaml, vérifiée."""
    if not os.path.isfile(chemin):
        raise ErreurEntree(f"configuration absente : {chemin}")
    try:
        cfg = _charger_awlib().load_project_config(Path(chemin))
    except (OSError, ValueError) as e:
        raise ErreurEntree(f"configuration illisible : {chemin} ({e})") from e
    s = cfg.get("seuils")
    if not isinstance(s, dict):
        raise ErreurEntree(f"section `seuils` absente de {chemin}")
    sortie: Dict[str, Any] = {}
    coeur = s.get("crates_coeur")
    if not isinstance(coeur, list) or not coeur:
        raise ErreurEntree("seuils.crates_coeur doit être une liste non vide")
    sortie["crates_coeur"] = [str(c) for c in coeur]
    for cle in ("mutation_coeur", "mutation_autres", "couverture_lignes_coeur", "couverture_lignes_autres"):
        v = s.get(cle)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            raise ErreurEntree(f"seuils.{cle} doit être un nombre entre 0 et 1")
        sortie[cle] = Fraction(str(v))
    return sortie


def seuil_de(seuils: Dict[str, Any], genre: str, crate: str) -> Fraction:
    coeur = crate in seuils["crates_coeur"]
    if genre == "couverture":
        return seuils["couverture_lignes_coeur" if coeur else "couverture_lignes_autres"]
    return seuils["mutation_coeur" if coeur else "mutation_autres"]


# --------------------------------------------------------------------------- attribution


def relatif(chemin: str, racine: str) -> Optional[str]:
    """Chemin relatif à la racine du dépôt, ou None si le fichier est hors dépôt (`~/.cargo/...`, `/rustc/...`)."""
    p = chemin.replace("\\", "/")
    r = racine.replace("\\", "/").rstrip("/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:/", p):
        if not p.startswith(r + "/"):
            return None
        p = p[len(r) + 1 :]
    if p.startswith("./"):
        p = p[2:]
    return None if p.startswith("../") or "/../" in p else p


def crate_du_fichier(chemin: str) -> Optional[str]:
    """Crate d'un chemin **relatif à la racine du dépôt** (ancré : `crates/<crate>/src/...`)."""
    m = RE_FICHIER_CRATE.match(chemin)
    return m.group(1) if m else None


def groupe_sensible(chemin: str) -> Optional[str]:
    """Nom du groupe sensible auquel appartient le fichier, ou None."""
    p = chemin
    for motif in FICHIERS_SENSIBLES:
        if motif.endswith("/"):
            if p.startswith(f"crates/{motif}"):
                return motif.rstrip("/") + "/**"
        elif p == f"crates/{motif}":
            return motif
    return None


# --------------------------------------------------------------------------- lecture des entrées


def _lire_json(chemin: str) -> Any:
    try:
        with open(chemin, "r", encoding="utf-8") as f:
            return json.load(f)
    except OSError as e:
        raise ErreurEntree(f"fichier illisible : {chemin} ({e.strerror or e})") from e
    except ValueError as e:
        raise ErreurEntree(f"JSON invalide : {chemin} ({e})") from e


def lire_couverture(chemin: str, racine: str) -> Tuple[List[Tuple[str, int, int]], int]:
    """Liste (fichier, lignes, lignes couvertes) du JSON de `cargo llvm-cov --json --summary-only`."""
    doc = _lire_json(chemin)
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise ErreurEntree(f"{chemin} n'est pas un export llvm-cov (clé `data` absente)")
    sortie: List[Tuple[str, int, int]] = []
    ecartes = 0
    for bloc in doc["data"]:
        fichiers = bloc.get("files") if isinstance(bloc, dict) else None
        if not isinstance(fichiers, list):
            raise ErreurEntree(f"{chemin} : bloc `data` sans liste `files`")
        for f in fichiers:
            try:
                lignes = f["summary"]["lines"]
                rel = relatif(str(f["filename"]), racine)
                if rel is not None:
                    sortie.append((rel, int(lignes["count"]), int(lignes["covered"])))
                else:
                    ecartes += 1
            except (KeyError, TypeError, ValueError) as e:
                raise ErreurEntree(f"{chemin} : fichier sans résumé de lignes ({e})") from e
    return sortie, ecartes


def lire_mutants(chemin: str, racine: str) -> Tuple[List[Tuple[str, str]], int]:
    """Liste (fichier, résumé) des mutants de `outcomes.json` de cargo-mutants (le scénario `Baseline` est ignoré)."""
    doc = _lire_json(chemin)
    if not isinstance(doc, dict) or not isinstance(doc.get("outcomes"), list):
        raise ErreurEntree(f"{chemin} n'est pas un `outcomes.json` de cargo-mutants (clé `outcomes` absente)")
    sortie: List[Tuple[str, str]] = []
    ecartes = 0
    for o in doc["outcomes"]:
        if not isinstance(o, dict):
            raise ErreurEntree(f"{chemin} : résultat de mutant illisible")
        scenario = o.get("scenario")
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue  # Baseline
        mutant = scenario["Mutant"]
        if not isinstance(mutant, dict) or "file" not in mutant:
            raise ErreurEntree(f"{chemin} : mutant sans fichier")
        rel = relatif(str(mutant["file"]), racine)
        if rel is not None:
            sortie.append((rel, str(o.get("summary", ""))))
        else:
            ecartes += 1
    return sortie, ecartes


# --------------------------------------------------------------------------- calculs


Ligne = Tuple[str, int, int, Fraction]  # nom, valeur, total, seuil ; total 0 = non mesuré


def calculer_couverture(entrees: List[Tuple[str, int, int]], seuils: Dict[str, Any]) -> List[Ligne]:
    par_crate: Dict[str, List[int]] = {}
    for fichier, total, couvert in entrees:
        crate = crate_du_fichier(fichier)
        if crate is None:
            continue
        acc = par_crate.setdefault(crate, [0, 0])
        acc[0] += couvert
        acc[1] += total
    return [
        (crate, c, t, seuil_de(seuils, "couverture", crate)) for crate, (c, t) in sorted(par_crate.items())
    ]


def mutants_tues(resume: str) -> Optional[bool]:
    """Vrai si tué (délai compris), faux si manqué, None si non viable ou inconnu."""
    if resume in ("CaughtMutant", "Timeout"):
        return True
    if resume == "MissedMutant":
        return False
    return None


def calculer_mutation(entrees: List[Tuple[str, str]], seuils: Dict[str, Any]) -> List[Ligne]:
    crates: Dict[str, List[int]] = {}
    sensibles: Dict[str, List[int]] = {}
    for fichier, resume in entrees:
        tue = mutants_tues(resume)
        if tue is None:
            continue
        crate = crate_du_fichier(fichier)
        if crate is None:
            continue
        acc = crates.setdefault(crate, [0, 0])
        acc[1] += 1
        acc[0] += 1 if tue else 0
        groupe = groupe_sensible(fichier)
        if groupe is not None:
            g = sensibles.setdefault(groupe, [0, 0])
            g[1] += 1
            g[0] += 1 if tue else 0
    lignes = [(c, v[0], v[1], seuil_de(seuils, "mutation", c)) for c, v in sorted(crates.items())]
    lignes += [(g, v[0], v[1], seuils["mutation_coeur"]) for g, v in sorted(sensibles.items())]
    return lignes


def controler_attribution(gardes: int, ecartes: int, lignes: List[Ligne], racine: str) -> None:
    """Refuse (code 2) une entrée qui contient des fichiers dont aucun n'est attribué à une crate sous `crates/`.

    Sans aucun fichier ni mutant, le résultat reste « non mesurée » ; avec des fichiers tous écartés (hors racine,
    mauvais `--racine`, lien symbolique) ou hors `crates/<crate>/src`, « OK » serait une fausse assurance."""
    total = gardes + ecartes
    if total > 0 and not lignes:
        raise ErreurEntree(
            f"{total} fichier(s) ou mutant(s) lus, {ecartes} écarté(s) hors de la racine {racine}, "
            f"aucun n'est attribué à une crate (crates/<crate>/src ou python/ncs) : vérifier --racine ou les chemins"
        )


def avertir_mutants(entrees: List[Tuple[str, str]]) -> None:
    """Avertit (sortie d'erreur) des mutants dont le résumé n'est ni tué, ni manqué, ni non viable : ils sont ignorés."""
    inconnus: Dict[str, List[str]] = {}
    for fichier, resume in entrees:
        if resume not in ("CaughtMutant", "Timeout", "MissedMutant", "Unviable"):
            inconnus.setdefault(resume or "(vide)", []).append(fichier)
    for resume, fichiers in sorted(inconnus.items()):
        exemples = ", ".join(sorted(set(fichiers))[:3])
        print(
            f"AVERTISSEMENT : {len(fichiers)} mutant(s) au résumé `{resume}` ignoré(s) du calcul (exemples : {exemples})",
            file=sys.stderr,
        )


def _crates_vues_sans_mutant_viable(entrees: List[Tuple[str, str]], seuils: Dict[str, Any]) -> List[Ligne]:
    vues = {crate_du_fichier(f) for f, _ in entrees} - {None}
    return [(c, 0, 0, seuil_de(seuils, "mutation", c)) for c in sorted(vues)]  # type: ignore[arg-type]


def _pct(x: Fraction) -> str:
    return f"{float(x) * 100:.1f} %"


def afficher(genre: str, lignes: List[Ligne]) -> List[str]:
    """Imprime le tableau ; renvoie les noms des lignes sous leur seuil."""
    unite = "lignes" if genre == "couverture" else "mutants"
    print(f"{'crate / groupe':<34} {unite:>15} {'taux':>9} {'seuil':>9}  état")
    fautives: List[str] = []
    for nom, v, t, seuil in lignes:
        if t == 0:
            print(f"{nom:<34} {'0 / 0':>15} {'-':>9} {_pct(seuil):>9}  non mesurée")
            continue
        ok = Fraction(v, t) >= seuil
        if not ok:
            fautives.append(nom)
        print(f"{nom:<34} {f'{v} / {t}':>15} {_pct(Fraction(v, t)):>9} {_pct(seuil):>9}  {'ok' if ok else 'SOUS LE SEUIL'}")
    return fautives


# --------------------------------------------------------------------------- ligne de commande


def _usage() -> int:
    print(__doc__, file=sys.stderr)
    return 2


def main(argv: List[str]) -> int:
    args = list(argv)
    config = CONFIG_PAR_DEFAUT
    if "--config" in args:
        i = args.index("--config")
        if i + 1 >= len(args):
            return _usage()
        config = args[i + 1]
        del args[i : i + 2]
    racine = os.getcwd()
    if "--racine" in args:
        i = args.index("--racine")
        if i + 1 >= len(args):
            return _usage()
        racine = args[i + 1]
        del args[i : i + 2]
    if not args:
        return _usage()
    commande, reste = args[0], args[1:]
    try:
        seuils = charger_seuils(config)
        if commande == "seuil" and len(reste) == 2 and reste[0] in ("couverture", "mutation"):
            print(f"{float(seuil_de(seuils, reste[0], reste[1]) * 100):g}")
            return 0
        if commande == "couverture" and len(reste) == 1:
            entrees_c, ecartes = lire_couverture(reste[0], racine)
            lignes = calculer_couverture(entrees_c, seuils)
            controler_attribution(len(entrees_c), ecartes, lignes, racine)
        elif commande == "mutation" and len(reste) == 1:
            entrees, ecartes = lire_mutants(reste[0], racine)
            avertir_mutants(entrees)
            lignes = calculer_mutation(entrees, seuils)
            deja = {n for n, _, _, _ in lignes}
            controler_attribution(len(entrees), ecartes, lignes + _crates_vues_sans_mutant_viable(entrees, seuils), racine)
            lignes += [x for x in _crates_vues_sans_mutant_viable(entrees, seuils) if x[0] not in deja]
            lignes.sort(key=lambda x: (x[0].count("/") > 0, x[0]))
        else:
            return _usage()
    except ErreurEntree as e:
        print(f"seuils.py : {e}", file=sys.stderr)
        return 2
    fautives = afficher(commande, lignes)
    if fautives:
        print(f"ECHEC : sous le seuil : {', '.join(fautives)}")
        return 1
    print("OK : tous les seuils sont atteints.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
