#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Étape 4 du pipeline doc : découpe les fichiers sources par fonctionnalité
en utilisant les outlines PDF (signets avec numéros de page).

Pour chaque entrée d'outline, le script détermine le dossier de fonctionnalité
via feature-mapping.json, extrait les pages correspondantes depuis le fichier
source assemblé, et crée un fichier dans connaissances/nso/ avec un en-tête YAML.

Usage:
    python outils/doc-pipeline/split-by-feature.py
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONNAISSANCES = ROOT / "connaissances"
SOURCES_DIR = CONNAISSANCES / "sources"
NSO_DIR = CONNAISSANCES / "nso"
NSO_API_DIR = CONNAISSANCES / "nso-api"
PAGES_DIR = CONNAISSANCES / "_travail" / "pages"
MAPPING_FILE = ROOT / "outils" / "doc-pipeline" / "mapping" / "feature-mapping.json"

YAML_TEMPLATE = """---
source: {source}
pages: {pages}
section: "{section}"
nso_version: "6.7"
sujets: {sujets}
---


"""


def load_mapping() -> list[dict]:
    """Charge le mapping de fonctionnalité."""
    if not MAPPING_FILE.exists():
        print(f"  [info] Aucun mapping trouvé: {MAPPING_FILE}")
        return []
    with open(MAPPING_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("regles", [])


def classify_section(titre: str, regles: list[dict]) -> dict | None:
    """Détermine le dossier de fonctionnalité pour une section, selon le mapping."""
    for rule in regles:
        pattern = rule.get("titre_pattern", "")
        if re.search(pattern, titre, re.IGNORECASE):
            return {
                "dossier": rule["dossier"],
                "sous_dossier": rule.get("sous_dossier", ""),
                "sujets": rule.get("sujets", []),
                "section": titre,
            }
    return None


def load_outline(doc_name: str) -> list[dict]:
    """Charge l'outline d'un document depuis _travail/pages/<doc>/outline.json."""
    outline_file = PAGES_DIR / doc_name / "outline.json"
    if not outline_file.exists():
        return []
    with open(outline_file, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_pages_range(doc_name: str, start_page: int, end_page: int) -> str:
    """Extrait le contenu des pages start_page à end_page (inclus) depuis les
    pages individuelles converties dans _travail/converted/<doc>/page-NNNN.md."""
    converted_dir = PAGES_DIR.parent / "converted" / doc_name
    if not converted_dir.exists():
        return ""
    parts = []
    for p in range(start_page, end_page + 1):
        page_file = converted_dir / f"page-{p:04d}.md"
        if page_file.exists():
            content = page_file.read_text(encoding="utf-8")
            parts.append(content)
    return "\n\n---\n\n".join(parts)


def compute_page_ranges(outline: list[dict], total_pages: int | None = None) -> list[dict]:
    """Calcule les plages de pages pour chaque entrée d'outline.
    Une entrée couvre ses pages jusqu'à la page de l'entrée suivante (tous niveaux confondus) - 1.
    La dernière entrée couvre jusqu'à la fin du document (total_pages)."""
    ranges = []
    n = len(outline)
    for i, entry in enumerate(outline):
        start_page = entry.get("page")
        if start_page is None:
            continue
        # Trouver la page de fin : l'entrée suivante (tous niveaux confondus)
        end_page = None
        for j in range(i + 1, n):
            next_page = outline[j].get("page")
            if next_page is not None:
                end_page = next_page - 1
                break
        if end_page is None:
            # Dernière entrée : couvrir jusqu'à la fin du document
            end_page = total_pages if total_pages else start_page
        if end_page < start_page:
            end_page = start_page
        ranges.append({
            "titre": entry["title"],
            "start": start_page,
            "end": end_page,
            "level": entry.get("level", 0),
        })
    return ranges


def write_feature_file(doc_name: str, pages_str: str, section_info: dict, content: str):
    """Écrit un fichier découpé dans le dossier de fonctionnalité approprié."""
    dossier = section_info["dossier"]
    sous_dossier = section_info.get("sous_dossier", "")
    sujets = section_info.get("sujets", [])

    target_dir = NSO_DIR / dossier
    if sous_dossier:
        target_dir = target_dir / sous_dossier
    target_dir.mkdir(parents=True, exist_ok=True)

    # Nom de fichier : slug basé sur le titre de section
    slug = re.sub(r"[^\w\s-]", "", section_info["section"]).strip().lower()
    slug = re.sub(r"[-\s]+", "-", slug)
    if not slug:
        slug = "section"
    out_file = target_dir / f"{slug}.md"

    # Éviter d'écraser : ajouter un suffixe si le fichier existe
    counter = 1
    original = out_file
    while out_file.exists():
        out_file = target_dir / f"{slug}-{counter}.md"
        counter += 1

    header = YAML_TEMPLATE.format(
        source=doc_name + ".pdf",
        pages=pages_str,
        section=section_info["section"],
        sujets=json.dumps(sujets, ensure_ascii=False),
    )
    out_file.write_text(header + content, encoding="utf-8")
    print(f"  Écrit: {out_file.relative_to(CONNAISSANCES)}")


def main():
    if not SOURCES_DIR.exists():
        print(f"ERREUR: dossier sources introuvable: {SOURCES_DIR}")
        print("  Lancez d'abord assemble-sources.py")
        sys.exit(1)

    regles = load_mapping()
    print(f"Mapping chargé: {len(regles)} règles")

    source_files = sorted(SOURCES_DIR.glob("*.md"))
    if not source_files:
        print("Aucun fichier source trouvé.")
        sys.exit(1)

    total_created = 0
    total_unclassified = 0
    total_inherited = 0

    for sf in source_files:
        doc_name = sf.stem  # ex: third-party-guide-6.7
        print(f"\nTraitement: {doc_name}")

        # Charger l'outline
        outline = load_outline(doc_name)
        if not outline:
            print(f"  [skip] Aucun outline trouvé pour {doc_name}")
            continue

        # Nombre total de pages du document (depuis les fichiers page-*.txt)
        pages_dir_doc = PAGES_DIR / doc_name
        total_pages = len(list(pages_dir_doc.glob("page-*.txt"))) if pages_dir_doc.exists() else None

        ranges = compute_page_ranges(outline, total_pages)
        print(f"  {len(ranges)} sections d'outline avec plages de pages")

        # Pile pour l'héritage : {niveau: classification}
        inheritance_stack: dict[int, dict] = {}

        for r in ranges:
            classification = classify_section(r["titre"], regles)

            if not classification:
                # Essayer l'héritage depuis le parent le plus proche classé
                parent_classif = None
                current_level = r.get("level", 0)
                for lvl in sorted(inheritance_stack.keys(), reverse=True):
                    if lvl < current_level:
                        parent_classif = inheritance_stack[lvl]
                        break
                if parent_classif:
                    classification = dict(parent_classif)
                    classification["section"] = r["titre"]  # garder le titre propre
                    total_inherited += 1
                else:
                    total_unclassified += 1
                    print(f"  [non classé] p.{r['start']}-{r['end']}: {r['titre'][:60]}")
                    continue

            # Mettre à jour la pile d'héritage pour ce niveau
            current_level = r.get("level", 0)
            inheritance_stack[current_level] = classification
            # Supprimer les niveaux plus profonds (ils ne sont plus valides)
            keys_to_remove = [k for k in inheritance_stack if k > current_level]
            for k in keys_to_remove:
                del inheritance_stack[k]

            pages_str = f"{r['start']}-{r['end']}" if r["start"] != r["end"] else str(r["start"])
            content = extract_pages_range(doc_name, r["start"], r["end"])
            if not content.strip():
                print(f"  [vide] p.{r['start']}-{r['end']}: {r['titre'][:60]}")
                continue

            write_feature_file(doc_name, pages_str, classification, content)
            total_created += 1

    print(f"\n=== Résumé ===")
    print(f"Fichiers créés: {total_created}")
    print(f"Sections héritées du parent: {total_inherited}")
    print(f"Sections non classées: {total_unclassified}")
    print(f"\nLes sections non classées doivent être assignées manuellement dans feature-mapping.json.")


if __name__ == "__main__":
    main()