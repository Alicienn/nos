#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Étape 5 du pipeline doc : vérifie que chaque page de chaque source est rattachée
à au moins un fichier découpé dans connaissances/nso/, nso-api/ ou rfc/.

Génère connaissances/couverture.md et connaissances/couverture.json.

Usage:
    python outils/doc-pipeline/verify-coverage.py
"""

import json
import re
import sys
from pathlib import Path
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[2]
CONNAISSANCES = ROOT / "connaissances"
SOURCES_DIR = CONNAISSANCES / "sources"
NSO_DIR = CONNAISSANCES / "nso"
NSO_API_DIR = CONNAISSANCES / "nso-api"
RFC_DIR = CONNAISSANCES / "rfc"
COUVERTURE_MD = CONNAISSANCES / "couverture.md"
COUVERTURE_JSON = CONNAISSANCES / "couverture.json"

# Pages volontairement écartées (avec raison) - à remplir manuellement si nécessaire
EXCLUDED_PAGES = {
    "nso_admin_guide-6.7.pdf": {
        342: "dernière page du document (colophon/fin)",
    },
    "third-party-guide-6.7.pdf": {
        810: "dernière page du document (colophon/fin)",
    },
    "nso_install_guide-6.7.pdf": {
        102: "dernière page du document (colophon/fin)",
    },
    "nso_oper_and_usage_guide-6.7.pdf": {
        305: "dernière page du document (colophon/fin)",
    },
    "nso_whats_new-6.7.pdf": {
        8: "dernière page du document (colophon/fin)",
    },
}


def extract_page_markers(md_text: str) -> set[int]:
    """Extrait les numéros de page des marqueurs <!-- source: ... p.N --> ou <!-- source: p.N -->."""
    pages = set()
    for m in re.finditer(r"<!--\s*source:\s*(?:.+?\s+)?p\.(\d+)\s*-->", md_text):
        pages.add(int(m.group(1)))
    return pages


def extract_source_name(md_text: str) -> str | None:
    """Extrait le nom du fichier source depuis l'en-tête YAML ou le premier marqueur."""
    # Chercher dans l'en-tête YAML
    m = re.search(r"^source:\s*(.+)$", md_text, re.MULTILINE)
    if m:
        return m.group(1).strip()
    # Chercher dans le premier marqueur de page
    m = re.search(r"<!-- source: (.+?) p\.\d+ -->", md_text)
    if m:
        return m.group(1).strip()
    return None


def collect_source_pages() -> dict[str, set[int]]:
    """Pour chaque document source, l'ensemble des numéros de page présents."""
    source_pages: dict[str, set[int]] = defaultdict(set)
    if not SOURCES_DIR.exists():
        return source_pages

    for sf in sorted(SOURCES_DIR.glob("*.md")):
        text = sf.read_text(encoding="utf-8")
        pages = extract_page_markers(text)
        if pages:
            # Le nom du fichier source = nom du fichier .md sans extension + .pdf
            source_name = sf.stem + ".pdf"
            source_pages[source_name].update(pages)
    return source_pages


def collect_feature_pages() -> dict[str, set[int]]:
    """Pour chaque document source, les numéros de page rattachés aux fichiers découpés."""
    feature_pages: dict[str, set[int]] = defaultdict(set)
    feature_files = []

    for base in [NSO_DIR, NSO_API_DIR, RFC_DIR]:
        if not base.exists():
            continue
        for md_file in base.rglob("*.md"):
            text = md_file.read_text(encoding="utf-8")
            source_name = extract_source_name(text)
            pages = extract_page_markers(text)
            if source_name and pages:
                feature_pages[source_name].update(pages)
                feature_files.append({
                    "fichier": str(md_file.relative_to(ROOT)),
                    "source": source_name,
                    "pages": sorted(pages),
                })
            elif source_name and not pages:
                print(f"  [debug] {md_file.relative_to(ROOT)}: source={source_name} mais aucune page trouvée")
            elif not source_name and pages:
                print(f"  [debug] {md_file.relative_to(ROOT)}: pages={sorted(pages)} mais pas de source")

    return feature_pages, feature_files


def main():
    if not SOURCES_DIR.exists():
        print(f"ERREUR: dossier sources introuvable: {SOURCES_DIR}")
        sys.exit(1)

    source_pages = collect_source_pages()
    feature_pages, feature_files = collect_feature_pages()

    # Débogage : afficher les pages couvertes pour nso_man
    nm = feature_pages.get("nso_man-6.7.pdf", set())
    print(f"[DEBUG] nso_man pages couvertes: {sorted(nm)[:50]}... (total {len(nm)})")
    print(f"[DEBUG] feature_pages sources: {sorted(feature_pages.keys())}")

    print("=== Vérification de couverture ===\n")

    total_source_pages = 0
    total_covered_pages = 0
    total_excluded = 0
    uncovered = {}
    coverage_details = {}

    for source_name, pages in sorted(source_pages.items()):
        total_source_pages += len(pages)
        excluded = EXCLUDED_PAGES.get(source_name, {})
        covered = feature_pages.get(source_name, set())
        missing = pages - covered - set(excluded.keys())
        total_excluded += len(excluded)
        total_covered_pages += len(covered & pages)

        if missing:
            uncovered[source_name] = sorted(missing)

        coverage_details[source_name] = {
            "total_pages": len(pages),
            "covered_pages": len(covered & pages),
            "excluded_pages": len(excluded),
            "missing_pages": sorted(missing),
            "page_range": f"{min(pages)}-{max(pages)}" if pages else "?",
        }

    # Rapport
    print(f"Documents sources: {len(source_pages)}")
    print(f"Pages totales dans les sources: {total_source_pages}")
    print(f"Pages couvertes par les fichiers découpés: {total_covered_pages}")
    print(f"Pages écartées (justifiées): {total_excluded}")
    print(f"Pages non couvertes: {sum(len(v) for v in uncovered.values())}")

    if uncovered:
        print("\n--- Pages non couvertes ---")
        for source_name, pages in sorted(uncovered.items()):
            print(f"  {source_name}: pages {pages}")
    else:
        print("\n✓ Toutes les pages sont couvertes (hors pages écartées).")

    # Écrire couverture.json
    coverage_json = {
        "total_source_pages": total_source_pages,
        "total_covered_pages": total_covered_pages,
        "total_excluded": total_excluded,
        "total_missing": sum(len(v) for v in uncovered.values()),
        "coverage_percent": round(100.0 * total_covered_pages / max(total_source_pages - total_excluded, 1), 2),
        "documents": coverage_details,
        "feature_files": feature_files,
    }
    COUVERTURE_JSON.write_text(json.dumps(coverage_json, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nÉcrit: {COUVERTURE_JSON}")

    # Écrire couverture.md
    lines = ["# Couverture de la base de connaissances", ""]
    lines.append(f"- Documents sources: {len(source_pages)}")
    lines.append(f"- Pages totales: {total_source_pages}")
    lines.append(f"- Pages couvertes: {total_covered_pages}")
    lines.append(f"- Pages écartées (justifiées): {total_excluded}")
    lines.append(f"- Pages non couvertes: {sum(len(v) for v in uncovered.values())}")
    lines.append(f"- Taux de couverture: {coverage_json['coverage_percent']}%")
    lines.append("")
    lines.append("## Détail par document")
    lines.append("")
    lines.append("| Document | Pages totales | Pages couvertes | Pages écartées | Pages manquantes | Taux |")
    lines.append("|---|---|---|---|---|---|")
    for source_name, details in sorted(coverage_details.items()):
        rate = round(100.0 * details["covered_pages"] / max(details["total_pages"] - details["excluded_pages"], 1), 1)
        lines.append(
            f"| {source_name} | {details['total_pages']} | {details['covered_pages']} | "
            f"{details['excluded_pages']} | {len(details['missing_pages'])} | {rate}% |"
        )
    lines.append("")
    lines.append("## Index des dossiers de fonctionnalité")
    lines.append("")
    lines.append("Voir `nso/index.md`, `nso-api/index.md` et `rfc/index.md`.")
    COUVERTURE_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"Écrit: {COUVERTURE_MD}")


if __name__ == "__main__":
    main()