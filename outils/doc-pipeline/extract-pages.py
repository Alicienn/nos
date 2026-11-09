#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Étape 1 du pipeline doc : découpe chaque PDF page par page avec pypdf.
Extrait le texte brut de chaque page et le sauvegarde dans _travail/pages/<doc>/<page>.txt.
Sauvegarde aussi l'outline (table des matières via signets PDF) dans _travail/pages/<doc>/outline.json.

Usage:
    python outils/doc-pipeline/extract-pages.py
"""

import json
import sys
from pathlib import Path

# On part du fichier script pour remonter à la racine du projet
# outils/doc-pipeline/extract-pages.py -> ../../.. = racine du projet
ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "connaissances" / "_travail"
PAGES_DIR = WORK / "pages"

try:
    from pypdf import PdfReader
except ImportError:
    print("ERREUR: pypdf non installé. Lancez: pip install pypdf")
    sys.exit(1)


def extract_outline(reader: PdfReader) -> list:
    """Extrait l'outline (signets) du PDF sous forme de liste {title, page}."""
    outline = []
    try:
        def walk(items, level=0):
            for item in items:
                if isinstance(item, list):
                    walk(item, level + 1)
                elif hasattr(item, "title"):
                    try:
                        page_num = reader.get_destination_page_number(item) + 1
                    except Exception:
                        try:
                            page_num = reader.get_page_number(item) + 1
                        except Exception:
                            page_num = None
                    outline.append({
                        "title": item.title,
                        "page": page_num,
                        "level": level,
                    })
        walk(reader.outline)
    except Exception as e:
        print(f"  [warn] outline non lisible: {e}")
    return outline


def extract_pdf(pdf_path: Path) -> int:
    """Extrait toutes les pages d'un PDF. Retourne le nombre de pages."""
    reader = PdfReader(str(pdf_path))
    doc_name = pdf_path.stem  # ex: third-party-guide-6.7
    out_dir = PAGES_DIR / doc_name
    out_dir.mkdir(parents=True, exist_ok=True)

    # Outline / signets
    outline = extract_outline(reader)
    with open(out_dir / "outline.json", "w", encoding="utf-8") as f:
        json.dump(outline, f, ensure_ascii=False, indent=2)

    # Texte par page
    total = len(reader.pages)
    for i, page in enumerate(reader.pages):
        page_num = i + 1
        text = page.extract_text() or ""
        with open(out_dir / f"page-{page_num:04d}.txt", "w", encoding="utf-8") as f:
            f.write(text)
        if page_num % 100 == 0:
            print(f"  {doc_name}: page {page_num}/{total}")

    print(f"  {doc_name}: {total} pages extraites -> {out_dir}")
    return total


def main():
    if not PDF_DIR.exists():
        print(f"ERREUR: dossier PDF introuvable: {PDF_DIR}")
        print(f"  Assurez-vous d'avoir extrait l'archive dans connaissances/_travail/")
        sys.exit(1)

    PAGES_DIR.mkdir(parents=True, exist_ok=True)

    pdfs = sorted(PDF_DIR.glob("*.pdf"))
    if not pdfs:
        print("Aucun PDF trouvé dans", PDF_DIR)
        sys.exit(1)

    total_pages = 0
    for pdf in pdfs:
        print(f"Extraction: {pdf.name}")
        n = extract_pdf(pdf)
        total_pages += n

    print(f"\nTotal: {total_pages} pages extraites dans {PAGES_DIR}")


if __name__ == "__main__":
    main()