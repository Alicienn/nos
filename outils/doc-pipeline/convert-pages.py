#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Étape 2 du pipeline doc : nettoie et formate chaque page extraite.
- Supprime les en-têtes/pieds de page répétés
- Recolle les mots coupés en fin de ligne (trait d'union)
- Détecte les blocs de code (YANG, XML, CLI, Python) et les met entre ```lang
- Détecte les tableaux et les formate en Markdown
- Détecte les titres et les formate au bon niveau
- Ajoute le marqueur <!-- source: fichier.pdf p.N --> au début de chaque page
- Sauvegarde dans _travail/converted/<doc>/<page>.md

Usage:
    python outils/doc-pipeline/convert-pages.py
"""

import re
import sys
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "connaissances" / "_travail"
PAGES_DIR = WORK / "pages"
CONVERTED_DIR = WORK / "converted"

# Mots-clés pour détecter le langage d'un bloc de code
YANG_KEYWORDS = {
    "container", "leaf", "list", "leaf-list", "uses", "augment", "module",
    "namespace", "prefix", "import", "include", "revision", "organization",
    "contact", "description", "reference", "type", "units", "mandatory",
    "min-elements", "max-elements", "config", "status", "if-feature",
    "must", "when", "key", "ordered-by", "default", "path", "base",
    "derivation", "identity", "feature", "deviation", "grouping",
    "typedef", "action", "notification", "anyxml", "anydata",
}
XML_KEYWORDS = {"<", ">", "/>", "</", "<config", "<rpc", "<notification"}
CLI_PROMPTS = re.compile(r"^(R?\d+|router|switch|ncs|NSO|#|>|%)\s*")
PYTHON_KEYWORDS = {"def ", "class ", "import ", "from ", "print(", "if __name__", "return ", "raise ", "try:", "except "}


def detect_language(lines: list[str], start: int) -> str | None:
    """Détecte le langage d'un bloc de code à partir de la ligne `start`."""
    block = " ".join(lines[start:start + 10]).lower()
    yang_count = sum(1 for kw in YANG_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", block))
    xml_count = sum(1 for kw in XML_KEYWORDS if kw in block)
    py_count = sum(1 for kw in PYTHON_KEYWORDS if kw in block)

    if yang_count >= 2:
        return "yang"
    if xml_count >= 2:
        return "xml"
    if py_count >= 2:
        return "python"
    # Par défaut, si ça ressemble à du code (indentation, accolades, etc.)
    if "{" in block or "}" in block or ";" in block:
        return "text"
    return None


def is_code_line(line: str) -> bool:
    """Dit si une ligne ressemble à du code (indentée ou contenant des marqueurs de code)."""
    stripped = line.strip()
    if not stripped:
        return False
    # Indentée
    if line.startswith((" ", "\t")) and len(stripped) > 0:
        return True
    # Contient des balises XML
    if "<" in stripped and ">" in stripped:
        return True
    # Commence par un prompt CLI
    if CLI_PROMPTS.match(stripped):
        return True
    return False


def clean_page(text: str) -> str:
    """Nettoie le texte brut d'une page : recolle mots coupés, supprime lignes vides en trop."""
    lines = text.split("\n")
    cleaned = []
    i = 0
    while i < len(lines):
        line = lines[i]
        # Recolle les mots coupés en fin de ligne (trait d'union)
        if line.rstrip().endswith("-") and i + 1 < len(lines):
            next_line = lines[i + 1].lstrip()
            if next_line and next_line[0].islower():
                # Probablement un mot coupé
                cleaned.append(line.rstrip()[:-1] + next_line)
                i += 2
                continue
        cleaned.append(line)
        i += 1
    return "\n".join(cleaned)


def format_page(text: str) -> str:
    """Formate le texte d'une page en Markdown : titres, blocs de code, tableaux."""
    lines = text.split("\n")
    result = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Ligne vide
        if not stripped:
            result.append("")
            i += 1
            continue

        # Détection de bloc de code
        if is_code_line(line):
            block_lines = []
            lang = None
            while i < n and is_code_line(lines[i]):
                if lang is None:
                    lang = detect_language([lines[i]], 0) or "text"
                block_lines.append(lines[i])
                i += 1
            result.append("```" + (lang or "text"))
            result.extend(block_lines)
            result.append("```")
            result.append("")
            continue

        # Détection de tableau (lignes avec | ou plusieurs espaces comme séparateurs)
        if "|" in stripped or (len(stripped.split()) >= 3 and re.search(r"\s{2,}", stripped)):
            # Essayer de constituer un tableau
            table_lines = []
            while i < n and (("|" in lines[i] or re.search(r"\s{2,}", lines[i])) and lines[i].strip()):
                table_lines.append(lines[i])
                i += 1
            if len(table_lines) >= 2:
                result.extend(format_markdown_table(table_lines))
                result.append("")
                continue
            # Pas un tableau, traiter comme paragraphe normal
            result.append(stripped)
            i += 1
            continue

        # Détection de titre (ligne courte, sans ponctuation finale, en majuscules ou title case)
        if (len(stripped) < 80 and not stripped.endswith((".", ":", ";", ",")) and
                (stripped.isupper() or stripped.istitle()) and len(stripped.split()) <= 10):
            result.append(f"## {stripped}")
            result.append("")
            i += 1
            continue

        # Paragraphe normal
        result.append(stripped)
        i += 1

    return "\n".join(result)


def format_markdown_table(table_lines: list[str]) -> list[str]:
    """Convertit une liste de lignes en tableau Markdown."""
    result = []
    # Déterminer le séparateur
    if "|" in table_lines[0]:
        # Tableau avec |
        for line in table_lines:
            cells = [c.strip() for c in line.split("|")]
            # Supprimer les cellules vides en début/fin
            while cells and not cells[0]:
                cells.pop(0)
            while cells and not cells[-1]:
                cells.pop()
            result.append("| " + " | ".join(cells) + " |")
        # Ligne de séparation après l'en-tête
        if len(result) > 0:
            ncols = len(result[0].split("|")) - 2
            result.insert(1, "| " + " | ".join(["---"] * ncols) + " |")
    else:
        # Tableau avec espaces/tabs
        for line in table_lines:
            cells = [c.strip() for c in re.split(r"\s{2,}|\t", line.strip()) if c.strip()]
            result.append("| " + " | ".join(cells) + " |")
        if len(result) > 0:
            ncols = len(result[0].split("|")) - 2
            result.insert(1, "| " + " | ".join(["---"] * ncols) + " |")
    return result


def find_repeated_headers_footers(all_pages_texts: dict[str, list[str]]) -> tuple[set, set]:
    """Détecte les en-têtes et pieds de page répétés sur la majorité des pages."""
    header_counter: Counter = Counter()
    footer_counter: Counter = Counter()
    total_pages = len(all_pages_texts)

    for doc_name, pages in all_pages_texts.items():
        for page_text in pages:
            lines = page_text.split("\n")
            if lines:
                header_counter[lines[0].strip()] += 1
                footer_counter[lines[-1].strip()] += 1

    # Une ligne est un header/footer répété si elle apparaît sur > 70% des pages
    threshold = total_pages * 0.7
    repeated_headers = {h for h, c in header_counter.items() if h and c > threshold}
    repeated_footers = {f for f, c in footer_counter.items() if f and c > threshold}
    return repeated_headers, repeated_footers


def main():
    if not PAGES_DIR.exists():
        print(f"ERREUR: dossier des pages introuvable: {PAGES_DIR}")
        print("  Lancez d'abord extract-pages.py")
        sys.exit(1)

    CONVERTED_DIR.mkdir(parents=True, exist_ok=True)

    # Charger toutes les pages pour détecter les headers/footers répétés
    all_texts: dict[str, list[str]] = {}
    doc_dirs = sorted(PAGES_DIR.iterdir())
    for doc_dir in doc_dirs:
        if not doc_dir.is_dir():
            continue
        doc_name = doc_dir.name
        page_files = sorted(doc_dir.glob("page-*.txt"))
        texts = []
        for pf in page_files:
            texts.append(pf.read_text(encoding="utf-8"))
        all_texts[doc_name] = texts

    repeated_headers, repeated_footers = find_repeated_headers_footers(all_texts)
    print(f"En-têtes répétés détectés: {repeated_headers}")
    print(f"Pieds de page répétés détectés: {repeated_footers}")

    # Convertir chaque page
    total_converted = 0
    for doc_name, pages in all_texts.items():
        out_dir = CONVERTED_DIR / doc_name
        out_dir.mkdir(parents=True, exist_ok=True)

        # Déterminer le nom du fichier PDF source
        pdf_source = f"{doc_name}.pdf"

        for idx, page_text in enumerate(pages):
            page_num = idx + 1

            # Supprimer les en-têtes/pieds répétés
            lines = page_text.split("\n")
            if lines and lines[0].strip() in repeated_headers:
                lines = lines[1:]
            if lines and lines[-1].strip() in repeated_footers:
                lines = lines[:-1]
            cleaned = "\n".join(lines)

            # Recolle les mots coupés
            cleaned = clean_page(cleaned)

            # Formate en Markdown
            md = format_page(cleaned)

            # Ajoute le marqueur de source en tête
            marker = f"<!-- source: {pdf_source} p.{page_num} -->\n\n"
            md = marker + md

            out_file = out_dir / f"page-{page_num:04d}.md"
            out_file.write_text(md, encoding="utf-8")
            total_converted += 1

        print(f"  {doc_name}: {len(pages)} pages converties -> {out_dir}")

    print(f"\nTotal: {total_converted} pages converties dans {CONVERTED_DIR}")


if __name__ == "__main__":
    main()