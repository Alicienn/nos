#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Découpe une RFC HTML (format rfc-editor.org) en un fichier Markdown par section.

Le HTML des RFC publiées par l'éditeur utilise :
    <span class="hN"><a class="selflink" id="section-X">X</a>.  Titre</span>
pour les titres, et <pre> pour le corps.

Usage:
    python outils/doc-pipeline/split-rfc.py <rfc.html> <numero> <dossier-sortie>

Exemple:
    python outils/doc-pipeline/split-rfc.py docs/rfc/rfc8341.html 8341 connaissances/rfc/rfc8341
"""

import html
import re
import sys
from pathlib import Path

YAML = """---
rfc: {rfc}
section: "{section}"
titre: "{titre}"
nso_version: "6.7"
---


"""


def strip_html(fragment: str) -> str:
    """Retire les balises HTML d'un fragment et décode les entités."""
    # Les liens deviennent du texte simple
    fragment = re.sub(r"<a\b[^>]*>(.*?)</a>", r"\1", fragment, flags=re.S | re.I)
    fragment = re.sub(r"<[^>]+>", "", fragment)
    return html.unescape(fragment)


def clean_body(text: str) -> str:
    """Nettoie le corps d'une section : pieds de page, en-têtes répétés, sauts de page."""
    # Retirer les marqueurs de page et en-têtes de page RFC
    text = re.sub(r"<hr class=\"noprint\"><!--NewPage--><pre class=\"newpage\"><span id=\"page-\d+\"></span>\s*", "\n", text)
    text = re.sub(r"\[Page \d+\]", "", text)
    text = re.sub(r"<span class=\"grey\">.*?</span>", "", text, flags=re.S)
    text = re.sub(r"<span id=\"page-\d+\"></span>", "", text)
    text = re.sub(r"<hr class=\"noprint\">", "", text)
    text = re.sub(r"<!--NewPage-->", "", text)
    # Convertir les blocs <pre> en blocs de code
    def pre_to_code(m):
        inner = m.group(1)
        inner = re.sub(r"<[^>]+>", "", inner)
        inner = html.unescape(inner)
        # Supprimer les lignes vides en tête/pied
        lines = inner.split("\n")
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        return "\n```text\n" + "\n".join(lines) + "\n```\n"
    text = re.sub(r"<pre[^>]*>(.*?)</pre>", pre_to_code, text, flags=re.S)
    # Paragraphes et autres blocs
    text = re.sub(r"</?(p|div|span|b|i|em|strong|tt|code)[^>]*>", "", text)
    # Liens restants -> texte
    text = re.sub(r"<a\b[^>]*>(.*?)</a>", r"\1", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    # Compresser les lignes vides multiples
    text = re.sub(r"\n{3,}", "\n\n", text)
    # Dé-indenter le texte RFC (indenté de 3 espaces), sauf dans les blocs de code
    out = []
    in_fence = False
    for line in text.split("\n"):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            out.append(line)
            continue
        if not in_fence and line.startswith("   "):
            out.append(line[3:])
        else:
            out.append(line)
    text = "\n".join(out)
    return text.strip()


def split_rfc(html_path: Path, rfc_num: str, out_dir: Path) -> int:
    raw = html_path.read_text(encoding="utf-8", errors="replace")

    # Repérer tous les titres : <span class="hN"><a class="selflink" id="section-X">X</a>.  Titre</span>
    pattern = re.compile(
        r'<span class="h(\d)">\s*<a[^>]*class="selflink"[^>]*id="(section-[^"]+)"[^>]*>([^<]*)</a>\s*\.?\s*(.*?)</span>',
        re.S,
    )
    matches = list(pattern.finditer(raw))
    if not matches:
        print(f"  [ERREUR] aucun titre trouvé dans {html_path}")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)

    # Préambule (avant la première section)
    first_start = matches[0].start()
    front = clean_body(raw[:first_start])
    written = 0
    if front.strip():
        f = out_dir / "00-front-matter.md"
        f.write_text(YAML.format(rfc=rfc_num, section="front matter", titre="Page de titre, statut, sommaire") + front, encoding="utf-8")
        written += 1

    index_rows = []

    for i, m in enumerate(matches):
        level = int(m.group(1))
        anchor = m.group(2)
        num = m.group(3).strip()
        title = re.sub(r"\s+", " ", strip_html(m.group(4))).strip()
        body_start = m.end()
        body_end = matches[i + 1].start() if i + 1 < len(matches) else len(raw)
        body = clean_body(raw[body_start:body_end])

        # Nom de fichier : numéro + slug du titre
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60]
        num_slug = re.sub(r"[^0-9a-zA-Z.]+", "-", num).strip("-")
        filename = f"{num_slug or 'section'}-{slug}.md" if slug else f"{num_slug or 'section'}.md"

        header_title = f"{num}. {title}" if num else title
        content = f"# {header_title}\n\n{body}\n"
        (out_dir / filename).write_text(
            YAML.format(rfc=rfc_num, section=header_title, titre=title) + content,
            encoding="utf-8",
        )
        index_rows.append((filename, header_title))
        written += 1

    # Index du dossier
    lines = [f"# RFC {rfc_num} — sections", ""]
    lines.append(f"Découpage de la RFC {rfc_num} ({html_path.name}) par section.")
    lines.append("")
    lines.append("| Fichier | Section |")
    lines.append("|---|---|")
    for fn, ttl in index_rows:
        lines.append(f"| [{ttl}](./{fn}) | {ttl} |")
    lines.append("")
    lines.append("## Voisins")
    lines.append("")
    lines.append("- [`../`](../) — index des RFC")
    (out_dir / "index.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"  RFC {rfc_num}: {written} fichiers -> {out_dir}")
    return written


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(1)
    html_path = Path(sys.argv[1])
    rfc_num = sys.argv[2]
    out_dir = Path(sys.argv[3])
    if not html_path.exists():
        print(f"ERREUR: fichier introuvable: {html_path}")
        sys.exit(1)
    split_rfc(html_path, rfc_num, out_dir)


if __name__ == "__main__":
    main()