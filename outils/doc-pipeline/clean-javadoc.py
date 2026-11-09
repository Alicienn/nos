#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Nettoie le bruit de navigation Javadoc dans les fichiers Markdown de nso-api/java/.

Stratégie : tout ce qui précède le premier titre de contenu
(# Class / # Interface / # Enum / # Package / # Annotation / # Record / # Exception)
est du menu de navigation et est retiré. Le pied de page (copyright Oracle) est retiré aussi.

Usage:
    python outils/doc-pipeline/clean-javadoc.py
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JAVA_OUT = ROOT / "connaissances" / "nso-api" / "java"

CONTENT_START = re.compile(
    r"^#+\s*(Class|Interface|Enum|Package|Annotation|Record|Exception|Error)\b",
    re.M,
)
FOOTER = re.compile(
    r"Copyright\s*©.*?(Oracle|Sun Microsystems).*",
    re.I | re.S,
)


def clean_file(path: Path) -> bool:
    text = path.read_text(encoding="utf-8", errors="replace")
    m = re.match(r"(---\n.*?\n---\n\n<!-- source: [^>]*-->\n\n)", text, re.S)
    if m:
        header, body = m.group(1), text[m.end():]
    else:
        header, body = "", text

    cs = CONTENT_START.search(body)
    if cs:
        body = body[cs.start():]
    body = FOOTER.sub("", body)
    body = re.sub(r"\n{3,}", "\n\n", body).strip()

    new = header + body + "\n"
    if new != text:
        path.write_text(new, encoding="utf-8")
        return True
    return False


def main():
    if not JAVA_OUT.exists():
        print(f"ERREUR: {JAVA_OUT} introuvable")
        return
    total = changed = 0
    for f in JAVA_OUT.rglob("*.md"):
        if f.name == "index.md":
            continue
        total += 1
        if clean_file(f):
            changed += 1
    print(f"Fichiers examinés: {total}, nettoyés: {changed}")


if __name__ == "__main__":
    main()