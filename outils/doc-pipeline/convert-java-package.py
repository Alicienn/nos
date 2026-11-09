#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Convertit les pages Javadoc d'un paquet Java NSO en Markdown.

Usage:
    python outils/doc-pipeline/convert-java-package.py <paquet> [<paquet> ...]

Exemple:
    python outils/doc-pipeline/convert-java-package.py ncs dp
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JAVA_OUT = ROOT / "connaissances" / "nso-api" / "java"
VENV_PY = ROOT / ".venv-docpipeline" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = ROOT / ".venv-docpipeline" / "bin" / "python"

YAML = """---
source: api/java/com/tailf/{pkg}/{rel}
nso_version: "6.7"
module: java
package: com.tailf.{pkg}
---


"""

SKIP_NAMES = {"package-tree.html", "package-use.html", "index.html"}


def convert_package(pkg: str) -> int:
    src = JAVA_SRC / pkg
    out = JAVA_OUT / pkg
    if not src.exists():
        print(f"  [ERREUR] paquet introuvable: {src}")
        return 0
    out.mkdir(parents=True, exist_ok=True)

    htmls = []
    for h in sorted(src.rglob("*.html")):
        rel_parts = h.relative_to(src).parts
        if "class-use" in rel_parts:
            continue
        if h.name in SKIP_NAMES:
            continue
        htmls.append(h)

    print(f"  {pkg}: {len(htmls)} pages HTML à convertir")
    converted = 0
    index_rows = []

    for h in htmls:
        rel = h.relative_to(src).as_posix()
        md_rel = rel[:-5] + ".md"
        target = out / md_rel
        target.parent.mkdir(parents=True, exist_ok=True)

        # Conversion markitdown
        try:
            res = subprocess.run(
                [str(VENV_PY), "-m", "markitdown", str(h)],
                capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            body = res.stdout if res.returncode == 0 and res.stdout.strip() else None
        except Exception:
            body = None

        if body is None:
            body = f"(conversion impossible pour {rel})"

        header = YAML.format(pkg=pkg, rel=rel)
        marker = f"<!-- source: api/java/com/tailf/{pkg}/{rel} -->\n\n"
        target.write_text(header + marker + body, encoding="utf-8")
        index_rows.append((md_rel, h.stem))
        converted += 1
        if converted % 25 == 0:
            print(f"    {converted}/{len(htmls)}")

    # Index
    lines = [f"# API Java — com.tailf.{pkg}", ""]
    lines.append(f"Conversion Javadoc du paquet `com.tailf.{pkg}` ({converted} pages).")
    lines.append("")
    lines.append("| Fichier | Classe |")
    lines.append("|---|---|")
    for md_rel, stem in index_rows:
        lines.append(f"| [{stem}](./{md_rel}) | `{stem}` |")
    lines.append("")
    lines.append("## Voisins")
    lines.append("")
    lines.append("- [`../`](../) — index de l'API Java")
    (out / "index.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"  {pkg}: {converted} fichiers -> {out}")
    return converted


def main():
    pkgs = sys.argv[1:] or ["ncs"]
    total = 0
    for pkg in pkgs:
        total += convert_package(pkg)
    print(f"\nTotal: {total} fichiers convertis")


if __name__ == "__main__":
    main()