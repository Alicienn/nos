"""Contrôle de l'`unsafe` d'une crate : confiné aux fichiers permis, et chaque bloc justifié.

Usage : surete_unsafe.py <dossier src> <fichier permis> [<fichier permis> ...]

- Code 1 si un fichier `.rs` du dossier, hors fichiers permis, contient le mot `unsafe` (hors commentaires).
- Code 1 si, dans un fichier permis, une ligne de code contenant `unsafe` n'est pas précédée (dans les 5 lignes
  au-dessus) d'un commentaire `// SÛRETÉ :`.
- Code 0 sinon. Écrit par l'orchestrateur (CATALOGUE §6 point 33, liaison libyang de `nos-yang`).
"""

import pathlib
import re
import sys

MOT = re.compile(r"\bunsafe\b")


def code_seul(ligne: str) -> str:
    return ligne.split("//", 1)[0]


def verifier(dossier: str, permis: list) -> list:
    fautes = []
    permis_noms = {pathlib.Path(p).name for p in permis}
    for f in sorted(pathlib.Path(dossier).rglob("*.rs")):
        lignes = f.read_text(encoding="utf-8").splitlines()
        for i, l in enumerate(lignes):
            if not MOT.search(code_seul(l)):
                continue
            if f.name not in permis_noms:
                fautes.append(f"{f}:{i + 1}: unsafe hors du fichier de liaison")
                continue
            avant = lignes[max(0, i - 5):i + 1]
            if not any("SÛRETÉ :" in a for a in avant):
                fautes.append(f"{f}:{i + 1}: unsafe sans commentaire « // SÛRETÉ : »")
    return fautes


def main(argv: list) -> int:
    if len(argv) < 2:
        print("usage : surete_unsafe.py <dossier src> <fichier permis> [...]", file=sys.stderr)
        return 2
    fautes = verifier(argv[0], argv[1:])
    for x in fautes:
        print(x)
    print("unsafe : conforme" if not fautes else f"unsafe : {len(fautes)} faute(s)")
    return 1 if fautes else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
