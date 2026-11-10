#!/usr/bin/env bash
# Contrôle de fin des WP « T » : le fichier de tests compile ET échoue (CATALOGUE §1.2, §1.10).
#   rouge.sh -p <crate> --test <nom> [--test <nom>...]
#   rouge.sh --py <fichier.py>
# Codes : 0 tout rouge ; 1 test qui passe/ignoré/absent ; 2 ne compile pas ; 3 citation manquante ; 4 usage.
# Travaille dans le dossier courant (le dépôt, ou un mini-workspace dans les tests).
exec python3 "$(dirname "$0")/rouge.py" "$@"
