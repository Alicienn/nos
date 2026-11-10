#!/usr/bin/env bash
# Lance tous les tests d'une crate ou du workspace, sauf les tests verrouillés en attente (CATALOGUE §1.11).
#   tests_complets.sh -p <crate> | --workspace | --profile banc ...
#   tests_complets.sh --py <dossier>
exec python3 "$(dirname "$0")/tests_complets.py" "$@"
