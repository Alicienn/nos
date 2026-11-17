#!/usr/bin/env bash
# Run all the tests of a crate or of the workspace, except the locked pending tests (CATALOGUE §1.11).
#   tests_complets.sh -p <crate> | --workspace | --profile banc ...
#   tests_complets.sh --py <directory>
exec python3 "$(dirname "$0")/tests_complets.py" "$@"
