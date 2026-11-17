#!/usr/bin/env bash
# End-of-WP check for "T" packages: the test file compiles AND fails (CATALOGUE §1.2, §1.10).
#   rouge.sh -p <crate> --test <name> [--test <name>...]
#   rouge.sh --py <file.py>
# Codes: 0 all red; 1 test that passes/ignored/missing; 2 does not compile; 3 missing citation; 4 usage.
# Works in the current directory (the repository, or a mini-workspace in the tests).
exec python3 "$(dirname "$0")/rouge.py" "$@"
