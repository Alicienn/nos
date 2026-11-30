#!/usr/bin/env bash
# Prepare a NOS worktree using only tracked project content.
set -euo pipefail

wt="$(cd "${1:-.}" && pwd)"
git -C "$wt" rev-parse --is-inside-work-tree >/dev/null
echo "prepare-worktree: tracked worktree ready"
