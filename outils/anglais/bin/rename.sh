#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd -- "$script_dir/../rename" && pwd)"
target_root="${NOS_TOOLS_TARGET:-$HOME/nos-target}/anglais-rename"
binary="$target_root/release/nos-rename"
rebuild=0
if [[ ! -x "$binary" ]]; then
  rebuild=1
else
  while IFS= read -r -d '' source; do
    if [[ "$source" -nt "$binary" ]]; then rebuild=1; break; fi
  done < <(find "$project_dir/src" -type f -print0)
  if [[ "$project_dir/Cargo.toml" -nt "$binary" ]]; then rebuild=1; fi
fi
if (( rebuild )); then
  CARGO_TARGET_DIR="$target_root" cargo build --manifest-path "$project_dir/Cargo.toml" --release
fi
exec "$binary" "$@"
