#!/usr/bin/env bash
set -Eeuo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
docker_bin="${DOCKER:-docker}"
image="${1:-nos-demo:1.0}"

if [[ "${1:-}" == "--stop" || "${1:-}" == "--arreter" ]]; then
  "$docker_bin" rm -f nos-demo >/dev/null
  exit 0
fi

"$docker_bin" build -f "$root_dir/demo/container/Dockerfile" -t "$image" "$root_dir"
"$docker_bin" run --rm -it -p 2024:2024 -p 8888:8888 "$image"
