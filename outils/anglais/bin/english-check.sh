#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd -- "${script_dir}/../checks" && pwd)"
target_dir="${NOS_TOOLS_TARGET:-$HOME/nos-target}/anglais-checks"
binary="${target_dir}/release/nos-english-check"

rebuild=false
if [[ ! -x "${binary}" ]]; then
    rebuild=true
else
    for source in "${project_dir}"/src/*.rs; do
        if [[ "${source}" -nt "${binary}" ]]; then
            rebuild=true
            break
        fi
    done
fi

if [[ "${rebuild}" == true ]]; then
    CARGO_TARGET_DIR="${target_dir}" cargo build --release --manifest-path "${project_dir}/Cargo.toml"
fi

exec "${binary}" "$@"
