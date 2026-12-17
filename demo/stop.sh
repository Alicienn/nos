#!/usr/bin/env bash
set -euo pipefail
run_dir="${TMPDIR:-/tmp}/nos-demo-${UID}"
stop_pid() {
  local pid_file="$1" pid
  [[ -f "$pid_file" ]] || return 0
  pid="$(<"$pid_file")"
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "$pid_file"
}
stop_pid "$run_dir/server.pid"
for name in pe-paris pe-lyon pe-lille; do stop_pid "$run_dir/$name.pid"; done
echo "NOS and its simulators are stopped. Data kept in $run_dir."
