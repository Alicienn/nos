#!/usr/bin/env bash
set -euo pipefail
dossier="${TMPDIR:-/tmp}/nos-demo-${UID}"
arreter_pid() {
  local fichier="$1" pid
  [[ -f "$fichier" ]] || return 0
  pid="$(<"$fichier")"
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "$fichier"
}
arreter_pid "$dossier/serveur.pid"
for nom in pe-paris pe-lyon pe-lille; do arreter_pid "$dossier/$nom.pid"; done
echo "NOS et ses simulateurs sont arrêtés. Données conservées dans $dossier."
