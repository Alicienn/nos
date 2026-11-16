#!/usr/bin/env bash
set -Eeuo pipefail

racine="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
docker_bin="${DOCKER:-docker}"
suffix="$$"
image="nos-demo-test:${suffix}"
nom="nos-demo-test-${suffix}"
temporaire="$(mktemp -d)"
ports="$(python3 - "$temporaire/ports" <<'PY'
import socket, sys
ports = []
for _ in range(2):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        ports.append(sock.getsockname()[1])
open(sys.argv[1], "w").write(" ".join(map(str, ports)))
print(*ports)
PY
)"
read -r port_cli port_restconf <<<"$ports"

nettoyer() {
  "$docker_bin" rm -f "$nom" >/dev/null 2>&1 || true
  "$docker_bin" image rm -f "$image" >/dev/null 2>&1 || true
  rm -rf "$temporaire"
}
trap nettoyer EXIT INT TERM

command -v "$docker_bin" >/dev/null || { echo "docker est requis" >&2; exit 127; }
"$docker_bin" info >/dev/null
"$docker_bin" build -t "$image" -f "$racine/demo/conteneur/Dockerfile" "$racine"
uid="$("$docker_bin" run --rm --entrypoint id "$image" -u)"
[[ "$uid" != 0 ]] || { echo "l'image tourne en root" >&2; exit 1; }

"$docker_bin" run -d --name "$nom" -p "127.0.0.1:${port_cli}:2024" \
  -p "127.0.0.1:${port_restconf}:8888" "$image" >/dev/null
sain=false
for _ in $(seq 1 90); do
  etat="$("$docker_bin" inspect --format '{{.State.Health.Status}}' "$nom" 2>/dev/null || true)"
  if [[ "$etat" == healthy ]]; then sain=true; break; fi
  if [[ "$etat" == unhealthy || "$("$docker_bin" inspect --format '{{.State.Status}}' "$nom" 2>/dev/null || true)" == exited ]]; then
    "$docker_bin" logs "$nom" >&2
    break
  fi
  sleep 1
done
[[ "$sain" == true ]] || { echo "le conteneur n'est pas sain" >&2; exit 1; }

python3 - "$port_cli" <<'PY'
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as sock:
    greeting = sock.recv(256)
assert greeting.startswith(b"SSH-"), greeting
PY

cat >"$temporaire/askpass" <<'SH'
#!/bin/sh
printf '%s\n' demo
SH
chmod 700 "$temporaire/askpass"
printf '?\nexit\n' | DISPLAY=nos-demo SSH_ASKPASS="$temporaire/askpass" \
  SSH_ASKPASS_REQUIRE=force setsid -w ssh -tt -p "$port_cli" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 demo@127.0.0.1 \
    >"$temporaire/cli.out" 2>&1 || true
grep -Eq 'nos[#>]|configure|show' "$temporaire/cli.out" || {
  cat "$temporaire/cli.out" >&2
  echo "invite CLI non reçue" >&2
  exit 1
}

code="$(curl --silent --show-error --insecure --user demo:demo -o "$temporaire/status.json" \
  -w '%{http_code}' "https://127.0.0.1:${port_restconf}/restconf/data/nos-server:system-state/status")"
[[ "$code" == 200 ]] || { echo "RESTCONF a répondu HTTP $code" >&2; exit 1; }

for routeur in pe-paris pe-lyon pe-lille; do
  grep -Fq "${routeur} : synchronisé" < <("$docker_bin" logs "$nom" 2>&1) || {
    echo "$routeur n'est pas synchronisé" >&2
    exit 1
  }
done

"$docker_bin" save "$image" -o "$temporaire/image.tar"
mkdir "$temporaire/couches"
tar -xf "$temporaire/image.tar" -C "$temporaire/couches"
motif_cle='BEGIN [A-Z ]*PRIVATE KEY'
motif_mot_de_passe='mot_de_'"passe: *[^$ ]"
if find "$temporaire/couches" -type f -name layer.tar -print0 \
  | xargs -0 -r grep -aEl "$motif_cle|$motif_mot_de_passe" >/dev/null; then
  echo "une clé privée ou un mot de passe a été trouvé dans une couche" >&2
  exit 1
fi

echo "Démo vérifiée : UID=$uid, CLI joignable, RESTCONF HTTP 200, trois routeurs synchronisés, couches sans secret."
