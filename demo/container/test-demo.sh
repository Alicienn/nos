#!/usr/bin/env bash
set -Eeuo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
docker_bin="${DOCKER:-docker}"
suffix="$$"
image="nos-demo-test:${suffix}"
container_name="nos-demo-test-${suffix}"
tmp_dir="$(mktemp -d)"
ports="$(python3 - "$tmp_dir/ports" <<'PY'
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

cleanup() {
  "$docker_bin" rm -f "$container_name" >/dev/null 2>&1 || true
  "$docker_bin" image rm -f "$image" >/dev/null 2>&1 || true
  rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM

command -v "$docker_bin" >/dev/null || { echo "docker is required" >&2; exit 127; }
"$docker_bin" info >/dev/null
"$docker_bin" build -t "$image" -f "$root_dir/demo/container/Dockerfile" "$root_dir"
uid="$("$docker_bin" run --rm --entrypoint id "$image" -u)"
[[ "$uid" != 0 ]] || { echo "the image runs as root" >&2; exit 1; }

"$docker_bin" run -d --name "$container_name" -p "127.0.0.1:${port_cli}:2024" \
  -p "127.0.0.1:${port_restconf}:8888" "$image" >/dev/null
healthy=false
for _ in $(seq 1 90); do
  state="$("$docker_bin" inspect --format '{{.State.Health.Status}}' "$container_name" 2>/dev/null || true)"
  if [[ "$state" == healthy ]]; then healthy=true; break; fi
  if [[ "$state" == unhealthy || "$("$docker_bin" inspect --format '{{.State.Status}}' "$container_name" 2>/dev/null || true)" == exited ]]; then
    "$docker_bin" logs "$container_name" >&2
    break
  fi
  sleep 1
done
[[ "$healthy" == true ]] || { echo "the container is not healthy" >&2; exit 1; }

python3 - "$port_cli" <<'PY'
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as sock:
    greeting = sock.recv(256)
assert greeting.startswith(b"SSH-"), greeting
PY

cat >"$tmp_dir/askpass" <<'SH'
#!/bin/sh
printf '%s\n' demo
SH
chmod 700 "$tmp_dir/askpass"
printf '?\nexit\n' | DISPLAY=nos-demo SSH_ASKPASS="$tmp_dir/askpass" \
  SSH_ASKPASS_REQUIRE=force setsid -w ssh -tt -p "$port_cli" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 demo@127.0.0.1 \
    >"$tmp_dir/cli.out" 2>&1 || true
grep -Eq 'nos[#>]|configure|show' "$tmp_dir/cli.out" || {
  cat "$tmp_dir/cli.out" >&2
  echo "CLI prompt not received" >&2
  exit 1
}

code="$(curl --silent --show-error --insecure --user demo:demo -o "$tmp_dir/status.json" \
  -w '%{http_code}' "https://127.0.0.1:${port_restconf}/restconf/data/nos-server:system-state/status")"
[[ "$code" == 200 ]] || { echo "RESTCONF answered HTTP $code" >&2; exit 1; }

for router in pe-paris pe-lyon pe-lille; do
  grep -Eq "${router} : (synchronisé|synchronized)" < <("$docker_bin" logs "$container_name" 2>&1) || {
    echo "$router is not synchronized" >&2
    exit 1
  }
done

"$docker_bin" save "$image" -o "$tmp_dir/image.tar"
mkdir "$tmp_dir/layers"
tar -xf "$tmp_dir/image.tar" -C "$tmp_dir/layers"
key_pattern='BEGIN [A-Z ]*PRIVATE KEY'
password_pattern='mot_de_'"passe: *[^$ ]"
if find "$tmp_dir/layers" -type f -name layer.tar -print0 \
  | xargs -0 -r grep -aEl "$key_pattern|$password_pattern" >/dev/null; then
  echo "a private key or a password was found in a layer" >&2
  exit 1
fi

echo "Demo verified: UID=$uid, CLI reachable, RESTCONF HTTP 200, three routers synchronized, layers without secret."
