#!/usr/bin/env bash
set -Eeuo pipefail

racine="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
temporaire="$(mktemp -d)"
projet="nos-wp821-$$"

nettoyer() {
  docker compose -p "$projet" -f "$racine/deploiement/docker/compose-grappe.yaml" down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ -d "$temporaire" ]]; then
    docker run --rm --user 0:0 -v "$temporaire:/tls" --entrypoint chown nos-server:essai -R "$(id -u):$(id -g)" /tls >/dev/null 2>&1 || true
    rm -rf -- "$temporaire"
  fi
}
trap nettoyer EXIT INT TERM

command -v docker >/dev/null || { echo "docker is required for this check" >&2; exit 127; }
docker info >/dev/null

echo "Building the image nos-server:essai"
docker build -q -t nos-server:essai -f "$racine/deploiement/docker/Dockerfile" "$racine"

uid="$(docker run --rm --entrypoint id nos-server:essai -u)"
gid="$(docker run --rm --entrypoint id nos-server:essai -g)"
[[ "$uid" != 0 ]] || { echo "the image runs as root" >&2; exit 1; }
docker run --rm --entrypoint python nos-server:essai -c \
  'import grpc, google.protobuf, ncs; assert grpc.__version__ == "1.85.1"; assert google.protobuf.__version__ == "7.36.2"; print(ncs.__nos_compat__)'

if docker run --rm --entrypoint nos-server nos-server:essai --version; then
  echo "option --version available"
else
  echo "the binary does not provide --version yet" >&2
  exit 1
fi

if docker run --rm --entrypoint sh nos-server:essai -c \
  'grep -rlIE "BEGIN [A-Z ]*PRIVATE KEY|(password|mot_de_passe): *[^$ ]" /opt /etc/nos 2>/dev/null | grep -q .'; then
  echo "a secret was detected in the image" >&2
  exit 1
fi

chmod 755 "$temporaire"
for noeud in nos-1 nos-2 nos-3; do
  dossier="$temporaire/$noeud"
  mkdir -m 755 -p "$dossier"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=$noeud" -keyout "$dossier/serveur.cle" \
    -out "$dossier/serveur.pem" >/dev/null 2>&1
  ssh-keygen -q -t ed25519 -N '' -f "$dossier/hote.cle"
  chmod 600 "$dossier/serveur.cle" "$dossier/hote.cle"
  chmod 644 "$dossier/serveur.pem"
  cat >"$dossier/config.yaml" <<'YAML'
version: 1
listeners:
  restconf:
    address: 0.0.0.0
    port: 8888
    certificate: /run/nos-tls/serveur.pem
    key: /run/nos-tls/serveur.cle
  netconf:
    address: 0.0.0.0
    port: 830
    host_key: /run/nos-tls/hote.cle
  cli:
    address: 0.0.0.0
    port: 2024
    host_key: /run/nos-tls/hote.cle
metrics:
  address: 127.0.0.1:9464
  tls: false
YAML
  chmod 644 "$dossier/config.yaml"
done
if [[ "$(id -u)" != "$uid" || "$(id -g)" != "$gid" ]]; then
  docker run --rm --user 0:0 -v "$temporaire:/tls" --entrypoint chown nos-server:essai -R "$uid:$gid" /tls
fi

export NOS_DOCKER_TEST_DIR="$temporaire"
docker compose -p "$projet" -f "$racine/deploiement/docker/compose-grappe.yaml" up -d
for noeud in nos-1 nos-2 nos-3; do
  conteneur="$(docker compose -p "$projet" -f "$racine/deploiement/docker/compose-grappe.yaml" ps -q "$noeud")"
  sain=false
  for _ in $(seq 1 40); do
    etat="$(docker inspect --format '{{.State.Health.Status}}' "$conteneur" 2>/dev/null || true)"
    if [[ "$etat" == healthy ]]; then sain=true; break; fi
    if [[ "$etat" == unhealthy || "$(docker inspect --format '{{.State.Status}}' "$conteneur")" == exited ]]; then
      docker logs "$conteneur" >&2
      break
    fi
    sleep 1
  done
  [[ "$sain" == true ]] || { echo "$noeud is not healthy" >&2; exit 1; }
done

echo "Image checks finished. The replication checks are blocked: the binary does not wire up Raft yet."
