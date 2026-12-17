#!/usr/bin/env bash
set -Eeuo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp_dir="$(mktemp -d)"
project="nos-wp821-$$"

cleanup() {
  docker compose -p "$project" -f "$root_dir/deploy/docker/compose-cluster.yaml" down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ -d "$tmp_dir" ]]; then
    docker run --rm --user 0:0 -v "$tmp_dir:/tls" --entrypoint chown nos-server:test -R "$(id -u):$(id -g)" /tls >/dev/null 2>&1 || true
    rm -rf -- "$tmp_dir"
  fi
}
trap cleanup EXIT INT TERM

command -v docker >/dev/null || { echo "docker is required for this check" >&2; exit 127; }
docker info >/dev/null

echo "Building the image nos-server:test"
docker build -q -t nos-server:test -f "$root_dir/deploy/docker/Dockerfile" "$root_dir"

uid="$(docker run --rm --entrypoint id nos-server:test -u)"
gid="$(docker run --rm --entrypoint id nos-server:test -g)"
[[ "$uid" != 0 ]] || { echo "the image runs as root" >&2; exit 1; }
docker run --rm --entrypoint python nos-server:test -c \
  'import grpc, google.protobuf, ncs; assert grpc.__version__ == "1.85.1"; assert google.protobuf.__version__ == "7.36.2"; print(ncs.__nos_compat__)'

if docker run --rm --entrypoint nos-server nos-server:test --version; then
  echo "option --version available"
else
  echo "the binary does not provide --version yet" >&2
  exit 1
fi

if docker run --rm --entrypoint sh nos-server:test -c \
  'grep -rlIE "BEGIN [A-Z ]*PRIVATE KEY|(password|mot_de_passe): *[^$ ]" /opt /etc/nos 2>/dev/null | grep -q .'; then
  echo "a secret was detected in the image" >&2
  exit 1
fi

chmod 755 "$tmp_dir"
for node in nos-1 nos-2 nos-3; do
  node_dir="$tmp_dir/$node"
  mkdir -m 755 -p "$node_dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=$node" -keyout "$node_dir/server.key" \
    -out "$node_dir/server.pem" >/dev/null 2>&1
  ssh-keygen -q -t ed25519 -N '' -f "$node_dir/host.key"
  chmod 600 "$node_dir/server.key" "$node_dir/host.key"
  chmod 644 "$node_dir/server.pem"
  cat >"$node_dir/config.yaml" <<'YAML'
version: 1
listeners:
  restconf:
    address: 0.0.0.0
    port: 8888
    certificate: /run/nos-tls/server.pem
    key: /run/nos-tls/server.key
  netconf:
    address: 0.0.0.0
    port: 830
    host_key: /run/nos-tls/host.key
  cli:
    address: 0.0.0.0
    port: 2024
    host_key: /run/nos-tls/host.key
metrics:
  address: 127.0.0.1:9464
  tls: false
YAML
  chmod 644 "$node_dir/config.yaml"
done
if [[ "$(id -u)" != "$uid" || "$(id -g)" != "$gid" ]]; then
  docker run --rm --user 0:0 -v "$tmp_dir:/tls" --entrypoint chown nos-server:test -R "$uid:$gid" /tls
fi

export NOS_DOCKER_TEST_DIR="$tmp_dir"
docker compose -p "$project" -f "$root_dir/deploy/docker/compose-cluster.yaml" up -d
for node in nos-1 nos-2 nos-3; do
  container="$(docker compose -p "$project" -f "$root_dir/deploy/docker/compose-cluster.yaml" ps -q "$node")"
  healthy=false
  for _ in $(seq 1 40); do
    state="$(docker inspect --format '{{.State.Health.Status}}' "$container" 2>/dev/null || true)"
    if [[ "$state" == healthy ]]; then healthy=true; break; fi
    if [[ "$state" == unhealthy || "$(docker inspect --format '{{.State.Status}}' "$container")" == exited ]]; then
      docker logs "$container" >&2
      break
    fi
    sleep 1
  done
  [[ "$healthy" == true ]] || { echo "$node is not healthy" >&2; exit 1; }
done

echo "Image checks finished. The replication checks are blocked: the binary does not wire up Raft yet."
