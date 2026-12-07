#!/usr/bin/env bash
# End-to-end 3-node Docker OpenRaft mTLS High-Availability failover validation.
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/deploiement/docker/docker-compose.cluster-ha.yml"
CERT_SCRIPT="$ROOT_DIR/deploiement/docker/gen-cluster-certs.sh"
RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nos-cluster-ha-test.XXXXXX")"
PROJECT="nos-ha-$$"

cleanup() {
  NOS_CLUSTER_HA_DIR="$RUNTIME_DIR" docker compose -p "$PROJECT" -f "$COMPOSE_FILE" down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ -d "$RUNTIME_DIR" ]]; then
    docker run --rm --user 0:0 -v "$RUNTIME_DIR:/tls" --entrypoint chown nos-server:essai -R "$(id -u):$(id -g)" /tls >/dev/null 2>&1 || true
    rm -rf -- "$RUNTIME_DIR"
  fi
}
trap cleanup EXIT INT TERM

command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 127; }
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 127; }
docker info >/dev/null

if [[ "${NOS_SKIP_BUILD:-0}" != "1" ]]; then
  echo "[1/7] Building nos-server:essai Docker image..."
  docker build -q -t nos-server:essai -f "$ROOT_DIR/deploiement/docker/Dockerfile" "$ROOT_DIR"
fi

echo "[2/7] Generating ephemeral cluster mTLS PKI in $RUNTIME_DIR..."
bash "$CERT_SCRIPT" "$RUNTIME_DIR" >/dev/null
CA_CERT="$RUNTIME_DIR/ca/ca-cert.crt"

uid="$(docker run --rm --entrypoint id nos-server:essai -u)"
gid="$(docker run --rm --entrypoint id nos-server:essai -g)"
if [[ "$(id -u)" != "$uid" || "$(id -g)" != "$gid" ]]; then
  docker run --rm --user 0:0 -v "$RUNTIME_DIR:/tls" --entrypoint chown nos-server:essai -R "$uid:$gid" /tls
fi

export NOS_CLUSTER_HA_DIR="$RUNTIME_DIR"
echo "[3/7] Starting 3-node OpenRaft mTLS cluster..."
docker compose -p "$PROJECT" -f "$COMPOSE_FILE" up -d

for svc in nos-1 nos-2 nos-3; do
  cid="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" ps -q "$svc")"
  healthy=false
  for _ in $(seq 1 45); do
    st="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || true)"
    if [[ "$st" == "healthy" ]]; then
      healthy=true
      break
    fi
    sleep 1
  done
  [[ "$healthy" == "true" ]] || { docker logs "$cid" >&2; echo "$svc failed healthcheck" >&2; exit 1; }
done

declare -A HTTPS_PORTS=( ["nos-1"]="18888" ["nos-2"]="28888" ["nos-3"]="38888" )
declare -A METRICS_PORTS=( ["nos-1"]="19464" ["nos-2"]="29464" ["nos-3"]="39464" )

find_leader() {
  for svc in nos-1 nos-2 nos-3; do
    out="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T "$svc" \
      nos-server --config /etc/nos/config.yaml cluster status 2>/dev/null || true)"
    if echo "$out" | grep -q "role: leader"; then
      echo "$svc"
      return 0
    fi
  done
  return 1
}

leader=""
for _ in $(seq 1 40); do
  if leader="$(find_leader)"; then
    break
  fi
  sleep 0.5
done
[[ -n "$leader" ]] || { echo "no Raft leader elected" >&2; exit 1; }
echo "      Initial Raft leader elected: $leader"

echo "[4/7] Creating replicated user 'ha-admin' and verifying Prometheus & RESTCONF cluster-state..."
ADMIN_CRED="ha-operator-pass-$(date +%s)"
printf '%s\n' "$ADMIN_CRED" | docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T "$leader" \
  nos-server --config /etc/nos/config.yaml user add ha-admin --password-stdin

sleep 1
leader_https="${HTTPS_PORTS[$leader]}"
state_json="$(curl -fsS --cacert "$CA_CERT" -u "ha-admin:${ADMIN_CRED}" \
  "https://localhost:${leader_https}/restconf/data/nos-cluster:cluster-state")"
echo "$state_json" | grep -q '"quorum":true' || { echo "missing quorum:true in cluster-state: $state_json" >&2; exit 1; }

metrics_text="$(curl -fsS "http://127.0.0.1:${METRICS_PORTS[$leader]}/metrics")"
echo "$metrics_text" | grep -q 'nos_cluster_quorum 1' || { echo "missing nos_cluster_quorum 1" >&2; exit 1; }

follower=""
for svc in nos-1 nos-2 nos-3; do
  if [[ "$svc" != "$leader" ]]; then
    follower="$svc"
    break
  fi
done

echo "[5/7] Verifying Follower ($follower) rejects writes with HTTP 503 + X-Nos-Leader..."
hdr_file="$RUNTIME_DIR/follower-headers.txt"
body_file="$RUNTIME_DIR/follower-body.json"
http_code="$(curl -sS --cacert "$CA_CERT" -u "ha-admin:${ADMIN_CRED}" \
  -D "$hdr_file" -o "$body_file" -w '%{http_code}' \
  -X POST -H 'Content-Type: application/yang-data+json' \
  -d '{"nos-cluster:input":{"enabled":false}}' \
  "https://localhost:${HTTPS_PORTS[$follower]}/restconf/operations/nos-cluster:cluster-set-read-only")"
[[ "$http_code" == "503" ]] || { echo "expected 503 on follower, got $http_code" >&2; cat "$body_file" >&2; exit 1; }
grep -qi '^x-nos-leader:' "$hdr_file" || { echo "missing X-Nos-Leader header" >&2; cat "$hdr_file" >&2; exit 1; }
grep -qi '^retry-after: 1' "$hdr_file" || { echo "missing Retry-After: 1 header" >&2; cat "$hdr_file" >&2; exit 1; }
grep -q '"not-leader"' "$body_file" || { echo "missing error-app-tag not-leader" >&2; cat "$body_file" >&2; exit 1; }

echo "[6/7] Killing active Leader ($leader) with SIGKILL and timing automatic failover..."
leader_cid="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" ps -q "$leader")"
t_start="$(date +%s%3N)"
docker kill -s KILL "$leader_cid" >/dev/null

new_leader=""
for _ in $(seq 1 50); do
  for svc in nos-1 nos-2 nos-3; do
    [[ "$svc" == "$leader" ]] && continue
    out="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T "$svc" \
      nos-server --config /etc/nos/config.yaml cluster status 2>/dev/null || true)"
    if echo "$out" | grep -q "role: leader"; then
      new_leader="$svc"
      break 2
    fi
  done
  sleep 0.1
done
[[ -n "$new_leader" ]] || { echo "no new leader elected after SIGKILL" >&2; exit 1; }
t_end="$(date +%s%3N)"
elapsed_ms=$((t_end - t_start))
echo "      New leader elected: $new_leader in ${elapsed_ms} ms"
(( elapsed_ms < 5000 )) || { echo "failover exceeded 5000 ms (${elapsed_ms} ms)" >&2; exit 1; }

# Authenticate with replicated ha-admin user on the new leader and create a second user while old leader is down.
SECOND_CRED="ha-second-pass-$(date +%s)"
printf '%s\n' "$SECOND_CRED" | docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T "$new_leader" \
  nos-server --config /etc/nos/config.yaml user add ha-post-failover --password-stdin

curl -fsS --cacert "$CA_CERT" -u "ha-admin:${ADMIN_CRED}" \
  "https://localhost:${HTTPS_PORTS[$new_leader]}/restconf/data/nos-cluster:cluster-state" | grep -q '"role":"leader"'

echo "[7/7] Restarting $leader and verifying Follower rejoin + log catch-up..."
docker start "$leader_cid" >/dev/null
caught_up=false
for _ in $(seq 1 40); do
  if curl -fsS --cacert "$CA_CERT" -u "ha-post-failover:${SECOND_CRED}" \
    "https://localhost:${HTTPS_PORTS[$leader]}/restconf/data/nos-cluster:cluster-state" 2>/dev/null \
    | grep -q '"role":"follower"'; then
    caught_up=true
    break
  fi
  sleep 0.5
done
[[ "$caught_up" == "true" ]] || { echo "$leader did not rejoin and replicate post-failover user" >&2; exit 1; }

echo "SUCCESS: 3-node OpenRaft mTLS Docker HA failover validated end-to-end."
