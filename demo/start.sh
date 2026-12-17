#!/usr/bin/env bash
set -euo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$PWD" == "$root_dir" ]] || { echo "Run from the root: cd $root_dir && demo/start.sh" >&2; exit 2; }
export CARGO_BUILD_JOBS=3
target_dir="$(cd "$root_dir" && cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
bin_dir="${CARGO_TARGET_DIR:-$target_dir}/release"
run_dir="${TMPDIR:-/tmp}/nos-demo-${UID}"
if [[ -f "$run_dir/server.pid" ]] && kill -0 "$(<"$run_dir/server.pid")" 2>/dev/null; then
  echo "Already running: CLI 127.0.0.1:12024 | RESTCONF https://127.0.0.1:18888 | NETCONF 127.0.0.1:1830"
  echo "Login demo/demo; stop: demo/stop.sh"; exit 0
fi
for port in 18888 1830 12024; do
  if timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$port" 2>/dev/null; then echo "Port $port is already in use" >&2; exit 1; fi
done
"$root_dir/demo/stop.sh" >/dev/null 2>&1 || true
rm -rf "$run_dir"
mkdir -p "$run_dir"; chmod 700 "$run_dir"
"$root_dir/testbed/scripts/certificats-j4.sh" "$run_dir"
mkdir -p "$run_dir/data" "$run_dir/cache" "$run_dir/profiles"
cp -R "$root_dir/profiles/." "$run_dir/profiles/"
mkdir -p "$run_dir/profiles/demo-router"
cp "$root_dir/demo/profiles/demo-router/profil.yaml" "$run_dir/profiles/demo-router/profil.yaml"
python3 - "$run_dir/profiles/registre.yaml" <<'PY'
from pathlib import Path
import sys

registry = Path(sys.argv[1])
text = registry.read_text()
text += "  demo-router:\n    level: communautaire\n"
registry.write_text(text)
PY
(cd "$root_dir" && cargo build --release -p nos-server && cargo build --release -p nos-testkit --bin nos-sim)
export NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo
export NOS_DONNEES="$run_dir/data" NOS_CACHE_SCHEMAS="$run_dir/cache" NOS_PROFILS="$run_dir/profiles"
cat >"$run_dir/schema.yaml" <<'YAML'
lists:
  - path: "/{urn:nosopensource:demo:router}interfaces/{urn:nosopensource:demo:router}interface"
    keys: [name]
  - path: "/{urn:nosopensource:demo:router}routing/{urn:nosopensource:demo:router}static-route"
    keys: [destination]
YAML
for name in pe-paris pe-lyon pe-lille; do
  case "$name" in
    pe-paris) network=198.51.100.0/24; gateway=192.0.2.2; loopback=192.0.2.1 ;;
    pe-lyon) network=203.0.113.0/24; gateway=192.0.2.6; loopback=192.0.2.5 ;;
    pe-lille) network=192.0.2.128/25; gateway=192.0.2.10; loopback=192.0.2.9 ;;
  esac
  cat >"$run_dir/$name.xml" <<XML
<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nosopensource:demo:router"><interface><name>Loopback0</name><description>$name - management loopback</description><address>$loopback/32</address></interface><interface><name>Ethernet0</name><description>Access to the IP core</description><address>$gateway/30</address></interface></interfaces><routing xmlns="urn:nosopensource:demo:router"><static-route><destination>$network</destination><next-hop>$gateway</next-hop><description>Remote site network</description></static-route></routing></data>
XML
  setsid "$bin_dir/nos-sim" --listen 127.0.0.1:0 --name "$name" --schema "$run_dir/schema.yaml" --initial-config "$run_dir/$name.xml" --capability 'urn:ietf:params:netconf:capability:rollback-on-error:1.0' --module "$root_dir/demo/yang/demo-router.yang" </dev/null >"$run_dir/$name.out" 2>"$run_dir/$name.err" &
  echo "$!" >"$run_dir/$name.pid"
done
for name in pe-paris pe-lyon pe-lille; do
  ok=0
  for _ in $(seq 1 100); do grep -q '^nos-sim pret ' "$run_dir/$name.out" && { ok=1; break; }; sleep 0.1; done
  [[ "$ok" == 1 ]] || { cat "$run_dir/$name.err" >&2; echo "Failed to start $name" >&2; "$root_dir/demo/stop.sh"; exit 1; }
done
for name in pe-paris pe-lyon pe-lille; do
  read -r _ _ _ address fingerprint < <(grep -m1 '^nos-sim pret ' "$run_dir/$name.out")
  if [[ ! -f "$run_dir/data/utilisateurs.json" ]]; then "$bin_dir/nos-server" --data "$run_dir/data" user add demo --password-stdin <<< demo >/dev/null; fi
  "$bin_dir/nos-server" --data "$run_dir/data" --profiles "$run_dir/profiles" device "$name" add --host "${address%:*}" --port "${address##*:}" --profile demo-router --host-fingerprint "$fingerprint" --var-user NOS_SIM_UTILISATEUR --var-password NOS_SIM_MOT_DE_PASSE
done
for name in pe-paris pe-lyon pe-lille; do
  "$bin_dir/nos-server" --data "$run_dir/data" --profiles "$run_dir/profiles" device "$name" sync-from >/dev/null
done
cat >"$run_dir/server.yaml" <<YAML
version: 1
listeners:
  restconf:
    address: 127.0.0.1
    port: 18888
    certificate: $run_dir/serveur.pem
    key: $run_dir/serveur.cle
    jsonrpc_session_timeout_s: 1800
    client_certificate: none
  netconf:
    address: 127.0.0.1
    port: 1830
    host_key: $run_dir/hote.cle
  cli:
    address: 127.0.0.1
    port: 12024
    host_key: $run_dir/hote.cle
    nom_hote: nos-demo
profiles: $run_dir/profiles
profile_registry: $run_dir/profiles/registre.yaml
admit_community_profiles: true
limits: {max_size_mib: 16, sessions_max: 100, jsonrpc_requests_per_session: 1000}
authentication: {cache_duration_s: 30}
metrics: {address: 127.0.0.1:19464, tls: false}
audit: {record_values: true, page_max: 1000, quota_bytes: 67108864}
alarms: {history_max: 32, deduplication_s: 60}
git: {repository: $run_dir/config-git, branch: main, flush_interval_ms: 1000}
rules: {active: false}
waves: {strategy: canari, automatic_rollback: true}
YAML
cat >"$run_dir/server-docker.yaml" <<YAML
version: 1
listeners:
  restconf:
    address: 127.0.0.1
    port: 8888
    certificate: /etc/nos/serveur.pem
    key: /etc/nos/serveur.cle
    jsonrpc_session_timeout_s: 1800
    client_certificate: none
  netconf:
    address: 127.0.0.1
    port: 830
    host_key: /etc/nos/hote.cle
  cli:
    address: 127.0.0.1
    port: 2024
    host_key: /etc/nos/hote.cle
    nom_hote: nos-demo
profiles: /etc/nos/profiles
profile_registry: /etc/nos/profiles/registre.yaml
admit_community_profiles: true
limits: {max_size_mib: 16, sessions_max: 100, jsonrpc_requests_per_session: 1000}
authentication: {cache_duration_s: 30}
metrics: {address: 127.0.0.1:19464, tls: false}
audit: {record_values: true, page_max: 1000, quota_bytes: 67108864}
alarms: {history_max: 32, deduplication_s: 60}
git: {repository: /var/lib/nos/config-git, branch: main, flush_interval_ms: 1000}
rules: {active: false}
waves: {strategy: canari, automatic_rollback: true}
YAML
setsid env NOS_DONNEES="$run_dir/data" NOS_CACHE_SCHEMAS="$run_dir/cache" NOS_PROFILS="$run_dir/profiles" NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo "$bin_dir/nos-server" serve --config "$run_dir/server.yaml" </dev/null >"$run_dir/server.log" 2>&1 &
echo "$!" >"$run_dir/server.pid"
ready=0
for _ in $(seq 1 200); do
  http_code="$(timeout 3 curl --silent --show-error --http1.1 --noproxy '*' --cacert "$run_dir/ca.pem" --user demo:demo -o /dev/null -w '%{http_code}' https://127.0.0.1:18888/restconf/data/nos-server:system-state/status 2>/dev/null || true)"
  if [[ "$http_code" == 200 ]] && timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ 1830 2>/dev/null && timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ 12024 2>/dev/null; then ready=1; break; fi
  if ! kill -0 "$(<"$run_dir/server.pid")" 2>/dev/null; then cat "$run_dir/server.log" >&2; "$root_dir/demo/stop.sh"; exit 1; fi
  sleep 0.1
done
[[ "$ready" == 1 ]] || { cat "$run_dir/server.log" >&2; "$root_dir/demo/stop.sh"; echo "NOS listeners did not respond within the timeout." >&2; exit 1; }
for port in 18888 1830 12024; do timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$port" 2>/dev/null || { cat "$run_dir/server.log" >&2; "$root_dir/demo/stop.sh"; exit 1; }; done
for port in 1830 12024; do timeout 5 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"; IFS= read -r -t 3 banner <&3; [[ "$banner" == SSH-* ]]' _ "$port" || { echo "No SSH banner on $port" >&2; "$root_dir/demo/stop.sh"; exit 1; }; done
echo "NOS is ready."
echo "CLI SSH      : 127.0.0.1:12024"
echo "RESTCONF TLS : https://127.0.0.1:18888 (CA: $run_dir/ca.pem)"
echo "NETCONF SSH  : 127.0.0.1:1830"
echo "Devices      : pe-paris, pe-lyon, pe-lille (simulated, profile demo-router)"
echo "Login        : demo / demo"
echo "Data/logs    : $run_dir"
echo "Clean stop   : demo/stop.sh"
