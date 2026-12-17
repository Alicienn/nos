#!/usr/bin/env bash
# Starts the NOS demo in a single container: three simulated routers (nos-sim) and the NOS server.
# Everything is recreated at each start (certificates, store, routers): no data is kept.
set -euo pipefail
d=/var/lib/nos-demo
o=/opt/nos-demo
mkdir -p "$d"
find "$d" -mindepth 1 -delete
chmod 700 "$d"

echo "Preparing the NOS demo..."
bash "$o/certificats-j4.sh" "$d"
mkdir -p "$d/data" "$d/cache" "$d/profiles/demo-router"
cp -R "$o/profils/." "$d/profiles/"
cp "$o/demo-router/profil.yaml" "$d/profiles/demo-router/profil.yaml"
printf '  demo-router:\n    level: communautaire\n' >>"$d/profiles/registre.yaml"

export NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo
export NOS_DONNEES="$d/data" NOS_CACHE_SCHEMAS="$d/cache" NOS_PROFILS="$d/profiles"

cat >"$d/schema.yaml" <<'YAML'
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
  cat >"$d/$name.xml" <<XML
<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nosopensource:demo:router"><interface><name>Loopback0</name><description>$name - management loopback</description><address>$loopback/32</address></interface><interface><name>Ethernet0</name><description>Access to the IP core</description><address>$gateway/30</address></interface></interfaces><routing xmlns="urn:nosopensource:demo:router"><static-route><destination>$network</destination><next-hop>$gateway</next-hop><description>Remote site network</description></static-route></routing></data>
XML
  nos-sim --listen 127.0.0.1:0 --name "$name" --schema "$d/schema.yaml" --initial-config "$d/$name.xml" \
    --capability 'urn:ietf:params:netconf:capability:rollback-on-error:1.0' --module "$o/demo-router.yang" \
    </dev/null >"$d/$name.out" 2>"$d/$name.err" &
done

for name in pe-paris pe-lyon pe-lille; do
  ok=0
  for _ in $(seq 1 200); do grep -q '^nos-sim pret ' "$d/$name.out" && { ok=1; break; }; sleep 0.1; done
  [[ "$ok" == 1 ]] || { cat "$d/$name.err" >&2; echo "Failed to start the simulated router $name" >&2; exit 1; }
done

nos-server --data "$d/data" user add demo --password-stdin <<<demo >/dev/null
for name in pe-paris pe-lyon pe-lille; do
  read -r _ _ _ address fingerprint < <(grep -m1 '^nos-sim pret ' "$d/$name.out")
  nos-server --data "$d/data" --profiles "$d/profiles" device "$name" add --host "${address%:*}" \
    --port "${address##*:}" --profile demo-router --host-fingerprint "$fingerprint" \
    --var-user NOS_SIM_UTILISATEUR --var-password NOS_SIM_MOT_DE_PASSE
done
for name in pe-paris pe-lyon pe-lille; do
  nos-server device "$name" sync-from 2>&1 | grep -v "profil d.équipement chargé" | tail -1
done

cat >"$d/server.yaml" <<YAML
version: 1
listeners:
  restconf:
    address: 0.0.0.0
    port: 8888
    certificate: $d/serveur.pem
    key: $d/serveur.cle
    jsonrpc_session_timeout_s: 1800
    client_certificate: none
  netconf:
    address: 0.0.0.0
    port: 830
    host_key: $d/hote.cle
  cli:
    address: 0.0.0.0
    port: 2024
    host_key: $d/hote.cle
    nom_hote: nos-demo
profiles: $d/profiles
profile_registry: $d/profiles/registre.yaml
admit_community_profiles: true
limits: {max_size_mib: 16, sessions_max: 100, jsonrpc_requests_per_session: 1000}
authentication: {cache_duration_s: 30}
metrics: {address: 127.0.0.1:9464, tls: false}
audit: {record_values: true, page_max: 1000, quota_bytes: 67108864}
alarms: {history_max: 32, deduplication_s: 60}
git: {repository: $d/config-git, branch: main, flush_interval_ms: 1000}
rules: {active: false}
waves: {strategy: canari, automatic_rollback: true}
YAML

cat <<'EOF'

==================================================================
 NOS is ready (3 simulated routers: pe-paris, pe-lyon, pe-lille)
 Username : demo   Password : demo

 CLI      : ssh -o PubkeyAuthentication=no -p 2024 demo@localhost
 RESTCONF : curl -k -u demo:demo https://localhost:8888/restconf/data/nos-server:system-state/status
 (if you chose other ports with -p, replace 2024 / 8888)
==================================================================

EOF
exec nos-server serve --config "$d/server.yaml"
