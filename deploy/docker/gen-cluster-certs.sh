#!/usr/bin/env bash
# Generates ephemeral mutual-TLS Raft PKI, RESTCONF TLS certificates, SSH host keys,
# and 3-node cluster configurations in an external temporary directory (never inside Git).
set -Eeuo pipefail

OUT_DIR="${1:-${NOS_CLUSTER_HA_DIR:-${TMPDIR:-/tmp}/nos-cluster-ha-runtime}}"
CLUSTER_NAME="${NOS_CLUSTER_NAME:-nos-docker-ha}"
REDIRECT_WRITES="${NOS_REDIRECT_WRITES:-false}"

command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 127; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh-keygen is required" >&2; exit 127; }

mkdir -m 755 -p "$OUT_DIR/ca"
CA_KEY="$OUT_DIR/ca/ca-private.sec"
CA_CERT="$OUT_DIR/ca/ca-cert.crt"
CA_CFG="$OUT_DIR/ca/ca-openssl.cnf"

cat >"$CA_CFG" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = NOS Cluster Ephemeral Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 2 -config "$CA_CFG" \
  -keyout "$CA_KEY" -out "$CA_CERT" >/dev/null 2>&1
chmod 600 "$CA_KEY"
chmod 644 "$CA_CERT"

declare -A NODE_IPS=( [1]="172.28.55.11" [2]="172.28.55.12" [3]="172.28.55.13" )
declare -A NODE_RESTCONF_ADV=(
  [1]="https://127.0.0.1:18888"
  [2]="https://127.0.0.1:28888"
  [3]="https://127.0.0.1:38888"
)

for id in 1 2 3; do
  name="nos-${id}"
  ip="${NODE_IPS[$id]}"
  adv="${NODE_RESTCONF_ADV[$id]}"
  node_dir="$OUT_DIR/$name"
  mkdir -m 755 -p "$node_dir/profiles"

  cat >"$node_dir/profiles/registre.yaml" <<'EOF'
version_format: 1
profiles: {}
EOF

  ext_file="$node_dir/ext.cnf"
  cat >"$ext_file" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:${name},DNS:localhost,IP:${ip},IP:127.0.0.1
EOF

  # Raft mutual-TLS leaf certificate signed by the cluster CA.
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=${name}" \
    -keyout "$node_dir/raft.sec" \
    -out "$node_dir/raft.csr" >/dev/null 2>&1
  openssl x509 -req -in "$node_dir/raft.csr" \
    -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
    -days 2 -extfile "$ext_file" \
    -out "$node_dir/raft.crt" >/dev/null 2>&1
  rm -f "$node_dir/raft.csr" "$ext_file"

  # RESTCONF HTTPS server certificate signed by the same ephemeral CA.
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=${name}-restconf" \
    -keyout "$node_dir/restconf.sec" \
    -out "$node_dir/restconf.csr" >/dev/null 2>&1
  cat >"$node_dir/restconf-ext.cnf" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${name},DNS:localhost,IP:${ip},IP:127.0.0.1
EOF
  openssl x509 -req -in "$node_dir/restconf.csr" \
    -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
    -days 2 -extfile "$node_dir/restconf-ext.cnf" \
    -out "$node_dir/restconf.crt" >/dev/null 2>&1
  rm -f "$node_dir/restconf.csr" "$node_dir/restconf-ext.cnf"

  cp "$CA_CERT" "$node_dir/ca.crt"
  rm -f "$node_dir/ssh_host_ed25519" "$node_dir/ssh_host_ed25519.pub"
  ssh-keygen -q -t ed25519 -N '' -f "$node_dir/ssh_host_ed25519"

  chmod 600 "$node_dir/raft.sec" "$node_dir/restconf.sec" "$node_dir/ssh_host_ed25519"
  chmod 644 "$node_dir/raft.crt" "$node_dir/restconf.crt" "$node_dir/ca.crt"

  create_flag="false"
  if [[ "$id" == "1" ]]; then
    create_flag="true"
  fi

  pairs_yaml=""
  for peer_id in 1 2 3; do
    if [[ "$peer_id" == "$id" ]]; then
      continue
    fi
    peer_ip="${NODE_IPS[$peer_id]}"
    peer_adv="${NODE_RESTCONF_ADV[$peer_id]}"
    pairs_yaml="${pairs_yaml}    - id: ${peer_id}
      address: \"${peer_ip}:9333\"
      advertise_restconf: \"${peer_adv}\"
"
  done

  cat >"$node_dir/config.yaml" <<EOF
version: 1
data: /var/lib/nos
profiles: /run/nos-tls/profiles
schema_cache: /var/lib/nos/schema-cache
server:
  control_socket: /var/lib/nos/nos-control.sock
listeners:
  restconf:
    address: 0.0.0.0
    port: 8888
    certificate: /run/nos-tls/restconf.crt
    key: /run/nos-tls/restconf.sec
  netconf:
    address: 0.0.0.0
    port: 830
    host_key: /run/nos-tls/ssh_host_ed25519
  cli:
    address: 0.0.0.0
    port: 2024
    host_key: /run/nos-tls/ssh_host_ed25519
    host_name: ${name}
metrics:
  address: 0.0.0.0:9464
  tls: false
  allow_non_loopback: true
cluster:
  name: ${CLUSTER_NAME}
  node_id: ${id}
  address: "${ip}:9333"
  create: ${create_flag}
  redirect_writes: ${REDIRECT_WRITES}
  advertise_restconf: "${adv}"
  certificate: /run/nos-tls/raft.crt
  key: /run/nos-tls/raft.sec
  authority: /run/nos-tls/ca.crt
  timeouts:
    heartbeat_ms: 250
    election_min_ms: 800
    election_max_ms: 1600
    write_s: 10
  pairs:
${pairs_yaml}
EOF
  chmod 644 "$node_dir/config.yaml"
done

echo "$OUT_DIR"
