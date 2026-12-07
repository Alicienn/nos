#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 1 ]]; then
  printf 'usage: %s <private output folder>\n' "$0" >&2
  exit 2
fi
dossier="$1"
mkdir -p "$dossier"
chmod 700 "$dossier"
openssl req -x509 -newkey rsa:3072 -nodes -days 2 \
  -subj '/CN=NOS J4 test CA' \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$dossier/ca.cle" -out "$dossier/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:3072 -nodes -subj '/CN=localhost' \
  -keyout "$dossier/serveur.cle" -out "$dossier/serveur.csr" >/dev/null 2>&1
cat >"$dossier/serveur.ext" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in "$dossier/serveur.csr" -CA "$dossier/ca.pem" -CAkey "$dossier/ca.cle" \
  -CAcreateserial -days 2 -extfile "$dossier/serveur.ext" -out "$dossier/serveur-cert.pem" >/dev/null 2>&1
cat "$dossier/serveur-cert.pem" "$dossier/ca.pem" >"$dossier/serveur.pem"
openssl req -new -newkey rsa:3072 -nodes -subj '/CN=admin' \
  -keyout "$dossier/client.cle" -out "$dossier/client.csr" >/dev/null 2>&1
cat >"$dossier/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in "$dossier/client.csr" -CA "$dossier/ca.pem" -CAkey "$dossier/ca.cle" \
  -CAcreateserial -days 2 -extfile "$dossier/client.ext" -out "$dossier/client.pem" >/dev/null 2>&1
ssh-keygen -q -t ed25519 -N '' -f "$dossier/hote.cle"
empreinte_netconf="$(ssh-keygen -lf "$dossier/hote.cle.pub" -E sha256 | awk '{print $2}')"
empreinte_cli="$empreinte_netconf"
empreinte_client="$(openssl x509 -in "$dossier/client.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"
{
  printf 'export NOS_J4_DIR=%q\n' "$dossier"
  printf 'export NOS_J4_CA=%q\n' "$dossier/ca.pem"
  printf 'export NOS_J4_FINGERPRINT_NETCONF=%q\n' "$empreinte_netconf"
  printf 'export NOS_J4_FINGERPRINT_CLI=%q\n' "$empreinte_cli"
  printf 'export NOS_J4_FINGERPRINT_CERT_CLIENT=%q\n' "$empreinte_client"
} >"$dossier/env.sh"
chmod 600 "$dossier"/*
chmod 600 "$dossier/hote.cle"
chmod 644 "$dossier/hote.cle.pub" "$dossier/ca.pem" "$dossier/serveur.pem" "$dossier/client.pem" "$dossier/env.sh"
rm -f "$dossier"/*.csr "$dossier"/*.ext "$dossier"/*.srl "$dossier/serveur-cert.pem"
