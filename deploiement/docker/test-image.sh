#!/usr/bin/env bash
set -Eeuo pipefail

racine="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
temporaire="$(mktemp -d)"
projet="nos-wp821-$$"

nettoyer() {
  docker compose -p "$projet" -f "$racine/deploiement/docker/compose-grappe.yaml" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$temporaire"
}
trap nettoyer EXIT INT TERM

command -v docker >/dev/null || { echo "docker est requis pour ce contrôle" >&2; exit 127; }
docker info >/dev/null

echo "Construction de l'image nos-server:essai"
docker build -q -t nos-server:essai -f "$racine/deploiement/docker/Dockerfile" "$racine"

uid="$(docker run --rm --entrypoint id nos-server:essai -u)"
[[ "$uid" != 0 ]] || { echo "l'image tourne en root" >&2; exit 1; }
docker run --rm --entrypoint python nos-server:essai -c \
  'import grpc, google.protobuf, ncs; assert grpc.__version__ == "1.85.1"; assert google.protobuf.__version__ == "7.36.2"; print(ncs.__nos_compat__)'

if docker run --rm --entrypoint nos-server nos-server:essai --version; then
  echo "option --version disponible"
else
  echo "le binaire ne fournit pas encore --version" >&2
  exit 1
fi

if docker run --rm --entrypoint sh nos-server:essai -c \
  'grep -rlIE "BEGIN [A-Z ]*PRIVATE KEY|mot_de_passe: *[^$ ]" /opt /etc/nos 2>/dev/null | grep -q .'; then
  echo "un secret a été détecté dans l'image" >&2
  exit 1
fi

for noeud in nos-1 nos-2 nos-3; do
  dossier="$temporaire/$noeud"
  mkdir -m 700 -p "$dossier"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=$noeud" -keyout "$dossier/serveur.cle" \
    -out "$dossier/serveur.pem" >/dev/null 2>&1
  ssh-keygen -q -t ed25519 -N '' -f "$dossier/hote.cle"
  cat >"$dossier/config.yaml" <<'YAML'
version: 1
portes:
  restconf:
    adresse: 127.0.0.1
    port: 8888
    certificat: /run/nos-tls/serveur.pem
    cle: /run/nos-tls/serveur.cle
  netconf:
    adresse: 127.0.0.1
    port: 830
    cle_hote: /run/nos-tls/hote.cle
  cli:
    adresse: 127.0.0.1
    port: 2024
    cle_hote: /run/nos-tls/hote.cle
metriques:
  adresse: 127.0.0.1:9464
  tls: false
YAML
done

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
  [[ "$sain" == true ]] || { echo "$noeud n'est pas sain" >&2; exit 1; }
done

echo "Vérifications image terminées. Les contrôles de réplication sont bloqués : le binaire ne raccorde pas encore Raft."
