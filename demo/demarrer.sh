#!/usr/bin/env bash
set -euo pipefail
racine="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$PWD" == "$racine" ]] || { echo "Lancer depuis la racine : cd $racine && demo/demarrer.sh" >&2; exit 2; }
export CARGO_BUILD_JOBS=3
repertoire_cible="$(cd "$racine" && cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
cible="${CARGO_TARGET_DIR:-$repertoire_cible}/release"
dossier="${TMPDIR:-/tmp}/nos-demo-${UID}"
if [[ -f "$dossier/serveur.pid" ]] && kill -0 "$(<"$dossier/serveur.pid")" 2>/dev/null; then
  echo "Déjà démarré : CLI 127.0.0.1:12024 | RESTCONF https://127.0.0.1:18888 | NETCONF 127.0.0.1:1830"
  echo "Identifiant demo/demo ; arrêt : demo/arreter.sh"; exit 0
fi
for port in 18888 1830 12024; do
  if timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$port" 2>/dev/null; then echo "Port $port déjà utilisé" >&2; exit 1; fi
done
"$racine/demo/arreter.sh" >/dev/null 2>&1 || true
rm -rf "$dossier"
mkdir -p "$dossier"; chmod 700 "$dossier"
"$racine/banc/scripts/certificats-j4.sh" "$dossier"
mkdir -p "$dossier/donnees" "$dossier/cache" "$dossier/profils"
cp -R "$racine/profils/." "$dossier/profils/"
mkdir -p "$dossier/profils/demo-routeur"
cp "$racine/demo/profils/demo-routeur/profil.yaml" "$dossier/profils/demo-routeur/profil.yaml"
python3 - "$dossier/profils/registre.yaml" <<'PY'
from pathlib import Path
import sys

registre = Path(sys.argv[1])
texte = registre.read_text()
texte += "  demo-routeur:\n    niveau: communautaire\n"
registre.write_text(texte)
PY
(cd "$racine" && cargo build --release -p nos-server && cargo build --release -p nos-testkit --bin nos-sim)
export NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo
export NOS_DONNEES="$dossier/donnees" NOS_CACHE_SCHEMAS="$dossier/cache" NOS_PROFILS="$dossier/profils"
cat >"$dossier/schema.yaml" <<'YAML'
listes:
  - chemin: "/{urn:nosopensource:demo:routeur}interfaces/{urn:nosopensource:demo:routeur}interface"
    cles: [name]
  - chemin: "/{urn:nosopensource:demo:routeur}routage/{urn:nosopensource:demo:routeur}route-statique"
    cles: [destination]
YAML
for nom in pe-paris pe-lyon pe-lille; do
  case "$nom" in
    pe-paris) reseau=198.51.100.0/24; passerelle=192.0.2.2; loopback=192.0.2.1 ;;
    pe-lyon) reseau=203.0.113.0/24; passerelle=192.0.2.6; loopback=192.0.2.5 ;;
    pe-lille) reseau=192.0.2.128/25; passerelle=192.0.2.10; loopback=192.0.2.9 ;;
  esac
  cat >"$dossier/$nom.xml" <<XML
<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nosopensource:demo:routeur"><interface><name>Loopback0</name><description>$nom - loopback de gestion</description><adresse>$loopback/32</adresse></interface><interface><name>Ethernet0</name><description>Acces au coeur IP</description><adresse>$passerelle/30</adresse></interface></interfaces><routage xmlns="urn:nosopensource:demo:routeur"><route-statique><destination>$reseau</destination><next-hop>$passerelle</next-hop><description>Reseau du site distant</description></route-statique></routage></data>
XML
  setsid "$cible/nos-sim" --ecoute 127.0.0.1:0 --nom "$nom" --schema "$dossier/schema.yaml" --config-initiale "$dossier/$nom.xml" --capacite 'urn:ietf:params:netconf:capability:rollback-on-error:1.0' --module "$racine/demo/yang/demo-routeur.yang" </dev/null >"$dossier/$nom.out" 2>"$dossier/$nom.err" &
  echo "$!" >"$dossier/$nom.pid"
done
for nom in pe-paris pe-lyon pe-lille; do
  ok=0
  for _ in $(seq 1 100); do grep -q '^nos-sim pret ' "$dossier/$nom.out" && { ok=1; break; }; sleep 0.1; done
  [[ "$ok" == 1 ]] || { cat "$dossier/$nom.err" >&2; echo "Échec démarrage $nom" >&2; "$racine/demo/arreter.sh"; exit 1; }
done
for nom in pe-paris pe-lyon pe-lille; do
  read -r _ _ _ adresse empreinte < <(grep -m1 '^nos-sim pret ' "$dossier/$nom.out")
  if [[ ! -f "$dossier/donnees/utilisateurs.json" ]]; then "$cible/nos-server" --donnees "$dossier/donnees" utilisateur ajouter demo --mot-de-passe-stdin <<< demo >/dev/null; fi
  "$cible/nos-server" --donnees "$dossier/donnees" --profils "$dossier/profils" equipement "$nom" ajouter --hote "${adresse%:*}" --port "${adresse##*:}" --profil demo-routeur --empreinte-hote "$empreinte" --var-utilisateur NOS_SIM_UTILISATEUR --var-mot-de-passe NOS_SIM_MOT_DE_PASSE
done
cat >"$dossier/serveur.yaml" <<YAML
version: 1
portes:
  restconf:
    adresse: 127.0.0.1
    port: 18888
    certificat: $dossier/serveur.pem
    cle: $dossier/serveur.cle
    delai_session_jsonrpc_s: 1800
    certificat_client: non
  netconf:
    adresse: 127.0.0.1
    port: 1830
    cle_hote: $dossier/hote.cle
  cli:
    adresse: 127.0.0.1
    port: 12024
    cle_hote: $dossier/hote.cle
    nom_hote: nos-demo
profils: $dossier/profils
registre_profils: $dossier/profils/registre.yaml
admettre_profils_communautaires: true
limites: {taille_max_mio: 16, sessions_max: 100, requetes_par_session_jsonrpc: 1000}
authentification: {duree_cache_s: 30}
metriques: {adresse: 127.0.0.1:19464, tls: false}
audit: {consigner_valeurs: true, page_max: 1000, quota_octets: 67108864}
alarmes: {historique_max: 100, deduplication_s: 60}
ecarts_direct: {source_preferee: sondage, sondage_repli_s: 30}
git: {depot: $dossier/config-git, branche: main, intervalle_flush_ms: 1000}
regles: {actives: false}
vagues: {strategie: canari, rollback_automatique: true}
YAML
cat >"$dossier/serveur-docker.yaml" <<YAML
version: 1
portes:
  restconf:
    adresse: 127.0.0.1
    port: 8888
    certificat: /etc/nos/serveur.pem
    cle: /etc/nos/serveur.cle
    delai_session_jsonrpc_s: 1800
    certificat_client: non
  netconf:
    adresse: 127.0.0.1
    port: 830
    cle_hote: /etc/nos/hote.cle
  cli:
    adresse: 127.0.0.1
    port: 2024
    cle_hote: /etc/nos/hote.cle
    nom_hote: nos-demo
profils: /etc/nos/profils
registre_profils: /etc/nos/profils/registre.yaml
admettre_profils_communautaires: true
limites: {taille_max_mio: 16, sessions_max: 100, requetes_par_session_jsonrpc: 1000}
authentification: {duree_cache_s: 30}
metriques: {adresse: 127.0.0.1:19464, tls: false}
audit: {consigner_valeurs: true, page_max: 1000, quota_octets: 67108864}
alarmes: {historique_max: 100, deduplication_s: 60}
ecarts_direct: {source_preferee: sondage, sondage_repli_s: 30}
git: {depot: /var/lib/nos/config-git, branche: main, intervalle_flush_ms: 1000}
regles: {actives: false}
vagues: {strategie: canari, rollback_automatique: true}
YAML
setsid env NOS_DONNEES="$dossier/donnees" NOS_CACHE_SCHEMAS="$dossier/cache" NOS_PROFILS="$dossier/profils" NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo "$cible/nos-server" servir --config "$dossier/serveur.yaml" </dev/null >"$dossier/serveur.log" 2>&1 &
echo "$!" >"$dossier/serveur.pid"
pret=0
for _ in $(seq 1 200); do
  code_http="$(timeout 3 curl --silent --show-error --http1.1 --noproxy '*' --cacert "$dossier/ca.pem" --user demo:demo -o /dev/null -w '%{http_code}' https://127.0.0.1:18888/restconf/data/nos-server:system-state/status 2>/dev/null || true)"
  if [[ "$code_http" == 200 ]] && timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ 1830 2>/dev/null && timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ 12024 2>/dev/null; then pret=1; break; fi
  if ! kill -0 "$(<"$dossier/serveur.pid")" 2>/dev/null; then cat "$dossier/serveur.log" >&2; "$racine/demo/arreter.sh"; exit 1; fi
  sleep 0.1
done
[[ "$pret" == 1 ]] || { cat "$dossier/serveur.log" >&2; "$racine/demo/arreter.sh"; echo "Les portes NOS ne répondent pas dans le délai." >&2; exit 1; }
for port in 18888 1830 12024; do timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$port" 2>/dev/null || { cat "$dossier/serveur.log" >&2; "$racine/demo/arreter.sh"; exit 1; }; done
for port in 1830 12024; do timeout 5 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"; IFS= read -r -t 3 banner <&3; [[ "$banner" == SSH-* ]]' _ "$port" || { echo "Pas de bannière SSH sur $port" >&2; "$racine/demo/arreter.sh"; exit 1; }; done
echo "NOS est prêt."
echo "CLI SSH      : 127.0.0.1:12024"
echo "RESTCONF TLS : https://127.0.0.1:18888 (CA : $dossier/ca.pem)"
echo "NETCONF SSH  : 127.0.0.1:1830"
echo "Équipements  : pe-paris, pe-lyon, pe-lille (simulés, profil demo-routeur)"
echo "Identifiant  : demo / demo"
echo "Données/logs : $dossier"
echo "Arrêt propre : demo/arreter.sh"
