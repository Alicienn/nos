#!/usr/bin/env bash
# Démarrage de la démo NOS dans un seul conteneur : trois routeurs simulés (nos-sim) et le serveur NOS.
# Tout est recréé à chaque démarrage (certificats, magasin, routeurs) : aucune donnée n'est conservée.
set -euo pipefail
d=/var/lib/nos-demo
o=/opt/nos-demo
mkdir -p "$d"
find "$d" -mindepth 1 -delete
chmod 700 "$d"

echo "Préparation de la démo NOS…"
bash "$o/certificats-j4.sh" "$d"
mkdir -p "$d/donnees" "$d/cache" "$d/profils/demo-routeur"
cp -R "$o/profils/." "$d/profils/"
cp "$o/demo-routeur/profil.yaml" "$d/profils/demo-routeur/profil.yaml"
printf '  demo-routeur:\n    niveau: communautaire\n' >>"$d/profils/registre.yaml"

export NOS_SIM_UTILISATEUR=demo NOS_SIM_MOT_DE_PASSE=demo
export NOS_DONNEES="$d/donnees" NOS_CACHE_SCHEMAS="$d/cache" NOS_PROFILS="$d/profils"

cat >"$d/schema.yaml" <<'YAML'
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
  cat >"$d/$nom.xml" <<XML
<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nosopensource:demo:routeur"><interface><name>Loopback0</name><description>$nom - loopback de gestion</description><adresse>$loopback/32</adresse></interface><interface><name>Ethernet0</name><description>Acces au coeur IP</description><adresse>$passerelle/30</adresse></interface></interfaces><routage xmlns="urn:nosopensource:demo:routeur"><route-statique><destination>$reseau</destination><next-hop>$passerelle</next-hop><description>Reseau du site distant</description></route-statique></routage></data>
XML
  nos-sim --ecoute 127.0.0.1:0 --nom "$nom" --schema "$d/schema.yaml" --config-initiale "$d/$nom.xml" \
    --capacite 'urn:ietf:params:netconf:capability:rollback-on-error:1.0' --module "$o/demo-routeur.yang" \
    </dev/null >"$d/$nom.out" 2>"$d/$nom.err" &
done

for nom in pe-paris pe-lyon pe-lille; do
  ok=0
  for _ in $(seq 1 200); do grep -q '^nos-sim pret ' "$d/$nom.out" && { ok=1; break; }; sleep 0.1; done
  [[ "$ok" == 1 ]] || { cat "$d/$nom.err" >&2; echo "Échec du démarrage du routeur simulé $nom" >&2; exit 1; }
done

nos-server --donnees "$d/donnees" utilisateur ajouter demo --mot-de-passe-stdin <<<demo >/dev/null
for nom in pe-paris pe-lyon pe-lille; do
  read -r _ _ _ adresse empreinte < <(grep -m1 '^nos-sim pret ' "$d/$nom.out")
  nos-server --donnees "$d/donnees" --profils "$d/profils" equipement "$nom" ajouter --hote "${adresse%:*}" \
    --port "${adresse##*:}" --profil demo-routeur --empreinte-hote "$empreinte" \
    --var-utilisateur NOS_SIM_UTILISATEUR --var-mot-de-passe NOS_SIM_MOT_DE_PASSE
done
for nom in pe-paris pe-lyon pe-lille; do
  nos-server equipement "$nom" sync-from 2>&1 | grep -v "profil d.équipement chargé" | tail -1
done

cat >"$d/serveur.yaml" <<YAML
version: 1
portes:
  restconf:
    adresse: 0.0.0.0
    port: 8888
    certificat: $d/serveur.pem
    cle: $d/serveur.cle
    delai_session_jsonrpc_s: 1800
    certificat_client: non
  netconf:
    adresse: 0.0.0.0
    port: 830
    cle_hote: $d/hote.cle
  cli:
    adresse: 0.0.0.0
    port: 2024
    cle_hote: $d/hote.cle
    nom_hote: nos-demo
profils: $d/profils
registre_profils: $d/profils/registre.yaml
admettre_profils_communautaires: true
limites: {taille_max_mio: 16, sessions_max: 100, requetes_par_session_jsonrpc: 1000}
authentification: {duree_cache_s: 30}
metriques: {adresse: 127.0.0.1:9464, tls: false}
audit: {consigner_valeurs: true, page_max: 1000, quota_octets: 67108864}
alarmes: {historique_max: 100, deduplication_s: 60}
ecarts_direct: {source_preferee: sondage, sondage_repli_s: 30}
git: {depot: $d/config-git, branche: main, intervalle_flush_ms: 1000}
regles: {actives: false}
vagues: {strategie: canari, rollback_automatique: true}
YAML

cat <<'FIN'

==================================================================
 NOS est prêt (3 routeurs simulés : pe-paris, pe-lyon, pe-lille)
 Identifiant : demo   Mot de passe : demo

 CLI      : ssh -o PubkeyAuthentication=no -p 2024 demo@localhost
 RESTCONF : curl -k -u demo:demo https://localhost:8888/restconf/data/nos-server:system-state/status
 (si vous avez choisi d'autres ports avec -p, remplacez 2024 / 8888)
==================================================================

FIN
exec nos-server servir --config "$d/serveur.yaml"
