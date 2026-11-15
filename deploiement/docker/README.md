# Image Docker de `nos-server`

## Construction

Depuis la racine du dépôt :

```sh
docker build -t nos-server:essai -f deploiement/docker/Dockerfile .
```

La première étape compile le workspace en release. L'image d'exécution contient
le binaire, Python 3.12, `grpcio` 1.85.1, `protobuf` 7.36.2 et le paquet local
`ncs`. Aucun paquet d'équipement, fichier de configuration, certificat, clé ou
identifiant n'est ajouté à l'image. L'utilisateur est `nos` (UID système non nul).

Les références des images de base utilisent actuellement des tags de version.
La spec demande des empreintes de registre `@sha256`; cette valeur doit être
figée par l'orchestrateur depuis un registre approuvé avant publication.

## Démarrer un nœud

Monter un fichier de configuration J4/J6 à `/etc/nos/config.yaml` et les
certificats aux chemins qu'il déclare. Le volume `/var/lib/nos` conserve les
données. Exemple de lancement (les fichiers de certificats sont créés hors de
l'image) :

```sh
docker run --rm \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 -p 830:830 -p 2024:2024 -p 9464:9464 \
  nos-server:essai
```

Les portes de service sont RESTCONF/JSON-RPC HTTPS (`8888`), NETCONF SSH (`830`)
et CLI SSH (`2024`). Prometheus écoute sur `9464`. Le port `9333` est réservé à
la réplication dans la topologie J8 ; aucun transport Raft n'est raccordé au
binaire de ce checkout.

La commande `nos-server --version` n'est pas encore implémentée. Pour inspecter
le binaire, utiliser `nos-server servir --help` ou `nos-server --help`.

## Topologie à trois processus

`compose-grappe.yaml` décrit trois processus sur un réseau privé et avec un
volume par instance. Il ne constitue pas une grappe répliquée : le module
`crates/nos-server/src/cluster.rs` est vide dans cette révision et aucune
élection, réplication ou bascule n'est disponible. Lancer ce fichier ne prouve
donc pas les scénarios de disponibilité demandés par WP821.

Les certificats de test doivent être générés localement par
`test-image.sh`; ils restent dans un répertoire temporaire et ne sont jamais
inclus dans l'image. Ne pas utiliser cette configuration de test en production.

## Mise à jour

Reconstruire l'image avec une étiquette de version explicite, vérifier le
nouveau binaire, sauvegarder le volume de données, puis redémarrer le service.
Les montages de configuration et de certificats restent gérés par l'opérateur.
