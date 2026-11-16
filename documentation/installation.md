# Installation

## Prérequis

| Élément | Détail |
|---|---|
| Système | Linux x86_64 ou arm64, ou WSL2. Windows natif n'est pas pris en charge |
| Rust | 1.99.1, fixée par `rust-toolchain.toml` (avec `rustfmt`, `clippy`, `llvm-tools-preview`) |
| Outils système | `cmake` et `clang` (compilation de libyang 3), `protobuf-compiler` (gRPC) |
| Python | 3.12 avec `grpcio` et `protobuf`, seulement pour les services Python des paquets NSO |

Sous Debian ou Ubuntu :

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends cmake clang protobuf-compiler
rustup toolchain install
```

`rustup toolchain install`, lancé à la racine du dépôt, installe la version demandée par
`rust-toolchain.toml`.

## Compiler

```sh
cargo build --release -p nos-server
```

Le binaire est `target/release/nos-server`. La première compilation est longue : elle compile libyang.

Pour vérifier seulement que tout compile :

```sh
cargo check --workspace --all-targets
```

## Image Docker

```sh
docker build -t nos-server:essai -f deploiement/docker/Dockerfile .
```

L'image contient le binaire, Python 3.12, `grpcio`, `protobuf` et le paquet Python local `ncs`. Elle ne
contient aucun paquet d'équipement, fichier de configuration, certificat, clé ni identifiant. Le processus
tourne sous l'utilisateur `nos`.

```sh
docker run --rm \
  -v "$PWD/config.yaml:/etc/nos/config.yaml:ro" \
  -v "$PWD/tls:/run/nos-tls:ro" \
  -v nos-data:/var/lib/nos \
  -p 8888:8888 -p 830:830 -p 2024:2024 -p 9464:9464 \
  nos-server:essai
```

| Port | Usage |
|---|---|
| 8888 | RESTCONF et JSON-RPC (HTTPS) |
| 830 | NETCONF (SSH) |
| 2024 | CLI interactive (SSH) |
| 9464 | Métriques Prometheus |

Le volume `/var/lib/nos` garde les données. Plus de détails : `deploiement/docker/README.md`.

## Premier lancement

Le serveur s'utilise de deux façons :

- **en commandes ponctuelles** : `nos-server equipement r1 sync-from`. Chaque commande ouvre le magasin,
  fait son travail et rend la main ;
- **en démon** : `nos-server servir --config config.yaml`. Le serveur ouvre ses portes RESTCONF, JSON-RPC,
  NETCONF et CLI et reste en service.

### 1. Choisir les dossiers

| Dossier | Option | Variable | Défaut |
|---|---|---|---|
| Données (magasin, historique) | `--donnees` | `NOS_DONNEES` | `./nos-donnees` |
| Profils d'équipements | `--profils` | `NOS_PROFILS` | `./profils` |
| Cache des schémas YANG | `--cache-schemas` | `NOS_CACHE_SCHEMAS` | hors du dépôt |

Le cache des schémas est refusé s'il se trouve dans le dépôt : il reçoit les modèles YANG téléchargés depuis
les équipements, qui ne doivent jamais entrer dans git.

### 2. Fournir la clé maîtresse

Les identifiants des équipements sont chiffrés sur disque. La clé maîtresse (32 octets, en base 64) est lue
dans `NOS_CLE_MAITRESSE`, ou dans le fichier désigné par `NOS_CLE_MAITRESSE_FICHIER`. Ce fichier reste hors
du dépôt.

```sh
head -c 32 /dev/urandom | base64 > ~/nos-cle-maitresse
chmod 600 ~/nos-cle-maitresse
export NOS_CLE_MAITRESSE_FICHIER=~/nos-cle-maitresse
```

### 3. Déclarer un équipement

Aucune option ne prend de secret. On donne le **nom** des variables d'environnement qui portent
l'utilisateur et le mot de passe ; le serveur les lit au moment de la connexion.

```sh
export NOS_R1_UTILISATEUR=admin
export NOS_R1_MOT_DE_PASSE='...'

nos-server equipement r1 ajouter \
  --hote 192.0.2.10 --port 830 \
  --profil nokia-sros \
  --empreinte-hote <sha256-de-la-cle-hote> \
  --var-utilisateur NOS_R1_UTILISATEUR \
  --var-mot-de-passe NOS_R1_MOT_DE_PASSE
```

### 4. Lire, planifier, appliquer

```sh
nos-server equipement r1 charger-modeles   # télécharge les modèles YANG de l'équipement
nos-server equipement r1 sync-from         # lit sa configuration
nos-server equipement r1 show-config       # affiche la copie gardée par le serveur
nos-server equipement r1 plan --set "/ex-conf:conf/description=nouvelle"
nos-server equipement r1 appliquer --set "/ex-conf:conf/description=nouvelle" --message "essai"
```

### 5. Lancer le démon

Le démon a besoin d'un fichier de configuration, d'un certificat TLS et d'une clé d'hôte SSH. Voir
[Configuration](configuration.md).

```sh
nos-server --verifier-config config.yaml   # contrôle le fichier sans démarrer
nos-server servir --config config.yaml
```

Créer le premier utilisateur avant d'ouvrir une session :

```sh
nos-server utilisateur ajouter admin --mot-de-passe-stdin
```

## Essayer sans équipement

`nos-testkit` fournit un équipement simulé, joignable en NETCONF sur SSH :

```sh
export NOS_SIM_UTILISATEUR=admin
export NOS_SIM_MOT_DE_PASSE='...'
cargo run -p nos-testkit --bin nos-sim -- --ecoute 127.0.0.1:8300 --nom r1
```

Options utiles : `--config-initiale <fichier.xml>`, `--schema <fichier.yaml>`, `--sans-candidate`,
`--comportements <fichier.yaml>` (lenteur, pannes), `--flotte <n> --port-base <p>` (plusieurs équipements).

## Versions publiées

Aucune version n'est publiée pour l'instant. À chaque étiquette `v*`, le workflow `release.yml` construit les
binaires `x86_64` et `aarch64`, une liste des composants (SBOM CycloneDX) et des signatures `cosign`, puis
crée une release GitHub en brouillon qu'un humain relit. La vérification d'une version est décrite dans
`outils/ci/README.md`.
