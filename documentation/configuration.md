# Configuration

Le démon (`nos-server servir`) lit un fichier YAML. Les commandes ponctuelles se règlent avec des options et
des variables d'environnement.

Des fichiers complets servent d'exemples dans `banc/config/` : `j4.yaml` (portes), `j6.yaml` (paquets et
Python), `j7.yaml` (exploitation), `j8.yaml` (grappe et file de commits).

## Règles générales

- **Une clé inconnue est une erreur.** Le serveur refuse de démarrer plutôt que d'ignorer une faute de frappe.
- **`${VARIABLE}`** est remplacé par la valeur de la variable d'environnement.
- **Aucun secret dans le fichier.** Les certificats et les clés sont désignés par leur chemin.
- Pour contrôler un fichier sans démarrer le serveur :

```sh
nos-server --verifier-config config.yaml
```

## Exemple minimal

```yaml
version: 1
portes:
  restconf:
    adresse: 127.0.0.1
    port: 8888
    certificat: /etc/nos/tls/serveur.pem
    cle: /etc/nos/tls/serveur.cle
    certificat_client: non
  netconf:
    adresse: 127.0.0.1
    port: 830
    cle_hote: /etc/nos/ssh/hote.cle
  cli:
    adresse: 127.0.0.1
    port: 2024
    cle_hote: /etc/nos/ssh/hote.cle
metriques:
  adresse: 127.0.0.1:9464
```

Les trois portes (`restconf`, `netconf`, `cli`) sont obligatoires pour `servir`.

## Sections

### Chemins

| Clé | Rôle | Défaut |
|---|---|---|
| `donnees` | Dossier du magasin et de l'historique | `./nos-donnees` |
| `cache_schemas` | Cache des modèles YANG téléchargés. Refusé s'il est dans le dépôt | hors du dépôt |
| `profils` | Dossier des profils d'équipements | `./profils` |
| `registre_profils` | Fichier du registre des profils | `registre.yaml` du dossier des profils |
| `admettre_profils_communautaires` | Accepter les profils de niveau `communautaire` | `true` |

Les options `--donnees`, `--cache-schemas` et `--profils` de `servir` passent avant le fichier.

### `portes.restconf` (RESTCONF et JSON-RPC, HTTPS)

| Clé | Rôle | Défaut |
|---|---|---|
| `adresse` | Adresse d'écoute | obligatoire |
| `port` | Port | `8888` |
| `certificat`, `cle` | Certificat et clé privée TLS du serveur | obligatoires |
| `certificat_client` | Demander un certificat client : `non` ou `exiger` | `non` |
| `autorite_clients` | Autorité qui signe les certificats clients. Obligatoire si les certificats clients sont activés | — |
| `regles_certificat` | Règles qui associent un certificat à un utilisateur (`empreinte`, `utilisateur`, `nom_commun`, `san`) | vide |
| `delai_session_jsonrpc_s` | Durée d'inactivité d'une session JSON-RPC | voir `j4.yaml` (1800) |

### `portes.netconf` et `portes.cli` (SSH)

| Clé | Rôle | Défaut |
|---|---|---|
| `adresse` | Adresse d'écoute | obligatoire |
| `port` | Port | `830` (NETCONF), `2024` (CLI) |
| `cle_hote` | Clé d'hôte SSH (ed25519). Le fichier doit exister | obligatoire |
| `nom_hote` | Nom affiché par la CLI (`cli` seulement) | — |

### `limites`

| Clé | Rôle | Défaut |
|---|---|---|
| `taille_max_mio` | Taille maximale d'un message, en Mio | `16` |
| `sessions_max` | Nombre maximal de sessions ouvertes | `1000` |
| `requetes_par_session_jsonrpc` | Nombre maximal de requêtes par session JSON-RPC | `10000` |

### `authentification`

| Clé | Rôle | Défaut |
|---|---|---|
| `duree_cache_s` | Durée du cache d'authentification, en secondes | `300` |

Les utilisateurs sont gérés par la commande `nos-server utilisateur` et gardés dans `utilisateurs.json`, dans
le dossier des données. Les mots de passe sont hachés avec Argon2.

### `metriques`

| Clé | Rôle | Défaut |
|---|---|---|
| `adresse` | Adresse `IP:port` de l'exporteur Prometheus | — |
| `tls` | Réservé à l'écoute hors de la boucle locale | `false` |

Dans ce binaire, l'exporteur n'écoute que sur la boucle locale (`127.0.0.1`). Une adresse distante est
refusée.

### `compat` (paquets NSO et services Python)

| Clé | Rôle | Défaut |
|---|---|---|
| `chemins_paquets` | Dossiers où chercher les paquets. Chaque chemin doit exister | obligatoire |
| `repertoire_etat` | Dossier d'état du chargeur et du pont Python | obligatoire |
| `version_ncs_emulee` | Version annoncée aux paquets, par exemple `"6.1.21"` | obligatoire |
| `ned_id_profils` | Correspondance entre un identifiant de NED et un profil d'équipement | vide |
| `python.commande` | Interpréteur Python | `python3` |
| `python.delais_s` | `connexion` (10), `nouvelle_session` (30), `requete` (120), `action` (240), `arret` (1) | entre parenthèses |
| `python.limite_memoire_mio` | Mémoire maximale d'une VM Python | `1024` |
| `python.rappels_simultanes` | Nombre de rappels traités en même temps | `8` |
| `python.relance` | `initiale_s` (1), `plafond_s` (60), `echecs_avant_en_echec` (5) | entre parenthèses |

Voir [Services et paquets](services-et-paquets.md).

### Exploitation (J7)

Les sections `nacm`, `audit`, `alarmes`, `ecarts_direct`, `git`, `regles` et `vagues` sont décrites dans
[Exploitation](exploitation.md). Exemple complet : `banc/config/j7.yaml`.

### Échelle (J8)

| Section | Clés | Défauts |
|---|---|---|
| `grappe` | `nom`, `id_noeud`, `adresse`, `pairs` (`id`, `adresse`), `creer`, `certificat`, `cle`, `autorite`, `delais` | `delais` : `battement_ms` 500, `election_min_ms` 1500, `election_max_ms` 3000, `ecriture_s` 10 |
| `file_commits` | `activee_par_defaut`, `delai_nouvel_essai_s`, `parallelisme`, `mode_par_defaut`, `option_erreur_par_defaut` | `false`, 30, 16, `atomique`, `continuer` |
| `flotte` | `memoire_max_mio`, `connexions_max`, `parallelisme_max` | 512, 256, 64 |
| `mise_a_jour` | `commande_redemarrage` | vide |
| `serveur` | `socket_controle` | `./nos-controle.sock` |

Sans section `grappe`, le serveur tourne seul. Avec elle, le TLS mutuel entre nœuds est obligatoire.

## Variables d'environnement

### Serveur

| Variable | Rôle |
|---|---|
| `NOS_DONNEES`, `NOS_PROFILS`, `NOS_CACHE_SCHEMAS` | Dossiers (voir plus haut) |
| `NOS_CLE_MAITRESSE` | Clé maîtresse du chiffrement des identifiants (32 octets en base 64) |
| `NOS_CLE_MAITRESSE_FICHIER` | Fichier, hors du dépôt, qui contient la clé maîtresse |
| `NOS_PAQUETS` | Dossier des paquets de services (équivalent de `--paquets`) |
| `NOS_SUBSTITUT` | Fichier du substitut déclaratif de services (équivalent de `--substitut`) |
| `NOS_MODELES_NCS` | Dossier des modèles YANG de compatibilité, fournis hors du dépôt |
| `NOS_METRIQUES` | Adresse `IP:port` de l'exporteur Prometheus pour une commande ponctuelle |
| `NOS_METRIQUES_FICHIER` | Fichier où écrire les métriques à la fin d'une commande |
| `NOS_OTLP_ENDPOINT` | Destination des traces OpenTelemetry (équivalent de `--otlp`) |
| `NOS_LOG` | Niveau des journaux (défaut `info`) |

### Transactions

| Variable | Option | Rôle |
|---|---|---|
| `NOS_DELAI_PREPARATION` | `--delai-preparation` | Délai de la phase de préparation, en secondes |
| `NOS_DELAI_DECISION` | `--delai-decision` | Délai de la phase de décision |
| `NOS_DELAI_CONFIRMATION` | `--delai-confirmation` | Délai par défaut d'un commit confirmé |
| `NOS_PARALLELISME` | `--parallelisme` | Nombre d'équipements traités en même temps |
| `NOS_DELAI_VERROU` | `--delai-verrou` | Attente maximale d'un verrou |

L'option de la ligne de commande passe avant la variable, qui passe avant le défaut.

### Compatibilité

`NCS_RELOAD_PACKAGES` (`true`, `force`, `false`) est acceptée pour ne pas casser les scripts existants. Elle
n'a pas d'effet : les chemins des paquets sont relus à chaque démarrage.
