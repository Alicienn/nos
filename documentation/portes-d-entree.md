# Portes d'entrée

Le démon `nos-server servir` ouvre quatre portes. Elles passent toutes par le même cœur : la même demande
donne le même résultat, quelle que soit la porte (scénario `05_quatre_portes_meme_resultat`).

| Porte | Transport | Port par défaut | Code |
|---|---|---|---|
| RESTCONF | HTTPS | 8888 | `crates/nos-north/src/restconf/` |
| JSON-RPC | HTTPS, chemin `/jsonrpc` | 8888 | `crates/nos-north/src/jsonrpc.rs` |
| NETCONF | SSH | 830 | `crates/nos-north/src/netconf_serveur/` |
| CLI interactive | SSH | 2024 | `crates/nos-north/src/cli_interactive/` |

> Ces portes sont intégrées (v0.5) et testées en local. Leur validation sur le banc, face au SR OS, à
> Netopeer2 et à NSO, reste à faire.

## Authentification

- **Mot de passe** : les utilisateurs sont créés avec `nos-server utilisateur ajouter`. HTTPS utilise
  l'authentification `Basic`.
- **Clé SSH** : `nos-server utilisateur ajouter-cle <nom> --fichier <cle-publique>`.
- **Certificat client TLS** : `portes.restconf.certificat_client: exiger`, avec `autorite_clients` et des
  `regles_certificat` qui associent un certificat à un utilisateur.

Les droits de chaque utilisateur sont réglés par NACM (voir [Exploitation](exploitation.md)).

## RESTCONF (RFC 8040)

### Découverte

| Ressource | Contenu |
|---|---|
| `GET /.well-known/host-meta` | Le lien vers la racine RESTCONF. Public |
| `GET /restconf` | La racine de l'API |
| `GET /restconf/yang-library-version` | La version de la bibliothèque YANG |
| `GET /restconf/data/ietf-yang-library:yang-library` | Les modules chargés |
| `GET /restconf/yang/<module>[@<révision>]` | Le texte d'un module YANG |
| `GET /restconf/data/ietf-restconf-monitoring:restconf-state` | Les capacités du serveur |

### Données et opérations

| Ressource | Usage |
|---|---|
| `/restconf/data/...` | Lire et écrire les données (`GET`, `PUT`, `POST`, `PATCH`, `DELETE`) |
| `/restconf/operations/...` | Appeler une opération |

La configuration d'un équipement se trouve sous `ncs:devices/device=<id>/config/`.

```sh
# Lire une interface de l'équipement sros
curl --cacert ca.pem -u admin \
  "https://127.0.0.1:8888/restconf/data/ncs:devices/device=sros/config/nokia-conf:configure/router=Base/interface=lo1"

# La créer ou la remplacer
curl --cacert ca.pem -u admin -X PUT \
  -H "Content-Type: application/yang-data+json" \
  --data @lo1.json \
  "https://127.0.0.1:8888/restconf/data/ncs:devices/device=sros/config/nokia-conf:configure/router=Base/interface=lo1"
```

- Une création répond `201` avec l'en-tête `Location`. Une modification par `PATCH` répond `204`.
- Chaque écriture renvoie l'en-tête **`Nos-Transaction-Id`**. Cet identifiant se retrouve dans l'historique
  et dans les traces.
- Le paramètre `with-defaults` est pris en charge (`report-all`, par exemple).

## JSON-RPC

Le point d'entrée est `POST /jsonrpc`. Le travail se fait dans une session et une transaction :

1. `login`, puis `new_trans` pour ouvrir une transaction en lecture ou en écriture ;
2. `get_value`, `get_values`, `exists`, `show_config`, `get_schema` pour lire ;
3. `set_value` et les autres méthodes d'édition pour modifier ;
4. `validate_commit`, puis `commit` ;
5. `delete_trans`, puis `logout`.

Les méthodes de requête (`query`, `start_query`, `run_query`, `stop_query`) et `run_action` existent aussi.
La liste exacte est dans `crates/nos-north/src/jsonrpc.rs`. Une session inactive est fermée après
`delai_session_jsonrpc_s` secondes.

## Serveur NETCONF (RFC 6241)

```sh
ssh -s -p 830 admin@127.0.0.1 netconf
```

Opérations : `get`, `get-config`, `edit-config`, `copy-config`, `delete-config`, `lock`, `unlock`,
`validate`, `commit`, `cancel-commit`, `discard-changes`, `get-schema`, `close-session`, `kill-session`.
Les filtres `subtree` et `xpath` sont acceptés.

Capacités annoncées : `candidate`, `confirmed-commit`, `rollback-on-error`, `validate`, `with-defaults`,
`writable-running`, `xpath`, `yang-library`.

Le serveur annonce `candidate` et `confirmed-commit` même là où NSO ne les annonce pas : être compatible veut
dire faire au moins autant, jamais moins. Chaque écart volontaire de ce type est noté dans
`agentwork/state/DECISIONS.md`.

## CLI interactive

```sh
ssh -p 2024 admin@127.0.0.1
```

La CLI a deux modes.

| Mode | Commandes |
|---|---|
| Opérationnel | `show`, `configure`, `help`, `exit`, `quit` |
| Configuration | édition par chemin (`devices device <id> config ...`), `no ...` pour supprimer, `show`, `do show`, `top`, `validate`, `commit`, `abort`, `revert`, `rollback configuration <n>`, `end`, `exit` |

`commit` accepte `dry-run` pour voir le plan sans l'appliquer, et `confirmed` pour un commit confirmé.

```text
nos# configure
nos(config)# devices device r1 config ...
nos(config)# commit dry-run
nos(config)# commit
```

## Notifications

Les flux d'événements RESTCONF et les notifications NETCONF sont dans
`crates/nos-north/src/restconf/evenements.rs` et `crates/nos-north/src/notifications.rs` (jalon J7).

## Limites

Les limites communes aux portes (taille des messages, nombre de sessions, requêtes par session) se règlent
dans la section `limites` du fichier de [configuration](configuration.md).
