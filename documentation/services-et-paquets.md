# Services et paquets

## Ce qu'est un service

Un service transforme une demande simple (« crée ce VPN entre ces deux sites ») en configuration sur un ou
plusieurs équipements. Le serveur garde en **mémoire de service** tout ce que chaque instance a créé. Il peut
donc :

- **modifier** une instance en n'envoyant que la différence, et seulement aux équipements concernés ;
- **supprimer** une instance et remettre les équipements exactement comme avant ;
- **partager** un nœud entre deux instances : il reste tant qu'une instance en a besoin ;
- **détecter** qu'un équipement ne porte plus ce que le service avait créé, et le **rétablir**.

## Les commandes

```sh
nos-server --paquets ./paquets service lister

# Prévisualiser : rien n'est envoyé
nos-server --paquets ./paquets service creer <point> --fichier vpn1.xml --plan

# Créer
nos-server --paquets ./paquets service creer <point> --fichier vpn1.xml --message "VPN client A"

# Modifier, vérifier, rétablir, supprimer
nos-server --paquets ./paquets service modifier <point> <cle> --fichier vpn1-v2.xml
nos-server --paquets ./paquets service check-sync <point> <cle>
nos-server --paquets ./paquets service re-deploy <point> <cle>
nos-server --paquets ./paquets service get-modifications <point> <cle>
nos-server --paquets ./paquets service supprimer <point> <cle>
```

`<point>` est le point de service déclaré par le paquet. `<cle>` est la clé de l'instance.

La prévisualisation (`--plan`) a trois formats : `natif`, `xml` et `diff`. Le plan affiché est exactement ce
qui serait envoyé.

## Les paquets

Un paquet de services suit le format des paquets compatibility target :

```text
mon-paquet/
├── package-meta-data.xml     # nom, version, composants
├── src/yang/                 # le modèle YANG du service
├── templates/                # les templates XML
└── python/                   # le code Python du service (facultatif)
```

Deux paquets d'essai, sans Python, sont dans `tests/bout-en-bout/j3_services/paquets/`.

### Templates

Le format natif des templates est le format XML des templates NSO : variables, boucles, conditions et
fonctions XPath. L'évaluateur est dans `crates/nos-services/src/template/`.

### Tester un service sans équipement

Le bac à sable (`crates/nos-services/src/bac_a_sable.rs`) calcule le plan d'un service sans aucune
connexion. C'est un des engagements du projet : écrire et tester un service en quelques minutes, sans
équipement. Le scénario `tests/bout-en-bout/j3_services/bac_a_sable.yaml` le vérifie.

## Charger des paquets dans le démon

La section `compat` du fichier de [configuration](configuration.md) dit où chercher les paquets :

```yaml
compat:
  chemins_paquets:
    - /var/lib/nos/paquets
  repertoire_etat: /var/lib/nos/compat
  version_ncs_emulee: "6.1.21"
  ned_id_profils: {}
```

- `paquets lister` montre les paquets chargés et leur état.
- `paquets recharger` (ou le signal `SIGHUP`) relit les dossiers.
- `ned_id_profils` associe l'identifiant de NED qu'un paquet attend à un profil d'équipement du serveur. Le
  serveur ne charge aucun NED : le connecteur générique et un profil suffisent.

Les modèles YANG de compatibilité ne sont pas dans le dépôt. Leur dossier est désigné par la variable
`NOS_MODELES_NCS`.

## Services en Python

Le code Python d'un paquet tourne dans un **processus séparé**, relié au serveur par gRPC. Si le code Python
plante, le serveur ne plante pas : il relance la VM, avec une attente qui grandit, puis la marque en échec
après plusieurs tentatives (`compat.python.relance`).

La bibliothèque `crates/nos-compat/python/ncs/` reprend la façon d'écrire un service de l'API Python de NSO :

| Module | Rôle |
|---|---|
| `ncs.application` | Déclarer une application et ses rappels de service |
| `ncs.maapi` | Ouvrir des sessions et des transactions |
| `ncs.maagic` | Naviguer dans les données comme dans des objets Python |
| `ncs.template` | Appliquer un template depuis le code |
| `ncs.cdb`, `ncs.dp`, `ncs.log` | Accès aux données, rappels, journaux |

Prérequis : Python 3.12, `grpcio` et `protobuf`.

```sh
nos-server python etat --composants     # état des VM Python
```

## Limites connues

- Pas de Java, pas de NED Cisco, pas de nano-services, pas d'actions Python, pas de mise à jour de schéma des
  données (voir `CHANGELOG.md`, J6).
  avec NSO n'est affirmée.
- Le serveur ne lit jamais de fichier généré par NSO (`ncsc-out`, `.fxs`, `.jar`).
