# Équipements et profils

## L'inventaire

L'inventaire liste les équipements que le serveur gère. Chaque fiche porte un identifiant, une adresse, un
port, un profil, l'empreinte de la clé d'hôte SSH et le **nom** des variables d'environnement qui portent les
identifiants.

```sh
nos-server equipement r1 ajouter \
  --hote 192.0.2.10 --port 830 --profil nokia-sros \
  --empreinte-hote <sha256> \
  --var-utilisateur NOS_R1_UTILISATEUR --var-mot-de-passe NOS_R1_MOT_DE_PASSE

nos-server equipements
nos-server equipement r1 modifier --hote 192.0.2.11
nos-server equipement r1 retirer
```

### Identifiants

- Aucun mot de passe ne passe par la ligne de commande.
- Les identifiants sont chiffrés sur disque (AES-GCM) avec la clé maîtresse : `NOS_CLE_MAITRESSE` ou
  `NOS_CLE_MAITRESSE_FICHIER`.
- Si une variable manque au moment de la connexion, l'erreur nomme la variable (code 3), jamais sa valeur.

### Clé d'hôte

L'empreinte donnée à `--empreinte-hote` est vérifiée à chaque connexion. Un équipement qui présente une autre
clé est refusé.

## Le cycle de vie d'un équipement

| Étape | Commande | Ce qui se passe |
|---|---|---|
| 1. Modèles | `charger-modeles` | Le serveur télécharge les modèles YANG depuis l'équipement (`get-schema`) et les met en cache |
| 2. Lecture | `sync-from` | Il lit la configuration et l'enregistre comme copie |
| 3. Plan | `plan` | Il calcule ce qui serait envoyé. Aucune connexion |
| 4. Application | `appliquer` | Il verrouille, écrit, valide, applique, puis relit pour vérifier |
| 5. Surveillance | `check-sync`, `compare-config` | Il détecte ce qui a changé sur l'équipement en dehors de lui |

Si l'équipement a été modifié à la main, `appliquer` refuse d'envoyer quoi que ce soit : il faut d'abord
relancer `sync-from`, puis recalculer le plan.

## Les profils

Un profil est un fichier YAML qui décrit une famille d'équipements : comment la reconnaître, quels modèles
charger, comment écrire sa configuration. **Ce n'est pas du code**, et il ne contient ni secret ni modèle
YANG.

### Profils présents

| Profil | Équipement | Transport | Niveau inscrit au registre |
|---|---|---|---|
| `nokia-sros` | Nokia SR OS (SR OS 25.10.R2) | NETCONF | `communautaire` |
| `juniper-junos` | Juniper Junos-router (23.2R1) | NETCONF | `communautaire` |
| `arista-eos` | Arista EOS (EOS 4.30 et suivantes) | gNMI sur TLS, OpenConfig | `communautaire` |

Le dossier `profils/openconfig/` porte le catalogue de la couche OpenConfig (interfaces, BGP, VLAN, routage
statique).

Les trois niveaux de support sont `certifie` (validé sur matériel), `simulateur` (testé sur
simulateur) et `communautaire` (non vérifié). Le registre `profils/registre.yaml` garde les trois profils au
niveau `communautaire` tant que les essais sur les images réelles ne sont pas faits et consignés.

### Format

Un profil se range dans `profils/<nom>/profil.yaml`. Le dossier porte le nom du profil.

```yaml
# Équipement fictif, aucune marque réelle
nom: exemple-routeur
marque: exemple
modele: routeur-x1000
famille: routeur-x
versions_logiciel: ["1.2", "1.3"]
niveau_support: communautaire          # certifie | simulateur | communautaire
reconnaissance:
  - "urn:example:conf*"
modules:
  source: get-schema
  depart: ["example-conf"]
  inclure: ["example-*"]
  exclure: ["example-debug"]
datastore_cible: candidate             # running | candidate
verrouiller: true
valider_avant_commit: true
suppression: delete                    # delete | remove
operation_par_defaut: merge            # merge | replace | none
filtres_lecture:
  - '<conf xmlns="urn:example:conf"/>'
delais:
  connexion_s: 10
  reponse_s: 60
```

| Champ | Rôle | Obligatoire |
|---|---|---|
| `nom`, `marque`, `modele`, `famille` | Identité du profil | oui |
| `niveau_support` | Niveau annoncé | oui |
| `reconnaissance` | Motifs que les capacités annoncées par l'équipement doivent toutes satisfaire (`*` = toute suite de caractères) | oui |
| `modules.depart` | Modules YANG à charger | oui |
| `modules.inclure`, `modules.exclure` | Affiner la sélection des modules | non |
| `datastore_cible` | Où écrire : `candidate` ou `running` | oui |
| `filtres_lecture` | Filtres envoyés pour lire la configuration | oui |
| `verrouiller` | Verrouiller le datastore pendant l'écriture (défaut `true`) | non |
| `valider_avant_commit` | Demander une validation avant le commit (défaut `true`) | non |
| `suppression` | Opération utilisée pour supprimer (défaut `delete`) | non |
| `operation_par_defaut` | Opération par défaut d'une édition (défaut `merge`) | non |
| `mode_defauts` | Forcer le mode `with-defaults` ; absent = celui annoncé par l'équipement | non |
| `delais` | Délais de connexion et de réponse (défauts 10 s et 60 s) | non |

Les profils récents ajoutent `transport` (type et port), `strategie_ecriture`, `particularites` et
`kit_conformite.fragments` : voir `profils/juniper-junos/profil.yaml` et `profils/arista-eos/profil.yaml`.

Règles :

- un champ inconnu est refusé ;
- un champ obligatoire absent n'est jamais deviné ;
- si aucun profil ne reconnaît un équipement, ou si plusieurs le reconnaissent, c'est une erreur : le serveur
  ne prend jamais « le premier ».

Le contrat complet est dans `contrats/nos-connect/connect.md`, section 6.

## Ajouter un équipement d'une nouvelle marque

1. Créer `profils/<nom>/profil.yaml` et un `README.md` (ou `LISEZMOI.md`) qui dit comment préparer
   l'équipement.
2. Ajouter des fragments de configuration dans `profils/<nom>/fragments/` pour le kit de conformité.
3. Inscrire le profil dans `profils/registre.yaml`, au niveau `communautaire`.
4. Passer le **kit de conformité** : tout profil doit le passer pour être accepté.

```sh
cargo run -p nos-testkit --bin nos-conformite -- --help
```

Ne jamais copier un modèle YANG de constructeur dans le dépôt. Les modèles sont téléchargés depuis
l'équipement, ou depuis le dépôt officiel du constructeur, au moment des tests.

Pour un équipement qui ne comprend que la ligne de commande, l'interface des plugins est dans
`crates/nos-connect/src/plugin_cli.rs`. Le premier plugin (Cisco IOS / IOS-XE) est prévu après la v1.0.
