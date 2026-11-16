# Ligne de commande

```text
nos-server [options globales] <commande> [arguments]
```

L'aide du binaire fait foi : `nos-server --help`. Cette page la reprend et l'explique.

## Règles communes

- Les résultats vont sur la sortie standard. Les erreurs et les avertissements vont sur la sortie d'erreur,
  précédés de `erreur : ` ou `avertissement : `.
- **Aucune option ne prend de secret.** Les mots de passe viennent de variables d'environnement, de l'entrée
  standard ou d'un fichier.
- Une erreur ne recopie jamais la valeur d'une option.
- Un `<instant>` s'écrit en ISO 8601 avec fuseau, par exemple `2026-03-03T14:00:00Z`.

## Options globales

Elles se placent **avant** la commande.

| Option | Rôle |
|---|---|
| `--config <fichier>` | Fichier de configuration du serveur |
| `--donnees <dossier>` | Dossier des données (magasin) |
| `--cache-schemas <dossier>` | Dossier de cache des schémas YANG |
| `--profils <dossier>` | Dossier des profils d'équipements |
| `--paquets <dossier>` | Charger les paquets de services au démarrage |
| `--substitut <fichier>` | Charger le substitut déclaratif de services |
| `--delai-preparation <s>`, `--delai-decision <s>`, `--delai-confirmation <s>` | Délais des transactions |
| `--parallelisme <n>` | Nombre d'équipements traités en même temps |
| `--delai-verrou <s>` | Attente maximale d'un verrou |
| `--metriques-fichier <chemin>` | Écrire les métriques dans un fichier à la fin de la commande |
| `--otlp <destination>` | Envoyer les traces OpenTelemetry |

## Commandes générales

| Commande | Rôle |
|---|---|
| `nos-server aide`, `--help`, `-h` | Affiche l'aide |
| `nos-server --version`, `-V` | Affiche la version |
| `nos-server --verifier-config <fichier.yaml>` | Contrôle un fichier de configuration sans démarrer |
| `nos-server servir --config <fichier.yaml>` | Démarre RESTCONF, JSON-RPC, NETCONF et CLI |

`servir` accepte aussi `--donnees`, `--cache-schemas` et `--profils`. Les options
`--with-package-reload`, `--with-package-reload-force` et `--with-reload-packages` sont acceptées pour la
compatibilité des scripts, sans effet : les paquets sont relus à chaque démarrage. Le signal `SIGHUP`
recharge les paquets ; `SIGINT` et `SIGTERM` arrêtent proprement le serveur.

## Modifications

Les commandes `plan` et `appliquer` prennent une ou plusieurs modifications :

```text
<modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>
```

- `--set` : le chemin s'arrête au premier `=` placé hors d'un prédicat `[...]` et hors de guillemets. La
  valeur est analysée avec le type YANG de la feuille.
- `--delete` : le nœud doit exister.
- `--fichier` : une édition XML au format `edit-config`.

## Équipements

| Commande | Rôle |
|---|---|
| `equipements` | Liste l'inventaire : `<id>  <hôte>:<port>  <profil>` |
| `equipement <id> ajouter --hote <a> [--port <n>] --profil <nom> --empreinte-hote <sha256> --var-utilisateur <VAR> --var-mot-de-passe <VAR>` | Ajoute un équipement |
| `equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]` | Modifie sa fiche |
| `equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]` | Change ses identifiants |
| `equipement <id> retirer` | Le retire de l'inventaire |
| `equipement <id> charger-modeles` | Télécharge ses modèles YANG |
| `equipement <id> sync-from` | Lit sa configuration et met la copie à jour |
| `equipement <id> check-sync` | Dit si l'équipement est en phase avec la copie (code 0) ou non (code 1) |
| `equipement <id> compare-config` | Affiche les écarts : `-` dans la copie seulement, `+` sur l'équipement seulement |
| `equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]` | Affiche la copie, maintenant ou dans le passé. Aucune connexion |
| `equipement <id> plan <modification>... [--format texte\|xml]` | Calcule et affiche le plan. Aucune connexion |
| `equipement <id> appliquer <modification>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>]` | Recalcule le plan, l'affiche, puis l'applique |
| `equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]` | Clôt à la main une transaction à l'effet incertain |

`--empreinte` protège contre un changement entre le plan relu et le plan appliqué : si le plan recalculé a une
autre empreinte, rien n'est envoyé (code 5).

## Transactions sur plusieurs équipements

```text
<bloc> := --equipement <id> <modification>...
```

| Commande | Rôle |
|---|---|
| `transaction plan <bloc>... [--format texte\|xml]` | Plan sur plusieurs équipements |
| `transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]` | Application tout ou rien |
| `transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]` | Confirme un commit confirmé |
| `transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]` | Annule un commit confirmé |
| `transaction etat [<id>]` | Liste les confirmations en attente ou expirées |
| `transaction reprendre [--auteur <nom>] [--ecraser]` | Conclut une transaction interrompue |

Avec `--confirme`, les équipements reviennent à l'état précédent si la transaction n'est pas confirmée avant
la fin du délai.

```sh
nos-server transaction plan \
  --equipement r1 --set /ex-conf:conf/description=nouvelle \
  --equipement r2 --set /ex-conf:conf/description=nouvelle
```

## Historique et retour en arrière

| Commande | Rôle |
|---|---|
| `historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]` | Liste les changements |
| `historique <numero> [--equipement <id>]` | Détail d'un changement |
| `retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]` | Restaure une version antérieure. `--plan` montre sans appliquer |

## Services

| Commande | Rôle |
|---|---|
| `service lister` | Liste les points de service chargés |
| `service creer <point> --fichier <donnees.xml>` | Crée une instance |
| `service modifier <point> <cle> --fichier <donnees.xml>` | Modifie une instance |
| `service supprimer <point> <cle>` | Supprime une instance et tout ce qu'elle avait créé |
| `service re-deploy <point> <cle>` | Rétablit ce que le service doit avoir configuré |
| `service check-sync <point> <cle>` | Dit si les équipements portent encore ce que le service a créé |
| `service get-modifications <point> <cle> [--inverse] [--format cli\|xml]` | Montre ce que le service a créé |

`creer`, `modifier`, `supprimer` et `re-deploy` acceptent `--plan [--format natif|xml|diff]` (prévisualiser
sans rien envoyer), `--meta-donnees`, `--message` et `--auteur`. `creer`, `modifier` et `supprimer` acceptent
aussi `--empreinte <hex>`.

## Utilisateurs

| Commande | Rôle |
|---|---|
| `utilisateur lister` | Liste les utilisateurs |
| `utilisateur ajouter <nom> (--mot-de-passe-stdin \| --mot-de-passe-fichier <fichier>)` | Crée un utilisateur |
| `utilisateur mot-de-passe <nom> (--mot-de-passe-stdin \| --mot-de-passe-fichier <fichier>)` | Change son mot de passe |
| `utilisateur supprimer <nom>` | Supprime un utilisateur |
| `utilisateur ajouter-cle <nom> --fichier <cle-publique>` | Ajoute une clé SSH publique |
| `utilisateur supprimer-cle <nom> --empreinte <SHA256:...>` | Retire une clé |
| `utilisateur lister-cles <nom>` | Liste ses clés |

## Paquets et Python

| Commande | Rôle |
|---|---|
| `paquets lister` | Liste les paquets chargés et leur état |
| `paquets recharger [--forcer]` | Recharge les paquets |
| `python etat [--composants]` | État des VM Python |

## Échelle (J8)

Le module `nos-north` définit aussi les familles `file` (file de commits), `grappe` (statut, ajout et retrait
de nœuds, transfert du rôle de meneur) et `mise-a-jour` (lancer, statut, annuler). Elles s'adressent à un
serveur en service. Le jalon J8 n'est pas terminé : vérifier leur disponibilité dans `nos-server --help`
avant de s'en servir.

## Codes de sortie

| Code | Sens |
|---|---|
| 0 | Succès, ou équipement en phase |
| 1 | Écart détecté |
| 2 | Erreur d'utilisation, ou erreur générale du programme |
| 3 | Erreur de connexion ou de l'équipement. Sa configuration en service est inchangée |
| 4 | Vérification échouée après application : l'équipement a été modifié |
| 5 | Plan périmé, empreinte différente, ou transaction à résoudre |
| 6 | Erreur de stockage |
| 7 | Validation refusée |
| 8 | Erreur de modèles YANG |
| 9 | Équipement inconnu, doublon, profil inconnu, équipement sans copie |
| 10 | Effet inconnu sur l'équipement (commit sans réponse) : lancer `check-sync` |
| 11 | Erreur de paquets ou de VM Python |
| 20 | Écriture refusée sur un suiveur de la grappe |
| 21 | Grappe indisponible ou action refusée |
| 22 | Erreur d'action sur un élément de la file |
| 23 | Délai d'attente d'un élément dépassé |
| 130 | Arrêt demandé pendant une commande. Si l'effet est incertain, lancer `transaction reprendre` |

La grammaire exacte et la sortie de chaque commande sont dans `contrats/nos-north/commandes.md`.
