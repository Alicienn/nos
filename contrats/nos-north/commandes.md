# Proposition de contrat — `nos-north`, commandes de J1 (M8) (WP107)

Proposition à recopier par l'humain dans `contrats/nos-north/` après validation. Les signatures Rust font foi dans `crates/nos-north/src/{commandes,erreurs}.rs` : corps `unimplemented!("WP125")` dans `commandes.rs` (sauf `CodeSortie::valeur` et `etat_en_texte`, triviaux) ; `erreurs.rs` est **complet** (la table « erreur → code » est une décision de contrat, et WP125 ne possède pas ce fichier). Ce document donne la grammaire exacte, une sortie exacte par commande, la table des codes, les cas limites tranchés, les choix et les points ouverts.

Consommateurs : WP125 (corps de `executer`), WP125T (tests), WP127 (`nos-server` : implémentation de `Moteur`, lecture des options globales), WP128T et WP128 (scénarios). Dépendances : contrats acceptés `nos-yang`, `nos-data`, `nos-store`, `nos-connect`, `nos-devices` et la proposition `nos-txn` (WP106, `963d403`).

Convention : dans les exemples, `$` n'est pas écrit ; `[stdout]` et `[stderr]` disent la sortie. Les exemples utilisent le module `ex-conf` (`urn:example:conf`), l'équipement `r1` (`192.0.2.10`, profil `nokia-sros`) et l'heure `1700000000000` (`2023-11-14T22:13:20Z`). Les identifiants de transaction et les empreintes sont des valeurs d'exemple.

## 1. Rôle et frontières

Interface non interactive : chaque appel de `nos-server` ouvre le magasin, exécute **une** commande dans le processus et sort ; pas de démon. L'analysis des arguments est écrite à la main (aucune dépendance nouvelle). `nos-north` n'utilise les autres modules que par leurs contrats, à travers le trait `Moteur`, implémenté par `nos-server`.

| Fichier | Contenu public |
|---|---|
| `commandes.rs` | `CodeSortie`, `FormatSortie`, `Modification`, `OptionsGlobales`, `Commande`, trait `Moteur`, `separer_globales`, `analyser_arguments`, `aide`, `executer`, `texte_erreur`, `etat_en_texte`, `formater_horodatage`, `est_commit_marqueur`, `ligne_historique`, `ligne_transaction` |
| `erreurs.rs` | `ErreurNord` (8 variantes ; les erreurs des modules sont dans une `Box`, lint `result_large_err` : `Equipement(Box<ErreurEquipement>)`, `Transaction(Box<ErreurTxn>)`, `Stockage(Box<ErreurStockage>)`, `Donnees(Box<ErreurDonnees>)`, `Modeles(Box<ErreurYang>)`), `ErreurNord::code_sortie`, `code_sortie_transaction`, `code_sortie_equipement` |

Hors contrat : CLI interactive (J4, WP418, WP419), RESTCONF, NETCONF serveur, JSON-RPC (J4), commandes de J2 (transactions multiples, retour en arrière, commit confirmé : WP203, WP219), lecture du fichier `--config` et assemblage (WP127), implémentation (WP125).

## 2. Grammaire exacte

```text
nos-server [globales] aide                                  (synonymes : --help, -h)
nos-server [globales] equipements                           (synonyme : equipement lister)
nos-server [globales] equipement <id> ajouter --hote <adresse> [--port <n>] --profil <nom>
                                     --empreinte-hote <sha256> --var-utilisateur <VARIABLE>
                                     --var-mot-de-passe <VARIABLE>
nos-server [globales] equipement <id> retirer
nos-server [globales] equipement <id> charger-modeles
nos-server [globales] equipement <id> sync-from
nos-server [globales] equipement <id> check-sync
nos-server [globales] equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]
nos-server [globales] equipement <id> compare-config
nos-server [globales] equipement <id> show-config [<chemin>]
nos-server [globales] equipement <id> plan <modification>... [--format texte|xml]
nos-server [globales] equipement <id> appliquer <modification>... [--empreinte <hex>]
                                     [--message <texte>] [--auteur <nom>]
nos-server [globales] historique [--equipement <id>] [--limite <n>] [--marqueurs]
nos-server [globales] historique <numero> [--equipement <id>]

<modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>
[globales]     := --config <fichier> | --donnees <dossier> | --cache-schemas <dossier> | --profils <dossier>
```

Une variante de `Commande` par ligne : `Aide`, `Equipements`, `Ajouter`, `Retirer`, `ChargerModeles`, `SyncFrom`, `CheckSync`, `Acquitter`, `CompareConfig`, `ShowConfig`, `Plan`, `Appliquer`, `Historique`, `HistoriqueCommit`.

### 2.1 Règles d'analysis (fonction pure `analyser_arguments`)

| Règle | Résultat |
|---|---|
| Options globales : avant la commande seulement, chacune au plus une fois ; `analyser_arguments` les **ignore**, `separer_globales` les rend (à WP127). `--cache-schemas` et `--profils` sont des ajouts de WP127 | après la commande : « option inconnue » |
| Aucun argument (après les globales) | `Usage` « commande manquante » |
| Commande inconnue | `Usage`, le message nomme la commande : `commande inconnue « bidule »` |
| `equipement lister` (exactement deux arguments) | `Equipements` ; `equipement lister sync-from` : équipement nommé `lister` |
| Identifiant absent ou invalide | `Usage` qui nomme l'argument `<id>` : `l'argument <id> (nom de l'équipement) est manquant pour sync-from` |
| Valeur d'option | toujours l'argument suivant, quoi qu'il contienne ; `--opt=valeur` n'existe pas |
| Option inconnue pour la commande | `Usage` : `option inconnue « --x » pour la commande plan` ; **seul le nom de l'option est cité** (jamais la valeur qui suit) |
| Option répétée (hors `--set`, `--delete`, `--fichier`) | `Usage` : `l'option --hote est donnée deux fois` |
| Valeur manquante | `Usage` : `l'option --hote attend une valeur` |
| Option obligatoire absente (`ajouter` : `--hote`, `--profil`, `--empreinte-hote`, `--var-utilisateur`, `--var-mot-de-passe`) | `Usage` qui la nomme |
| Argument en trop | `Usage` : `argument inattendu pour la commande retirer` (la valeur n'est pas recopiée) |
| `--port` | entier 1 à 65535 ; sinon `Usage` ; absent : `None` (830 par `nos-devices`) |
| `--limite`, numéro d'historique | entier ≥ 1 ; sinon `Usage` |
| `--format` | `texte` (défaut) ou `xml` ; sinon `Usage` |
| `--set` | chemin = tout ce qui précède le premier `=` hors d'un prédicat `[...]` et hors d'un littéral `'...'` ou `"..."` ; valeur = le reste (peut être vide ou contenir `=`) ; sans `=` : `Usage` |
| Chemin mal écrit (`CheminDonnees::analyser`) | `Usage` qui cite le chemin et la raison |
| `plan` / `appliquer` sans aucune modification | `Usage` : `plan : au moins une modification est nécessaire (--set, --delete ou --fichier)` |
| `--empreinte` mal formée (`EmpreintePlan::from_str`) | `Transaction(EmpreinteInvalide)`, code 2 |
| `acquitter --confirmer` sans `--raison` non vide | `Usage` (voir §4.8) |
| `historique <numero>` avec `--limite` ou `--marqueurs` | `Usage` |

Les identifiants de `Commande` portent des types des contrats (`IdEquipement`, `CheminDonnees`, `EmpreintePlan`, `NumeroCommit`).

## 3. Contrat `Moteur` et `executer`

`executer<M: Moteur>(args, moteur, sortie, erreurs) -> CodeSortie` : analysis, exécution, formatage. Texte stable, sans couleur, UTF-8. Les résultats vont sur `sortie` ; **toute erreur** (et tout avertissement) sur `erreurs`, préfixée `erreur : ` (ou `avertissement : `). Une erreur d'écriture sur une sortie est ignorée (tube fermé). Jamais de `panic!` sur un argument.

`Moteur` (futures `Send`, une méthode par opération, erreurs **converties explicitement** en `ErreurNord`, aucune présentation) :

| Méthode | Rend | Connexion |
|---|---|---|
| `auteur_par_defaut()` | `USER` si défini et non vide, sinon `inconnu` | non |
| `lister_equipements()` | `Vec<Equipement>` trié | non |
| `ajouter_equipement(equipement, auteur)` | `NumeroCommit` | non |
| `retirer_equipement(id, auteur)` | `NumeroCommit` | non |
| `charger_modeles(id, auteur)` | `Arc<ContexteYang>` ; mémorise les capacités | oui |
| `modeles(id)` | contexte déjà chargé (cache) | non |
| `synchroniser_depuis(id, auteur)` | `RapportSynchro` ; **ne clôt pas** les transactions | oui |
| `cloturer_transactions(id, auteur, raison)` | `Vec<NumeroCommit>` | non |
| `transactions_a_resoudre(id)` | `Vec<TransactionInachevee>` | non |
| `verifier_ecarts(id)` | `RapportEcarts` (aucune connexion si jamais synchronisé) | oui |
| `lire_config(id, version)` | `Option<ArbreDonnees>` (copie, ou config après un commit) | non |
| `calculer_plan(id, cible)` | `Plan` (`preparer_plan`, réglages hors ligne) | **non** |
| `appliquer_plan(plan, empreinte, message, auteur)` | `RapportApplication` ; erreurs de `nos-txn` rangées **sans changement de variante** | oui |
| `journal(equipement)` | `Vec<ResumeCommit>`, sans limite | non |
| `detail_commit(numero)` | `Option<DetailCommit>` | non |

`Moteur` possède l'horloge : aucune méthode ne prend d'`Horodatage`. Les deux écritures liées à `sync-from` sont deux appels (`synchroniser_depuis` puis `cloturer_transactions`) faits par `executer`, comme le demande WP125 : un commit `sync-from` ne clôt jamais rien par son message.

### 3.1 Construction de la cible (`plan`, `appliquer`)

`executer` demande `moteur.modeles(id)` (aucune connexion), puis construit **une seule** `CibleModification::Edition` (`Edition::nouvelle(schema)`) en parcourant les modifications **dans l'ordre de la ligne** :

- `--set chemin=valeur` : valeur analysée avec le type de la feuille comme `ArbreDonnees::definir_texte` (erreur de type : `Donnees(ValeurInvalide)`, avec le chemin), puis `Edition::ajouter(chemin, None, Some(valeur), None)` : opération héritée (`merge` par défaut) ;
- `--delete chemin` : `Edition::ajouter(chemin, Some(GenreOperation::Effacement), None, None)` (`delete` : le nœud doit exister, sinon l'application de l'édition à la copie refuse) ;
- `--fichier f` : lecture du fichier (échec : `Io`, jamais le contenu), `decoder_edition_xml` ; ses racines sont ajoutées à l'édition ; une racine de même chemin qu'une racine déjà présente (y compris créée par `--set` / `--delete`) : `Donnees(ElementDuplique)`.

Deux `--set` ou `--delete` sous une même racine se combinent (les ancêtres sont réutilisés). Un même chemin deux fois : `Donnees(ElementDuplique)`. La première erreur arrête tout, rien n'est calculé. Pour combiner un fichier et des `--set` sous une même racine, mettre le changement dans le fichier. Ensuite : `moteur.calculer_plan(id, cible)`.

### 3.2 `appliquer`

`appliquer` recalcule le plan (`calculer_plan`, nouvel identifiant de transaction), **l'affiche** (comme `plan`), puis appelle `appliquer_plan(plan, empreinte, message.unwrap_or(""), auteur.unwrap_or(par défaut))`. Si `--empreinte` est donnée et que le plan recalculé en a une autre, `nos-txn` refuse avant toute connexion : `EmpreinteDifferente`, code 5, rien d'envoyé ; l'erreur dit les deux empreintes. Un plan vide donne `aucun changement : rien n'a été envoyé` (code 0).

## 4. Commandes : sorties exactes

Les lignes de `plan` (résumé, natif) viennent de `Plan::afficher` : voir WP106 §2.6. Sauf mention, **code 0**.

### 4.1 `aide`

`[stdout]` le texte de `aide()` : l'en-tête `nos-server : gestion de configuration d'équipements réseau`, la ligne `Usage : nos-server [options globales] <commande> [arguments]`, la liste des quatre options globales, **toutes les lignes de la grammaire du §2** (une ligne par commande, mot `equipement` compris), la définition de `<modification>`, un exemple par famille. Le texte exact n'est pas figé au caractère ; sont promis : chaque commande du §2 y figure telle qu'écrite, et le mot `equipement`.

### 4.2 `equipements`

Une ligne par équipement, triée par identifiant : `<id>  <hôte>:<port>  <profil>` (hôte contenant `:` entre crochets ; port 830 écrit). Aucun équipement : sortie vide, code 0. Aucun nom de variable, aucun secret.

```text
$ nos-server --donnees d equipements
[stdout]
r1  192.0.2.10:830  nokia-sros
r2  [2001:db8::2]:2022  netopeer2
```

### 4.3 `equipement <id> ajouter` et `retirer`

```text
$ nos-server --donnees d equipement r1 ajouter --hote 192.0.2.10 --profil nokia-sros --empreinte-hote SHA256:abc... --var-utilisateur NOS_R1_U --var-mot-de-passe NOS_R1_P
[stdout]
r1 : ajouté (commit 3)
$ nos-server equipement r1 retirer
[stdout]
r1 : retiré (commit 4)
```

Aucune option ne prend de secret ; une variable d'environnement absente donne, **à la connexion**, `IdentifiantsAbsents` qui nomme la variable (code 3). `ajouter` d'un nom existant : `Doublon`, code 9 ; profil hors registre : `ProfilInconnu` avec la liste, code 9 ; nom invalide : code 2 ; `retirer` d'un inconnu : code 9.

### 4.4 `equipement <id> charger-modeles`

`[stdout]` `r1 : modèles chargés (<n> module(s) implémenté(s) sur <m>)` (`n` : modules `implemente`, `m` : tous). Une connexion.

### 4.5 `equipement <id> sync-from` (`NSO-DEVICE-SYNCFROM-02`, `NSO-DEVICE-SYNCFROM-03`, `NSO-CLI-COMMANDE-14`)

```text
[stdout]  r1 : synchronisé (version 4 : 14 créé(s), 0 supprimé(s), 0 modifié(s), 0 déplacé(s) ; 87 nœud(s))
[stdout]  r1 : inchangé (87 nœud(s))
[stdout]  r1 : inchangé (87 nœud(s) ; capacités mises à jour, version 6)
```

Première ligne : `RapportSynchro.inchange == false`, `version` = commit écrit. Deuxième : rien changé, `version == None`. Troisième : config identique mais capacités changées (commit de fiche seul). Puis, si `cloturer_transactions` a écrit des commits :

```text
[stdout]  r1 : 1 transaction(s) close(s) (commit 5)
```
(`commit 5, 6` pour plusieurs : `(commits 5, 6)`). La clôture a l'auteur par défaut et la raison `sync-from r1` ; elle est faite **après chaque** synchronisation réussie, y compris « inchangé ». Si la synchronisation réussit mais la clôture échoue : le résultat reste affiché, l'erreur de stockage suit (code 6) et le texte dit que la transaction reste à résoudre (relancer `sync-from`). Erreur de synchronisation : rien n'est clos. Équipement inconnu : `erreur : équipement r9 : inconnu de l'inventaire`, code 9.

### 4.6 `equipement <id> check-sync` (`NSO-DEVICE-CHECKSYNC-03`)

Ordre : (1) **sans connexion**, les transactions à résoudre sont écrites sur `[stderr]` ; (2) la connexion est tentée ; (3) l'état est écrit sur `[stdout]`. Code 0 **seulement** si en phase **et** aucune transaction à résoudre ; sinon **1** ; si la connexion échoue : l'erreur et son code (les transactions ont déjà été signalées).

Transactions : **toutes** les `Ouverte` et la **première** (la plus récente) des `EchecIncertain` / `EchecModifie` :

```text
[stderr]  r1 : transaction 0000000067a1c2d3 à résoudre (commit 12) : effet incertain
[stderr]  r1 : remède : equipement r1 sync-from (ou equipement r1 acquitter --raison <texte> --confirmer)
```
La ligne de remède suit la dernière transaction. État :

```text
[stdout]  r1 : en phase
[stdout]  r1 : écart avec la copie (3 changement(s) ; voir compare-config)
[stdout]  r1 : jamais synchronisé (lancer sync-from)
```
Après clôture : plus de ligne sur `[stderr]`, `en phase`, code 0. « Jamais synchronisé » : code 1.

### 4.7 `equipement <id> compare-config` (`NSO-DEVICE-COMPARE-01`, `NSO-DEVICE-COMPARE-02`)

`[stdout]` `RapportEcarts::texte` tel quel : **vide** si en phase (code 0) ; sinon `-` : seulement dans la copie, `+` : seulement sur l'équipement, `>` : déplacement ; code 1.

```text
[stdout]
- /ex-conf:conf/interface[nom='eth0']/description = nos j1 bis
+ /ex-conf:conf/interface[nom='eth0']/description = modifie hors outil
```

Jamais synchronisé : `[stderr] erreur : équipement r1 : jamais synchronisé, lancer sync-from`, stdout vide, code 1. Les valeurs sont écrites telles que lues : aucun masquage en J1 (point ouvert 3).

### 4.7 bis `equipement <id> show-config [<chemin>]` (`NSO-CLI-AFFICHAGE-01`)

Aucune connexion. La copie gardée, en **XML indenté de 2 espaces** (`encoder_xml`, sans enveloppe, sans marque de défaut), terminée par un saut de ligne. Avec `<chemin>` : `ArbreDonnees::extraire` de ce seul chemin (le sous-arbre avec ses ancêtres et les clés de listes). Chemin valide mais absent de la copie : `Usage`, code 2, `le chemin /ex-conf:conf/interface[nom='zz'] n'existe pas dans la copie de r1`. Jamais synchronisé : `EquipementNonSynchronise`, code 9.

```text
$ nos-server equipement r1 show-config "/ex-conf:conf/interface[nom='eth0']"
[stdout]
<conf xmlns="urn:example:conf">
  <interface>
    <nom>eth0</nom>
    <description>nouvelle</description>
  </interface>
</conf>
```

### 4.8 `equipement <id> acquitter` (`NSO-TXN-HORSBANDE-01`)

Clôt les transactions à résoudre (début sans fin, échec `incertain` ou `modifie` non clos) : **aucune connexion, aucun effet sur l'équipement ni sur la copie** ; seul le journal reçoit un commit sans changement par transaction. Le remède normal reste `sync-from` ; `acquitter` sert quand l'état réel a été vérifié autrement.

| Ligne | Comportement |
|---|---|
| sans `--confirmer`, rien à résoudre | `[stdout] r1 : aucune transaction à résoudre`, code 0 |
| sans `--confirmer`, des transactions | liste sur `[stdout]`, **rien n'est clos**, code **2**, `[stderr] erreur : rien n'a été clos : relancer avec --raison <texte> --confirmer pour les clore` |
| `--confirmer` sans `--raison` non vide | `Usage`, code 2, rien n'est clos ni listé |
| `--confirmer --raison <texte>` | clôture : auteur = `--auteur`, sinon `USER`, sinon `inconnu` ; raison écrite `acquittement manuel : <texte>` ; code 0 |
| `--confirmer`, rien à résoudre | `r1 : aucune transaction à résoudre`, code 0 (idempotent) |

```text
[stdout]  r1 : 2 transaction(s) à résoudre :
[stdout]  0000000067a1c2d3  commit 12  effet incertain  alice  2023-11-14T22:13:20Z
[stdout]  0000000067a1c2a0  commit 9  arrêt brutal  alice  2023-11-14T22:05:00Z
[stdout]  r1 : 2 transaction(s) close(s) (commits 13, 14)
```
(les deux premières lignes pour l'aperçu, la dernière pour `--confirmer`). La clôture se lit ensuite par `historique --equipement r1` (§4.11).

### 4.9 `equipement <id> plan` (`NSO-TXN-DRYRUN-01`, `-02`, `-03`, `NSO-CLI-CONFIG-03`)

Calcule le plan et l'affiche. **Aucune connexion** : `plan` n'appelle que `modeles` et `calculer_plan`. Format `texte` : `Plan::afficher()` tel quel. Format `xml` : **uniquement** les octets de `Plan::charge` sur la sortie standard, rien d'autre (pas de saut de ligne ajouté) ; plan vide : sortie vide et `[stderr] aucun changement`, code 0. L'identifiant de transaction n'est pas affiché par `plan`.

```text
$ nos-server equipement r1 plan --set "/ex-conf:conf/interface[nom='eth0']/description=nouvelle" --set "/ex-conf:conf/interface[nom='lo1']/mtu=1400"
[stdout]
équipement : r1
version de base : 12
empreinte : 3b7e0c...(64 chiffres hexadécimaux)
étapes : lock candidate, get-config running, edit-config candidate, validate candidate, commit, unlock candidate

changements :
- /ex-conf:conf/interface[nom='eth0']/description = ancienne
+ /ex-conf:conf/interface[nom='eth0']/description = nouvelle
+ /ex-conf:conf/interface[nom='lo1']/mtu = 1400

natif :
<conf xmlns="urn:example:conf"><interface><nom>eth0</nom><description>nouvelle</description></interface><interface><nom>lo1</nom><mtu>1400</mtu></interface></conf>
```

Plan vide (par exemple `--set` d'une valeur égale à l'actuelle) :

```text
[stdout]
équipement : r1
version de base : 12
empreinte : 9a41d2...(64 chiffres hexadécimaux)
étapes : aucune

changements :
aucun changement
```

`plan` **sans** modification est une erreur d'utilisation (§2.1) ; un plan vide s'obtient avec des modifications sans effet. Valeur invalide : `[stderr] erreur : données : ...` avec le chemin, code 7.

### 4.10 `equipement <id> appliquer` (`NSO-CLI-CONFIG-04`, `NSO-CLI-MODE-04`, `BRIEF-SIG-1`)

`[stdout]` le plan (`Plan::afficher()`), une ligne vide, puis une ligne de résultat :

```text
[stdout]  appliqué : équipement r1, version 14, transaction 0000000067a1c2d3
[stdout]  aucun changement : rien n'a été envoyé
```
`version` = numéro du commit du magasin de `ResultatApplication::Applique` : **aucun test ne suppose `n + 1`** (le marqueur de début consomme un numéro, `n + 2`). Les avertissements du rapport (par exemple un `unlock` refusé après le commit) vont sur `[stderr]` (`avertissement : ...`), le code reste 0. Pour joindre un message : `--message "creer lo1"` (`BRIEF-SIG-3` : message, auteur et identifiant de transaction dans l'historique).

Erreurs, toutes sur `[stderr]` après le plan (sauf celles d'avant le calcul), exemples :

```text
erreur : équipement r1 : plan périmé (calculé sur la version 12, la copie est à la version 14)          code 5
erreur : empreinte du plan : attendue 3b7e0c..., calculée 9a41d2...                                    code 5
erreur : équipement r1 : hors synchro, l'équipement diffère de la copie (1 changement(s)) ; rien n'a été envoyé, lancer sync-from puis recalculer le plan      code 1
- /ex-conf:conf/interface[nom='eth0']/description = nos j1 bis
+ /ex-conf:conf/interface[nom='eth0']/description = modifie hors outil
erreur : équipement r1 : échec à l'étape commit : ... ; l'état de l'équipement est inconnu : lancer check-sync     code 10
erreur : équipement r1 : vérification échouée, la relecture diffère de la config voulue (...) ; l'équipement a été modifié, la copie est inchangée      code 4
erreur : équipement r1 : la transaction 0000000067a1c2d3 (commit 12) n'est pas close : effet incertain ; rien n'a été envoyé ; lancer « equipement r1 check-sync », puis « equipement r1 sync-from », ou « equipement r1 acquitter --raison <texte> --confirmer »      code 5
```

`texte_erreur` ajoute au `Display` des modules : les lignes de différence pour `HorsSynchro` et `VerificationEchouee` ; l'**état** de la transaction pour `TransactionInachevee` (pris dans `transactions_a_resoudre`, `état inconnu` s'il n'y est plus). `ErreurTxn::TransactionInachevee` ne porte pas l'état (point ouvert 1). Les messages d'`EchecEquipement` disent l'équipement, l'étape, l'`error-tag` quand il existe, et, pour `Incertain` ou `Modifie`, de lancer `check-sync`.

### 4.11 `historique` (`BRIEF-SIG-3`)

Liste, du plus récent au plus ancien : `<numéro>  <horodatage>  <auteur>  <équipements>  <message>` (deux espaces entre colonnes ; `ligne_historique`). `<équipements>` : identifiants séparés par `,`, ou `-` ; `<message>` : première ligne du message, suivie de ` [transaction <id>]` si le message a plusieurs lignes et se termine par un commit de succès, sinon de ` (+<n> ligne(s))`. Horodatage UTC `AAAA-MM-JJTHH:MM:SSZ`.

```text
$ nos-server historique
[stdout]
14  2023-11-14T22:13:20Z  scenario-j1  r1  creer lo1 [transaction 0000000067a1c2d3]
11  2023-11-14T22:01:07Z  alice  r1  sync-from r1 : 14 créé(s), 0 supprimé(s), 0 modifié(s), 0 déplacé(s)
3  2023-11-14T21:58:44Z  alice  r1  inventaire : ajout de r1
```
(les numéros sont écrits sans remplissage.)

Masquage : sans `--equipement`, les **commits-marqueurs** de transaction (début, échec, clôture : `est_commit_marqueur`) sont masqués ; `--marqueurs` les montre ; avec `--equipement` ils sont toujours visibles. `--limite n` compte les lignes **après** masquage (le moteur rend tout, `executer` tronque). Aucun commit : sortie vide, code 0. Un équipement inconnu avec `--equipement` : liste vide (le journal garde les équipements retirés), code 0.

Détail `historique <numero>` :

```text
$ nos-server historique 14 --equipement r1
[stdout]
commit 14
date : 2023-11-14T22:13:20Z
auteur : scenario-j1
équipements : r1
message :
  creer lo1

  transaction 0000000067a1c2d3
changements :
  r1 (base 12) : 1 créé(s), 0 supprimé(s), 1 modifié(s), 0 déplacé(s)
  - /ex-conf:conf/interface[nom='eth0']/description = ancienne
  + /ex-conf:conf/interface[nom='eth0']/description = nouvelle
  + /ex-conf:conf/interface[nom='lo1']/mtu = 1400
configuration de r1 après le commit 14 :
<conf xmlns="urn:example:conf">
...
</conf>
```
Lignes de message indentées de 2 espaces (une ligne vide reste vide). `Fiche` : `  r1 : fiche enregistrée` ou `  r1 : fiche retirée` (le contenu de la fiche n'est jamais affiché). `(sans base)` si la base est `None`. Sans `--equipement` : tous les changements, pas de section `configuration`. Avec `--equipement` : seulement ses changements, puis sa config juste après ce commit (`lire_config(id, Some(n))`), ou `configuration de r1 après le commit 14 : aucune`. Numéro inconnu : `Usage`, code 2, `commit 99 inconnu`.

## 5. Codes de sortie

| Code | `CodeSortie` | Cas |
|---|---|---|
| 0 | `Succes` | succès, en phase |
| 1 | `Ecart` | `check-sync` ou `compare-config` : écart, jamais synchronisé ; `HorsSynchro` ; `check-sync` avec transaction à résoudre |
| 2 | `Usage` | erreur d'utilisation, `acquitter` sans `--confirmer` avec des transactions, `Io`, `ConfigServeur`, `EquipementDifferent`, `EmpreinteInvalide`, `IdentifiantInvalide`, nom ou champ d'inventaire invalide |
| 3 | `Equipement` | connexion, authentification, identifiants absents, profil incompatible, capacités inconnues (`CapacitesInconnues` : 3 par `ErreurTxn::Equipement` **et** par `ErreurNord::Equipement`, code unique), `EchecEquipement` d'effet `Inchange`, lecture de l'équipement invalide |
| 4 | `VerificationEchouee` | `VerificationEchouee`, `ApplicationNonVerifiee`, `EchecEquipement` d'effet `Modifie` : l'équipement a été modifié |
| 5 | `PlanPerime` | `PlanPerime`, `EmpreinteDifferente`, `TransactionInachevee` |
| 6 | `Stockage` | `Stockage`, `CopieNonEnregistree` (l'équipement est modifié), fiche corrompue |
| 7 | `ValidationRefusee` | `ValidationRefusee`, `Donnees` (de `nos-txn` ou de la construction des modifications) |
| 8 | `Modeles` | modèles YANG |
| 9 | `EquipementInconnu` | équipement inconnu, doublon, profil inconnu, `EquipementNonSynchronise` |
| 10 | `EffetInconnu` | `EchecEquipement` d'effet `Incertain` : `commit` sans réponse, lancer `check-sync` |

Table complète `ErreurTxn` (17 variantes) : `ValidationRefusee`, `Donnees` → 7 ; `EmpreinteDifferente`, `PlanPerime`, `TransactionInachevee` → 5 ; `VerificationEchouee`, `ApplicationNonVerifiee` → 4 ; `HorsSynchro` → 1 ; `EchecEquipement` `Inchange` → 3, `Incertain` → 10, `Modifie` → 4 ; `Equipement` → 3 ; `Stockage`, `CopieNonEnregistree` → 6 ; `EquipementInconnu`, `EquipementNonSynchronise` → 9 ; `EquipementDifferent`, `EmpreinteInvalide`, `IdentifiantInvalide` → 2. Table `ErreurEquipement` (14) : voir `erreurs.rs`. `ErreurNord` : `Usage`, `Io`, `ConfigServeur` → 2 ; `Stockage` → 6 ; `Donnees` → 7 ; `Modeles` → 8.

**Note de lecture** : `ErreurTxn::Equipement(_)` rend 3 et `ErreurNord::Equipement(e)` délègue à `code_sortie_equipement` ; les deux concordent pour `CapacitesInconnues` (3), mais pour les autres variantes d'`ErreurEquipement` (`FicheCorrompue`, `Stockage` : 6, `ProfilInconnu` : 9) seule la voie `ErreurNord::Equipement` les distingue ; la voie `ErreurTxn::Equipement` rend toujours 3 (table WP106).

## Sécurité : valeurs de configuration non masquées en J1

`show-config`, `compare-config`, `check-sync` (détail), `HorsSynchro`, `VerificationEchouee` et `historique <n>` écrivent les valeurs de configuration telles quelles : une feuille secrète de l'équipement apparaîtrait. Masquage prévu avec les annotations en J6 (`NSO-DEVICE-COMPARE-04`). Ne sont jamais écrits : les mots de passe et noms d'utilisateur de connexion (variables d'environnement, jamais lues par `nos-north`).

## 6. Invariants

- **N1** : `plan` n'appelle aucune méthode qui se connecte ; `acquitter`, `show-config`, `equipements` non plus.
- **N2** : `appliquer` transmet l'empreinte donnée ; la comparaison est faite par `nos-txn` avant toute connexion.
- **N3** : le natif de `plan` (formats `texte` et `xml`) est copié des octets de `Plan::charge`, jamais reformaté.
- **N4** : aucune option ne prend un secret ; aucun secret sur `sortie` ni `erreurs` ; **la valeur d'une option n'est jamais recopiée** dans un message (option inconnue, valeur invalide, valeur donnée à la place d'un nom de variable : seul le nom de l'option est cité) ; un argument positionnel en trop (`argument inattendu « x »`) n'est **pas** recopié non plus (le message nomme la commande). Exception : `Donnees(ValeurInvalide)` rappelle la valeur saisie par `--set` (message de `nos-data`) : une valeur de configuration, pas un identifiant de connexion. `Debug` de `Commande` et de `Modification` n'écrit jamais une valeur de `--set` ni les variables d'`Ajouter` (`***`).
- **N5** : après un `sync-from` réussi, `cloturer_transactions` est appelée (même « inchangé », même sans écart) ; jamais après une erreur de synchronisation.
- **N6** : `acquitter` sans `--confirmer` n'appelle jamais `cloturer_transactions`.
- **N7** : un code de sortie non nul pour tout écart ou toute erreur ; `10` pour un effet inconnu, jamais 1 ni 3.
- **N8** : `analyser_arguments` est pure et ne panique jamais.

## 7. Tests (indications pour WP125T et WP125)

Note pour WP125T : les tests de la table des codes (`ErreurTxn` → code, `ErreurEquipement` → code, `ErreurNord::code_sortie`) sont **verts dès le squelette** (`erreurs.rs` est complet) ; `rouge.sh` ne doit pas les compter comme tests rouges, ils protègent la table contre une régression.

Sorties exactes ci-dessus : exemples d'acceptation. Tests unitaires de WP125 : analysis (option répétée, inconnue, valeur manquante, `--set` avec `=` dans un prédicat ou dans la valeur, `equipement lister`), table `ErreurTxn` → code (17 variantes, code 10 compris), `texte_erreur` pour `TransactionInachevee` (trois états), `acquitter`, `ligne_historique` avec message multiligne, `formater_horodatage(1_700_000_000_000)` = `2023-11-14T22:13:20Z`.

## 8. Exigences couvertes

| Identifiants | Où |
|---|---|
| `NSO-DEVICE-SYNCFROM-02`, `NSO-DEVICE-SYNCFROM-03`, `NSO-CLI-COMMANDE-14` | `sync-from` (§4.5) |
| `NSO-DEVICE-CHECKSYNC-03` | `check-sync` (§4.6), jamais « en phase » sur erreur |
| `NSO-DEVICE-COMPARE-02` | `compare-config` (§4.7), sens `+` / `-` |
| `NSO-TXN-DRYRUN-01`, `NSO-TXN-DRYRUN-02`, `NSO-TXN-DRYRUN-03`, `NSO-CLI-CONFIG-03` | `plan` (§4.9) |
| `NSO-CLI-CONFIG-04`, `NSO-CLI-MODE-04` | `appliquer` (§4.10) |
| `NSO-CLI-AFFICHAGE-01` | `show-config` (§4.7 bis), `equipements` |
| `BRIEF-SIG-1` | `appliquer --empreinte` |
| `BRIEF-SIG-3` | `historique`, masquage des marqueurs |
| `BRIEF-SEC-1` | N4 |
| `NSO-TXN-HORSBANDE-01` | `check-sync` et `acquitter`, codes 1, 5, 10 |

## 9. Choix qui s'écartent de la spec ou la complètent

1. **`ErreurNord::Connexion` non écrite** : `ErreurConnexion` vient de `nos-connect`, absent de `Cargo.toml` de `nos-north` (WP004). Les erreurs de connexion arrivent déjà rangées (code 3 ou 10). Réversible : ajouter la dépendance puis la variante (code 3).
2. **`acquitter` : `--raison` obligatoire seulement avec `--confirmer`** (la spec la dit obligatoire). Sans `--confirmer` la commande est un aperçu : exiger une raison pour seulement lister n'aurait pas de sens, et WP125T lance `acquitter` nu. Repli strict : exiger `--raison` toujours.
3. **`plan` sans modification : erreur d'utilisation** (spec), alors que WP125T parle de « plan sans modification » : un plan vide s'obtient avec des modifications sans effet.
4. **Combinaison des modifications** : une `Edition` unique (spec), `--fichier` n'étant pas fusionné nœud à nœud avec `--set` / `--delete` sous la même racine (`ElementDuplique`).
5. **Alias** `equipement lister`, `--help`, `-h` (WP127 les utilise dans ses `done_when`) ; options globales `--cache-schemas` et `--profils` (WP127).
6. **`check-sync` jamais synchronisé : code 1** ; `compare-config` vide en phase.
7. **`EchecEquipement` d'effet `Modifie` : code 4** (non produit par `appliquer_plan`) ; `Equipement(..)` de `nos-txn` : 3 ; `CapacitesInconnues` : 3 (code unique) ; `Donnees` d'`ErreurEquipement` : 3 ; `ErreurNord::Donnees` : 7 ; `Io`, `ConfigServeur` : 2.
8. `Moteur` rend `Option` pour `lire_config` et `detail_commit` ; il possède l'horloge ; l'auteur est passé.
9. Les cinq variantes d'`ErreurNord` qui portent une erreur de module sont dans une `Box` (clippy `result_large_err` sinon).
10. `sync-from` : un `Moteur::cloturer_transactions` séparé de `synchroniser_depuis`, appelé par `executer` (WP125, N5).

## 10. Points ouverts (décision humaine)

1. **`ErreurTxn::TransactionInachevee` n'a pas de champ d'état** (WP106) : l'état affiché vient d'une relecture (`transactions_a_resoudre`). Proposition : ajouter `etat: EtatTransaction` à la variante dans `nos-txn`.
2. `ErreurNord::Connexion` (choix 1).
3. **Valeurs de configuration affichées sans masquage** dans `compare-config`, `check-sync` détaillé, `HorsSynchro`, `VerificationEchouee`, `historique <n>` et `show-config` : une feuille secrète de l'équipement apparaîtrait. Masquage prévu avec les annotations (J6, `NSO-DEVICE-COMPARE-04`).
4. `historique` sans `--equipement` charge tout le journal pour appliquer `--limite` après masquage : `O(commits)` ; un index est à prévoir si la mesure l'exige.
5. (résolu) `check-sync` signale les transactions avant la connexion.
6. Une clôture en échec après un `sync-from` réussi rend le code de l'erreur de stockage (6) alors que la copie est à jour.
