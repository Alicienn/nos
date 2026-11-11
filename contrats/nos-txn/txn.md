# Proposition de contrat — `nos-txn` (M4, J1) (WP106)

Proposition à recopier par l'humain dans `contrats/nos-txn/` après validation. Les signatures Rust font foi dans `crates/nos-txn/src/{erreurs,plan,application,suivi}.rs` (corps `unimplemented!()`, sauf accesseurs, constructeurs triviaux et `IdTransaction::nouveau`, voir §11) ; la documentation `///` de chaque fonction contient les règles détaillées et un exemple (`no_run` quand il ouvre une connexion). Ce document donne la vue d'ensemble, la séquence exacte, les pannes, les invariants, les exemples d'affichage, les choix, et les points qui demandent une décision humaine.

Consommateurs : M8 `nos-north` (WP107, WP125 : commandes `plan`, `appliquer`, `check-sync`), `nos-server` (WP127), tests d'intégration (WP128). Réalisation : WP123 (`plan.rs`), WP124 (`application.rs`, `suivi.rs`, `erreurs.rs` : corps). Tests : WP123T, WP124T. Dépendances : contrats acceptés `nos-yang`, `nos-data`, `nos-store`, `nos-connect` (WP104) et la proposition `nos-devices` (WP105, `e042ecb`).

## 1. Rôle et frontières

M4 fait « modifier une interface : plan → contrôle → application → vérification » pour **un** équipement. Le plan est l'équivalent du `commit dry-run outformat native` de NSO (`NSO-TXN-DRYRUN-01` à `-04`) et l'application envoie exactement ce plan (`BRIEF-SIG-1`).

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurTxn` (**17** variantes : 10 imposées, 7 ajoutées), `EffetSurEquipement` (`pour_echec`), `ErreurTxn::{effet_sur_equipement, copie_certainement_inchangee, etiquette_rpc}` |
| `plan.rs` | `CibleModification`, `Plan`, `EtapePlan`, `EmpreintePlan`, `indice_point_effet`, `calculer_plan`, `preparer_plan`, `Plan::{est_vide, natif, resume, afficher}` |
| `application.rs` | `OptionsApplication`, `RapportApplication`, `ResultatApplication`, `MessageEnvoye`, `Nettoyage`, `nettoyage_apres_echec`, `appliquer_plan` |
| `suivi.rs` | `IdTransaction`, constantes `ETENDUE_*` et `CHAMP_*`, `message_de_commit`, `message_debut`, `message_echec`, `message_cloture`, `analyser_message`, `GenreMarque` (`Debut`, `Echec`, `Succes`, `Cloture`), `MarqueTransaction`, `EtatTransaction`, `TransactionInachevee`, `transactions_inachevees`, `cloturer_transactions_inachevees`, `EvenementSuivi`, `Chronologie` |

Hors contrat : plusieurs équipements, verrous fins, retour en arrière, commit confirmé (J2 : WP203, WP214, WP216, WP217), vagues et règles de sécurité (J7), file des commits (J8), reprise automatique après arrêt brutal (J2), plans de services (J3).

Convention (comme WP105) : les paramètres des fonctions à corps `unimplemented!()` sont préfixés par `_` dans le squelette ; les noms du contrat sont les noms sans le `_`.

## 2. Plan

### 2.1 `calculer_plan` (pure) et `preparer_plan`

`calculer_plan(equipement, base: &ConfigStockee, voulue, reglages)` : aucune entrée-sortie, aucune connexion. Ordre :

1. `valider(voulue, Portee::Config)` : refus → `ValidationRefusee` (tous les chemins fautifs), aucun plan. Fait aussi pour un plan qui sera vide ;
2. normalisation des deux arbres (§2.2) puis `diff(norm(A), norm(B))` : schémas différents → `Donnees(SchemaDifferent)` ;
3. `edition_envoyee = difference.en_edition(reglages.suppression)` ;
4. `charge = encoder_edition_xml(&edition_envoyee, &OptionsEncodage::default())` en octets : compact, sans enveloppe, **exactement** le contenu de `<config>`. L'erreur (`AttributInvalide`) est propagée en `Donnees` : aucun plan, rien d'envoyé ;
5. `etapes` (§2.3) ; 6. `empreinte` (§2.5).

`Plan` porte aussi `operation_defaut`, `empreinte_schema` et `mode_defauts` (ajouts) : le plan est autonome, ce que l'on envoie et la façon de vérifier ne dépendent pas des réglages présents plus tard.

`preparer_plan` ne se connecte pas : équipement absent → `EquipementInconnu` ; copie absente → `EquipementNonSynchronise` ; erreur du magasin → `Stockage` ; `Edition(e)` = copie de A puis `appliquer_edition(.., Fusion)` (inapplicable → `Donnees`) ; puis `calculer_plan` avec `version_base = version de la copie`. Les `reglages` viennent de l'appelant : `Equipement::reglages_hors_ligne(&profil)` (capacités du dernier `<hello>` mémorisées par M5 ; sinon `CapacitesInconnues`, rangée par l'appelant dans `ErreurTxn::Equipement(Box::new(..))`) ou `session.reglages()`.

### 2.2 Normalisation des valeurs par défaut

Même normalisation que `nos_devices::ecarts::comparer` (WP105 §4.1) :

| `reglages.mode_defauts` | Normalisation des deux côtés |
|---|---|
| `Reduire`, `RapporterTout`, `RapporterToutMarque` | `forme_reduite` (décision de l'orchestrateur) |
| `Explicite` | `forme_explicite` |

Raison du second cas : en mode `Explicite` (valeur de repli, `RFC6243-2`), `forme_reduite` retirerait une feuille posée explicitement à sa valeur par défaut ; le plan serait vide alors que l'utilisateur veut l'écrire. « Plan vide » signifie exactement « `comparer(A, B)` est vide ». La vérification (contrôle de synchro, relecture) utilise **`plan.mode_defauts`**, jamais celui des options.

### 2.3 Étapes (`EtapePlan`)

`ControlerSynchro` : `get-config` de `running` (racines du profil) **avant** l'envoi, comparé à la copie A par `comparer(A, lue, plan.mode_defauts)` ; écart → `HorsSynchro`. Elle suit le `lock` quand il y en a un. Elle fait partie de `plan.etapes`, donc de P2 et de l'empreinte. **« Hors synchro » ne vaut que dans le périmètre des racines du profil** (`filtres_lecture`) : une modification faite hors de ces racines n'est pas vue, ni par ce contrôle, ni par `check-sync`.

| `reglages.cible` | `verrouiller` | `valider` | Étapes |
|---|---|---|---|
| `Candidate` | oui | oui | `lock(C)`, `ControlerSynchro`, `edit-config(C)`, `validate(C)`, `commit`, `unlock(C)` |
| `Candidate` | oui | non | `lock(C)`, `ControlerSynchro`, `edit-config(C)`, `commit`, `unlock(C)` |
| `Candidate` | non | (tout) | **refusée** : `Equipement(ProfilIncompatible)` |
| `Running` | oui | (ignoré) | `lock(R)`, `ControlerSynchro`, `edit-config(R)`, `unlock(R)` |
| `Running` | non | (ignoré) | `ControlerSynchro`, `edit-config(R)` |

Cible `Candidate` sans verrou refusée en J1 : sans verrou, une session coupée laisse `candidate` modifié (seule la libération d'un verrou abandonne les changements, RFC 6241 §8.3.5.2) et le `lock` suivant d'un autre client est refusé (`RFC6241-7.5-MUST-4`). `valider` = profil **et** `:validate` annoncée. Pas de `validate` en cible `Running` en J1. Une seule étape `Editer` par plan. `Plan.operation_defaut = reglages.operation_par_defaut` ; `appliquer_plan` écrit `OptionsEdition { operation_defaut: Some(plan.operation_defaut), test: None, erreur: None }` : `default-operation` est écrit (`merge` pour SR OS), `test-option` et `error-option` sont absents en J1. **Écart avec NSO** : l'exemple de `NSO-TXN-DRYRUN-04` montre `test-then-set` et `rollback-on-error` ; ils viennent avec le commit confirmé et `:rollback-on-error` (J2).

La **relecture** finale n'est pas une étape du plan : elle est faite juste après le point d'effet (§4.1), avant les `unlock`.

### 2.4 Plan vide, cas limites tranchés

| Cas | Résultat |
|---|---|
| `norm(A) == norm(B)` | `etapes` et `charge` vides, `edition_envoyee` vide, `difference` vide, empreinte calculée ; `resume()` = `aucun changement\n` ; `afficher()` sans section `natif` |
| B invalide, même si A == B | `ValidationRefusee` |
| B d'un autre schéma que A | `Donnees(SchemaDifferent)` |
| cible `Candidate` sans verrou ; cible ni `Running` ni `Candidate` | `Equipement(ProfilIncompatible)` |
| B construit dans un autre ordre d'insertion | mêmes octets (ordre canonique, I5 de `nos-data`) |
| valeur de clé avec `'` et `"` | `Donnees(AttributInvalide)`, aucun plan |

Le plan ne contient que des données. `id` change à chaque calcul ; tout le reste est déterministe (P5). Son `Debug` (manuel) ne montre que des tailles, jamais la configuration ; idem pour `RapportApplication` et `MessageEnvoye`.

### 2.5 Empreinte

`EmpreintePlan` : 32 octets, `Display` en 64 chiffres hexadécimaux minuscules, `FromStr` strict (64 chiffres, majuscules acceptées) ; sinon `EmpreinteInvalide`. SHA-256 par la crate `sha2` (déjà dans le workspace ; `nos-txn` la déclare, ajout de l'orchestrateur) de la suite d'octets :

```text
"nos-txn-plan-v2" | lp(equipement) | version_base u64 LE | lp(cible.nom()) | lp(operation_defaut.nom_xml())
| lp(empreinte_schema, 32 octets) | lp(mode_defauts.parametre()) | nombre d'étapes u32 LE
| pour chaque étape : genre u8 (1 lock, 2 edit, 3 validate, 4 commit, 5 unlock, 6 ControlerSynchro)
  [| lp(datastore.nom()) sauf commit et ControlerSynchro] | lp(charge)         où lp(x) = longueur u32 LE | octets de x
```

Elle couvre tout ce qui est envoyé et la façon de vérifier. Elle ne couvre pas `id`.

### 2.6 Affichage (exemples exacts)

Module d'exemple `ex-conf` (`urn:example:conf`), équipement `r1`, copie à la version 12, profil `candidate` avec verrou et `validate`. Les octets du natif sont ceux de `encoder_edition_xml` (ici indicatifs ; WP123T les fixe).

`Plan::resume()` (même texte que `RapportEcarts::texte`, WP105 §4.2 ; `+` sera créé, `-` sera supprimé) :

```text
- /ex-conf:conf/interface[nom='eth0']/description = ancienne
+ /ex-conf:conf/interface[nom='eth0']/description = nouvelle
+ /ex-conf:conf/interface[nom='lo1']/mtu = 1400
```

`Plan::afficher()` :

```text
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

Plan vide :

```text
équipement : r1
version de base : 12
empreinte : 9a41d2...(64 chiffres hexadécimaux)
étapes : aucune

changements :
aucun changement
```

Le natif est égal, octet pour octet, à `Plan::charge` (`NSO-TXN-DRYRUN-03`). Les feuilles clés d'une entrée créée suivent la règle de WP105 (test d'égalité avec `RapportEcarts::texte` sur une même `Difference`).

## 3. Application : séquence exacte

`appliquer_plan(plan, connecteur, eq, magasin, options)`. La documentation de `application.rs` détaille chaque étape ; ordre :

| N° | Étape | Étendue | Échec |
|---|---|---|---|
| 1 | `plan.equipement == eq.id` | `controle_plan` | `EquipementDifferent` |
| 2 | auteur non vide ; schéma des options = `plan.empreinte_schema` | `controle_plan` | `Stockage(IdentifiantInvalide)`, `Donnees(SchemaDifferent)` |
| 3 | `empreinte_attendue` = `plan.empreinte` | `controle_plan` | `EmpreinteDifferente` |
| 4 | copie lue ; version = `plan.version_base` | `controle_plan` | `PlanPerime`, `Stockage` |
| 5 | plan vide | `controle_plan` | résultat `RienAFaire`, aucune connexion |
| 6 | `transactions_inachevees` pour cet équipement (à résoudre) | `controle_plan` | `TransactionInachevee` |
| 7 | `cible_ssh` (local, lit l'environnement) | `controle_plan` | `Equipement(IdentifiantsAbsents)` |
| 8 | **marqueur de début** (commit sans changement) | `enregistrement` | `Stockage`, `Inchange`, rien envoyé |
| 9 | ouverture de la session avec observateur (**un seul** span `connexion`) | `connexion` | `EchecEquipement(connexion)` |
| 10 | étapes du plan, `edit-config` avec `plan.charge` tel quel | `verrou`, `controle_synchro`, `envoi`, `validation`, `commit`, `deverrouillage` | `HorsSynchro`, `EchecEquipement` + nettoyage (§4) |
| 11 | relecture `get-config`, juste après le point d'effet, avant les `unlock` | `relecture` | `ApplicationNonVerifiee` |
| 12 | fermeture de la session | (racine) | `WARN` seulement |
| 13 | `comparer(plan.voulue, lue, plan.mode_defauts)` | — | `VerificationEchouee` |
| 14 | commit du magasin | `enregistrement` | `CopieNonEnregistree` |

Pas de connexion avant l'étape 9 : P3. Les contrôles 1 à 6 ne lisent que le magasin. Sur chaque échec après l'étape 8, une **clôture** (commit sans changement, `transaction <id> : échec (effet …)`) est écrite au mieux.

**Commit final (étape 14)** : `Config { equipement, base: Some(plan.version_base), difference: diff(A, lue) }`, où A est la copie lue à l'étape 4 et `lue` la relecture. **Écart avec la spec** (qui dit `plan.difference`) : `plan.difference` est calculée entre formes normalisées ; le magasin applique la différence **strictement** (`Conflit` si l'état diffère) ; sur une copie qui contient des valeurs par défaut (mode `report-all`), cela échouerait **après** que l'équipement a changé. `diff(A, lue)` s'applique par construction et n'est pas vide (plan non vide ⇒ `norm(lue) != norm(A)` ⇒ `lue != A`). La copie devient **égale à la relecture**, donc à ce que `synchroniser_depuis` aurait écrit (P7). Repli : committer `plan.difference` et accepter `CopieNonEnregistree(Donnees(Conflit))`.

**Marqueur d'intention** (décision de l'orchestrateur) : quatre formats de dernière ligne de message, dans `suivi.rs` :

```text
transaction <id> : début (équipement <eq>, empreinte <hex64>)    commit sans changement, avant la connexion
transaction <id> : échec (effet <inchange|incertain|modifie>)    fin au mieux, sur chaque échec
<message de l'utilisateur>\n\ntransaction <id>                    commit final de succès (BRIEF-SIG-3), termine aussi
transaction <id> : clôture (<raison>)                            clôture explicite, jamais devinée
```

`transactions_inachevees(magasin, equipement)` rend les transactions **à résoudre**, du plus récent au plus ancien : début sans fin (`Ouverte`) ; échec d'effet `incertain` (`EchecIncertain`) ou `modifie` (`EchecModifie`) non clos. Un succès, une clôture ou un échec d'effet `inchange` termine. Aucun texte comme `sync-from` ne clôt. `appliquer_plan` refuse (`TransactionInachevee`) tant qu'il en reste pour l'équipement.

**Clôture explicite** : `cloturer_transactions_inachevees(magasin, equipement, auteur, horodatage, raison)` écrit un commit sans changement `transaction <id> : clôture (<raison>)` par transaction à résoudre de l'équipement, et rend les numéros écrits (aucun commit s'il n'y a rien : idempotente). Elle est appelée par la commande `sync-from` de WP125 **après un `synchroniser_depuis` réussi, y compris « inchangé »**, et par la commande d'acquittement manuel `equipement <id> acquitter`. `check-sync` combiné à `transactions_inachevees` se fait dans `nos-north` (WP125), pas dans `nos-devices` ; il signale toutes les `Ouverte` et la dernière transaction `EchecIncertain` / `EchecModifie` (première de la liste). Le remède d'une transaction à résoudre est donc le même que pour un écart : `sync-from`.

**Numéros de version** (accepté par l'orchestrateur) : le marqueur consomme un numéro de commit ; une transaction réussie fait passer la version de la config de `n` à `n + 2`. La commande `historique` **sans `--equipement` masque les commits-marqueurs** (début, échec, clôture) sauf option ; avec `--equipement` ils restent visibles. Aucun test ne code « version `n + 1` ». Le marqueur ne change pas la version de la config de l'équipement (`PlanPerime` n'est pas affecté). Coût : un `fsync` de plus par transaction (point ouvert 4).

Messages envoyés : `hello` (`None`), un par étape (`Some`, `ControlerSynchro` compris), la relecture (`None`) insérée après le point d'effet, `close-session` (`None`) ; l'`<edit-config>` contient `plan.charge` octet pour octet dans `<config>` (P1) ; `default-operation` est écrit hors de `<config>`.

## 4. Pannes

### 4.1 Point d'effet et effet sur l'équipement

Le **point d'effet** (`indice_point_effet`) est l'envoi de `commit` (cible `candidate`) ou de `edit-config` (cible `running`). Avant lui, `running` est intact ; `candidate` (toujours verrouillé) est nettoyé (`discard-changes`, puis `unlock`) si la session répond encore ; sinon la fermeture rend le verrou et abandonne les modifications (RFC 6241 §8.3.5.2). `RFC6241-8.3.4.1-MUST-1` : un `commit` refusé par une `<rpc-error>` laisse `running` inchangé.

`EffetSurEquipement::pour_echec(etapes, indice, source)` (pure, la position de l'étape compte) :

| Position de l'étape en échec | Cause | Effet |
|---|---|---|
| pas de point d'effet, ou indice hors plan | — | `Inchange` |
| **après** le point d'effet (`unlock`…) | toute | **`Modifie`** (jamais « inchangé ») |
| **avant** le point d'effet | toute | `Inchange` |
| **au** point d'effet | rien n'est parti (`CapaciteAbsente`, `OperationRefusee`, `SessionFermee`) | `Inchange` |
| `commit` | `<rpc-error>` | `Inchange` |
| `commit` | délai, coupure, trame invalide, réponse illisible | **`Incertain`** |
| `edit-config` sur `running` | toute autre | **`Incertain`** (sans `error-option`, application partielle possible) |

`nettoyage_apres_echec(etapes, indice)` (pure) : `Abandonner` si `Editer(Candidate)` d'indice ≤ échec, puis `Deverrouiller(d)` pour chaque `Verrouiller(d)` d'indice < échec. Le verrou dont le `lock` a échoué n'est pas rendu. Exécuté seulement si `session.est_utilisable()`.

Un échec d'`unlock` du plan, **après** la relecture, est un avertissement : la relecture est faite **avant** les `unlock` justement pour que le changement soit déjà vérifié quand ils échouent. `appliquer_plan` ne produit donc jamais `EchecEquipement` avec effet `Modifie` ; la table sert à un appelant qui classerait lui-même un échec.

### 4.2 Ordre équipement puis magasin, et chaque panne

Le magasin de config est écrit **en dernier**, après la confirmation de l'équipement et la relecture : il ne contient jamais un état que l'équipement n'a pas accepté (`NSO-TXN-ATOMIQUE-02`, ordre de NSO, doc 6.7 p. 691) ; l'ordre inverse obligerait à défaire un commit du journal (en ajout seul). Le prix est une fenêtre entre la confirmation et le commit final, **fermée en détection par le marqueur d'intention** : une transaction interrompue reste « inachevée » et est signalée.

| Panne | Équipement | Copie | Ce que l'appelant reçoit | Remède |
|---|---|---|---|---|
| marqueur de début refusé | inchangé (rien d'envoyé) | inchangée | `Stockage` | rouvrir le magasin |
| connexion impossible, clé d'hôte, authentification | inchangé | inchangée | `EchecEquipement(connexion)`, `Inchange` | corriger, relancer |
| délai ou refus (`lock-denied`) sur `lock` | inchangé | inchangée | `EchecEquipement(verrou)`, `Inchange` | relancer |
| lecture de contrôle ≠ copie | inchangé | inchangée | `HorsSynchro` (+ différence), `unlock` | `sync-from`, nouveau plan |
| lecture de contrôle impossible ou hors schéma | inchangé | inchangée | `EchecEquipement(controle_synchro)`, `Inchange` | relancer |
| `<rpc-error>` à `edit-config` / `validate` | inchangé | inchangée | `EchecEquipement`, `Inchange` ; `discard-changes`, `unlock` | corriger |
| coupure ou délai avant `commit` | inchangé (fermeture : verrou rendu, `candidate` abandonné) | inchangée | `EchecEquipement`, `Inchange` | relancer |
| `discard-changes` de nettoyage échoue | inchangé | inchangée | erreur d'origine ; `WARN` ; `unlock` tenté, fermeture | relancer |
| `unlock` de nettoyage échoue | inchangé | inchangée | erreur d'origine ; `WARN` ; fermeture | relancer |
| `commit` refusé (`<rpc-error>`) | inchangé | inchangée | `EchecEquipement(commit)`, `Inchange` | corriger |
| connexion coupée ou délai **pendant** `commit` | **peut-être modifié** | inchangée | `EchecEquipement(commit)`, `Incertain` (le texte dit de lancer `check-sync`) ; fin « incertain » (reste à résoudre) | `check-sync`, puis `sync-from` (qui clôt) |
| coupure à la relecture, ou `ErreurDonnees` à la relecture | modifié | inchangée | `ApplicationNonVerifiee` | `sync-from` |
| relecture ≠ config voulue | modifié | inchangée | `VerificationEchouee` (+ différence) | `compare-config`, `sync-from` |
| `unlock` du plan échoue (après la relecture) | modifié, vérifié | écrite | succès + avertissement | aucun |
| magasin : `BaseObsolete`, `Donnees`, `SchemaIncompatible` | modifié, vérifié | **certainement** inchangée | `CopieNonEnregistree` | `sync-from` |
| magasin : disque plein, `Moteur` « à rouvrir », `Io` | modifié, vérifié | **à relire** après réouverture (ancienne ou nouvelle, jamais intermédiaire, contrat M3 §6.3) | `CopieNonEnregistree` (`copie_certainement_inchangee() == false`) | rouvrir, `check-sync` |
| arrêt brutal entre la confirmation et le commit final | modifié | inchangée | rien (processus mort) ; marqueur de début sans fin (`Ouverte`) | `check-sync` (signale), `sync-from` (clôt) ou `equipement <id> acquitter` ; `appliquer_plan` refuse tant que c'est à résoudre |
| futur abandonné après le point d'effet | peut-être modifié | inchangée | garde `Drop` : événement `ERROR` `effet=incertain` ; pas de fin ; marqueur `Ouverte` | idem |
| deux `appliquer_plan` simultanés, même équipement | le second : `lock` refusé | inchangée par le second | `EchecEquipement(verrou)` ; ou `TransactionInachevee` si le marqueur du premier est déjà écrit ; ou `CopieNonEnregistree(BaseObsolete)` (cible `running` sans verrou) | relancer |

Le commit final est un appel bloquant sans point d'attente : une annulation ne peut pas le couper en deux. Aucune tâche détachée.

**`NSO-TXN-ATOMIQUE-02` et `-03` : couverture partielle** (à valider par l'humain). La copie n'est jamais écrite sur échec ni sur silence, et l'erreur est typée (`effet`) ; mais « l'équipement retrouve son état d'avant » n'est tenu que pour les échecs d'avant le point d'effet (nettoyage) : sur silence au `commit` l'équipement n'est pas ramené en arrière en J1. Le retour en arrière de l'équipement est prévu en J2 (commit confirmé, WP217).

## 5. Suivi (`BRIEF-SIG-4`, `NSO-TXN-PROGRESSION-03`)

- `IdTransaction` : `u64`, `Display` sur 16 chiffres hexadécimaux, strictement croissant dans le processus ; valeur = (32 bits mélangeant les nanosecondes Unix de la première demande et le pid) × 2^32 + compteur : unicité garantie dans le processus, pas de collision pratique entre deux commandes lancées dans la même seconde.
- Étendue racine `transaction` : `transaction_id`, `equipement`, `empreinte_plan` ; champ `resultat` rempli à la fin (`applique`, `rien à faire`, `echec`).
- Étendues enfants, une par étape réellement exécutée : `controle_plan`, `connexion`, `verrou`, `controle_synchro` (ajout), `envoi`, `validation`, `commit`, `deverrouillage`, `relecture`, `enregistrement` ; **ajout** `abandon` (`discard-changes` de nettoyage) ; constantes `ETENDUE_*`, et le champ `etape` des erreurs et des événements est l'une d'elles.
- Un **seul** span `connexion` par application (l'ouverture de la session) ; `cible_ssh`, local, est dans `controle_plan`.
- Échec : événement `ERROR` dans l'étendue de l'étape, champs `equipement`, `etape`, `error_tag` (si une `<rpc-error>` existe), `effet` (ajout). Nettoyage qui échoue : `WARN`.
- Aucun secret, aucun octet de configuration : tailles, empreintes, noms, étiquettes.
- `Chronologie(Vec<EvenementSuivi>)` : étapes dans l'ordre de début, avec `debut`, `duree`, `resultat`.

Exemple de trace d'un succès (indicatif) :

```text
INFO transaction{transaction_id=0000000067a1c2d3 equipement=r1 empreinte_plan=3b7e0c…}
  controle_plan    ok   0.5 ms
  enregistrement   ok   4 ms     marqueur de début
  connexion        ok   31 ms
  verrou           ok   4 ms
  controle_synchro ok   9 ms
  envoi            ok   9 ms     charge=214 octets
  validation       ok   6 ms
  commit           ok   12 ms
  relecture        ok   8 ms
  deverrouillage   ok   3 ms
  enregistrement   ok   5 ms     version=14
  resultat=applique
```

## 6. Erreurs (`ErreurTxn`) et codes de sortie

Variantes imposées (10) : `ValidationRefusee`, `Donnees`, `EmpreinteDifferente`, `PlanPerime`, `EchecEquipement`, `VerificationEchouee`, `Stockage`, `Equipement`, `EquipementInconnu`, `EquipementNonSynchronise`. Précisions : `PlanPerime.actuelle: Option<NumeroCommit>` ; `EchecEquipement` gagne `effet`. Ajoutées (7) : `HorsSynchro { equipement, difference }` ; `TransactionInachevee { equipement, transaction, commit }` ; `EquipementDifferent { plan, fourni }` ; `ApplicationNonVerifiee { equipement, source: Box<ErreurEquipement> }` ; `CopieNonEnregistree { equipement, base, source: Box<ErreurStockage> }` ; `EmpreinteInvalide` ; `IdentifiantInvalide`.

**Aucun `From`** pour `ErreurDonnees`, `ErreurEquipement` ni `ErreurStockage` : après le point d'effet, un `?` distrait ne doit pas transformer une erreur en variante « avant contact » (`Donnees`, `Equipement`, `Stockage`, qui annoncent « équipement inchangé »). Après le point d'effet, une `ErreurDonnees` est rangée dans `ApplicationNonVerifiee` (via `ErreurEquipement::Donnees`). Le `Debug` de `ErreurTxn` est **manuel** : `HorsSynchro` et `VerificationEchouee` n'affichent que le nombre de changements, jamais les valeurs (idem `CibleModification`, `Plan`, `RapportApplication`, `MessageEnvoye`). Les champs volumineux sont dans une `Box` (lint `result_large_err`). Le `Display` d'un effet `Incertain` ou `Modifie` dit de lancer `check-sync`.

Codes de sortie (valeurs de WP107 ; `ErreurNord::Transaction` appelle cette table) :

| Erreur | Code | Remarque |
|---|---|---|
| `ValidationRefusee`, `Donnees` | 7 | validation refusée |
| `EmpreinteDifferente`, `PlanPerime`, `TransactionInachevee` | 5 | recalculer le plan (après `sync-from` pour la dernière) |
| `VerificationEchouee`, `ApplicationNonVerifiee` | 4 | l'équipement a été modifié |
| `HorsSynchro` | 1 | écart détecté, rien envoyé |
| `EchecEquipement`, effet `Inchange` ; `Equipement` | 3 | connexion ou équipement |
| `EchecEquipement`, effet `Incertain` | **10 (nouveau, à ajouter à WP107)** | effet sur l'équipement inconnu : `check-sync` |
| `Stockage`, `CopieNonEnregistree` | 6 | `CopieNonEnregistree` : l'équipement est modifié |
| `EquipementInconnu`, `EquipementNonSynchronise` | 9 | |
| `EquipementDifferent`, `EmpreinteInvalide`, `IdentifiantInvalide` | 2 | erreur d'utilisation |

## 7. Invariants

- **P1** : le contenu `<config>` du seul message `edit-config` envoyé est égal octet pour octet à `plan.charge`.
- **P2** : les RPC envoyées sont, dans l'ordre : `<hello>`, exactement celles de `plan.etapes` (`operation_netconf()` et datastore, `ControlerSynchro` comprise), avec la relecture (`get-config`) insérée juste après l'étape du point d'effet et avant les `Deverrouiller`, puis `close-session` ; en cas d'échec, plus `discard-changes` / `unlock` selon `nettoyage_apres_echec`.
- **P3** : un plan vide, périmé, d'empreinte différente, d'un autre équipement, ou d'un équipement à transaction inachevée n'ouvre aucune connexion ; un plan vide ou périmé ne crée aucun commit (pas même de marqueur).
- **P4** (modifié) : en cas d'échec (étape ou vérification), **aucun commit de config** n'est créé ; seuls le marqueur de début et la clôture (sans changement) sont écrits ; le magasin de config n'est écrit qu'après la confirmation de l'équipement.
- **P5** : `calculer_plan` est déterministe : mêmes entrées → même `charge`, mêmes `etapes`, même `empreinte` (l'`id` mis à part).
- **P6** : après `Applique`, la relecture de l'équipement est égale (au sens de `comparer`) à `plan.voulue`.
- **P7** : après `Applique`, la copie est égale à la relecture ; `check-sync` répond `EnPhase`.
- **P8** : toute issue où `running` a pu changer (`Incertain` ou `Modifie`) est une erreur dont `effet_sur_equipement()` le dit ; une transaction interrompue sans erreur rendue, ou terminée par un tel échec, reste visible par `transactions_inachevees` jusqu'à une clôture explicite ; toute issue sans erreur laisse copie et équipement d'accord.
- **P9** : une erreur d'avant la connexion (contrôles 1 à 6, identifiants, marqueur de début) n'envoie rien.
- **P10** : `HorsSynchro` n'envoie ni `edit-config` ni `commit` ; `unlock` est rendu.

P1 à P6 deviendront `prop_plan` (WP123T) et `prop_plan_applique` (WP124T) ; P7 à P10 sont à ajouter à WP124T (rapport, liste des changements).

## 8. Complexité et performance (`BRIEF-PERF-3`)

`n` nœuds de A, `m` de B, `k` changements. Plan : deux normalisations `O(n + m)`, validation `O(m)`, `diff` `O(n log n)`, encodage `O(k × profondeur)`, hachage `O(taille de la charge)`. Application, hors temps d'attente réseau : lecture de la copie `O(n)`, `transactions_inachevees` `O(commits)`, décodage de deux lectures `O(n)`, deux `comparer` `O(n log n)`, `diff(A, lue)` `O(n log n)`, **deux** commits du magasin avec `fsync` (marqueur, final). Le surcoût de l'outil pour une petite transaction doit rester sous 50 ms ; WP123 (banc `plan`), WP124 et WP128 le mesurent. Raccourcis permis, de sortie identique : égalité `A == B` avant normalisation (hors mode `Explicite`). Leviers si la mesure dépasse : `Magasin::version_config` (évite de décoder A), index des marqueurs (évite de parcourir le journal) — modifications de M3, non demandées ici.

## 9. Exigences couvertes

| Identifiants | Où |
|---|---|
| `BRIEF-SIG-1` | `Plan::charge`, P1, P2 |
| `BRIEF-SIG-3` | `message_de_commit` : auteur, heure, message et identifiant de transaction dans l'historique |
| `BRIEF-SIG-4` | `suivi.rs`, §5 |
| `BRIEF-PERF-3` | §8 |
| `RFC6241-7.2-MUST-1` | `charge` dans l'espace de noms du modèle (`encoder_edition_xml`) |
| `RFC6241-7.5-MUST-1`, `RFC6241-7.5-MUST-4` | `lock` refusé → `EchecEquipement(verrou)` ; cible `Candidate` sans verrou refusée |
| `RFC6241-7.6-MUST-1` | `unlock` (étape, nettoyage) |
| `RFC6241-8.3.4.1-MUST-1`, `RFC6241-8.3.4.1-MUST-2` | `commit` refusé laisse `running` inchangé ; réussi, `running` = `candidate` |
| `RFC7950-7.8.6-MUST-1` | `insert` / `key` produits par `en_edition` |
| `RFC7950-8.1-MUST-6`, `RFC7950-8.1-MUST-7`, `RFC7950-7.6.5-MUST-3` | `ValidationRefusee` avant tout plan |
| `NSO-TXN-DRYRUN-01` | `Plan` sans envoi ; plan vide |
| `NSO-TXN-DRYRUN-02` | `resume`, `afficher` |
| `NSO-TXN-DRYRUN-03` | `natif` = `charge` |
| `NSO-TXN-DRYRUN-04` | `edit-config` vers `candidate` ; `test-option` et `error-option` absents en J1 (écart §2.3) |
| `NSO-TXN-ATOMIQUE-02`, `NSO-TXN-ATOMIQUE-03` | **partiel** : copie et erreur typée ; retour en arrière de l'équipement en J2 (WP217) (§4.2) |
| `NSO-TXN-PROGRESSION-03` | identifiant de transaction et étendues |
| `NSO-TXN-HORSBANDE-01` | étape `ControlerSynchro` (`HorsSynchro`) avant l'envoi ; `PlanPerime` ; `VerificationEchouee` |

## 10. Choix qui s'écartent de la spec ou la complètent, et points ouverts

**Écarts et ajouts** (réversibles ; liste complète dans `agentwork/reports/wp106.md`) :

1. Normalisation selon `mode_defauts` (`forme_explicite` en mode `Explicite`) (§2.2).
2. Commit final avec `diff(A, lue)` au lieu de `plan.difference` (§3).
3. `ControlerSynchro` (décision de l'orchestrateur), `HorsSynchro`, marqueur d'intention et `transactions_inachevees`, `TransactionInachevee`.
4. Cible `Candidate` sans verrou refusée ; relecture avant les `unlock` ; `unlock` en échec = avertissement.
5. `Plan` : `operation_defaut`, `empreinte_schema`, `mode_defauts` ; `RapportApplication::avertissements` ; `OptionsApplication::nouvelles` ; `Nettoyage` ; `EffetSurEquipement` ; `indice_point_effet`.
6. Variantes ajoutées (§6) ; étendues `abandon` et `controle_synchro` ; champ `effet`.
7. Contrôle de l'auteur et des schémas avant toute connexion.
8. `IdTransaction::nouveau` écrit dans le squelette : WP123 en a besoin avant WP124. Les tests `T` ne doivent pas porter sur `FromStr` ni `depuis_message` (déjà écrits).
9. Garde `Drop` après le point d'effet.

**Points ouverts**

1. Cible `running` : sans `error-option rollback-on-error`, l'atomicité de l'`edit-config` n'est pas garantie (effet `Incertain` déclaré) ; J2.
2. Relecture sur une session coupée : pas de reconnexion automatique en J1 (`ApplicationNonVerifiee` → `sync-from`).
3. La clôture est explicite : si la commande `sync-from` de WP125 oublie d'appeler `cloturer_transactions_inachevees`, la transaction reste à résoudre (sûr, mais gênant) ; `equipement <id> acquitter` est le recours manuel.
4. Le marqueur ajoute un commit et un `fsync` par transaction (budget `BRIEF-PERF-3`) ; à mesurer en WP124/WP128.
5. `transactions_inachevees` parcourt le journal : `O(commits)` (index à prévoir).
6. `ControlerSynchro` compare la copie entière aux racines du profil, lues en un `get-config` ; coût d'un aller-retour et d'un décodage de plus.

## 11. Squelette

Corps à écrire : `calculer_plan`, `preparer_plan`, `Plan::{resume, afficher}`, `EmpreintePlan::from_str` (WP123) ; `appliquer_plan`, `nettoyage_apres_echec`, `EffetSurEquipement::pour_echec`, `ErreurTxn::{effet_sur_equipement, copie_certainement_inchangee, etiquette_rpc}`, `transactions_inachevees`, `cloturer_transactions_inachevees` (WP124). Déjà écrits (triviaux) : accesseurs et `Display` de `EtapePlan`, `EmpreintePlan`, `IdTransaction`, `GenreMarque` ; `indice_point_effet`, `message_de_commit`, `message_debut`, `message_echec`, `message_cloture`, `analyser_message`, `IdTransaction::{nouveau, depuis_message}`, `Chronologie::etapes`, `OptionsApplication::nouvelles`, `Plan::{est_vide, natif}`, les `Debug` manuels (`Plan`, `RapportApplication`, `MessageEnvoye`, `CibleModification`, `ErreurTxn`).
