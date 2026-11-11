# Proposition de contrat — `nos-devices` (M5, J1) (WP105)

Proposition à recopier par l'humain dans `contrats/nos-devices/` après validation. Les signatures Rust font foi dans `crates/nos-devices/src/{erreurs,inventaire,synchro,ecarts}.rs` (corps `unimplemented!()`, sauf constructeurs et accesseurs triviaux) ; la documentation `///` de chaque fonction contient les règles détaillées et un exemple `no_run`. Ce document donne la vue d'ensemble, les séquences, les invariants, le format de la fiche, les choix, et les points qui demandent une décision humaine.

Consommateurs : M4 `nos-txn` (WP106, WP123, WP124 : `Inventaire`, `Equipement`, `reglages_hors_ligne`), M8 `nos-north` (WP107, WP125 : `RapportSynchro`, `RapportEcarts`), `nos-server` (WP127). Réalisation : WP121 (`inventaire.rs`, `synchro.rs`), WP122 (`ecarts.rs`) ; `erreurs.rs` est écrit ici (complet). Tests : WP121T, WP122T. Dépendances : contrats acceptés `nos-yang`, `nos-data`, `nos-store`, `nos-connect`.

## 1. Rôle et frontières

M5 assemble M1 (modèles), M6 (connexion) et M3 (stockage) pour **un équipement** : inventaire persisté, chargement des modèles, lecture de la config (`sync-from`), détection des écarts (`check-sync`, `compare-config`). Il ne parle à l'équipement qu'à travers `nos_connect::netconf_client::{Connecteur, SessionEquipement}` (donc testable avec le simulateur ou une doublure), et au stockage qu'à travers `nos_store::moteur::Magasin`. Il n'utilise que les `ReglagesEffectifs` du profil.

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurEquipement` (14 variantes), `depuis_connexion` |
| `inventaire.rs` | `PORT_PAR_DEFAUT`, `SourceIdentifiants`, `Equipement`, `nom_equipement`, `encoder_fiche`, `decoder_fiche`, `Inventaire` |
| `synchro.rs` | `charger_modeles`, `construire_filtre`, `lire_config_equipement`, `RapportSynchro`, `synchroniser_sur_session`, `synchroniser_depuis` |
| `ecarts.rs` | `EtatSynchro`, `RapportEcarts`, `comparer`, `verifier_ecarts_sur_session`, `verifier_ecarts` |

Hors contrat : identifiants chiffrés (J2, WP215), plusieurs équipements en parallèle et flotte (J8), écarts en direct (J7), alarmes (J7), calcul et envoi d'un plan (M4), `sync-to`. J1 exerce un seul équipement, mais l'API n'impose aucune limite.

Convention : comme dans les contrats précédents, les paramètres des fonctions à corps `unimplemented!()` sont préfixés par `_` dans le squelette ; les noms du contrat sont les noms sans le `_`.

## 2. Inventaire

Persisté dans `nos-store` : chaque ajout, retrait ou mémorisation de capacités est **un commit** du journal avec un changement `ChangementEquipement::Fiche { equipement, fiche }` (prêt pour la réplication). La clé est l'`IdEquipement` lui-même (`[A-Za-z0-9._-]`, 64 caractères au plus, **jamais de `/`**) : il n'y a pas de clé « `inventaire/<nom>` ». La fiche ne contient **aucun secret**, seulement des noms de variables d'environnement.

`Equipement { id, hote, port, profil, identifiants, empreinte_hote, capacites }`. `capacites` = URI du dernier `<hello>` (ordre reçu), vide avant la première connexion ; sert au calcul des réglages sans connexion (§5).

Règles : nom unique et sensible à la casse ; `port` 830 par défaut ; validation des champs dans l'ordre hôte, port, profil, noms de variables (`[A-Za-z_][A-Za-z0-9_]*`, avec test), empreinte, capacités (détail dans la doc du module). Les capacités venues de M6 (synchronisation, `memoriser_capacites`) sont acceptées telles quelles : le contrôle ne vaut que pour `ajouter`. Le **format** de l'empreinte `SHA256:…` n'est pas contrôlé par M5 (`nos-connect` le refuse avant toute connexion) : choix prudent pour ne pas figer ici une règle de M6 que les tests de WP121T pourraient contredire par un texte de remplissage.

`Inventaire::ajouter` : champs (`InventaireInvalide`), profil absent de `profils_connus` (`ProfilInconnu` avec la liste reçue), doublon (`Doublon`, le premier reste inchangé) ; vérification et écriture sous **une même** transaction d'écriture : ouvrir `Magasin::ecriture()`, lire par `Magasin::lire_fiche` dans le même fil, `TransactionEcriture::ajouter`, `valider` (deux ajouts concurrents : un seul réussit ; même procédé pour `retirer` et `EquipementInconnu`). `retirer` ne décode pas la fiche (une fiche corrompue peut être retirée). M5 appelle le store directement dans ses `async fn` (appels bloquants courts) ; l'appelant fournit un runtime tokio multi-fil. `retirer` : `EquipementInconnu` si absent ; la fiche est retirée donc la copie de config n'est plus lisible (le journal garde tout). `obtenir`, `lister` (trié par id, un seul instantané, **une fiche corrompue fait échouer toute la liste**). `memoriser_capacites` : suite identique → `Ok(None)` sans commit. `cible_ssh` : fonction associée ; lit l'utilisateur puis le mot de passe dans l'environnement à l'appel ; variable absente, vide ou non UTF-8 → `IdentifiantsAbsents { equipement, variable }` (nom seulement). Aucun `Debug`, `Display` ni événement ne contient une valeur (`Secret` écrit `***`).

### 2.1 Format de la fiche (version 1)

```text
"NOSEQ" (5 octets) | version u8 = 1
id : texte | hote : texte | port : u16 petit-boutiste | profil : texte
tag de source u8 (1 = Environnement) | utilisateur : texte | mot_de_passe : texte
empreinte_hote : texte | n : u32 petit-boutiste | n × texte (capacites)
texte = longueur u32 petit-boutiste + octets UTF-8
```

Aucun octet après la dernière capacité. Déterministe (mêmes champs, mêmes octets). Le décodeur ne réserve pas de mémoire d'après `n` ou une longueur annoncée ; il refuse magie ou version inconnue, tag inconnu, troncature, UTF-8 invalide, octets en trop, `id` différent de la clé : `FicheCorrompue`, jamais de `panic!`. Les tags 2 et suivants sont réservés à J2 (identifiants chiffrés) ; un changement de version est une modification de contrat.

## 3. Modèles et lecture (`synchro.rs`)

### 3.1 `charger_modeles`

`lire_bibliotheque` → `ProfilEquipement::appliquer_selection` → `CacheSchemas::remplir` → `ConstructeurContexte::depuis_jeu(&jeu, &*cache)?.compiler()` (`NSO-DEVICE-SCHEMAS-03`, `NSO-DEVICE-SCHEMAS-04`, `NSO-DEVICE-SCHEMAS-08`). Cache plein : aucun `get-schema`. Même annonce de modules, même empreinte.

### 3.2 `lire_config_equipement`

Un **seul** `get-config` du datastore `running`, avec **un** `Filtre::SousArbre` qui concatène les `filtres_lecture` (`construire_filtre`) : toutes les racines du profil dans le même instantané. Liste de filtres vide → `ProfilIncompatible` (un filtre vide ne retient rien, RFC 6241 §6.4.2). Décodage : `decoder_xml`, portée `Config`, **`Inconnus::Rejeter`**. `attribut_defaut` vaut `true` seulement en mode `RapporterToutMarque`, et les nœuds marqués sont retirés (`forme_explicite`) : la copie ne contient jamais de marque, ce qui garde valides les invariants I7 et I8 de `nos-data` (arbres sans marque).

### 3.3 `synchroniser_depuis` / `synchroniser_sur_session`

Séquence (`NSO-DEVICE-SYNCFROM-01`, `NSO-DEVICE-SYNCFROM-02`, `NSO-DEVICE-SYNCFROM-03`) :

1. fiche absente → `EquipementInconnu`, **sans connexion** ;
2. `cible_ssh`, `Connecteur::ouvrir` ;
3. réglages : ceux de la session (`session.reglages()`, calculés depuis le `<hello>`) priment ; l'argument sert si la session n'en a pas ; `warn` sans contenu s'ils diffèrent ; aucun des deux → `ProfilIncompatible` ;
4. **copie gardée et sa version lues AVANT le `get-config`** (`Magasin::lire_config`, comme `verifier_ecarts`) : la version lue est la `base` du commit ;
5. lecture et décodage de l'équipement ; `diff(gardée ou arbre vide, lue)` ;
6. écriture : `ecriture()`, relecture de la fiche, `ajouter` de `[Fiche Some(f'), Config { base, difference }]`, `valider` (**un seul** commit), message `sync-from <id> : <c> créé(s), <s> supprimé(s), <m> modifié(s), <d> déplacé(s)`. `f'` est la fiche **relue dans la transaction** (pas l'argument `eq`) avec les `capacites` du `<hello>` telles que M6 les rend ;
7. `synchroniser_depuis` ferme la session **après** le commit, et aussi en cas d'erreur à toute étape ; une erreur de fermeture est un `tracing::warn!` sans contenu et ne remplace jamais le résultat ni l'erreur d'origine.

Selon ce qui change :

| Config | Capacités | Résultat |
|---|---|---|
| changée (ou aucune copie) | changées | commit `[Fiche, Config]` |
| changée (ou aucune copie) | identiques | commit `[Config]` |
| identique | changées | **commit de fiche seul** (message `inventaire : capacités de <id>`), `inchange == true`, `version == Some(commit)` |
| identique | identiques | **aucun commit**, `inchange == true`, `version == None` |

Règles :

- **Remplacement, pas fusion** : après le commit, la copie est exactement la config lue (`appliquer(diff(a, b)) == b`).
- Config lue **vide** alors que la copie est remplie : acceptée (la vérité de l'équipement prime, le journal garde l'ancienne copie) ; écrit et testé.
- Pas de copie : commit toujours écrit, même pour une config vide. Précision ajoutée par l'orchestrateur au contrat `nos-store` : un `Config { base: None }` à différence vide sur un équipement sans config crée une config vide ; `lire_config` rend alors `Some` avec la version du commit, et `equipements()` contient l'identifiant. Test à ajouter à WP121T : `synchro_config_vide_premiere_fois`.
- Erreur à n'importe quelle étape : ni copie, ni version, ni fiche écrites. Test : « coupure en cours de lecture : dernier commit inchangé ».
- `BaseObsolete` si une autre écriture a modifié la copie entre la lecture (étape 4) et le commit ; `SchemaIncompatible` si la copie a été écrite avec un autre jeu de modèles : **refus**, rien n'est converti ni remplacé ; seul remède en J1 : `retirer`, `ajouter`, `sync-from` (le journal reste) ; conversion par `revalider_dans` renvoyée à J2.
- `RapportSynchro { version, inchange, changements, taille, duree, capacites }` : `capacites` = `Capacites::toutes` du `<hello>`, déjà écrites dans la fiche.
- `Inventaire::memoriser_capacites` reste pour `charger-modeles` (modèles chargés sans synchronisation) : à appeler après `charger_modeles` pour que `reglages_hors_ligne` fonctionne.
- Les modules qui relisent la copie après une synchronisation (M4 : `preparer_plan`, WP106 et WP124) la relisent par `lire_config_equipement` ou `Magasin::lire_config` ; `RapportSynchro` ne porte pas l'arbre.

Erreurs de la lecture : trame cassée, délai, `<rpc-error>`, échec de `get-schema` → `Connexion` ; XML valide mais invalide pour le schéma, élément hors schéma → `Donnees` ; module `depart` du profil absent de l'équipement → `ProfilIncompatible` ; import non résolu → `Modeles`.

Une connexion par appel de `synchroniser_depuis`. `synchroniser_sur_session` sert au premier contact (modèles et config sur la même session) et aux doublures.

## 4. Écarts (`ecarts.rs`)

`verifier_ecarts` = `check-sync` + `compare-config` (même fonction ; l'affichage est choisi par la CLI). Ne modifie rien (instantané de lecture du magasin). Séquence : fiche absente → `EquipementInconnu` (`NSO-DEVICE-CHECKSYNC-06`) ; copie absente → `Ok(JamaisSynchronise)`, différence vide, **sans connexion** (`NSO-DEVICE-CHECKSYNC-04`) ; lecture de l'équipement (racines du profil seulement) ; `comparer` avec `reglages.mode_defauts`. Erreur → jamais `EnPhase` (`NSO-DEVICE-CHECKSYNC-03`).

États : `EnPhase` (`in-sync`), `Ecart` (`out-of-sync`), `JamaisSynchronise` (`unknown`). `locked` et `unsupported` de NSO n'existent pas en J1 ; `error` est une `ErreurEquipement`.

### 4.1 `comparer` (fonction pure)

| Mode | Normalisation des deux côtés |
|---|---|
| `Reduire` (`trim`) | `forme_reduite` (`NSO-DEVICE-DEFAUTS-02`, `NSO-DEVICE-DEFAUTS-03`, `RFC6243-2.2-MUST-1`, `RFC6243-2.2.1-MUST-1`, `RFC6243-3.2-MUST-1`) |
| `RapporterTout` (`report-all`) | `forme_reduite` (`NSO-DEVICE-DEFAUTS-02`, `NSO-DEVICE-DEFAUTS-04`, `RFC6243-2.1.1-MUST-1`, `RFC6243-3.1-MUST-1`) |
| `RapporterToutMarque` | `forme_reduite` |
| `Explicite` | `forme_explicite` (`RFC6243-2.3-MUST-1`, `RFC6243-2.3.1-MUST-1`) |

Puis `diff(norm(gardée), norm(lue))`, de la copie vers l'équipement (`Cree` = `+` = présent sur l'équipement seulement ; `Supprime` = `-` ; `NSO-DEVICE-COMPARE-02`). Listes `ordered-by system` : ordre ignoré (`RFC7950-7.7.7.1-SHOULD-1`) ; `ordered-by user` : un `Deplace` (`RFC7950-7.8.5-MUST-1`). Les schémas d'empreintes différentes donnent `ErreurDonnees::SchemaDifferent`.

**Complexité et performance (`BRIEF-PERF-1`)** : `n` nœuds côté copie, `m` côté équipement. Deux normalisations en `O(n + m)` (une copie de chaque arbre), puis `diff` en `O(n log n)`. Mémoire de pointe : les deux arbres normalisés en plus des deux d'origine. Raccourci permis, de sortie identique : hors mode `Explicite`, `gardee == lue` (`O(n)`, sans allocation ; l'égalité ignore les marques, la normalisation aussi) donne la différence vide sans normaliser. Interdit en `Explicite`. C'est la fonction mesurée par `benches/ecarts.rs` (WP122). Pour 10 000 équipements inchangés en moins de 2 minutes, il reste à tenir ≈ 12 ms par équipement, lecture réseau comprise : le raccourci et la lecture en parallèle (J8) sont les leviers.

### 4.2 Affichage

`RapportEcarts::changements_tries()` : tri par `CheminDonnees::cmp`, stable. `RapportEcarts::texte()` : vide s'il n'y a aucune différence (`NSO-DEVICE-COMPARE-01`) ; sinon `- chemin = ancienne` puis `+ chemin = nouvelle` pour une valeur modifiée, `+` / `-` par feuille pour un sous-arbre créé / supprimé, `> chemin : avant -> apres` pour un déplacement ; aucun en-tête, aucune couleur. Format complet dans la doc de la méthode.

## 5. Flux des `ReglagesEffectifs` (contrat `nos-connect` §6.2)

| Contexte | Source |
|---|---|
| Avec connexion (M5 `synchroniser_*`, `verifier_ecarts*`) | `session.reglages()` (calculés par `ConnecteurNetconf::pour_profil` depuis le `<hello>`) prime ; sinon l'argument `reglages: Option<&ReglagesEffectifs>` ; `warn` sans contenu s'ils diffèrent |
| Sans connexion (M4 `calculer_plan`, fonction pure) | `Equipement::reglages_hors_ligne(&profil)` : `Capacites::depuis_uris(&self.capacites)` puis `ProfilEquipement::reglages_effectifs` |

Les deux voies donnent les mêmes réglages tant que l'équipement n'a pas changé de capacités. Séquence normale d'un nouvel équipement : `ajouter` (capacités vides) → premier `synchroniser_*` (qui écrit les capacités dans son commit) → calcul de plan hors ligne possible. Après `charger-modeles` seul : `memoriser_capacites`. Avant : `CapacitesInconnues`.

## 6. Erreurs

| Variante | Quand |
|---|---|
| `EquipementInconnu { id }` | retrait, lecture, synchronisation, vérification d'un nom absent |
| `Doublon { id }` | `ajouter` d'un nom existant |
| `InventaireInvalide { raison }` | champ refusé ; `raison` nomme l'équipement et le champ |
| `IdentifiantsAbsents { equipement, variable }` | variable absente ou vide ; nom seulement |
| `Connexion { equipement, source: ErreurConnexion }` | erreur de M6 (sauf `ProfilIncompatible`) |
| `Modeles { equipement, source: ErreurYang }` | compilation des modèles |
| `Donnees { equipement, source: ErreurDonnees }` | décodage (chemin de l'élément hors schéma), `SchemaDifferent` |
| `Stockage { equipement, source: ErreurStockage }` | commit, base obsolète, schéma incompatible |
| `ProfilIncompatible { equipement, raison }` | capacités insuffisantes, profil différent de la fiche, filtre vide, aucun réglage |
| `ProfilInconnu { profil, connus }` | `ajouter` avec un profil hors liste |
| `NomInvalide { nom, raison }` | nom refusé par `IdEquipement::nouveau` |
| `FicheCorrompue { equipement, raison }` | fiche illisible |
| **`StockageInventaire { source }`** (ajoutée) | échec du magasin pour `lister` (aucun équipement précis) |
| **`CapacitesInconnues { equipement }`** (ajoutée) | `reglages_hors_ligne` sans capacités mémorisées |

`depuis_connexion` range une `ErreurConnexion` : cause `ProfilIncompatible` → `ProfilIncompatible`, sinon `Connexion`. Le tableau de correspondance avec les codes de sortie de la CLI (WP107) : `EquipementInconnu`, `Doublon`, `ProfilInconnu` → 9 ; `Connexion`, `IdentifiantsAbsents`, `ProfilIncompatible` → 3 ; `Stockage`, `StockageInventaire`, `FicheCorrompue` → 6 ; `Modeles` → 8 ; `Donnees` → 3 (lecture) ; écart détecté (`Ecart`) → 1 (décision de WP125).

## 7. Invariants

- **D1** : aucun secret dans la fiche, les erreurs, `Debug`, `Display`, les journaux ; seuls des noms de variables.
- **D2** : `decoder_fiche(&id, &encoder_fiche(&e)) == e` pour toute fiche valide ; deux encodages du même équipement sont identiques.
- **D3** : `synchroniser_*` lit la copie et sa version **avant** le `get-config` ; écrit au plus un commit ; en erreur, aucun ; copie, version et fiche ensemble.
- **D4** : après `synchroniser_*` réussi, `lire_config` rend un arbre égal à la config lue.
- **D5** : `verifier_ecarts*` n'écrit rien (dernier commit du magasin inchangé).
- **D6** : `EnPhase` si et seulement si la différence normalisée est vide et qu'une copie existe.
- **D7** : `comparer` est pure et déterministe ; `comparer(a, a, m)` est vide pour tout mode ; la normalisation est appliquée avant `diff` pour tous les modes.
- **D8** : pas de `panic!` sur une donnée d'équipement, de fichier ou de variable d'environnement.

## 8. Exigences couvertes

| Identifiants | Où |
|---|---|
| `NSO-DEVICE-ARBRE-01`, `NSO-DEVICE-ARBRE-02` | `Inventaire` persisté, nom unique (`Doublon`, `NomInvalide`) |
| `NSO-DEVICE-ARBRE-03`, `NSO-DEVICE-ARBRE-04` | `hote` obligatoire, `PORT_PAR_DEFAUT` = 830 |
| `NSO-DEVICE-ARBRE-05` | `profil` obligatoire et connu (`ProfilInconnu`) |
| `NSO-DEVICE-SCHEMAS-03`, `NSO-DEVICE-SCHEMAS-04`, `NSO-DEVICE-SCHEMAS-08` | `charger_modeles` |
| `NSO-DEVICE-SYNCFROM-01` | `synchroniser_*`, `lire_config_equipement` : remplacement de la copie |
| `NSO-DEVICE-SYNCFROM-02` | synchronisation d'un équipement désigné par son nom |
| `NSO-DEVICE-SYNCFROM-03` | `RapportSynchro` / `ErreurEquipement` par équipement |
| `NSO-DEVICE-CHECKSYNC-03` | `EtatSynchro`, jamais `EnPhase` sur erreur |
| `NSO-DEVICE-CHECKSYNC-04` | `JamaisSynchronise` (`unknown`) |
| `NSO-DEVICE-CHECKSYNC-06` | `verifier_ecarts` sur un nom |
| `NSO-DEVICE-COMPARE-01`, `NSO-DEVICE-COMPARE-02` | `RapportEcarts::texte`, sens `+` / `-` |
| `NSO-DEVICE-DEFAUTS-02`, `NSO-DEVICE-DEFAUTS-03`, `NSO-DEVICE-DEFAUTS-04` | `comparer` : modes `trim` et `report-all` |
| `RFC6243-2.1.1-MUST-1`, `RFC6243-2.2-MUST-1`, `RFC6243-2.2.1-MUST-1`, `RFC6243-2.3-MUST-1`, `RFC6243-2.3.1-MUST-1`, `RFC6243-3.1-MUST-1`, `RFC6243-3.2-MUST-1` | `comparer` : modes via `nos_data::defauts` |
| `RFC7950-7.7.7.1-SHOULD-1`, `RFC7950-7.8.5-MUST-1` | `ordered-by system` / `user` (via `diff`) |
| `BRIEF-PERF-1` | `comparer` : complexité et raccourci (§4.1) |

## 9. Choix qui s'écartent de la spec ou la complètent

1. **`Inconnus::Rejeter`** au lieu de « ignorer et signaler par `tracing::warn` » (spec WP105) : recommandation du contrat `nos-data`, et le test `synchro_noeud_hors_schema` de WP121T attend une erreur avec le chemin. Le filtre de lecture limite déjà la lecture aux racines du profil. Repli réversible si l'humain préfère ignorer : `Ignorer` + `decoder_xml_detaille` + un `warn` par `ElementIgnore`, avec le risque d'une copie incomplète annoncée « en phase ».
2. **`equipement: &IdEquipement` ajouté en premier paramètre** de `charger_modeles` et `lire_config_equipement` : toutes les variantes d'erreur imposées nomment l'équipement.
3. **`reglages: Option<&ReglagesEffectifs>`** (spec : non optionnel) dans les fonctions de synchronisation et d'écarts : au premier `sync-from`, aucune capacité n'est mémorisée (poule et œuf). Les réglages de la session priment ; l'argument est un repli.
4. **`comparer` rend `Result<_, ErreurDonnees>`** (spec : `ErreurEquipement`) : fonction pure qui ne connaît pas l'équipement, alors que toute variante `ErreurEquipement` en porte un. L'enveloppe est ajoutée par `verifier_ecarts`.
5. **`JamaisSynchronise` est un état `Ok`, pas une erreur** (le test `ecart_jamais_synchronise` de WP122T parle d'« erreur typée » : à reformuler en « état `JamaisSynchronise` »). Cohérent avec `unknown` de NSO (`NSO-DEVICE-CHECKSYNC-04`) et avec l'énumération imposée.
6. **Fonctions ajoutées** : `synchroniser_sur_session`, `verifier_ecarts_sur_session`, `construire_filtre`, `nom_equipement`, `encoder_fiche`, `decoder_fiche`, `Inventaire::memoriser_capacites`, `Inventaire::magasin`, `Equipement::{nouveau, valider, reglages_hors_ligne, avec_port, avec_capacites}`, `RapportEcarts::{en_phase, changements_tries, texte}`, `EtatSynchro::etiquette_nso`.
7. **Champs et variantes ajoutés** : `RapportSynchro::capacites` (la fiche est mise à jour dans le commit de synchronisation, décision de relecture) ; `ErreurEquipement::StockageInventaire`, `CapacitesInconnues`.
8. `RapportSynchro::version` : le commit créé, `None` si inchangé (pas la version de référence).
9. `Inventaire::cible_ssh` est une fonction associée sans `&self` (la lecture ne touche pas le magasin), ce qui permet aux fonctions de synchronisation de l'appeler.
10. Un format de fiche versionné, écrit dans le module sans dépendance nouvelle.

## 10. Points ouverts

1. **Résolu** : `Config { base: None }` à différence vide sur un équipement sans config crée une config vide lisible (précision ajoutée au contrat `nos-store`) ; test `synchro_config_vide_premiere_fois` pour WP121T.
2. Copie écrite avec un autre jeu de modèles : refus (`Stockage { SchemaIncompatible }`), remède J1 `retirer` / `ajouter` / `sync-from` ; conversion par `revalider_dans` en J2.
3. Une synchronisation concurrente entre la lecture de la copie et celle de l'équipement n'est pas détectée par `verifier_ecarts` en J1 (`version_reference` dit sur quelle version le rapport s'appuie) ; `synchroniser_*` la détecte par `BaseObsolete`.
4. **Faux écart possible avec `forme_reduite` en mode `trim`** : parade envisagée, comparer aussi `forme_complete` des deux côtés ; à trancher au banc (WP128).
5. Format de l'empreinte d'hôte non contrôlé à l'ajout (§2).
6. Une seule fiche corrompue fait échouer `lister` (jamais de liste partielle).
7. **Risque `Inconnus::Rejeter`** pour WP128 : `anydata`, `anyxml` et augmentations exclues du profil seront rejetés.
8. La copie stockée n'a pas de marque `wd:default` (mode `report-all-tagged`) : écart assumé avec l'équipement, sans effet sur la comparaison.
9. Config lue vide alors que la copie est remplie : acceptée (la vérité de l'équipement prime).
