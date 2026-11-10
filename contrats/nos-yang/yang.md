# Proposition de contrat — `nos-yang` (M1, J1) (WP101)

Proposition à recopier par l'humain dans `contrats/nos-yang/` après validation. Les signatures Rust font foi dans `crates/nos-yang/src/{erreurs,contexte,schema,bibliotheque}.rs` (corps `unimplemented!()`, sauf accesseurs triviaux) ; la documentation `///` de chaque fonction contient les règles détaillées et un exemple `no_run`. Ce document donne la vue d'ensemble, les invariants, les choix, et les points qui demandent une décision humaine.

Exigences : voir §10. Consommateurs : M2 (WP102), M5 (WP105), M6 (WP104). Réalisation : WP110 (`contexte.rs`, `schema.rs`), WP111 (`bibliotheque.rs`) ; tests : WP110T, WP111T.

## 1. Rôle et frontières

`nos-yang` charge, compile et interroge les modèles YANG avec libyang 3 (`yang3`). C'est la **seule** crate qui dépend de `yang3` ; aucun type de `yang3` n'apparaît dans une signature publique.

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurYang` (onze variantes) |
| `contexte.rs` | `FormatSource`, `VersionYang`, `EmpreinteSchema`, `IdNoeudSchema`, `Identite`, `InfoModule`, `ConstructeurContexte`, `ContexteYang` |
| `schema.rs` | `GenreNoeud`, `GenreType`, `Borne`, `Plage`, `Motif`, `ValeurCanonique`, `NoeudSchema<'c>`, `TypeFeuille<'c>` |
| `bibliotheque.rs` | `Conformite`, `FormatBibliotheque`, `EntreeModule`, `JeuDeModules`, `IdentifiantBibliotheque`, `SourceModules`, `RepertoireModules`, et les blocs `impl` de `ConstructeurContexte::depuis_jeu`, `ContexteYang::bibliotheque`, `ContexteYang::bibliotheque_xml` |

Hors contrat : extensions constructeur (`extensions.rs`), XPath (`must`, `when` : seule la présence d'un `when` est exposée), validation des données (M2), `get-schema` (M6), profils (M6), génération de `modules-state` RFC 7895.

## 2. Ce que `yang3` permet (vérifié dans `yang3` 0.19.0)

- `yang3::Context` implémente `Send + Sync` (`unsafe impl` **dans yang3**, pas dans notre code). Le point « question connue » de la spec est donc levé : `ContexteYang` peut être `Send + Sync` sans `unsafe` chez nous. Le squelette garde une vérification à la compilation (`exige_send_sync`).
- Disponible en code sûr : chargement d'un module par nom depuis les chemins de recherche avec liste de fonctionnalités (`load_module`), accès aux modules (nom, révision, espace de noms, préfixe, implémenté, `feature_value`, sous-module par nom), parcours des nœuds (genre, `is_config`, `is_mandatory`, `is_user_ordered`, `is_np_container`, `is_list_key`, `default_value_canonical`, `default_case`, `min_elements`, `max_elements`, `whens`, `list_keys`, `children`), type de base, nom de `typedef`, type réel d'un `leafref`, et création d'un nœud de données par chemin (`DataTree::new_path`) qui **valide la valeur** selon le type (on peut en déduire `canoniser`).
- **Absent en code sûr** : plages, longueurs, motifs, membres d'énumération, bits, membres d'union, chemin et cible d'un `leafref`, bases d'une `identityref`, liste et dérivation des identités, liste des fonctionnalités d'un module, liste des modules de déviation, liste des sous-modules, module d'un `typedef`, chargement d'un module **depuis un texte** (`lys_parse_mem`) ; l'import par rappel (`set_embedded_modules`) n'accepte que des `&'static str`.
- Pièges : `new_path`, `load_module` et d'autres appels font `CString::new(..).unwrap()` : **un texte contenant NUL fait paniquer yang3**. Le contrat impose donc de refuser NUL (et tout caractère interdit en XML 1.0) **avant** d'appeler yang3 (`Syntaxe`, `ValeurInvalide`).
- libyang cherche aussi dans le répertoire courant : le contrat impose de le désactiver (`LY_CTX_DISABLE_SEARCHDIR_CWD`) pour rester déterministe.

Conséquence : une grande partie de `TypeFeuille`, `identite*`, `InfoModule::{fonctionnalites_actives, deviations, sous_modules}`, `ajouter_module_texte` ne s'écrit pas sans `unsafe` ni analyseur maison. Décision de l'orchestrateur : option A, liaison `unsafe` unique (§2 bis).

## 2 bis. Liaison libyang (décision : option A)

Ce qui manque à `yang3` s'écrit dans **un module de liaison unique et privé**, `crates/nos-yang/src/liaison.rs`, seul endroit de la crate où `unsafe` est permis (brief, « Interdits » : `unsafe` seulement dans les liaisons vers libyang, avec validation humaine). WP110 l'écrit (`liaison.rs` et la ligne `mod liaison;` de `lib.rs` sont dans ses `owns`, `review_required: true`). Le contrôle `outils/ci/surete_unsafe.py` vérifie que `unsafe` reste dans `liaison.rs` et que chaque bloc est précédé de `// SÛRETÉ :`. `contexte.rs`, `schema.rs`, `bibliotheque.rs` restent sans `unsafe`.

**Déclarations C** : `yang3::ffi`, qui ré-exporte `libyang3-sys` (la crate `-sys` dont `yang3` dépend déjà, même version). Aucune nouvelle dépendance.

**Ce que la liaison fournit** : plages, longueurs, motifs, énumérations, bits, membres d'union, `path` et cible de `leafref`, bases d'`identityref`, identités et dérivation, fonctionnalités, déviations et sous-modules d'un module, module d'un `typedef`, chargement depuis un texte, ordre canonique des enfants et position des `augment`/sous-modules.

**Règles de sûreté**

1. *Frontière* : aucun pointeur ni type libyang ne sort du module ; il n'expose que des valeurs Rust possédées ou des références dont la durée de vie est liée à `&ContexteYang`. Un `NoeudSchema<'c>` ne garde qu'un rang et `&'c ContexteYang` ; les pointeurs libyang sont obtenus à chaque appel à partir de l'index du contexte.
2. *Tailles maximales, contrôlées avant tout appel C* : texte d'un module 16 Mio (16 × 1 048 576 octets) ; texte à canoniser 1 Mio ; chemin de schéma 4096 octets ; nom, révision, fonctionnalité, déviation 255 octets ; document de YANG library 64 Mio ; capacité de `<hello>` 4096 octets. NUL et caractères hors XML 1.0 : refusés avant l'appel (`CString::new(..)` ne peut donc pas échouer ; aucun `unwrap`).
3. *Contexte figé après `compiler()`* : **aucun** appel qui charge, parse, implémente ou modifie le contexte n'est permis après `compiler()` : `ly_ctx_load_module`, `lys_parse*`, `lys_set_implemented`, `ly_ctx_set_options`, `ly_ctx_set_searchdir`, `ly_ctx_set_module_imp_clb`, et plus généralement tout appel qui peut implémenter ou charger un module paresseusement, y compris pendant `canoniser`, `noeud` et `identites_derivees`. À la fin de `compiler()` : le chemin de recherche et le rappel d'import sont retirés et l'option `LY_CTX_DISABLE_SEARCHDIRS` est posée, de sorte qu'un chargement paresseux soit impossible même par erreur. Avant `compiler()`, `LY_CTX_DISABLE_SEARCHDIR_CWD` est posée (jamais de recherche dans le répertoire courant). Test attendu : après toute suite d'appels de lecture, `modules()` et `empreinte()` sont inchangés.
4. *Mémoire* : tout arbre de données temporaire de `canoniser` (`lyd_new_path`) est possédé par un garde Rust qui appelle `lyd_free_all` dans `Drop` ; toute chaîne allouée par libyang (`lys_print_mem`...) est libérée par `free` dans un garde `Drop` ; les `const char*` du dictionnaire du contexte sont **copiés** immédiatement en `String` (ou liés à `'c`). Chaque retour de libyang est testé contre le pointeur nul avant déréférencement ; nul donne une `ErreurYang` (`Libyang` ou plus précise), jamais un déréférencement.
5. *Erreurs libyang* : libyang 3 range ses erreurs par fil d'exécution et par contexte (`ly_err_last(ctx)`). La liaison lit l'erreur **sur le même fil, immédiatement** après l'appel qui échoue, puis la copie. Si WP110 ne peut pas établir dans un `// SÛRETÉ :` que des lectures concurrentes du même contexte sont sûres, les appels à libyang qui écrivent dans le dictionnaire ou le journal sont sérialisés par un `Mutex` privé du contexte. L'affichage des erreurs par libyang sur `stderr` est désactivé (mode « mémoriser la dernière »).
6. *Aucune panique ne traverse la frontière C* : aucun rappel Rust n'est donné à libyang après `compiler()`. Si un rappel est nécessaire avant (import de textes), son corps est enveloppé de `std::panic::catch_unwind` et renvoie un code d'erreur ; les données qu'il fournit vivent au moins aussi longtemps que l'appel libyang et sont libérées par le rappel de libération prévu.
7. *`Send + Sync`* de `ContexteYang` : repose sur `yang3::Context` (`Send + Sync` dans `yang3`) et sur le point 3 (contexte immuable) ; à écrire dans le `// SÛRETÉ :` correspondant.
8. Le code de la liaison est relu par une relecture indépendante dédiée et noté pour validation humaine.

## 3. Règles transversales

**Déterminisme.** Mêmes entrées, mêmes sorties, dans le même ordre. L'ordre des appels du constructeur n'influence que le choix de la première erreur rendue. Les listes d'`InfoModule` et d'`EntreeModule` sont triées par octets UTF-8 et sans doublon.

**Où une erreur est rendue.** Syntaxe, import absent, compilation, conflit de révisions, fonctionnalité inconnue : par la méthode qui introduit le module **ou** par `compiler()` (variante et champs identiques). Les tests chaînent les deux. `chemin_recherche` ne peut pas échouer : `Io` arrive au plus tard à `compiler()`. Un module absent des chemins pour `charger_module` : `ModuleIntrouvable` à l'appel.

**Résolution des modules.** `import` / `include` : d'abord les modules ajoutés par `ajouter_*`, puis les chemins de recherche dans l'ordre ; jamais le répertoire courant. Sans `revision-date` : révision la plus récente disponible. Avec `revision-date` : exactement celle-là, sinon `ModuleIntrouvable { revision: Some(..) }`. YANG 1.0 et 1.1 coexistent.

**Implémenté ou importé.** `ajouter_*` et `charger_module` implémentent le module ; un module seulement importé est `implemente == false`, sauf si libyang doit l'implémenter (cible d'`augment` ou de `deviation`, référence `leafref` / `when` / `must`) : `InfoModule::implemente` dit l'état final. Les modules internes de libyang ne sont listés que s'ils sont importés par un module listé.

**Fonctionnalités.** Aucune active par défaut. `activer_fonctionnalites` est cumulatif, `toutes_fonctionnalites` l'emporte. Erreurs à `compiler()` : nom inconnu `FonctionnaliteInconnue`, module absent `ModuleIntrouvable { revision: None }`, module non implémenté `Compilation`. Un nœud dont le `if-feature` est faux est absent du schéma (`NoeudIntrouvable`).

**Déviations.** Elles viennent des modules de déviation chargés (implémentés) ; `InfoModule::deviations` du module cible liste leurs noms. Une déviation `not-supported` supprime le nœud ; `replace` change type, défaut, etc. (les valeurs lues sont celles d'après déviation).

**Chemins de schéma.** `/module:noeud/noeud/autre-module:noeud`. Premier pas : toujours un nom de **module** (pas le préfixe XML). Ensuite le module n'est écrit que s'il change ; le préfixe redondant est toléré en entrée. `choice` / `case` jamais dans un chemin ; `input` / `output` sont de vrais pas. Chemin mal formé : `CheminSchemaInvalide` (liste des cas dans la doc de `ContexteYang::noeud`) ; bien formé mais sans nœud (dont module inconnu) : `NoeudIntrouvable`. Aller-retour `noeud(n.chemin_schema()).id() == n.id()` pour tous les nœuds sauf `Choix` et `Cas`. `noeud` et `noeud_par_id` : temps constant ou logarithmique.

**Ordre des enfants.** Enfants du module du parent d'abord (ordre du schéma compilé, `uses` développés sur place), puis ceux ajoutés par `augment` d'autres modules, groupés par nom de module croissant. Indépendant de l'ordre de chargement.

**Identité des nœuds.** `IdNoeudSchema` = rang seul (u32) dans l'ordre canonique du schéma (parcours préfixe des modules implémentés triés par (nom, révision), puis nœuds de premier niveau : données, `rpc`, `notification` ; sous un nœud : `enfants()`). Deux contextes de **même empreinte** ont les mêmes rangs : `noeud_par_id` rend le même nœud dans l'un comme dans l'autre ; un rang inexistant rend `None` ; pour des empreintes différentes le résultat n'est pas garanti, donc M2 compare d'abord les empreintes (`SchemaDifferent`, WP102), ce qui reste cohérent. Hypothèse : mêmes (nom, révision) = même texte. Jamais écrit sur disque (M3 stocke des chemins). *Conséquence pour WP110T* : le cas S11 (« id d'un autre contexte rend `None` ») doit utiliser un contexte d'**empreinte différente** et plus petit, ou un rang hors limites.

**Ordre des enfants** (règle complète en tête de `schema.rs`) : module principal du parent (`uses` sur place, module du nœud = module qui fait le `uses`), puis sous-modules (ordre des `include`), puis `augment` du même module, puis `augment` d'autres modules par nom croissant ; actions puis notifications imbriquées après les données.

**Doublons à la construction.** Même (nom, révision) deux fois : texte identique = un seul module ; textes différents = `Compilation`. Texte de sous-module seul = `Compilation` ; sous-module inclus par un autre module que le sien = `Compilation`. YIN avec `<!DOCTYPE` = `Syntaxe`. `Syntaxe.ligne` est `Some(n)` pour une erreur localisée d'un texte YANG (ex. `}` en trop à la ligne 3), `None` pour un texte vide.

**Complexité.** `noeud`, `noeud_par_id`, `parent`, `enfant` (index par nom), `type_feuille`, `module_ref`, `empreinte` : temps constant (ou logarithmique). `modules_ref` / `module_ref` rendent des références (pas de copie) pour l'usage par élément ; `modules()` / `module()` copient.

## 4. `erreurs.rs`

Onze variantes imposées, champs minimaux, `thiserror`, `Debug + Clone + PartialEq + Eq` : `ModuleIntrouvable { nom, revision }`, `Syntaxe { module, ligne, message }`, `Compilation { module, chemin, message }`, `RevisionEnConflit { nom, revisions }` (révisions triées, `"sans-revision"` pour un module sans `revision`), `FonctionnaliteInconnue { module, nom }`, `CheminSchemaInvalide { chemin, raison }`, `NoeudIntrouvable { chemin }`, `ValeurInvalide { chemin, valeur, raison }`, `BibliothequeInvalide { raison }`, `Io { chemin, message }` (chemin tel que donné), `Libyang { message }` (à éviter). Pas de `#[non_exhaustive]`. Les messages disent module, chemin et cause.

## 5. `contexte.rs`

- **`ConstructeurContexte`** (par valeur) : `nouveau`, `chemin_recherche`, `ajouter_module_texte`, `ajouter_fichier` (format par extension `.yang`/`.yin` ; autre extension : `Syntaxe`), `charger_module`, `activer_fonctionnalites`, `toutes_fonctionnalites`, `compiler`. `depuis_jeu` est dans `bibliotheque.rs`.
- **`ContexteYang`** : immuable, `Send + Sync`. `modules()` (triés nom puis révision), `module(nom)` (révision implémentée, sinon la plus récente), `module_par_espace_de_noms`, `noeud`, `noeud_par_id`, `racines()` (données de premier niveau des modules implémentés ; ni `rpc` ni `notification` ; `choice` de premier niveau traversé ; tri nom de module puis ordre de définition), `identite`, `identites_derivees` (fermeture transitive triée, sans la base ; vide si inconnue), `empreinte`.
- **`InfoModule`** : champs publics de la spec. Pour un module non implémenté, `fonctionnalites_actives` et `deviations` sont vides.
- **`EmpreinteSchema`** : 32 octets, `Copy + Eq + Hash + Ord`, `Display` hexadécimal minuscule (64 caractères), `octets()` / `depuis_octets()` pour M3. Précondition du calcul : identifiants et révisions déjà validés, `Some("")` normalisé en `None`. Les modules internes de libyang importés sont comptés (leur révision dépend de la version de libyang, figée avec `yang3`).
- **`Identite { module, nom }`** : `Ord`, `Display` `module:nom`, `nouvelle`.
- **API publique des dépendances** (pour M6 : WP104 `CacheSchemas::remplir`, WP105, WP120) : `analyser_module(texte, format) -> AnalyseModule { nom, revision, dependances: Vec<DependanceModule { nom, revision, genre: GenreDependance::{Import, Inclusion} }> }`, sans `#[doc(hidden)]`, sans compilation ni accès disque.
- Aides `#[doc(hidden)] pub` pour `bibliotheque.rs` : `ModuleEmpreinte`, `calculer_empreinte`, `ConstructeurContexte::ajouter_import_texte`, `IdNoeudSchema::nouveau` (écart voulu avec « `pub(crate)` » ; WP110 les restreint à `pub(crate)`, voir §9). Accès par référence : `ContexteYang::{modules_ref, module_ref}`.

### Empreinte (écrite sur disque par M3 : format figé)

`SHA-256` du texte UTF-8 (toutes les lignes finissent par `\n`) :

```text
nos-yang-empreinte-v1
module <nom> <révision ou -> <implemente | import>
feature <fonctionnalité>         (triées)
deviation <module de déviation>  (triées)
```

Blocs `module` triés par nom puis révision (absente = vide, en premier), ordre d'octets. Les lignes `feature` précèdent `deviation`. Ni espace de noms, ni préfixe, ni sous-modules, ni ordre de chargement. Vecteurs de test (calculés avec `sha256sum`) :

| Entrée | Empreinte |
|---|---|
| aucun module | `5d39eb8d52a500ad5ddf9cd0cb0a0e24d0065a3126743c9e4cea47e21e91e038` |
| `ex-biblio` 2024-04-01 implémenté, fonctionnalité `option-a`, déviation `ex-biblio-dev` ; `ex-biblio-types` 2024-01-01 importé | `d93567a414d89dd6f2e15a6896a58bf3cacae23b750a55633b50f108bdf3be6e` |

(Le texte haché de la seconde ligne est exactement : l'en-tête, `module ex-biblio 2024-04-01 implemente`, `feature option-a`, `deviation ex-biblio-dev`, `module ex-biblio-types 2024-01-01 import`. Il n'y a volontairement pas de bloc pour `ex-biblio-dev` : le vecteur teste le format, pas la cohérence du jeu.)

`SHA-256` : décision, le contrat utilise `sha2` (dans le brief et déjà au workspace) ; l'orchestrateur l'ajoute à `crates/nos-yang/Cargo.toml`.

## 6. `schema.rs`

- **`NoeudSchema<'c>`** (`Copy`, `Eq` par `id`, `Send + Sync`) : `id`, `nom`, `module`, `espace_de_noms`, `genre`, `est_config`, `est_cle`, `parent`, `parent_donnees`, `enfants`, `enfants_donnees`, `enfant(module, nom)` (`None` = module du nœud), `chemin_schema`, `cles` (ordre de `key`), `ordonne_par_utilisateur`, `obligatoire` (`mandatory true` explicite seulement), `min_elements`, `max_elements`, `defauts`, `cas_par_defaut`, `choix_parent` (le plus interne, `(choix, cas)`), `a_condition_when` (le nœud lui-même, `uses` / `augment` compris), `type_feuille`, `canoniser`. `est_cle` est un ajout à la liste de la spec (utile à M2 pour l'ordre I5).
- **Genres** : `Choix` et `Cas` sont transparents pour `parent_donnees`, `enfants_donnees`, `enfant` et les chemins. Les cas abrégés sont des `Cas` implicites. `est_config` est faux pour `Rpc`, `Action`, `Notification`, `Entree`, `Sortie`.
- **`defauts`** : énoncés `default` (après déviation), sinon défaut du `typedef` si la feuille n'est pas obligatoire, sinon vide ; toujours canonique.
- **`TypeFeuille<'c>`** : restrictions *effectives* ; `plages` / `longueurs` vides s'il n'y a aucune restriction écrite ; bornes `Entier(i128)` pour les entiers et longueurs (`min`/`max` remplacés par les bornes du type), `Decimal { mantisse, chiffres }` pour `decimal64` ; `motifs` du `typedef` le plus ancien au plus récent ; `enumerations` en ordre de déclaration ; `bits` par position croissante ; `membres_union` directs ; `nom_typedef` en `module:nom` ; `chemin_leafref` tel qu'écrit ; `cible_leafref` cible directe ; `bases_identityref` ; `exige_instance`.
- **`canoniser`** : table complète dans la documentation de la méthode. Points à retenir : décimal seulement pour les entiers (`0x10` refusé), `+` et zéros de tête acceptés ; `decimal64` : `[+-]?[0-9]+(\.[0-9]+)?` seulement (`.5`, `1.`, `1e3`, `NaN` refusés), au plus `fraction-digits` décimales significatives (à 2 chiffres : `1.20` et `1.200` acceptés, `1.234` refusé), forme canonique sans zéro de tête ni `+`, sans zéro final, au moins une décimale : `007.50` donne `7.5`, `+1.5` donne `1.5`, `00.5` donne `0.5`, `-0.0` donne `0.0`, `7` donne `7.0`, `-12.340` donne `-12.34` ; longueur de chaîne en caractères ; `bits` triés par position ; `identityref` : base refusée, préfixe de module nécessaire sauf identité du module du nœud ; `leafref` : type de la cible, existence non vérifiée ; `binary` : bits de remplissage non nuls refusés ; `union` : premier membre qui accepte (`membre_union` = rang du membre de premier niveau ; `None` pour un `leafref` vers une `union`), `ValeurCanonique::genre` jamais `Union` ni `Leafref` ; `instance-identifier` : noms de modules comme préfixes, nœuds vérifiés dans le schéma, texte inchangé. Aucun espace n'est retiré. NUL et caractères hors XML 1.0 : `ValeurInvalide`. Plafond : texte de 1 Mio ; évaluation des motifs bornée (limite de PCRE2), dépassement `ValeurInvalide`. `obligatoire()` d'une clé est faux (utiliser `est_cle`). `TypeFeuille` : `==` = identité du type compilé, pas égalité structurelle ; `Send + Sync` vérifié à la compilation pour `ContexteYang`, `NoeudSchema`, `TypeFeuille`, `ValeurCanonique`, `InfoModule`, `JeuDeModules`.

## 7. `bibliotheque.rs`

- **`JeuDeModules`** : invariants (triés, sans doublon, une seule révision implémentée par nom, `ImportSeulement` sans fonctionnalité ni déviation). Constructeurs : `depuis_entrees` (ajout du contrat, utile à M6 et aux tests), `depuis_bibliotheque_xml`, `depuis_capacites`. Opérations : `completer_avec` (atomique), `retenir`, `empreinte` (même calcul que le contexte), `entrees`, `identifiant_contenu`, `format_source`.
- **`depuis_bibliotheque_xml(xml, datastore)`** : racines `rpc-reply` / `data` / `yang-library` / `modules-state` ; espace de noms `urn:ietf:params:xml:ns:yang:ietf-yang-library` vérifié ; `<!DOCTYPE` refusé ; RFC 8525 l'emporte ; datastore ignoré pour RFC 7895 ; lecture tolérante de `content-id` absent (`None`) ; RFC 7895 : un module `import` avec fonctionnalités ou déviations est lu sans elles (avertissement `tracing`), choix prudent ;  champs obligatoires absents et références inconnues : `BibliothequeInvalide` avec le champ et le module nommés. `location` / `schema` vont dans `emplacements`.
- **`depuis_capacites`** : capacités avec `module=` (espace de noms vide : erreur ; `+` littéral ; chaînes déjà décodées du XML, `&amp;` non décodé) ; tous `Implemente` ; valeurs décodées du pourcentage ; `module=` vide, paramètre répété, pourcentage invalide : `BibliothequeInvalide` ; autres capacités ignorées.
- **`IdentifiantBibliotheque::depuis_capacites`** : `yang-library:1.0` donne `Rfc7895`, `:1.1` donne `Rfc8525` (prioritaire) ; paramètre manquant ou vide : `BibliothequeInvalide` nommant le paramètre ; absente : `Ok(None)` ; 1.1 invalide : erreur même si la 1.0 est valide (pas de repli).
- **`definir_fonctionnalites(nom, revision, &[..])`** (ajout, pour M6 / WP120) : remplace les fonctionnalités d'une entrée en gardant `identifiant_contenu` et `format_source` ; atomique ; entrée absente `ModuleIntrouvable`, liste non vide sur une entrée importée `BibliothequeInvalide`.
- **Validation** commune des constructeurs : identifiants YANG (255 octets), révision `AAAA-MM-JJ`, `Some("")` = `None`, espace de noms non vide. Limites : 64 Mio de XML, 100 000 entrées, capacités de 4096 octets.
- **`SourceModules`** / **`RepertoireModules`** : règles de recherche dans la documentation du type (nom et révision validés avant tout accès disque ; `nom@rev.yang`, `nom@rev.yin`, `nom.yang`, `nom.yin`, révision de `nom.yang` vérifiée ; sans révision demandée : la plus grande ; `Ok(None)` si introuvable).
- **`ConstructeurContexte::depuis_jeu`** : une interrogation de la source par entrée, puis fermeture des dépendances (sous-modules, imports absents du jeu) avec au plus une interrogation par (nom, révision) ; fonctionnalités exactement celles du jeu ; déviation citée mais absente du jeu : `BibliothequeInvalide` ; entrée importée jamais importée : ignorée (avertissement). **Réseau** : la source est synchrone, `depuis_jeu` n'accède jamais au réseau ; `CacheSchemas::remplir` (M6) télécharge donc aussi les dépendances hors jeu : textes des entrées retenues, puis fermeture de leurs `import` / `include` lue avec `analyser_module`.
- **`ContexteYang::bibliotheque` / `bibliotheque_xml`** : structure XML complète dans la documentation ; module-set et schéma `nos`, un seul datastore `running`, `content-id` = empreinte hexadécimale ; `import-only-module` écrit `<revision/>` vide quand la révision est absente (clé RFC 8525), un `module` omet l'élément ; relu, une révision vide donne `None` ; aller-retour avec `depuis_bibliotheque_xml` donne un jeu égal.

## 8. Invariants à tester

I1 `ContexteYang` immuable et partageable entre fils (mêmes chemins, même empreinte) ; après toute suite d'appels de lecture, `modules()` et `empreinte()` sont inchangés. I2 L'empreinte ne dépend pas de l'ordre de chargement, dépend des fonctionnalités, des déviations, des révisions et de l'état « implémenté ». I3 **Relation exacte** : `ctx.bibliotheque().empreinte() == ctx.empreinte()` pour tout contexte ; et `jeu.empreinte() == ctx.empreinte()` pour `ctx` construit par `depuis_jeu(jeu, source)` **si et seulement si** le jeu est fermé (chaque `import` / `include` satisfait par une entrée à la révision choisie, conformités égales à l'état final, aucune entrée importée inutile, fonctionnalités et déviations exactes, modules internes de libyang importés présents dans le jeu) ; sinon la relation n'est pas garantie (le test B24 doit s'appuyer sur un jeu fermé). I4 Aller-retour de chemins pour tous les nœuds (hors `Choix` / `Cas`). I5 Même empreinte donc mêmes rangs : `noeud_par_id` d'un contexte de même empreinte rend le même nœud. I6 Ordre des clés = ordre de `key`. I7 Ordre des enfants indépendant de l'ordre de chargement. I8 `canoniser` est idempotent. I9 Aucune panique sur un texte quelconque (NUL, très long, UTF-8 exotique). I10 `bibliotheque_xml` identique octet pour octet pour deux contextes équivalents. I11 `completer_avec` et `definir_fonctionnalites` en erreur laissent le jeu inchangé.

## 9. Choix faits (à confirmer à la relecture)

1. Erreurs de module rendues par l'`ajouter_*` ou par `compiler()` (pas de garantie plus fine : libyang résout les imports à l'ajout).
2. Les aides partagées restantes (`ModuleEmpreinte`, `calculer_empreinte`, `ajouter_import_texte`, `IdNoeudSchema::nouveau`) sont `pub` + `#[doc(hidden)]` et non `pub(crate)` : sinon `clippy -D warnings` rejette le code mort du squelette sans `#[allow]`. WP110 pourra les passer en `pub(crate)`. Les accesseurs « contexte libyang interne » et « liste des modules » de la spec ne sont pas nécessaires : `modules()` suffit à `bibliotheque()`.
3. Empreinte : SHA-256 d'un texte canonique versionné (`nos-yang-empreinte-v1`), pour qu'un testeur puisse la recalculer.
4. `completer_avec` garde `identifiant_contenu` et `format_source` de `self`.
5. `depuis_capacites` : tous les modules `Implemente`.
6. `defauts` : valeur de `typedef` seulement si la feuille n'est pas obligatoire ; `obligatoire` : énoncé explicite seulement.
7. Chemin d'un `Choix` / `Cas` = celui de l'ancêtre de données ; pas d'aller-retour pour eux.
8. `depuis_jeu` refuse une déviation absente du jeu (RFC 7895 §2.2 l'exige) ; à assouplir si un cible externe ne la liste pas.
9. Un seul datastore (`running`) dans `bibliotheque_xml`.
10. Après relecture : `IdNoeudSchema` = rang seul ; `analyser_module` public ; `definir_fonctionnalites`, `modules_ref`, `module_ref` ajoutés ; validation et normalisation des identifiants ; RFC 7895 `import` avec fonctionnalités lu sans elles ; `depuis_capacites` strict sur l'espace de noms vide ; 1.1 invalide sans repli.
11. Ajouts publics : `JeuDeModules::depuis_entrees`, `EntreeModule::nouvelle`, `NoeudSchema::est_cle`, `IdentifiantBibliotheque::identifiant`, `Identite::nouvelle`, `GenreNoeud::est_noeud_de_donnees`, `Plage::entiers`, `EmpreinteSchema::{octets, depuis_octets}`, `IdNoeudSchema::{rang, nouveau}` (`nouveau` masqué).

## 10. Exigences couvertes (et où)

- `RFC7950-5.1-MUST-5`, `RFC7950-5.1-MUST-6`, `RFC7950-7.2.2-MUST-1` : résolution des `import` / `include` (§3), `InfoModule::sous_modules`.
- `RFC7950-5.2-SHOULD-1` : `RepertoireModules` et chemins de recherche (`nom@revision.yang`).
- `RFC7950-5.6.5-MUST-1` : `RevisionEnConflit` (`compiler`, `depuis_entrees`, `completer_avec`, lecture XML).
- `RFC7950-5.6.5-MUST-3`, `RFC7950-5.6.5-MUST-4` : `Conformite::ImportSeulement`, `InfoModule::implemente`, `bibliotheque()`.
- `RFC7950-7.20.2-MUST-1` : `activer_fonctionnalites`, `FonctionnaliteInconnue`.
- `RFC7950-7.20.3-MUST-3`, `RFC7950-7.20.3.2-MUST-2` : déviations appliquées, `Compilation` si invalide, `InfoModule::deviations`.
- `RFC7950-7.17-MUST-1`, `RFC7950-7.17-MUST-2` : `augment` (module et espace de noms du nœud augmenté, `Compilation` si cible absente).
- `RFC7950-7.19-MUST-1`, `RFC7950-7.19-MUST-2` : une `extension` n'a aucun effet sur le schéma.
- `RFC7950-7.8.2-MUST-1`, `RFC7950-7.8.2-MUST-3` : `NoeudSchema::cles`.
- `RFC7950-7.18.2-MUST-1`, `RFC7950-9.10.2-MUST-1`, `RFC7950-9.10.2-MUST-2`, `RFC7950-9.10.3-MUST-1` : `identite`, `identites_derivees`, `bases_identityref`, `canoniser` (identityref).
- `RFC7950-7.6.5-MUST-3`, `RFC7950-7.7.5-MUST-1` : `obligatoire`, `min_elements`, `max_elements`.
- `RFC7950-7.3.4-MUST-1`, `RFC7950-7.6.1-MUST-3`, `RFC7950-7.7.2-MUST-3` : `defauts`.
- `RFC7950-7.9.3-MUST-1`, `RFC7950-7.9.3-MUST-2`, `RFC7950-7.9.4-MUST-1` : `cas_par_defaut`, `obligatoire` d'un choix, `choix_parent`.
- `RFC7950-9.1-MUST-2` : formes canoniques de `canoniser`.
- `RFC7950-9.2.4-MUST-1`, `RFC7950-9.2.4-MUST-2` : `plages` (disjointes, croissantes).
- `RFC7950-9.3.2-MUST-1`, `RFC7950-9.3.4-MUST-1` : `decimal64` (forme canonique, `chiffres`).
- `RFC7950-9.4.4-MUST-1`, `RFC7950-9.4.4-MUST-2`, `RFC7950-9.4.4-MUST-3` : `longueurs`, longueur en caractères.
- `RFC7950-9.6.4.2-MUST-1`, `RFC7950-9.6.4.2-MUST-2` : `enumerations`. `RFC7950-9.7.4.2-MUST-1`, `RFC7950-9.7.4.2-MUST-2` : `bits`.
- `RFC7950-9.9.2-MUST-1`, `RFC7950-9.9.2-MUST-2` : `chemin_leafref`, `cible_leafref`. `RFC7950-9.12-MUST-1` : `membres_union`, `membre_union`.
- `RFC8525-3-MUST-1` : `content-id` = empreinte, change avec le contenu.
- `RFC7895-2.1.2-MUST-1`, `RFC7895-2.2-MUST-1` : lecture de `modules-state` (une entrée par révision, module de déviation présent).
- `RFC7950-5.6.4-MUST-2`, `RFC7950-5.6.4-MUST-3`, `RFC7950-5.6.4-MUST-4`, `RFC6020-5.6.4-MUST-1` : `IdentifiantBibliotheque::depuis_capacites`, `JeuDeModules::depuis_capacites`.

## 11. Points ouverts et questions

**Décisions de l'orchestrateur.** Q1 : option A, voir §2 bis (`liaison.rs` et `lib.rs` sont dans les `owns` de WP110, `review_required: true`, contrôle `outils/ci/surete_unsafe.py`). Q2 : `sha2` utilisé, ajouté à `Cargo.toml` par l'orchestrateur. Q3 : règle des modules internes acceptée, **à vérifier au banc sur les modèles du SR OS** (révisions des types IETF différentes de celles de libyang). Q4 : `nom_typedef()` garde `module:nom`, la liaison permet de l'établir. Aides `pub` + `#[doc(hidden)]` acceptées pour le squelette ; **WP110 doit les restreindre à `pub(crate)`** une fois utilisées.

**Ouvert** : performances de compilation de ~35 Mo de YANG (mesure à prévoir) ; `instance-identifier` non normalisé par M1 ; `obligatoire` non transitif ; pas de lecture du texte des `when` / `must` ; un seul datastore dans `bibliotheque_xml`.
