# Proposition de contrat — `nos-data` (M2, J1) (WP102)

Proposition à recopier par l'humain dans `contrats/nos-data/` après validation. Les signatures Rust font foi dans `crates/nos-data/src/{erreurs,chemin,valeur,arbre,fusion,diff,validation,defauts,codec_xml}.rs` (corps `unimplemented!()`, sauf les petites tables et accesseurs triviaux : étiquettes d'erreur, noms XML, `IdDatastore`, `ModeDefauts`, `Suppression`). La documentation `///` de chaque fonction publique contient les règles détaillées et un exemple (`no_run` pour les fonctions non écrites). Ce document donne la vue d'ensemble, les invariants, les règles d'ordre et d'encodage, les tables d'erreurs, des exemples chiffrés et les points ouverts.

Consommateurs : M3 (WP103, WP116), M6 (WP104, WP119), M4 (WP106, WP123), M5 (WP105, WP121, WP122). Réalisation : WP112 (`arbre`, `chemin`, `valeur`), WP113 (`codec_xml`), WP114 (`fusion`, `diff`), WP115 (`validation`, `defauts`) ; tests : WP112T à WP115T. Dépend du contrat `nos-yang` (WP101, version corrigée `63a1d8e`) : seule l'interface publique est utilisée, aucun type `yang3`.

## 1. Rôle et frontières

`nos-data` est en Rust pur. Il tient les configurations en mémoire sous forme d'arbres typés (`ArbreDonnees`), les compare (`diff`), applique des éditions NETCONF (`appliquer_edition`), normalise les valeurs par défaut (`defauts`), valide au minimum (`validation`) et lit / écrit le XML (`codec_xml`). Il ne s'appuie pas sur les arbres de données de libyang : le schéma et la vérification des valeurs passent par `ContexteYang`, `NoeudSchema` et `NoeudSchema::canoniser` de M1.

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurDonnees` (25 variantes), `GenreValidation`, `ErreurValidation`, `RapportValidation` |
| `chemin.rs` | `CheminDonnees`, `Etape`, `Predicat` |
| `valeur.rs` | `Valeur` |
| `arbre.rs` | `ArbreDonnees`, `VueNoeud`, `ParcoursArbre`, `SousArbre`, `Position`, `IdDatastore` |
| `fusion.rs` | `Edition`, `NoeudEdition`, `GenreOperation`, `OperationParDefaut`, `Insertion`, `Suppression`, `appliquer_edition` |
| `diff.rs` | `Difference`, `Changement`, `GenreChangement`, `ResumeDifference`, `diff`, `apply` |
| `validation.rs` | `Portee`, `OptionsValidation`, `valider`, `revalider_dans` |
| `defauts.rs` | `ModeDefauts`, `CapaciteAvecDefauts`, `forme_complete`, `forme_reduite`, `forme_explicite`, `vue_recuperation` |
| `codec_xml.rs` | `Inconnus`, `Enveloppe`, `ElementIgnore`, `OptionsDecodage`, `OptionsEncodage`, `decoder_xml`, `decoder_xml_detaille`, `encoder_xml`, `decoder_edition_xml`, `decoder_edition_xml_detaille`, `encoder_edition_xml` (rend un `Result`) |

Hors contrat : XPath (`xpath.rs`, J2), JSON (`codec_json.rs`, J4), `must`, `when`, `leafref` (existence de la cible), `unique`, `min-elements`, `max-elements`, encodage disque (M3), calcul du plan et envoi (M4, M6).

Convention de paramètres : comme dans les contrats précédents, les paramètres des fonctions à corps `unimplemented!()` sont préfixés par `_` dans le squelette (pour `clippy -D warnings` sans `#[allow]`) ; les **noms du contrat** sont les noms sans le `_`.

## 2. Types et rôle de chacun

- **`Valeur`** : valeur d'une feuille en forme canonique, une variante par type intégré YANG (type *effectif* : un `leafref` ou une `union` porte la valeur du type de la cible / du membre retenu). `Eq + Hash + Ord` dérivés : l'égalité dérivée est l'égalité sémantique. `depuis_lexical`, `canonique`, `genre`, `conforme_a`. Décimaux : `Decimal64 { mantisse, chiffres }` avec `chiffres` = `fraction-digits` de la feuille.
- **`CheminDonnees`** : chemin d'instance (suite d'`Etape`), la racine est le chemin vide. Une `Etape` a `module: Option<String>`, `nom`, `predicat` (`Aucun`, `Cles(Vec<(nom, valeur canonique)>)`, `Valeur(String)`). **Forme normalisée** : `module: Some` à chaque pas, clés dans l'ordre de `key`, valeurs canoniques. Tout chemin produit par la bibliothèque est normalisé ; `resoudre` normalise un chemin quelconque.
- **`ArbreDonnees`** : l'arbre, `Arc<ContexteYang>` plus nœuds. Lecture par `VueNoeud` (`Copy`), écriture atomique par `definir_feuille`, `definir_texte`, `creer`, `supprimer`, `placer`, `greffer`, `definir_defaut`, `retirer_marque`. `SousArbre` : nœud détaché avec ses descendants. `Position` : `Premier | Dernier | Avant(Predicat) | Apres(Predicat)`.
- **`Edition` / `NoeudEdition`** : contenu d'un `<edit-config>`, données simples à champs publics (voir §4, E1 à E4, pour la forme canonique). `GenreOperation` : `Fusion | Remplacement | Creation | Effacement | Retrait` (`merge | replace | create | delete | remove` ; `Effacement` remplace le `Suppression` de la spec pour ne pas se confondre avec l'énumération `Suppression`). `OperationParDefaut` : `merge | replace | none`. `Suppression` : `Delete` (défaut) ou `Remove`.
- **`Difference`** : liste de `Changement { chemin, genre }` ; `GenreChangement` : `Cree`, `Supprime`, `ValeurModifiee`, `Deplace`. Elle garde l'`Arc<ContexteYang>` (pour produire une `Edition`). `==` compare des ensembles (l'ordre est ignoré).
- **`RapportValidation`** : toutes les erreurs de validation, triées.
- **`ModeDefauts`, `CapaciteAvecDefauts`** : modes `with-defaults` (RFC 6243) et capacité annoncée par un équipement.
- **`ErreurDonnees`** : erreur unique de la crate, avec `etiquette_netconf()` et `etiquette_application()`.

## 3. Règles transversales

**Déterminisme.** Mêmes entrées, mêmes sorties, octet pour octet pour le codec.

**Schéma.** Toute opération qui combine deux arbres, un arbre et une édition ou une différence compare les empreintes (`ContexteYang::empreinte`) et rend `SchemaDifferent { attendu, trouve }` (attendu : premier argument). Deux `Arc<ContexteYang>` différents d'empreinte égale sont interchangeables (WP101 : un `IdNoeudSchema` est un rang canonique, valable entre contextes de même empreinte).

**Atomicité.** Toute écriture sur un arbre (`definir_*`, `creer`, `supprimer`, `placer`, `greffer`, `appliquer_edition`, `apply`) est atomique : en cas d'erreur l'arbre est strictement inchangé (I11). Pas de copie complète de l'arbre pour une petite édition.

**Premier défaut rencontré.** `appliquer_edition` rend la première erreur dans l'ordre du parcours (profondeur d'abord, ordre de l'édition) ; `valider` rend toutes les erreurs.

**Pas de panique.** Aucune fonction ne panique sur une entrée quelconque (octets d'équipement, chemins, valeurs, éditions construites à la main) : toute entrée invalide donne une `ErreurDonnees`.

**Marque « valeur par défaut ».** `est_defaut` marque les feuilles et entrées de liste de feuilles ajoutées par `definir_defaut` (utilisé par `forme_complete`, le décodeur avec `wd:default`). `==` l'ignore, mais le nœud marqué **existe** pour `==`, `diff` et `apply` ; il est **absent** pour `appliquer_edition` (mode explicite, RFC 6243 §2.3.3). Une écriture explicite sur le nœud retire la marque. Conséquence : I7 à I10 s'énoncent pour des arbres **sans marque** ; **M4 et M5 doivent appeler `forme_reduite` sur les deux configurations avant `diff`**.

**Types non pris en charge en J1.** `anydata`, `anyxml`, `rpc`, `action`, `notification`, `input`, `output` et les listes sans clé (`config false`) ne sont pas représentables : `GenreIncompatible`. Avec `Inconnus::Ignorer`, le décodeur les saute.

**Sécurité du XML.** Pas de DOCTYPE, pas d'entité autre que les cinq prédéfinies, profondeur bornée, flux. Sinon aucune garantie n'est donnée sur la mémoire : l'appelant borne la taille des octets reçus (M6).

## 4. Invariants

Arbre :

- **I1** chaque valeur est conforme au type de sa feuille et en forme canonique (RFC 7950 §9.1).
- **I2** chaque entrée de liste a toutes ses clés ; une clé ne change jamais (`CleImmuable`) et ne se supprime pas seule.
- **I3** au plus un cas de chaque choix est présent ; écrire un nœud d'un autre cas supprime les nœuds du cas précédent (RFC 7950 §8.2).
- **I4** aucun conteneur sans `presence` n'est vide.
- **I5** ordre des enfants : clés (ordre de `key`), puis les autres nœuds dans l'ordre de `NoeudSchema::enfants_donnees` ; entrées `ordered-by system` triées par valeurs de clés (ordre de `Valeur`, clé par clé), entrées `ordered-by user` dans l'ordre de l'utilisateur.
- **I6** `==` sémantique (marque ignorée ; schémas d'empreintes différentes : jamais égaux).

Différence et édition (pour des arbres sans marque) :

- **I7** `appliquer(&mut a, &diff(&a, &b)?)` donne `b`.
- **I8** pour `s` valant `Delete` ou `Remove`, `appliquer_edition(&mut a, &diff(&a, &b)?.en_edition(s), Fusion)` donne `b`.
- **I9** `diff(a, b)` est vide si et seulement si `a == b` ; `diff(a, b).inverse() == diff(b, a)` (égalité d'ensembles).
- **I10** pour une liste `ordered-by user`, le nombre de `Deplace` est (entrées communes) − (longueur de la plus longue sous-suite commune des ordres) ; la même règle vaut pour une liste de feuilles `ordered-by user`.
- **I11** atomicité de `appliquer_edition` et `apply`.
- **I12** `decoder_xml(encoder_xml(a)) == a` ; `encoder_xml(decoder_xml(encoder_xml(a))) == encoder_xml(a)`. Le décodage utilise `portee: Tout` si l'arbre contient des nœuds `config false`. (Avec `marquer_defauts` et `attribut_defaut`, les marques aussi font l'aller-retour.)
- **I13** pour une édition canonique `e` : `decoder_edition_xml(encoder_edition_xml(&e)?) == e`. Exceptions : un nœud `delete` / `remove` avec `valeur: Some(Chaine(""))` (relu `None`) ; une valeur de `yang:key` / `yang:value` qui contient `'` et `"` (l'encodage rend `Err(AttributInvalide)`).
- **I14** (valeurs) pour toute `v` issue de `depuis_lexical(n, ..)` ou conforme à `n` : `depuis_lexical(n, &v.canonique()) == Ok(v)`, y compris `union` (même membre : `conforme_a` refuse une variante que M1 ne retiendrait pas), `decimal64`, `instance-identifier`, `identityref`, `bits`.

Forme canonique d'une édition (ajoutée par WP102 ; produite par `Edition::ajouter`, `en_edition` et le décodeur ; exigée par `appliquer_edition`) :

- **E1** le `chemin` d'un `NoeudEdition` est absolu et normalisé ; celui d'un enfant est celui du parent plus un pas.
- **E2** un nœud de liste a pour premiers enfants ses feuilles clés, dans l'ordre de `key`, sans opération ni insertion, avec leur valeur ; la valeur est celle du prédicat du chemin.
- **E3** `valeur` est `Some` pour une feuille (sauf avec `delete` / `remove` effectif sur le nœud lui-même, où `None` est permis) et pour une entrée de liste de feuilles (égale au prédicat) ; `None` pour un conteneur ou une liste.
- **E4** deux enfants d'un même nœud n'ont pas le même chemin.

## 5. Règles exactes

### 5.1 Chemins

Forme texte : `/module:noeud/liste[cle='v']/feuille` ; modules (pas préfixes XML) ; préfixe au premier pas puis quand le module change ; un pas sans préfixe hérite du module précédent ; plusieurs clés `[k1='a'][k2='b']` ; `[.='v']` pour une liste de feuilles ; valeur entre apostrophes, ou entre guillemets (`\\` et `\"` échappés) si elle contient une apostrophe ; en entrée, espaces tolérés autour de `=` et dans les crochets, et `\n` / `\t` acceptés dans les guillemets ; jamais d'espace en sortie ; racine `/`. Les prédicats de position (`[1]`) ne sont pas pris en charge (`CheminSyntaxe`).

Aller-retour : pour un chemin normalisé `c`, `analyser(&c.to_string()) == c`. Les chemins construits à la main avec `module: None` ne sont pas garantis.

`resoudre` : voir la doc de la fonction (ordre des contrôles : nœud, genre, prédicat, valeurs). Une liste exige toutes ses clés (RFC 7950 §9.13).

### 5.2 Ordre et égalité de l'arbre

Voir I5 et I6. Détail de l'ordre `Valeur` : entiers numériques, `Decimal64` par mantisse, chaînes par octets UTF-8, `Bits` / `Binaire` lexicographiques, `false` < `true` ; entre variantes, ordre de déclaration. Une liste à plusieurs clés se trie par (clé 1, clé 2...). `taille()` compte chaque conteneur, entrée, feuille (clés comprises) et entrée de liste de feuilles.

### 5.3 `appliquer_edition`

Tableau complet dans la documentation de la fonction. Points à retenir : opération effective = propre opération, sinon ancêtre le plus proche, sinon `defaut` ; `create` sur existant : `DonneesExistantes` ; `delete` sur absent : `DonneesManquantes` ; `remove` ne se plaint jamais ; opération par défaut `none` : niveau absent = `DonneesManquantes`, rien n'est créé ni modifié ; `insert` hors liste `ordered-by user` : `AttributInconnu` ; `before` / `after` sur entrée absente : `InstanceManquante` (`bad-attribute` + `missing-instance`) ; un nœud marqué « défaut » est absent (`create` réussit, `delete` donne `DonneesManquantes`). Les enfants d'un nœud supprimé ne sont pas examinés. Un conteneur sans `presence` existe si et seulement s'il a des enfants.

Décisions de relecture (B4) :

- **`delete` / `remove` d'une feuille avec `valeur: Some(x)`** : la donnée visée est « la feuille valant `x` ». Valeur différente : `delete` donne `DonneesManquantes`, `remove` ne fait rien (la feuille reste). `valeur: None` ou égale : suppression normale.
- **`replace` d'une entrée de liste `ordered-by user` sans `insertion`** : l'entrée existante garde sa place (contenu remplacé) ; une entrée nouvelle va en dernier.
- **Conteneur sans `presence`** : `replace` supprime le contenu actuel puis écrit celui de l'édition (le conteneur disparaît si l'édition n'a pas d'enfants) ; `create` : `DonneesExistantes` s'il a des enfants, sinon créé ; `delete` : `DonneesManquantes` s'il n'a pas d'enfants, sinon supprimé ; `remove` : supprimé ou rien. **À vérifier au banc sur le SR OS** : beaucoup d'équipements traitent ces conteneurs comme toujours présents (`create` en `data-exists`, `delete` sans erreur).
- **Héritage** : sans opération propre, un enfant hérite de l'opération effective de son parent, `replace` et `create` compris (sur un parent déjà vidé ou créé, l'enfant agit comme une création).

### 5.4 `diff` : granularité et ordre

Documenté dans `diff.rs` (module) : un seul changement par sous-arbre créé ou supprimé, au nœud le plus haut ; jamais deux changements sur un même chemin ; position `Avant(suivant)` ou `Dernier` dans la liste utilisateur ; ordre : préfixe de l'union, schéma d'abord, `ordered-by system` par fusion triée des clés, `ordered-by user` dans l'ordre de B avec les entrées supprimées rattachées à leur prédécesseur de A présent dans B. La clé qui change donne `Supprime` + `Cree` (jamais `ValeurModifiee` sur une clé). Un changement de cas d'un choix donne les suppressions de l'ancien cas et les créations du nouveau.

**Départage des plus longues sous-suites communes (B1).** Quand plusieurs sous-suites communes maximales existent, on garde celle dont l'ensemble d'entrées, trié dans l'ordre de `Valeur` (clé par clé), est le plus petit lexicographiquement. La règle est symétrique, donc `diff(a, b).inverse() == diff(b, a)` tient. Exemple : A = [1, 2, 3, 4], B = [4, 3, 2, 1] : longueur 1, candidats {1}, {2}, {3}, {4}, on garde {1}. **Trois** `Deplace` (dans l'ordre de B) :

| Chemin | `avant` (A) | `apres` (B) |
|---|---|---|
| `regle[id='4']` | `Dernier` | `Avant([id='3'])` |
| `regle[id='3']` | `Avant([id='4'])` | `Avant([id='2'])` |
| `regle[id='2']` | `Avant([id='3'])` | `Avant([id='1'])` |

Édition (ordre inverse de B : 2, 3, 4) : 2 avant 1 donne [2, 1, 3, 4] ; 3 avant 2 donne [3, 2, 1, 4] ; 4 avant 3 donne [4, 3, 2, 1].

**`apply`** vérifie les préconditions sur l'état initial (pas sur les états intermédiaires), applique les suppressions d'abord, et ne supprime jamais implicitement (pas d'effet I3 caché : deux cas dans le résultat donnent `CasMultiples`).

**`en_edition`** : voir la doc de la méthode ; frères dans l'ordre du schéma, clés en premier (conforme à WP123T) ; les suppressions ne passent d'abord que **parmi les frères d'un même `choice`** (pour qu'un changement de cas ne casse pas le `delete`) ; entrées créées ou déplacées d'une liste utilisateur dans l'ordre inverse de B, calculé à partir de la seule contrainte « émise après l'entrée créée ou déplacée qui la suit dans B », départagée par l'ordre inverse dans `changements()`. Pour un résultat de `diff`, cela donne exactement l'ordre inverse de B (preuve : la dernière entrée de B parmi les entrées en cause n'est référencée par aucune autre, etc.), et l'édition produite ne dépend que de la différence (donc de `inverse()` ou d'une différence relue du disque).

### 5.5 Défauts

« En usage » : règle en tête de `defauts.rs` (ancêtre de référence : `case`, `list` ou conteneur à `presence`). `forme_reduite` retire une feuille égale à son défaut seulement si le défaut reste en usage après le retrait. `vue_recuperation` : `RapporterTout` et `RapporterToutMarque` donnent `forme_complete`, `Reduire` donne `forme_reduite`, `Explicite` donne `forme_explicite`. Usage prévu par M5 : comparer `forme_reduite(enregistrée)` et `forme_reduite(lue)`, quel que soit le mode de l'équipement. Les contrats NSO-DEVICE-DEFAUTS-03 et NSO-DEVICE-DEFAUTS-04 sont définis par les tests synthétiques correspondants : la comparaison normalise les deux côtés et retire un nœud égal à sa valeur par défaut.

### 5.6 Validation

Règle de l'ancêtre de référence, portée `Config` / `Tout`, tri des rapports, nœuds sous `when` ignorés en J1 : voir `validation.rs`.

### 5.7 Codec XML

Entrée et sortie canonique : documentées dans `codec_xml.rs` (module). Ordre des contrôles par élément : espace de noms, nom, `NoeudNonConfig`, `GenreIncompatible`, attributs, valeur. `Inconnus::Rejeter` est **recommandé pour toute synchronisation** ; avec `Ignorer`, `decoder_xml_detaille` / `decoder_edition_xml_detaille` rendent la liste des éléments et attributs ignorés (`ElementIgnore`). Préfixes `nc`, `yang`, `wd`, `xml`, `xmlns` réservés : un module YANG qui les utilise reçoit `nc2`, etc. `yang:key` / `yang:value` : littéraux XPath 1.0 sans échappement ; `identityref` et `instance-identifier` écrits avec préfixes, `xmlns:préfixe` déclaré sur l'élément qui porte l'attribut ; une valeur qui mélange `'` et `"` est refusée au décodage (`AttributInvalide`) et fait échouer `encoder_edition_xml` (qui rend donc un `Result`, jamais une sortie fausse). Le contrat de M1 (`yang.md`) ne dit rien d'un `instance-identifier` qui mêle les deux guillemets : `Valeur::conforme_a` de `nos-data` le refuse (`ValeurInvalide`), et `encoder_edition_xml` rend `ValeurInvalide` pour un texte de feuille de ce genre. Résumé de la sortie : pas de déclaration ; `xmlns` sur chaque élément de premier niveau et chaque changement de module ; `xmlns:<préfixe YANG>` sur la feuille qui en a besoin ; `nc`, `yang`, `wd` sur l'élément de premier niveau concerné ; ordre des attributs : `xmlns`, `xmlns:*` triés, `nc:operation`, `yang:insert`, `yang:key` / `yang:value`, `wd:default` ; échappements `&` `<` `>` (texte), `&` `<` `"` (attributs), `\r` en `&#13;` ; vide en `<nom/>` ; indenté sans `\n` final.

## 6. Table « variante d'erreur → error-tag → error-app-tag »

| Variante | `error-tag` | `error-app-tag` | Produite par (principalement) |
|---|---|---|---|
| `CheminSyntaxe` | `invalid-value` | — | `analyser` |
| `CheminInconnu` | `unknown-element` | — | `resoudre`, codec |
| `EspaceDeNomsInconnu` | `unknown-namespace` | — | codec |
| `ClesManquantes` | `missing-element` | — | `resoudre`, codec |
| `PredicatInvalide` | `bad-element` | — | `resoudre`, `greffer`, `appliquer_edition` |
| `ValeurInvalide` | `invalid-value` | `etiquette_app` (`None` en J1) | `depuis_lexical`, `definir_*`, codec |
| `GenreIncompatible` | `bad-element` | — | arbre, édition, codec |
| `CleImmuable` | `invalid-value` | — | `definir_feuille`, `supprimer` |
| `CasMultiples` | `bad-element` | — | codec, `apply` |
| `ElementDuplique` | `bad-element` | — | codec, édition |
| `NoeudNonConfig` | `bad-element` | — | codec |
| `DonneesExistantes` | `data-exists` | — | `appliquer_edition` |
| `DonneesManquantes` | `data-missing` | — | `appliquer_edition` |
| `InstanceManquante` | `bad-attribute` | `missing-instance` | `placer`, `appliquer_edition` |
| `AttributInconnu` | `unknown-attribute` | — | codec, `appliquer_edition` |
| `AttributManquant` | `missing-attribute` | — | codec |
| `AttributInvalide` | `bad-attribute` | — | codec, `placer` |
| `XmlMalForme` | `malformed-message` | — | codec |
| `DoctypeInterdit` | `malformed-message` | — | codec |
| `ProfondeurExcessive` | `malformed-message` | — | codec |
| `Conflit` | `operation-failed` | — | `apply`, `Difference::depuis_changements` |
| `SchemaDifferent` | `operation-failed` | — | toute opération à deux objets |
| `Validation(rapport)` | étiquette de la première erreur (`operation-failed` si vide) | celle de la première erreur | appelants de `valider` |
| `Schema(ErreurYang)` | `invalid-value` (`ValeurInvalide`), `unknown-element` (`NoeudIntrouvable`), sinon `operation-failed` | — | erreurs de M1 autres que `ValeurInvalide` |
| `CapaciteInvalide` | `invalid-value` | — | `CapaciteAvecDefauts::analyser` (variante ajoutée) |

| `GenreValidation` | `error-tag` | `error-app-tag` |
|---|---|---|
| `ObligatoireManquant` | `missing-element` | — |
| `ChoixObligatoireManquant` | `data-missing` | `missing-choice` (RFC 7950 §15.6) |
| `NoeudNonConfig` | `bad-element` | — |
| `NoeudInconnu` | `unknown-element` | — |
| `ValeurInvalide` | `invalid-value` | — |
| `CleManquante` | `missing-element` | — |

Divergence signalée : RFC 6243 §4.5.2 demande `invalid-value` pour un `create` sur un nœud existant, RFC 6241 §7.2 et RFC 7950 §7.6.7 demandent `data-exists`. Le contrat retient `data-exists` (`DonneesExistantes`).

## 7. Fonctions : entrées, sorties, erreurs, invariants, exigences, complexité

| Fonction | Sortie | Erreurs | Invariants | Complexité | Exigences |
|---|---|---|---|---|---|
| `Valeur::depuis_lexical(noeud, texte)` | `Valeur` | `ValeurInvalide`, `Schema` | I1, I14 | O(taille du texte) | RFC7950-9.1-MUST-1, 9.1-MUST-2, 9.2.4-MUST-4, 9.3.2-MUST-1, 9.5.1-MUST-1, 9.9.2-MUST-2 (un `leafref` prend le type de sa cible), 9.10.3-MUST-1, 9.4.4-MUST-1, 8.1-MUST-6 |
| `Valeur::canonique` / `genre` | `String` / `GenreType` | — | I1 | O(taille) | RFC7950-9.1-MUST-2, 9.3.2-MUST-1 |
| `Valeur::conforme_a(noeud)` | `()` | `ValeurInvalide` | I1 | O(taille) | RFC7950-8.1-MUST-6, 8.3.1-MUST-2 |
| `CheminDonnees::analyser` / `FromStr` / `Display` | chemin / texte | `CheminSyntaxe` | aller-retour | O(longueur) | RFC7950-9.13-MUST-1 |
| `CheminDonnees::resoudre(ctx)` | (chemin normalisé, nœud) | `CheminInconnu`, `ClesManquantes`, `PredicatInvalide`, `ValeurInvalide`, `GenreIncompatible` | idempotent | O(profondeur) | RFC7950-9.13-MUST-1, 9.13.2-MUST-1, 9.13.2-MUST-2, 8.3.1-MUST-3, 7.8.2-MUST-4 |
| `parent`, `etapes`, `joindre`, `profondeur`, `est_prefixe_de`, `racine`, `est_racine`, `derniere_etape`, `depuis_etapes` | — | — | — | O(profondeur) | — |
| `ArbreDonnees::nouveau`, `schema`, `empreinte_schema`, `est_vide`, `taille` | — | — | — | O(1) (y compris `taille`) | — |
| `obtenir`, `VueNoeud::*`, `racines`, `parcourir` | vues | — | I5 | O(profondeur · log largeur) ; `parcourir` O(n) | RFC7950-7.8.5-MUST-1, 7.7.8-MUST-1 |
| `definir_feuille`, `definir_texte` | `()` (**créent les ancêtres** : conteneurs, entrées de liste avec leurs clés) | résolution, `ValeurInvalide`, `PredicatInvalide`, `CleImmuable` | I1 à I4, I11 | O(profondeur · log largeur) | RFC7950-8.1-MUST-6, 8.1-MUST-7, 8.1-MUST-8, 7.8.2-MUST-4 |
| `creer`, `supprimer`, `placer` | `bool` / `bool` / `()` (`creer` et `placer` **créent les ancêtres** ; `supprimer` retire les conteneurs sans présence devenus vides) | résolution, `GenreIncompatible`, `CleImmuable`, `AttributInvalide`, `InstanceManquante` | I2 à I4, I11 | idem | RFC7950-7.8.6-MUST-1, 7.7.9-MUST-1, 8.1-MUST-8 |
| `sous_arbre`, `greffer`, `extraire` | — | `SchemaDifferent`, `PredicatInvalide` | I6 | O(taille du sous-arbre) | — |
| `definir_defaut`, `retirer_marque` | `()` / `bool` | `ValeurInvalide`, `DonneesExistantes` | marque | O(profondeur · log) | RFC7950-7.6.1-MUST-4, RFC6243-2.3.3-MUST-2 |
| `Edition::ajouter` | `()` | résolution, `ElementDuplique`, `ValeurInvalide`, `GenreIncompatible`, `AttributInconnu` | E1 à E4 | O(profondeur · largeur) | RFC6241-7.2-MUST-1 |
| `appliquer_edition` | `()` | voir §5.3 | I3, I11 | O(édition · profondeur · log) | RFC6241-7.2-MUST-1, 7.2-MUST-2, RFC7950-8.3.2-MUST-1, 8.3.1-MUST-7, 8.3.1-MUST-8, 7.7.9-MUST-1, 7.8.6-MUST-1, 15.7-MUST-1, RFC6243-2.3.3-MUST-2, 2.3.3-MUST-4 |
| `diff` | `Difference` | `SchemaDifferent` | I9, I10 | O(n log n) ; liste utilisateur O((n+m)·D) | RFC7950-7.8.5-MUST-1, 7.7.8-MUST-1 |
| `apply` | `()` | `SchemaDifferent`, `Conflit`, `CasMultiples` | I7, I11 | O(différence · profondeur · log) | — |
| `Difference::{inverse, resume, chemins_touches, est_vide, changements, vide, depuis_changements}` (`chemins_touches` : tri **textuel** de `CheminDonnees`) | — | `depuis_changements` : `ElementDuplique`, `Conflit`, `GenreIncompatible`, résolution | I9 | O(c log c) | — |
| `Difference::en_edition` | `Edition` | — | I8 | O(différence · profondeur) | RFC7950-7.8.6-MUST-1, 7.7.9-MUST-1, RFC6241-7.2-MUST-1 |
| `valider` | `Result<(), RapportValidation>` | rapport | — | O(n) | RFC7950-7.6.5-MUST-1 à 7.6.5-MUST-3, 7.9.4-MUST-1, 15.6-MUST-1, 8.1-MUST-7 |
| `revalider_dans` | `ArbreDonnees` | rapport | — | O(n · profondeur) | RFC7950-8.1-MUST-6, 8.1-MUST-7 |
| `CapaciteAvecDefauts::analyser` | `Option<Self>` | `CapaciteInvalide` | — | O(longueur) | RFC6243-4.3-MUST-1 |
| `forme_complete` | arbre | — | — | O(n) | RFC7950-7.6.1-MUST-1 à 7.6.1-MUST-4, 7.7.2-MUST-1, 7.3.4-MUST-1, RFC6243-2.1.1-MUST-1, 3.1-MUST-1, 3.4-MUST-1 |
| `forme_reduite` | arbre | — | idempotente | O(n) | RFC6243-2.2-MUST-1, 2.2.1-MUST-1, 3.2-MUST-1, NSO-DEVICE-DEFAUTS-03, NSO-DEVICE-DEFAUTS-04 |
| `forme_explicite`, `vue_recuperation` | arbre | — | — | O(n) | RFC6243-3.3-MUST-1, 3.3-MUST-2, 3.4-MUST-1 (le mode `report-all-tagged` est servi par `vue_recuperation`), 6-MUST-1 |
| `decoder_xml`, `decoder_xml_detaille`, `decoder_edition_xml`, `decoder_edition_xml_detaille` | arbre / édition (+ éléments ignorés) | voir `codec_xml.rs` | I1 à I4, E1 à E4, I12, I13 | O(octets) | RFC6241-3-MUST-1, 3-SHOULD-1, 3.2-MUST-1, RFC7950-8.3.1-MUST-1, 8.3.1-MUST-2 (partielle), 8.3.1-MUST-3, 8.3.1-MUST-4, 8.3.1-MUST-7, 8.3.1-MUST-8, 9.13.2-MUST-1, RFC6243-6-MUST-1 |
| `encoder_xml` / `encoder_edition_xml` | `String` / `Result<String, ErreurDonnees>` | `encoder_edition_xml` : `AttributInvalide` (`yang:key` / `yang:value` qui mélange `'` et `"`), `ValeurInvalide` (feuille `instance-identifier` de ce genre) | I12 / I13 | O(n) | RFC7950-9.1-MUST-2, 7.8.5-MUST-1, 7.7.8-MUST-1, 9.13.2-MUST-1, 9.13.2-MUST-2, RFC6243-6-MUST-1 |

## 8. Exemples chiffrés

Module inventé (exemple entièrement synthétique) ; dans les exemples, `exr` est le préfixe YANG de `ex-network`, `ext` celui de `ex-types`.

```yang
module ex-types {
  yang-version 1.1; namespace "urn:example:ex-types"; prefix ext;
  identity genre-interface;
  identity ethernet { base genre-interface; }
}
module ex-network {
  yang-version 1.1; namespace "urn:example:ex-network"; prefix exr;
  import ex-types { prefix ext; }
  container network {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf actif { type boolean; }
      leaf genre { type identityref { base ext:genre-interface; } }
      leaf-list vlan { type uint16; }
    }
    list regle {
      key "id"; ordered-by user;
      leaf id { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } }
    }
  }
}
```

### 8.1 `encoder_xml`

Arbre : `description` = `Coeur & bord` ; `interface` `eth0` (mtu 9000, actif vrai, genre `ex-types:ethernet`, vlan 10 et 20) ; `interface` `eth1` (sans autre feuille) ; `regle` 2 (refuser) puis `regle` 1 (accepter), dans cet ordre utilisateur.

Compact (`OptionsEncodage::default()`), une seule ligne :

```xml
<network xmlns="urn:example:ex-network"><description>Coeur &amp; bord</description><interface><nom>eth0</nom><mtu>9000</mtu><actif>true</actif><genre xmlns:ext="urn:example:ex-types">ext:ethernet</genre><vlan>10</vlan><vlan>20</vlan></interface><interface><nom>eth1</nom></interface><regle><id>2</id><action>refuser</action></regle><regle><id>1</id><action>accepter</action></regle></network>
```

Indenté (`indentation: Some(2)`), sans `\n` final :

```xml
<network xmlns="urn:example:ex-network">
  <description>Coeur &amp; bord</description>
  <interface>
    <nom>eth0</nom>
    <mtu>9000</mtu>
    <actif>true</actif>
    <genre xmlns:ext="urn:example:ex-types">ext:ethernet</genre>
    <vlan>10</vlan>
    <vlan>20</vlan>
  </interface>
  <interface>
    <nom>eth1</nom>
  </interface>
  <regle>
    <id>2</id>
    <action>refuser</action>
  </regle>
  <regle>
    <id>1</id>
    <action>accepter</action>
  </regle>
</network>
```

Avec `enveloppe: Some(Enveloppe::Data)`, le tout est enveloppé : `<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">…</data>` (le `xmlns` de `network` reste écrit). Avec `marquer_defauts: true`, si `eth1/mtu` est un défaut marqué : `<network xmlns="urn:example:ex-network" xmlns:wd="urn:ietf:params:xml:ns:netconf:default:1.0">` puis `<interface><nom>eth1</nom><mtu wd:default="true">1500</mtu></interface>`.

### 8.2 `diff` : ordre des changements

A : `regle` = [1 (accepter), 2 (accepter), 3 (accepter), 4 (accepter)]. B : `regle` = [3 (accepter), 1 (refuser), 5 (accepter), 2 (accepter)]. Les entrées communes sont 1, 2, 3 ; leurs ordres sont (1, 2, 3) et (3, 1, 2) ; la plus longue sous-suite commune est (1, 2), longueur 2 : un seul `Deplace` (I10), celui de l'entrée 3. Entrée 4 supprimée (précédée dans A par 3, présente dans B : elle est rattachée à 3). Entrée 5 créée. L'action de 1 change.

`diff(A, B).changements()` (chemins sous `/ex-network:network`) :

| # | Chemin | Changement |
|---|---|---|
| 1 | `/ex-network:network/regle[id='3']` | `Deplace { avant: Avant([id='4']), apres: Avant([id='1']) }` |
| 2 | `/ex-network:network/regle[id='4']` | `Supprime { ancien: {id=4, action=accepter}, ancienne_position: Some(Dernier) }` |
| 3 | `/ex-network:network/regle[id='1']/action` | `ValeurModifiee { avant: Enumeration("accepter"), apres: Enumeration("refuser") }` |
| 4 | `/ex-network:network/regle[id='5']` | `Cree { contenu: {id=5, action=accepter}, position: Some(Avant([id='2'])) }` |

Ordre : B donne 3, 1, 5, 2 ; l'entrée 4 supprimée suit 3 ; les changements internes de 1 viennent à son rang ; 2 n'a pas de changement. `resume()` : 1 créé, 1 supprimé, 1 modifié, 1 déplacé.

### 8.3 `en_edition(Suppression::Delete)` de cette différence

Enfants de `network`, tous des entrées de la liste utilisateur `regle` : (1) les entrées ni créées ni déplacées, dans l'ordre de `changements()` : `regle[4]` (supprimée) puis `regle[1]` (changement interne) ; (2) les entrées créées ou déplacées en ordre inverse de B (B : 3, 5) : `regle[5]` puis `regle[3]`. (Les suppressions ne sont avancées que parmi les frères d'un même `choice` ; il n'y en a pas ici.)

```xml
<network xmlns="urn:example:ex-network" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:yang="urn:ietf:params:xml:ns:yang:1"><regle nc:operation="delete"><id>4</id></regle><regle><id>1</id><action>refuser</action></regle><regle yang:insert="before" yang:key="[id='2']"><id>5</id><action>accepter</action></regle><regle yang:insert="before" yang:key="[id='1']"><id>3</id></regle></network>
```

(sortie de `encoder_edition_xml` en compact). Vérification de I8 : sur A = [1, 2, 3, 4] : `delete` 4 donne [1, 2, 3] ; `regle[1]` fusionne l'action, sans bouger ; `regle[5]` créée avant 2 donne [1, 5, 2, 3] ; `regle[3]` déplacée avant 1 donne [3, 1, 5, 2] = B. Avec `Suppression::Remove`, seul `nc:operation="remove"` change.

Chaque nœud correspondant de l'`Edition` est un `NoeudEdition` ; par exemple le dernier :
`{ chemin: /ex-network:network/regle[id='3'], valeur: None, operation: None, insertion: Some(Insertion { position: Avant(Cles([("id","1")])) }), enfants: [ { chemin: /ex-network:network/regle[id='3']/id, valeur: Some(Uint32(3)), operation: None, insertion: None, enfants: [] } ] }`.

### 8.4 `appliquer_edition` : cas limites chiffrés

| Édition (sur arbre) | Résultat |
|---|---|
| `create` de `interface[nom='eth0']` existante | `DonneesExistantes` (`data-exists`) |
| `delete` de `interface[nom='eth9']` absente | `DonneesManquantes` (`data-missing`) |
| `remove` de `interface[nom='eth9']` absente | `Ok`, arbre inchangé |
| `create` de `eth1/mtu` si `mtu` est marqué « défaut » | `Ok` (nœud explicite) |
| `delete` de `eth1/mtu` si `mtu` est marqué « défaut » | `DonneesManquantes` |
| `regle[id='7']` avec `yang:insert="before" yang:key="[id='9']"`, 9 absente | `InstanceManquante` (`bad-attribute` / `missing-instance`) |
| `interface[nom='eth0']` avec `yang:insert="first"` | `AttributInconnu { attribut: "insert" }` (`unknown-attribute`) |
| défaut `none` et `network/description` sans opération, `network` absent | `DonneesManquantes` |

## 9. Exigences couvertes

Les identifiants sont ceux de `connaissances/exigences/rfc/` (WP009) et de `connaissances/exigences/nso/`, repris mot pour mot du champ `exigences` de la spec WP102 : RFC7950-9.1-MUST-1, RFC7950-9.1-MUST-2, RFC7950-9.2.4-MUST-4, RFC7950-9.3.2-MUST-1, RFC7950-9.5.1-MUST-1, RFC7950-9.9.2-MUST-2, RFC7950-9.10.3-MUST-1, RFC7950-9.13-MUST-1, RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2, RFC7950-7.8.2-MUST-4, RFC7950-7.8.5-MUST-1, RFC7950-7.8.6-MUST-1, RFC7950-7.7.9-MUST-1, RFC7950-8.1-MUST-6 à 8.1-MUST-8, RFC7950-9.4.4-MUST-1, RFC6241-3-MUST-1, RFC6241-3-SHOULD-1, RFC6241-3.2-MUST-1, RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2, RFC7950-7.7.8-MUST-1, RFC7950-8.3.1-MUST-1 à 8.3.1-MUST-4, RFC7950-8.3.1-MUST-7, RFC7950-8.3.1-MUST-8, RFC6243-3.4-MUST-1, RFC6243-3.4-MUST-2, RFC6243-6-MUST-1, RFC7950-8.3.2-MUST-1, RFC7950-15.7-MUST-1, RFC6243-2.3.3-MUST-2, RFC6243-2.3.3-MUST-4, RFC7950-7.6.5-MUST-1 à 7.6.5-MUST-3, RFC7950-7.9.4-MUST-1, RFC7950-15.6-MUST-1, RFC7950-7.6.1-MUST-1 à 7.6.1-MUST-4, RFC7950-7.7.2-MUST-1, RFC7950-7.3.4-MUST-1, RFC6243-2.1.1-MUST-1, RFC6243-2.2-MUST-1, RFC6243-2.2.1-MUST-1, RFC6243-3.1-MUST-1, RFC6243-3.2-MUST-1, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-4.3-MUST-1, NSO-DEVICE-DEFAUTS-03, NSO-DEVICE-DEFAUTS-04.

**Couverture partielle** : `RFC7950-8.3.1-MUST-2` (valeur hors type : `invalid-value` avec l'`error-app-tag` et le message de la contrainte) n'est couverte que pour l'étiquette `invalid-value` ; ni l'`error-app-tag` ni le message de la contrainte ne sont rendus en J1 (`etiquette_app: None`, voir la question). **Non couverte en J1** : `RFC6243-3.4-MUST-2` (accepter `wd:default` en entrée d'`<edit-config>`) est une obligation de serveur ; `decoder_edition_xml` refuse `wd:default` (`AttributInconnu`).

Rattachement par domaine : encodage XML (`RFC7950-7.5.7`, `7.6.6`, `7.7.8`, `7.8.5`) → `encoder_xml` ; opérations d'édition et attributs `insert` / `key` / `value` (`7.5.8`, `7.6.7`, `7.7.9`, `7.8.6`, RFC 6241 §7.2) → `appliquer_edition`, `decoder_edition_xml`, `en_edition` ; défauts « en usage » (`7.6.1`, `7.7.2`, `7.9.3`) → `defauts.rs` ; `mandatory` (`7.6.5`, `7.9.4`, `15.6`) → `valider` ; contraintes et erreurs de `<edit-config>` (`8.1`, `8.2`, `8.3.1`, `8.3.2`, `15.7`) → arbre, codec, édition ; formes canoniques (`9.1`) → `Valeur` ; chemins d'instance (`9.13`) → `CheminDonnees` ; XML bien formé, UTF-8, pas de DOCTYPE (RFC 6241 §3, §3.2) → décodeur ; RFC 6243 §2 à §4.3, §6 → `defauts.rs`, `wd:default` ; datastores conventionnels (`RFC8342-5.1`) → `IdDatastore`.

## 10. Choix faits (à confirmer à la relecture)

1. **Chemins normalisés** : `module: Some` à chaque pas ; `analyser` propage le module du pas précédent ; le premier pas sans préfixe est une `CheminSyntaxe`. Échappement des valeurs avec apostrophe : guillemets et `\\` / `\"` (choix de WP102, la spec ne dit rien pour une valeur qui contient les deux sortes de guillemets).
2. **Erreurs typées par `CheminDonnees`** (pas de chaînes) ; pour `Valeur::depuis_lexical`, le chemin est celui du nœud de schéma sans prédicat. `etiquette_app` existe mais vaut `None` en J1 : M1 n'expose pas les `error-app-tag` de `range`, `length` et `pattern` (RFC 7950 §8.3.1 demande de les renvoyer s'ils existent).
3. **Variante ajoutée** `ErreurDonnees::CapaciteInvalide` (la spec n'avait aucune variante pour une URI de capacité mal formée).
4. **Chemin d'erreur d'un obligatoire manquant** : le nœud sous lequel la feuille devrait être (parent, conteneurs sans présence traversés), nom dans `GenreValidation`.
5. **Formes canoniques d'édition** (E1 à E4) : clés présentes comme enfants explicites, en tête ; `Edition::ajouter` les crée. Simplifie le codec et `en_edition` (les octets de l'édition sont ceux de l'arbre).
6. **Suppression d'une feuille dans `en_edition`** : `valeur: None` (`<mtu nc:operation="delete"/>`) ; entrée de liste de feuilles : avec sa valeur. Ambiguïté assumée : un élément `delete` / `remove` sans texte se décode en `None`, y compris pour une chaîne vide.
7. **Égalité de `Difference`** par ensemble de changements, et `inverse()` rend la séquence inversée : la reconstitution de l'ordre exact de `diff(b, a)` est impossible à partir de la seule différence (les entrées inchangées ne sont pas dans la différence, donc les rangs relatifs de deux entrées non adjacentes sont perdus).
8. **`en_edition` ne dépend que de l'ensemble des changements** (contrainte de dépendance entre entrées + départage par l'ordre dans `changements()`), donc fonctionne pour une différence relue du disque.
9. **`apply` vérifie sur l'état initial** et refuse l'effet implicite des choix (`CasMultiples`) ; il compare le contenu supprimé à `ancien` (`Conflit` s'il diffère).
10. **Suppressions d'abord** parmi les frères d'un même `choice` dans `en_edition` : un changement de cas contient le `delete` de l'ancien cas et la fusion du nouveau ; dans l'ordre inverse, la fusion supprimerait déjà l'ancien nœud (`delete` en `data-missing`).
11. **`wd:default` dans une édition** : refusé en J1 (`AttributInconnu`) ; il n'est lu que dans les arbres (`attribut_defaut`). `NoeudEdition` n'a pas de champ « défaut ».
12. **`revalider_dans` ignore les nœuds marqués** « défaut » (un défaut de l'ancien modèle n'est pas un défaut du nouveau).
13. **Références à soi-même** dans `placer` / `insert` (`before` sur l'entrée elle-même) : `AttributInvalide`, pas un no-op.
14. **Liste sans clé** (config false) : `GenreIncompatible` ; `anydata` / `anyxml` aussi.
15. **Sortie indentée** sans `\n` final ; entrée vide ou blanche = arbre vide.
16. **`placer`, `definir_defaut` et `retirer_marque`** : valeurs de retour `()`, `()`, `bool` (la spec ne fixait pas `retirer_marque`).
17. **Écarts à la spec** : `GenreOperation::Suppression` renommé `Effacement` (la spec nommait `Suppression` à la fois l'énumération des suppressions envoyées, `Suppression::{Delete, Remove}`, et la variante `delete` de `GenreOperation` ; l'énumération garde son nom car WP104, WP106 et WP114T l'utilisent) ; `encoder_edition_xml` rend un `Result` (WP104, WP127 et M4 : WP106, WP123 doivent propager l'erreur) ; `Inconnus::Ignorer` rend ses éléments ignorés par les fonctions `*_detaille` (les fonctions de la spec gardent leur signature).
18. **Départage des plus longues sous-suites** : ensemble le plus petit pour l'ordre de `Valeur` (décision de l'orchestrateur), symétrique.
19. **Cas dont toutes les feuilles sont à leur défaut** (`forme_reduite`) : la première feuille (ordre I5) est gardée, les autres retirées ; un cas par défaut est vidé.
20. **`forme_complete` / `forme_reduite`** traitent aussi les nœuds `config false` et ignorent les nœuds sous `when`.
21. **Hors liste de la spec, ajoutés** (documentés) : `Valeur::genre`, `CheminDonnees::{depuis_etapes, est_racine, derniere_etape}`, `Etape::{nouvelle, simple}`, `ParcoursArbre`, `SousArbre::{chemin, taille, empreinte_schema}`, `Edition::empreinte_schema`, `Difference::{vide, depuis_changements, schema, empreinte_schema}`, `ErreurDonnees::chemin`, `RapportValidation::{est_vide, premiere}`, `ModeDefauts::{parametre, depuis_parametre}`, `CapaciteAvecDefauts::supporte`, `IdDatastore::nom`, `GenreOperation::{nom_xml, depuis_xml}`, `OperationParDefaut::nom_xml`, `Default` d'`OptionsValidation` / `Portee`, `ElementIgnore`, `decoder_xml_detaille`, `decoder_edition_xml_detaille`.

## 11. Points ouverts et question

1. `etiquette_app` toujours `None` : demande à M1 (WP101) d'exposer l'`error-app-tag` des restrictions de type, ou décision de s'en passer.
2. Le décodeur saute (avec `Ignorer`) ou refuse les listes sans clé `config false` : une lecture `get` complète de l'état d'un équipement peut en contenir (à vérifier sur le SR OS).
3. `yang:key` : écrit sans préfixe (comme l'exemple de RFC 7950 §7.8.7), lu avec ou sans préfixe. À vérifier sur le SR OS (WP128).
4. Un `NoeudEdition` ne porte pas de marque `default` ; `wd:default` en entrée d'édition refusé (choix 11). À reprendre si un équipement l'exige.
5. Les arbres avec nœuds marqués ne vérifient I7 à I10 qu'après `forme_reduite` : M4 et M5 doivent normaliser avant `diff` (à rappeler dans leurs contrats).
6. Collision de préfixes YANG dans une même valeur (`identityref` / `instance-identifier`) : règle `préfixe2`, `préfixe3` (choix de WP102, rare).
7. `anydata` et `anyxml` ne sont pas représentables dans `ArbreDonnees` (`GenreIncompatible`, ou ignorés avec `Inconnus::Ignorer`) : un équipement qui en renvoie dans sa configuration serait mal lu. À vérifier sur le SR OS.
8. **Faux écart possible de `forme_reduite` (pour M5)** : quand un cas non par défaut a toutes ses feuilles à leur défaut, `forme_reduite` garde la première feuille (ordre I5). Un équipement en mode `trim` retire peut-être toutes ces feuilles (ou garde une autre), donc le cas disparaît de sa réponse : M5 peut y voir un écart alors que la configuration est équivalente. À mesurer sur le SR OS ; M5 peut, en cas d'écart sur un tel cas, comparer aussi `forme_complete` des deux côtés.
9. Comportement des conteneurs sans `presence` face à `create` / `delete` / `replace` : voir §5.3, à comparer au SR OS.
10. Performance : le contrat exige `obtenir` / `enfant` en O(log largeur) ; WP112 doit mesurer la mémoire d'un arbre de 50 000 feuilles (WP112 le demande).

## Question

Faut-il demander à WP101 d'ajouter l'`error-app-tag` des énoncés `range` / `length` / `pattern` à `ErreurYang::ValeurInvalide` (ou à `TypeFeuille`) ? Sans réponse, option retenue (la plus prudente et réversible) : `etiquette_app: None` partout, champ conservé dans le contrat pour ne pas le changer plus tard.

> **Précision de l'orchestrateur (2026-11-10, question de WP113T)** : l'attribut `yang:value` porte la **valeur
> canonique brute** de l'entrée de `leaf-list` (RFC 7950 §7.8.6), sans guillemets ; l'attribut `yang:key` porte les
> **prédicats** `[nom='…']`, dont les valeurs sont des littéraux XPath 1.0 (délimiteur `'`, ou `"` si la valeur
> contient `'` ; valeur mêlant les deux → `AttributInvalide`). Là où le texte ci-dessus semble dire autre chose pour
> `yang:value`, cette précision l'emporte.

> **Précision de l'orchestrateur (2026-11-10, relecture de WP113T)** : le refus d'une valeur qui mêle `'` et `"`
> (`AttributInvalide`) ne concerne **que `yang:key`** (littéral XPath 1.0). Pour `yang:value` (valeur brute), une telle
> valeur est représentable : `"` est échappé en `&quot;` dans l'attribut. Dans I13, §7 et la documentation de
> `encoder_edition_xml`, l'exception « guillemets mêlés » se lit donc pour `yang:key` seulement.
