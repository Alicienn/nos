# Proposition de contrat — `nos-store` (M3, J1) (WP103)

Proposition à recopier par l'humain dans `contrats/nos-store/` après validation. Les signatures Rust font foi dans `crates/nos-store/src/{erreurs,moteur,format,historique}.rs` (corps `unimplemented!()`, sauf accesseurs triviaux) ; la documentation `///` de chaque fonction contient les règles détaillées et un exemple `no_run`. Ce document donne la vue d'ensemble, les invariants, le format octet par octet, les garanties de durabilité, les choix, et les points qui demandent une décision humaine.

Exigences : BRIEF-SIG-3, BRIEF-TECH-7, BRIEF-TECH-8, RFC8342-5.1.3-MUST-1, RFC8342-5.1.3-MUST-2, NSO-TXN-ROLLBACK-01 (RFC 8342 §5 et §5.1 pour le contexte). Consommateurs : M4 (WP106, WP123, WP124), M5 (WP105, WP121, WP122), M8 (WP125). Réalisation : WP116 (`moteur.rs`, `format.rs`), WP117 (`historique.rs`) ; tests : WP116T, WP117T. Extensions prévues : WP202 (J2), WP801 et WP810 (J8).

## 1. Rôle et frontières

`nos-store` garde, **par équipement**, la config de référence (l'équivalent de la config « intended » que l'outil pousse, RFC 8342 §5.1 ; un seul datastore conventionnel par équipement en J1) et une **fiche d'inventaire** opaque, et il garde **tout l'historique** sous la forme d'un **journal** de commits. `redb` est caché : aucun type `redb` dans une signature publique (BRIEF-TECH-7, contrôlé par `done_when`). Les dépendances de signature sont `nos_yang::contexte::{ContexteYang, EmpreinteSchema}` et `nos_data::{arbre::ArbreDonnees, diff::Difference, erreurs::ErreurDonnees}`.

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurStockage` (douze variantes) |
| `moteur.rs` | `IdEquipement`, `NumeroCommit`, `Horodatage`, `OptionsMagasin`, `ConfigStockee`, `ChangementEquipement`, `NouveauCommit`, `Magasin`, `TransactionEcriture`, `Instantane` |
| `format.rs` | `VERSION_FORMAT`, noms de tables, `FournisseurSchemas`, `ChangementEnregistre`, `CommitEnregistre`, `EntreeJournal`, `somme_controle`, `encoder_entree` / `decoder_entree` / `decoder_resume`, `encoder_arbre` / `decoder_arbre`, `encoder_config` / `decoder_config`, `EtatApplique`, `Magasin::reconstruire_depuis_journal` |
| `historique.rs` | `FiltreJournal`, `ResumeCommit`, `DetailCommit`, `Magasin::{journal, detail_commit, lire_version}` |

Hors contrat (EXCLU par la spec) : recherche par date et par auteur, « qui a changé ce chemin », empreintes par branche, retour en arrière (J2 : WP202, WP212, WP213) ; export Git et audit (J7) ; réplication, instantanés Raft, migration de format (J8 : WP801, WP810 à WP812) ; banc `redb` / RocksDB (WP218).

Le magasin ne **valide pas** les configs (RFC 8342 §5.1.3 : `<running>` doit toujours être un arbre valide) : la validation est faite par M2/M4 avant le commit. Ce que le magasin garantit, c'est qu'un lecteur ne voit **jamais** un état partiel (invariants M1 et M2 ci-dessous), et que la différence appliquée s'accorde exactement à l'état précédent (concurrence optimiste, strictness de `appliquer`).

## 2. Modèle

- **Commit** : `NouveauCommit { auteur (non vide), message, horodatage (fourni par l'appelant), changements }`. Numéro = `dernier + 1`, en partant de 1, **sans trou**. Un commit sans changement est accepté et enregistré.
- **Changements** (appliqués dans l'ordre) :
  - `Fiche { equipement, fiche: Some(octets) }` : crée ou remplace la fiche. `None` : retire la fiche **et** la config courante de l'équipement (le journal garde tout). Sur un équipement qui n'a pas de fiche, c'est permis : sans effet sur l'état, mais écrit dans le journal (ligne `versions` de balise 3).
  - `Config { equipement, base, difference }` : l'équipement doit avoir une fiche (stockée ou ajoutée plus tôt dans le même commit), sinon `EquipementInconnu`. `base` est comparée à la version de la config **au moment où ce changement s'applique** ; sinon `BaseObsolete { attendue: base, actuelle }`. La différence est appliquée par `nos_data::diff::appliquer`, qui est stricte (un état différent de celui attendu donne `Donnees(Conflit)`). Après application, la config a pour version le numéro du commit.
- **Version d'une config** = numéro du dernier commit qui l'a écrite. `None` = pas de config. Dans une même transaction, une config écrite plus tôt a pour version le numéro du commit en cours (`TransactionEcriture::numero()`) ; une config retirée plus tôt a pour version `None`. Cela permet, dans **un** commit atomique, de migrer un équipement vers un nouveau schéma : `[Fiche None, Fiche Some(f), Config { base: None, difference: depuis l'arbre vide, dans le nouveau schéma }]`.
- **Identifiants de nœuds** : `IdNoeudSchema` n'est jamais écrit sur disque (le format stocke des chemins texte) ; il n'est donc pas concerné par sa règle de validité entre contextes.
- **Schéma** : l'empreinte du schéma (`EmpreinteSchema`, SHA-256, WP101 §5) est enregistrée avec chaque changement de config et avec la config courante. Une config relue avec un schéma d'empreinte différente (ou dont l'étiquette d'algorithme `nos-yang-empreinte-v1` n'est pas celle du code courant) donne `SchemaIncompatible` ; la conversion est faite par l'appelant avec `nos_data::validation::revalider_dans`. Dans une entrée de journal, une étiquette inconnue donne `Corrompu`. Un `Config` dont l'empreinte diffère de celle de la config courante (avec `base` non `None`) donne aussi `SchemaIncompatible`.
- **Config vide ou différence vide** : une `Difference` vide est acceptée et compte comme une écriture (la version passe au numéro du commit). M4 et M5 n'envoient pas de différence vide.
- **Lecteurs** : `Magasin::lire_*` ouvrent un instantané le temps de l'appel ; `lecture()` rend un `Instantane` figé (pour lire plusieurs choses de façon cohérente).
- **Écrivain** : un seul à la fois. Si une transaction d'écriture est déjà ouverte **dans le même fil**, `ecriture()` et `valider_commit` rendent tout de suite `Moteur` (« transaction d'écriture déjà ouverte dans ce fil ») au lieu de se bloquer. Depuis un **autre fil**, ils attendent la fin de l'écrivain précédent **sans délai maximal** (documenté ; les appelants gardent leurs transactions courtes et passent par `spawn_blocking`).
- **Horodatage** : jamais contrôlé ; un horodatage plus ancien que celui du commit précédent est permis (l'ordre de l'historique est celui des numéros).
- **Magasin en mémoire** : `en_memoire` n'a aucune durabilité (tout est perdu à l'arrêt) ; les autres règles sont identiques.
- **Instantané** : `Instantane` offre aussi `journal`, `detail_commit` et `lire_version` (ajoutés pour lire l'historique de façon cohérente avec les autres lectures d'un même instantané) ; les méthodes de `Magasin` ouvrent un instantané le temps de l'appel.

## 3. Invariants (à vérifier par WP116T / WP117T)

| N° | Énoncé |
|---|---|
| **M1** | **Atomicité d'un commit.** L'entrée de journal, la mise à jour de `configs`, `fiches`, `versions` et `meta` sont écrites dans **une** transaction `redb`. Après `Ok`, tout est durable ; après une erreur ou un arrêt brutal avant `Ok`, rien n'est visible. |
| **M2** | **Pas d'état partiel.** Une lecture voit l'état avant ou après un commit, jamais entre. Un instantané ouvert avant un commit voit l'état d'avant, même après la validation de ce commit. Rien d'une `TransactionEcriture` n'est visible avant `valider`. |
| **M3** | **Numéros sans trou.** Les clés du journal sont exactement `1..=n` ; `meta.dernier_index` vaut `n` ; une transaction abandonnée ne consomme pas de numéro. |
| **M4** | **Journal en ajout seul.** Une entrée écrite n'est jamais modifiée ni supprimée (J1). |
| **M5** | **Déterminisme.** Pour une même suite **ordonnée** de changements et les mêmes autres champs, les octets sont les mêmes, sur toutes les machines. L'ordre des changements d'une entrée (et des changements d'une `Difference`) est **écrit tel quel** : `==` sur `Difference` ignore l'ordre, mais deux entrées qui ne diffèrent que par cet ordre donnent des octets différents. **Décoder puis ré-encoder redonne les mêmes octets** : `encoder_entree(&decoder_entree(o, s)?)? == o`. |
| **M6** | **Aller-retour.** `decoder_entree(&encoder_entree(e), s)? == e` (avec les schémas voulus ; l'égalité de `Difference` ignore l'ordre des changements : le test d'ordre compare `changements()` et les octets ré-encodés, voir M5) ; `decoder_arbre(&encoder_arbre(a), s)? == a` (égalité sémantique de `nos-data`, I6). |
| **S1** | **Le journal définit l'état.** `configs` et `fiches` sont égales au résultat de `EtatApplique::appliquer` sur toutes les entrées de `journal`, dans l'ordre, à partir d'un état vide. `Magasin::reconstruire_depuis_journal` le vérifie. |
| **M7** | **Lecture d'une version cohérente.** Pour tout équipement `e` et tout commit `n`, `lire_version(e, n, s)` est égal à l'application, depuis un arbre vide, des différences de `e` dans les commits `1..=n` (avec la règle de retrait de `Fiche None`). `lire_version(e, dernier)` est égal à la config courante. |
| **M8** | **Concurrence optimiste.** Deux commits `Config` sur le même équipement avec la même `base` : le second échoue avec `BaseObsolete` et n'écrit rien. |
| **M9** | **Aucun `panic!` sur un fichier lu.** Toute entrée corrompue (troncature, somme de contrôle, longueur, balise) donne `Corrompu` ; aucune allocation n'est faite à partir d'une longueur lue avant de l'avoir comparée à la taille restante. |
| **M10** | **Version de format.** Un fichier dont `meta.version_format` ≠ `VERSION_FORMAT` est refusé à l'ouverture (`FormatInconnu`) sans être modifié (voir §5, `ouvrir`, pour une base qui n'est pas à nous). |

## 4. Format sur disque, version 1

### 4.1 Types de base

Tous les entiers sont **petit-boutistes**, sans alignement.

| Nom | Octets |
|---|---|
| `u8`, `u16`, `u32`, `u64` | 1, 2, 4, 8 octets |
| `octets` | `u32` longueur `L`, puis `L` octets |
| `texte` | comme `octets`, contenu UTF-8 valide (sinon `Corrompu`) |
| `option<T>` | `u8` valant 0 (absent) ou 1 (présent, suivi de `T`) ; toute autre valeur : `Corrompu` |
| `liste<T>` | `u32` nombre d'éléments `N`, puis les `N` éléments |
| `empreinte` | `texte` étiquette de l'algorithme (`ETIQUETTE_EMPREINTE` = `nos-yang-empreinte-v1`, WP101 §5) puis 32 octets (`EmpreinteSchema::octets`) ; l'étiquette est stockée avec chaque empreinte pour qu'un changement futur d'algorithme soit détecté |

Un `N` ou un `L` supérieur au nombre d'octets restants est refusé (`Corrompu`) **avant** toute allocation. **Limites de taille** (mesure et borne fixées) : un champ `octets` ou `texte` a au plus `u32::MAX` octets, une `liste` au plus `u32::MAX` éléments, et le corps `L` d'un enregistrement (entrée de journal, enregistrement de config, instantané de `versions`) au plus `u32::MAX` octets, **sans compter** les 10 octets d'encadrement. `L = u32::MAX` est accepté, `L = u32::MAX + 1` est refusé. Une fiche a au plus `u32::MAX` octets (elle est écrite comme `octets` dans le journal). Le dépassement rend `EspaceInsuffisant`, jamais une troncature ni un `panic!` : `encoder_entree`, `encoder_arbre` et `encoder_config` rendent un `Result`, et `valider_commit` / `ajouter` propagent l'erreur sans rien écrire.

### 4.2 Encadrement d'un enregistrement (entrées de journal, configs, instantanés)

| Décalage | Taille | Champ |
|---|---|---|
| 0 | 2 | `version_format` (`u16` = 1) |
| 2 | 4 | `L`, longueur du corps |
| 6 | `L` | corps |
| 6 + `L` | 4 | `crc32` des octets de 0 à 6 + `L` exclu |

Total : `L + 10` octets. Le CRC est le CRC-32 ISO-HDLC (zlib) : polynôme réfléchi `0xEDB88320`, valeur initiale et finale `0xFFFFFFFF`. Vecteur : `somme_controle(b"123456789") == 0xCBF43926`. **Ordre des contrôles au décodage** : (1) taille totale ≥ 10, sinon `Corrompu` ; (2) **version** (`FormatInconnu` si ≠ 1) ; (3) `6 + L + 4` égal à la taille des octets (sinon `Corrompu` : troncature ou octets en trop) ; (4) **CRC-32** (`Corrompu`) ; (5) le corps. La version est contrôlée avant le CRC pour qu'une entrée d'une version future soit reconnue comme telle.

### 4.3 Entrée de journal (corps)

| Champ | Type | Remarque |
|---|---|---|
| `index` | `u64` | numéro du commit, ≥ 1 |
| `terme` | `u64` | 0 en J1 (réservé à Raft) |
| `auteur` | `texte` | |
| `message` | `texte` | |
| `horodatage` | `u64` | ms depuis l'époque Unix |
| `equipements` | `liste<texte>` | équipements touchés, **triés** par octets, sans doublon (dérivé des changements ; `decoder_resume` s'arrête ici, sans schéma) |
| `changements` | `liste<changement>` | dans l'ordre d'application |

`changement` commence par une balise `u8` :

- `0x01` Config : `equipement texte`, `base option<u64>`, `empreinte` (étiquette + 32 octets), `difference` (§4.6).
- `0x02` Fiche : `equipement texte`, `fiche option<octets>`.

Toute autre balise : `Corrompu`.

**Contrôles de cohérence au décodage** (tous rendent `Corrompu`) : `terme` ≠ 0 (J1 ; WP810 lèvera cette règle) ; la liste `equipements` de l'en-tête diffère de celle déduite des changements (triée par octets, sans doublon) ; pour une entrée lue dans la table `journal`, `index` ≠ clé de la ligne ; l'empreinte écrite d'un changement de config diffère de l'empreinte du contexte rendu par le `FournisseurSchemas` (`difference.schema().empreinte()`). L'encodeur refuse de même une entrée incohérente (empreinte d'un changement ≠ `difference.empreinte_schema()`, `terme` ≠ 0).

### 4.4 Tables `redb` (noms fixés)

| Table | Clé | Valeur |
|---|---|---|
| `journal` | `u64` index | entrée encadrée (§4.2, §4.3) |
| `configs` | `&str` identifiant d'équipement | enregistrement de config encadré (§4.7) |
| `fiches` | `&str` identifiant d'équipement | octets de la fiche, tels que donnés (rien de plus : ni encadrement ni CRC, voir §6.4) |
| `meta` | `&str` | `"version_format"` : `u16` (2 octets) ; `"dernier_index"` : `u64` (8 octets), absente tant que le journal est vide |
| `versions` | (`&str` identifiant, `u64` index du commit) | balise `u8` (voir ci-dessous) |

`versions` est la **seule table ajoutée** à la liste de la spec (voir §9, point 3). Elle contient une ligne pour chaque (équipement, commit) où l'équipement est touché ; elle sert à `lire_version` (retrouver sans lire tout le journal la dernière écriture ≤ n) et au filtre `equipement` de `journal`. Balise :

- `0` : la config est modifiée par application d'une différence (le journal contient la différence) ;
- `1` : idem, et **instantané** : la balise est suivie de la config complète après le commit (enregistrement de config encadré, §4.7). Formule exacte (avec `N = max(1, OptionsMagasin::intervalle_instantanes)`) : la ligne de config d'un équipement dans un commit est un **instantané** (balise 1) si et seulement si (a) c'est la première ligne de config de l'équipement, ou la première après un retrait (balise 2), ou le commit retire puis recrée la config de cet équipement, ou (b) `N − 1` lignes de balise 0 ont suivi le dernier instantané (les lignes de balise 3 ne comptent pas). Sinon la balise est 0. Les instantanés tombent donc aux lignes de config n° 1, N + 1, 2N + 1… de chaque période de vie de la config. Cas : **N = 1** : toutes les lignes sont des instantanés, jamais de différence à rejouer ; **N = 16** (défaut) : instantanés aux lignes 1, 17, 33…, au plus 15 différences à rejouer ; **N = 17** : lignes 1, 18, 35…, au plus 16 différences. (`intervalle_instantanes = 0` est traité comme 1.) ;
- `2` : la config de l'équipement est retirée par ce commit (`Fiche None` alors qu'elle existait, et pas recréée) ;
- `3` : l'équipement est touché mais sa config n'est ni écrite ni retirée (fiche seule).

`lire_version(e, n)` : dernière ligne de `e` avec index ≤ n parmi les balises 0, 1, 2 (les 3 sont ignorées) ; balise 2 : `None` ; sinon remonter à la ligne d'instantané la plus proche, décoder la config, rejouer en avant les différences de `e` des entrées de journal intermédiaires. La stratégie exacte reste libre pour WP117 tant que M7 tient et que la relecture d'une version d'un équipement de 50 000 lignes reste sous 100 ms (à mesurer, sans test verrouillé).

### 4.5 Arbre de données (`encoder_arbre`, et sous-arbres)

Corps : `liste<nœud>` où `nœud` = `chemin texte`, `valeur option<texte>`.

- Les nœuds sont dans l'ordre de `ArbreDonnees::parcourir` (préfixe, ordre I5 de WP102 : l'ordre des entrées d'une liste « utilisateur » est donc conservé).
- `chemin` est la forme texte de `CheminDonnees` (WP102 : `/module:noeud/liste[cle='v']/feuille`), toujours **absolu**.
- Les conteneurs **sans** `presence` ne sont pas écrits (ils n'existent que par leurs enfants ; `creer` les refuse).
- Les feuilles qui sont des clés d'une entrée de liste **ne sont pas écrites** (les clés sont dans le chemin de l'entrée).
- `valeur` est `Some(Valeur::canonique())` pour une feuille qui n'est pas de type `empty` ; `None` pour un conteneur à présence, une entrée de liste, une entrée de liste de feuilles (sa valeur est dans le prédicat `[.='v']`) et une feuille `empty`.
- Le marqueur « valeur par défaut » (`est_defaut`) n'est **pas** conservé : un nœud marqué est écrit comme un nœud ordinaire (I6 de WP102 ignore ce marqueur). L'appelant stocke la forme qu'il veut comparer (M5 : `forme_reduite`).
- Décodage : pour chaque nœud, dans l'ordre, `definir_texte(chemin, valeur)` si `valeur` est présente, sinon `creer(chemin)` ; les ancêtres manquants sont créés par ces appels (garanti par WP102 : `definir_feuille`, `definir_texte` et `creer` créent les parents).
- Un **sous-arbre** (`Cree`, `Supprime`) est écrit de la même façon (le premier nœud est sa racine). Méthode de décodage : construire un `ArbreDonnees` temporaire avec les nœuds (règle ci-dessus), puis `ArbreDonnees::sous_arbre(&chemin_du_changement)`.

### 4.6 Différence

`liste<changement de données>`, dans l'ordre de `Difference::changements()` ; chacun : `chemin texte`, balise `u8`, puis

- `0x01` Cree : sous-arbre (§4.5), `position option<position>` ;
- `0x02` Supprime : sous-arbre, `ancienne_position option<position>` ;
- `0x03` ValeurModifiee : `avant texte`, `apres texte` (valeurs canoniques ; décodées par `Valeur::depuis_lexical` avec le nœud de schéma du chemin) ;
- `0x04` Deplace : `avant position`, `apres position`.

`position` : balise `u8` : `0` Premier, `1` Dernier, `2` Avant, `3` Apres ; pour 2 et 3, suivi d'un `predicat` : balise `0` Aucun, `1` Cles (`liste<(texte, texte)>`, nom de clé puis valeur canonique, dans l'ordre de `key`), `2` Valeur (`texte`). Le décodage reconstruit la `Difference` via `Difference::depuis_changements(schema, changements)`, le schéma venant de l'empreinte (voir §9, point 2).

### 4.7 Enregistrement de config (table `configs`, instantanés)

Encadrement §4.2 ; corps : `version u64` (numéro du commit qui a écrit la config), `empreinte` (étiquette + 32 octets), puis l'arbre (§4.5) jusqu'à la fin du corps.

## 5. Règles par fonction

| Fonction | Règle |
|---|---|
| `IdEquipement::nouveau` | 1 à 64 caractères parmi `[A-Za-z0-9._-]`, sinon `IdentifiantInvalide`. Ordre : octets du texte. |
| `Magasin::ouvrir` | Fichier absent, de taille 0, ou base `redb` sans aucune table : **base neuve**, les cinq tables et `meta.version_format` sont créées dans **une seule** transaction (une coupure laisse une base neuve, jamais une base à moitié créée). Base qui contient d'autres tables mais pas notre `meta` avec `version_format` : **`FormatInconnu { trouvee: 0, attendue: 1 }`**, le fichier n'est pas modifié (on ne touche pas à un fichier qui n'est pas à nous). Version ≠ 1 : `FormatInconnu`. Le dossier parent doit exister. `Io` (chemin), `Moteur` (fichier verrouillé par un autre processus ou qui n'est pas une base `redb`). |
| `Magasin::en_memoire` | Même contrat, sans fichier et **sans durabilité**. |
| `lire_config` | `None` si pas de config. `SchemaIncompatible` si l'empreinte stockée ≠ celle du schéma. `Corrompu` si l'enregistrement est mal formé. |
| `valider_commit` | Si une transaction d'écriture est ouverte dans le même fil : `Moteur`. Vérifie l'auteur (non vide, `IdentifiantInvalide`), puis applique les changements dans l'ordre via `EtatApplique`-équivalent sur l'état lu dans la transaction ; la première erreur annule tout. Écrit journal, `configs`, `fiches`, `versions`, `meta` dans une transaction `redb` en durabilité immédiate. |
| `ecriture` / `ajouter` / `valider` | Même logique ; `ajouter` applique tout de suite le changement à l'état de la transaction (une erreur n'ajoute rien et la transaction reste utilisable). `numero()` : numéro prévu. La destruction sans `valider` abandonne. |
| `lecture` | Instantané `redb` : toutes les lectures de l'`Instantane` sont cohérentes entre elles. |
| `fiches` | Triées par identifiant. |
| `equipements` | Équipements qui ont une config, triés. |
| `reconstruire_depuis_journal` | Lit toutes les entrées d'un instantané, les applique à un `EtatApplique` vide, compare à `configs`, `fiches` et `versions` (et à `meta.dernier_index`) ; `Corrompu { table, cle, .. }` au premier écart. Ne modifie rien. |
| `journal` | Du plus récent au plus ancien. Filtre `equipement` : lignes de `versions` de cet équipement ; sinon parcours à rebours du journal. `depuis` : numéros ≥ (`NumeroCommit(0)` équivaut à 1 ; une valeur plus grande que le dernier commit donne une liste vide, sans erreur). `limite` : appliquée après (`Some(0)` donne une liste vide). Équipement inconnu : liste vide. Les résumés se lisent avec `decoder_resume` (pas besoin de schéma). |
| `detail_commit` | `Ok(None)` si le numéro n'existe pas. Utilise `decoder_entree` (donc les schémas). |
| `lire_version` | Ordre des contrôles : (1) `CommitInconnu` si le numéro n'existe pas (0 ou > dernier), même pour un équipement inconnu ; (2) `Ok(None)` si l'équipement n'a pas de config à ce moment (aucun contrôle de schéma) ; (3) `SchemaIncompatible` si l'instantané ou les différences à rejouer portent une empreinte ≠ celle de `schema` ; (4) `Corrompu` / `Donnees` / `Moteur`. Voir §4.4. |

### 5.1 Table « fonction → erreurs possibles »

| Fonction | Erreurs |
|---|---|
| `ouvrir`, `en_memoire` | `Io`, `Moteur`, `FormatInconnu`, `Corrompu` |
| `ecriture` | `Moteur` (transaction déjà ouverte dans ce fil, ou magasin à rouvrir) |
| `lire_config`, `Instantane::lire_config` | `SchemaIncompatible`, `Corrompu`, `Donnees`, `Moteur` |
| `valider_commit`, `TransactionEcriture::{ajouter, valider}` | `IdentifiantInvalide`, `BaseObsolete`, `EquipementInconnu`, `SchemaIncompatible`, `Donnees`, `EspaceInsuffisant` (disque plein, ou taille hors borne §4.1), `Moteur` (dont « magasin à rouvrir »), `Io` |
| `lire_fiche`, `fiches`, `dernier_commit`, `equipements` | `Corrompu`, `Moteur` |
| `journal`, `Instantane::journal` | `Corrompu`, `Moteur` |
| `detail_commit`, `Instantane::detail_commit` | `SchemaAbsent`, `Corrompu`, `Donnees`, `Moteur` |
| `lire_version`, `Instantane::lire_version` | `CommitInconnu`, `SchemaIncompatible`, `Corrompu`, `Donnees`, `Moteur` |
| `reconstruire_depuis_journal` | `Corrompu`, `SchemaAbsent`, `Donnees`, `Moteur` |
| `decoder_entree`, `decoder_resume`, `decoder_config`, `decoder_arbre` | `Corrompu`, `FormatInconnu`, `SchemaAbsent` / `SchemaIncompatible` (selon la fonction), `Donnees` |

## 6. Garanties de durabilité

1. **Écriture** : le commit `redb` est fait en durabilité immédiate (`fsync` avant le retour). Quand `valider_commit` rend `Ok(n)`, une coupure de courant juste après laisse le commit `n` lisible.
2. **Arrêt brutal** : après un arrêt brutal à n'importe quel instant, la réouverture donne l'état d'un commit complet (le dernier durable), jamais un état intermédiaire : journal, `configs`, `fiches`, `versions` et `meta` sont mis à jour par la même transaction, que `redb` rend atomique (double pagination, copie sur écriture).
3. **Erreur d'entrée-sortie ou disque plein** : l'erreur rendue est nommée (`EspaceInsuffisant` pour un disque plein, `Io` ou `Moteur` selon la cause) ; le commit échoué n'est pas visible. Le contrat **ne promet pas** que le magasin reste utilisable : il passe à l'état « **à rouvrir** » et toute écriture suivante rend `Moteur` (« magasin à rouvrir »). Les lectures déjà ouvertes restent valides ; après fermeture et réouverture, la relecture donne l'état d'avant le commit échoué (ou, si la coupure est survenue après la durabilité, l'état après : jamais un état intermédiaire). Un échec de taille hors borne (§4.1) ou de validation (`BaseObsolete`…) n'est pas une erreur d'E/S : le magasin reste utilisable.
4. **Corruption** : détectée par le CRC-32 de chaque enregistrement encadré (journal, configs, instantanés) et par les vérifications de §4.1 à §4.3, jamais par un `panic!`. La table `fiches` (octets opaques, sans encadrement) n'est protégée que par les sommes de contrôle de pages de `redb`, pas par le CRC du format. Une entrée de journal corrompue rend `Corrompu` à la lecture de cette entrée ; l'état courant (`configs`, `fiches`) reste lisible tant que ses propres enregistrements sont valides.
5. **Isolation** : lecteurs concurrents sur instantanés (M2) ; un seul écrivain. Un lecteur ne bloque pas l'écrivain.
6. **Mémoire bornée** : cache de pages réglé par `OptionsMagasin::cache_octets` ; le magasin ne garde pas les configs en mémoire entre deux appels.
7. **Pas de secret** : en J1 aucune donnée stockée n'est secrète (les identifiants restent dans l'environnement, catalogue §6.8) ; le contrat n'ajoute aucun chiffrement.
8. **Pas de verrouillage entre processus** : deux processus ne peuvent pas ouvrir le même fichier ; le second reçoit `Moteur`.

## 7. Prêt pour Raft (BRIEF-TECH-8)

- Le journal est une suite `(index, terme)`, `index` sans trou à partir de 1, `terme` 0 en J1. Les entrées sont **auto-suffisantes** : l'horodatage vient de l'appelant et fait partie du contenu répliqué (aucune lecture d'horloge à l'application).
- L'état est une fonction pure de la suite d'entrées : `EtatApplique::appliquer` (aucun accès au disque, aucune horloge, aucun hasard). Le magasin l'utilise pour valider un commit, et le futur applicateur de Raft l'utilisera pour appliquer une entrée acceptée.
- L'encodage est déterministe et identique sur toutes les machines (M5), donc les entrées peuvent être comparées et hachées octet par octet.
- La version de format est en tête de chaque enregistrement : une entrée écrite en version 1 reste identifiable après une migration (WP812).
- Les index secondaires (`versions`) sont dérivés du journal : ils se reconstruisent en rejouant les entrées (S1 les inclut).

## 8. Exigences couvertes

| Identifiant | Où |
|---|---|
| `BRIEF-SIG-3` | `NouveauCommit` (auteur, heure, message), `journal`, `detail_commit` (la différence), `lire_version` (relecture à n'importe quel commit) |
| `RFC8342-5.1.3-MUST-2` | une config par équipement, enregistrée par le magasin (le datastore « running » de l'outil pour cet équipement) |
| `RFC8342-5.1.3-MUST-1` | invariants M1 et M2 : la config lue est toujours un état complet entre deux commits ; la validité de l'arbre est vérifiée en amont (M2, M4) |
| `NSO-TXN-ROLLBACK-01` | l'équivalent fonctionnel de la trace de retour que NSO range à chaque commit : chaque entrée garde la différence, donc son inverse (`Difference::inverse`) ; l'usage (retour en arrière) est en J2 (WP213) |
| `BRIEF-TECH-7` | aucun type `redb` dans une signature publique (contrôle `done_when`) |
| `BRIEF-TECH-8` | §7 |

## 9. Choix, écarts et points ouverts

**Choix non évidents**

1. API synchrone, `Magasin: Send + Sync`, `&self` partout (spec).
2. `EtatApplique` (pur, en mémoire) définit l'application d'une entrée ; `valider_commit` et le rejeu l'utilisent, pour que S1 soit vrai par construction.
3. `decoder_resume` : `journal()` ne reçoit pas de schémas, il doit donc pouvoir lire le résumé d'une entrée sans décoder ses différences. L'en-tête de l'entrée contient la liste des équipements touchés avant les changements.
4. Le CRC-32 est écrit à la main (pas de nouvelle dépendance) ; les index et les sommes de contrôle ne protègent pas contre une attaque, seulement contre la corruption.
5. Une `Difference` vide est une écriture (la version avance).
6. Pas de variante d'erreur de plus que la spec ; `ErreurStockage` ne dérive que `Debug` (`ErreurDonnees` n'est pas forcément comparable).

**Questions (reprises dans le rapport)**

1. **Schéma d'un changement de config** : le texte de la spec donne `Config { equipement, base, difference }` sans schéma ; c'est suffisant parce que la `Difference` de `nos-data` porte son schéma (`Difference::schema`, `empreinte_schema`). Aucun écart.
2. **Vérifié dans WP102 (`d128917`)** : `Difference::depuis_changements(schema, Vec<Changement>)` existe ; `SousArbre::chemin()` donne le chemin absolu ; `definir_feuille`, `definir_texte`, `creer` et `placer` créent les ancêtres (table §7 de WP102) ; l'invariant I14 garantit `Valeur::depuis_lexical(n, &v.canonique()) == Ok(v)` (le format s'appuie dessus, §4.5 et §4.6) ; `Difference` a une égalité d'ensembles (ordre ignoré, même empreinte), donc `CommitEnregistre`, `EntreeJournal` et `DetailCommit` dérivent `PartialEq` ; `diff` traite les nœuds marqués « défaut » comme ordinaires, donc l'appelant (M5) passe par `forme_reduite` **avant** `diff` (le magasin ne conserve pas la marque). Plus aucune hypothèse non garantie.
3. **Table `versions` ajoutée** aux quatre tables de la spec (`journal`, `configs`, `fiches`, `meta`), pour tenir « la relecture d'une version ne lit pas tout le journal » (WP117) et le filtre par équipement.
4. **`EquipementInconnu`** est rendue pour un changement de config sur un équipement sans fiche : le texte de la spec ne précise pas où cette variante sert. Choix strict (un `Config` sans `Fiche` préalable est refusé).
5. **Changement de schéma d'un équipement** : hors J1 (migration : WP812). En attendant, la séquence atomique `[Fiche None, Fiche Some, Config base None]` du §2 le permet sans changer le contrat. À confirmer, ou ajouter une variante `ConfigComplete` (modification du contrat).
6. **Limite de taille** : voir §4.1 (mesure `L` sans encadrement, borne `u32::MAX` incluse) ; le dépassement rend `EspaceInsuffisant` (pas de variante dédiée).
7. **Instantané tous les 16 commits** : valeur par défaut de départ ; le banc de J2 (WP218) la réglera.
8. **Ajouts à la liste de la spec** (LIBRE) : `OptionsMagasin::cache_octets`, `Magasin::options`, `TransactionEcriture::numero`, `Instantane::equipements` n'existe pas (non demandé), `EtatApplique`, `decoder_resume`, `encoder_config` / `decoder_config`, `somme_controle`, `impl FournisseurSchemas for Arc<ContexteYang>`, constantes de tables.
9. **Exigences RFC 8342 §5 et §5.1** : les identifiants `RFC8342-5` et `RFC8342-5.1` n'existent pas dans `connaissances/exigences/rfc/RFC8342.md` ; seuls `RFC8342-5.1.3-MUST-1` et `-2` y sont (cités ici).

**Complexités** : `lire_config` O(taille de la config) ; `valider_commit` O(taille des différences + taille de la config décodée pour chaque équipement modifié) ; `journal` O(nombre de commits rendus) ; `lire_version` O(taille de la config × (1 + différences rejouées ≤ intervalle − 1)).

> **Précision de l'orchestrateur (2026-11-10, relecture du contrat WP105)** : un changement
> `Config { base: None }` dont la différence est **vide**, sur un équipement qui n'a pas de config, **crée une config
> vide** : `lire_config` rend ensuite `Some` (arbre vide) avec pour version le numéro du commit, et `equipements()`
> contient l'identifiant. C'est le cas du premier `sync-from` d'un équipement dont la configuration est vide. Hors de
> ce cas, M4 et M5 n'envoient pas de différence vide.

> **Précisions de l'orchestrateur (2026-11-10, relectures de WP116 et WP117)** :
> 1. L'intervalle d'instantanés est enregistré dans la table `meta` à la **création** du magasin (clé
>    `intervalle_instantanes`, u64 petit-boutiste). À l'ouverture d'un magasin existant, la valeur enregistrée fait
>    foi (écriture des balises et `reconstruire_depuis_journal`) ; celle des options ne sert qu'à la création.
> 2. Dans une entrée du journal, le bloc de changements de **chaque équipement** est précédé de sa longueur en
>    octets (u32 petit-boutiste), pour qu'un lecteur puisse sauter les équipements qui ne le concernent pas sans
>    les décoder (lecture de l'historique d'un équipement quand un commit touche des équipements de schémas
>    différents).
