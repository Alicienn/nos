# Outils J9 de passage en anglais (`nos-rename` et `nos-english-check`)

Mode d'emploi de référence issu du contrat `WP901` (sections 4, 5 et 6). Les deux projets Rust sont **autonomes** (hors workspace Cargo racine, tableau `[workspace]` vide, aucun code partagé) et se lancent via leurs scripts dédiés.

---

## 1. Construction et lancement

Les lanceurs compilent automatiquement en mode `--release` dans `${NOS_TOOLS_TARGET:-$HOME/nos-target}/` si le binaire est absent ou si les sources ont changé, puis exécutent le binaire avec les mêmes arguments sans rien écrire dans le dépôt :

- **Outil de renommage (`nos-rename`)** :
  ```bash
  outils/anglais/bin/rename.sh <sous-commande> [options]
  ```
  Projet : `outils/anglais/rename/` (dossier cible `anglais-rename`).
  Dépendances : `syn` (`full`, `visit`, `extra-traits`), `proc-macro2` (`span-locations`), `walkdir`, `serde` (`derive`), `serde_json` (`tempfile` en test).

- **Outil de contrôle et de textes (`nos-english-check`)** :
  ```bash
  outils/anglais/bin/english-check.sh <sous-commande> [options]
  ```
  Projet : `outils/anglais/checks/` (dossier cible `anglais-checks`).
  Dépendances : `syn` (`full`, `visit`, `extra-traits`), `proc-macro2` (`span-locations`), `walkdir`, `serde` (`derive`), `serde_json`, `sha2` (`tempfile` en test).

### Options communes

| Option | Défaut | Description |
|---|---|---|
| `--root <dossier>` | `.` | Racine du dépôt ou du dossier à analyser |
| `--include <chemin>` | `crates`, `fuzz`, `tests`, `profils`, `bench`, `banc`, `deploiement`, `demo` | Racine d'analyse (répétable ; si aucune racine par défaut n'existe sous `--root`, analyse `--root`) |
| `--format tsv\|json` | `tsv` | Format de sortie |
| `--out <fichier>` | sortie standard | Fichier de sortie |
| `-h`, `--help` | — | Affiche l'usage (code `0`) |

Dossiers toujours ignorés par défaut : `target/`, `.git/`, `outils/`, `agentwork/`, `connaissances/`.

### Codes de retour

| Code | Signification |
|---|---|
| `0` | Succès, aucun constat / aucune violation |
| `1` | Constat ou violation (collision, mot-clé, ambiguïté, table périmée, règle `R1`–`R5`, échec `check-comments-only` ou `detect-french`) |
| `2` | Erreur d'usage (sous-commande/option inconnue, fichier TSV ou `exceptions.txt` mal formé avec fichier et ligne) |
| `3` | Fichier Rust non analysable par `syn` / `proc-macro2` (chemin affiché sur la sortie d'erreur) |
| `4` | Erreur d'entrée-sortie (ou erreur git) |

---

## 2. Formats des fichiers (`outils/anglais/data/`)

Tous les fichiers TSV sont en **UTF-8**, fins de ligne **LF**, colonnes séparées par une **tabulation** (`\t`), **sans en-tête** ; les lignes vides et les lignes commençant par `#` sont ignorées. Échappements dans une cellule : `\t`, `\n`, `\\`.

| Fichier | Colonnes | Rôle |
|---|---|---|
| `words.tsv` | `word`, `count`, `example_idents` | Mots extraits des identifiants (`inventory --words`) |
| `lexicon.tsv` | `fr`, `en`, `flags` | Mot français → mot anglais ; `flags` vide ou `same` |
| `glossary.tsv` | `fr`, `en`, `kinds` | Identifiant français → identifiant anglais (`kinds` facultatif) |
| `files.tsv` | `old_path`, `new_path`, `alias` | Renommage de fichiers/dossiers (`alias` facultatif : `ancien->nouveau`) |
| `strings.tsv` | `text`, `translation`, `flags`, `locations` | Chaînes extraites (`text` et `translation` décodés) |
| `public-surface.tsv` | `kind`, `fr`, `en`, `where` | Noms visibles de l'extérieur (`--preset`) |
| `exceptions.txt` | `<glob_chemin>:<mot>  # raison` | Exceptions de `detect-french` (`*:exigence` pour tout le dépôt) |
| `serde-keys.tsv` | `file`, `container`, `kind`, `old_ident`, `new_ident`, `old_key`, `new_key`, `source`, `traits` | Clés de sérialisation modifiées par les renommages |

---

## 3. Sous-commandes de `nos-rename`

- **`inventory [--lexicon <lexicon.tsv>] [--only-french] [--words] [--paths] [--with-occurrences]`**
  - Parcourt les `.rs` des racines (jetons `Ident` de `proc-macro2`, macros comprises, classés par `syn`).
  - Colonnes : `ident`, `kinds` (liste triée parmi `fn`, `method`, `struct`, `enum`, `variant`, `field`, `trait`, `type`, `const`, `static`, `mod`, `macro`, `local`, `param`, `test`, `generic`, `lifetime`, `label`, `ref`), `count`, `files`, `french` (`yes`, `no`, `unknown`), `first_location` (`chemin:ligne:colonne`). `ref` = jamais déclaré dans les racines (jamais renommé).
  - `--only-french` : ne garde que `french=yes` (hors `ref`).
  - `--words` : produit `words.tsv`.
  - `--paths` : liste fichiers et dossiers (`path`, `kind` `file`|`dir`, `french`).
  - `--with-occurrences` : ajoute `occurrence\t<ident>\t<chemin>:<ligne>:<colonne>` (JSON : champ `occurrences`).

- **`check-collisions --glossary <glossary.tsv>`**
  - Règles : `C1` clé `fr` en double ; `C2` `en` mot-clé Rust 2024 (`gen` inclus) ou hors ASCII `[A-Za-z_][A-Za-z0-9_]*` ; `C3` collision dans une même portée (crate, module, type conteneur pour champs/variantes/méthodes sur tous ses blocs `impl`, fonction pour locaux/paramètres), y compris contre un nom déjà anglais ; `C4` valeur `en` aussi clé `fr` ; `C5` casse de `en` différente de `fr`.
  - Colonnes : `rule`, `fr_a`, `fr_b`, `en`, `scope`, `files`. Code `1` si au moins une ligne est émise.

- **`apply --glossary <glossary.tsv> [--files <files.tsv>] [--dry-run] [--report <fichier>] [--serde-keys-out <fichier>] [--specs <dossier>] [--done <fichier>]`**
  - Planifie tout en mémoire puis écrit en tout ou rien, en conservant mise en forme et commentaires non concernés.
  - Remplace : jetons `Ident` (hors `ref`, `r#nom` garde `r#`), captures implicites des macros de format / `tracing` / `#[error("...")]`, références `` `...` `` et liens intra-doc dans commentaires et `#[doc = "..."]`, modules (`mod nom;`, `nom.rs`, `nom/`), cibles et entrées `Cargo.toml`, `#[path = "..."]`.
  - `--files` : renomme fichiers/dossiers et remplace références (mot entier) et `alias` dans littéraux Rust, YAML, JSON, TOML, Markdown, shell et specs.
  - `--specs` (défaut `agentwork/packages`) + `--done` : réécrit `inputs`, `outputs`, `owns`, `locked_tests`, `done_when` et `Verify:` des specs non terminées.
  - Écrit `--report` (`file`, `kind`, `old`, `new`, `count`) et `serde-keys.tsv` à côté du glossaire (sauf `--dry-run` ou `--serde-keys-out`). Relit chaque `.rs` modifié par `syn::parse_file` (annulation totale et code `3` en cas d'échec). Idempotent au second passage.

- **`serde-keys --glossary <glossary.tsv>`**
  - Sans modifier les fichiers, produit `serde-keys.tsv` pour les champs/variantes renommés des types dérivant `Serialize` ou `Deserialize`.
  - `source` : `ident`, `rename_all:<style>`, `rename:<littéral>` (`old_key == new_key`), ou `alias:<littéral>`. Liste les `impl Serialize`/`Deserialize` manuelles sur la sortie d'erreur.

- **`rewrite-data --serde-keys <serde-keys.tsv> --files <motif>... [--values] [--dry-run] [--report <fichier>]`**
  - Réécrit `old_key` → `new_key` en position de clé uniquement dans les YAML, JSON et TOML choisis (format et commentaires préservés).
  - `--values` : réécrit aussi les valeurs scalaires entières égales à l'`old_key` d'une ligne `variant`.
  - Clé ambiguë (plusieurs `new_key` ou conflit avec `rename:`) : ignorée, listée sur stderr, code `1`. Rapport : `file:line`, `kind` (`key`|`value`), `old`, `new`. Jamais sur des données YANG.

---

## 4. Sous-commandes de `nos-english-check`

- **`extract-strings [--preset <public-surface.tsv>] [--data <motif>...]`**
  - Écrit `strings.tsv` trié par `text` (valeurs décodées, `translation` vide hors `--preset`).
  - Drapeaux triés : `data`, `format`, `ident-like`, `log`, `path-like`, `preset`, `serde-attr`, `test`.
  - Exclut `b"..."`, `'c'`, chaînes sans lettre, `include_str!`, `include_bytes!`, `env!`, `option_env!`, `concat!`, `cfg`, `cfg_attr`, `path`, `link`, `extern`, `#[doc = "..."]`.
  - `--data` : valeurs de chaîne YAML/JSON (pas les clés), emplacement `chemin:ligne`.

- **`apply-strings --table <strings.tsv> [--dry-run] [--require-all]`**
  - Valide d'abord avec `check-table`. Traductions vides ignorées avec avertissement (ou code `1` avec `--require-all`).
  - Vérifie à chaque emplacement que le littéral décodé vaut `text` (sinon table périmée : code `1`), puis remplace en conservant la forme (`"..."`, `r#"..."#`, valeur YAML/JSON unique sur sa ligne). Tout ou rien.

- **`check-table --table <strings.tsv>`**
  - Contrôle les lignes à `translation` non vide : `R1` mêmes marqueurs de format (implicites dans l'ordre, nommés/positionnels réordonnables) ; `R2` même nombre de `\n` ; `R3` mêmes blancs de début et de fin ; `R4` `` `...` ``, `--option` et `<repère>` conservés ; `R5` aucune tabulation ni `\r` / retour non échappé.
  - Sortie : `line`, `rule`, `text`, `translation`. Code `1` si violation.

- **`check-substrings --table <strings.tsv> [--min-len <n>]`** (défaut `4`)
  - Toute chaîne `test` ou `data` contenue dans un message source (ni `test` ni `data`) doit voir sa traduction contenue dans la traduction du message (sensible à la casse).
  - Sortie : `test_text`, `test_translation`, `message_text`, `message_translation`. Code `1` si violation.

- **`check-comments-only <base> [--repo <dossier>] [--path <préfixe>]... [--min-comment-ratio <f>] [--max-comment-ratio <f>]`** ou **`--old-dir <dossier> --new-dir <dossier> [--path ...]`**
  - Prouve que seuls les commentaires ont changé (`.rs` : jetons `proc-macro2` hors commentaires et `#[doc = "..."]`, doc-tests ```` ``` ```` identiques sauf lignes `//` ; `.yaml`/`.yml`/`.toml`/`.sh`/`.py`/`Makefile`/`Dockerfile` : hors `#` sauf `#!` ; `.xml`/`.tmpl` : hors `<!-- -->`).
  - Refuse ajout, suppression ou renommage de fichier. Vérifie la conservation du multiensemble des identifiants d'exigences, `RFC<n>`, `WP<n>`, URL et mots-clés `exigence:`, `exigence-na:`, `SAFETY:`, ainsi que le rapport de lignes de commentaire (`0.9` à `1.3` si ≥ 5 lignes).
  - Sortie : `path`, `reason`, `old_line`, `new_line`.

- **`detect-french [--lexicon <lexicon.tsv>] [--exceptions <exceptions.txt>] [--scope idents,strings,comments,text,paths] [--exclude <motif>]...`**
  - Signale les mots français (lexique hors `same`, liste fermée intégrée, lettres accentuées françaises), hors identifiants d'exigences, URL, lignes `exigence:` seules et `exceptions.txt`.
  - Sortie : `location`, `scope`, `word`, `suggestion`, `context` (≤ 80 car.). Code `1` si au moins un mot est signalé.
