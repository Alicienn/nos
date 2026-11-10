# Traçabilité des exigences (WP012)

Rapport automatique des exigences couvertes et non couvertes. Brief : une exigence MUST non couverte bloque la
fin du jalon qui la concerne.

```
python3 outils/tracabilite/rapport.py --jalon J<N> [--racine <dossier>] [--sortie <fichier.md>]
python3 outils/tracabilite/rapport.py --toutes     [--racine <dossier>] [--sortie <fichier.md>]
```

`--racine` vaut par défaut la racine du dépôt. Sans `--sortie`, le rapport est affiché avant le résumé. Le
résumé tient sur une ligne : `J0 : 57 exigences, 50 couvertes, 4 non applicables, 3 non couvertes dont 2 MUST`.

## Codes de sortie

| Code | Sens |
|---|---|
| 0 | aucune erreur et aucun MUST du périmètre non couvert (`--toutes` : aucune erreur) |
| 1 | au moins un MUST non couvert (`--jalon` seulement), ou une erreur de citation, de spec ou de fichier d'exigences |
| 2 | erreur d'usage : jalon mal formé (J0 à J8), arguments manquants, dossier `connaissances/exigences/` absent |

## Périmètre d'un jalon

Le périmètre de `J<N>` est l'ensemble des identifiants du champ `exigences:` de l'en-tête de **chaque** spec
`agentwork/packages/WP<N>*.md` (le chiffre qui suit `WP` est le jalon). Les références de groupe sont
développées par `outils/exigences/ids.py` (`developper`).

- Une référence NSO de groupe (`NSO-DEVICE`, `NSO-TXN-ROLLBACK`) ne retient que les exigences dont la colonne
  `jalon` est inférieure ou égale à `J<N>` (`après v1.0` n'entre jamais). Un identifiant NSO cité précisément
  entre toujours dans le périmètre.
- Niveau : celui de l'identifiant pour les RFC (`MUST` ou `SHOULD`), `MUST` pour `BRIEF-*` et `NSO-*`.
- Références listées à part (« Références non développées »), sans bloquer : `gNMI-spec` et ses sections, un
  groupe NSO qui n'a pas encore d'exigence, une section ou un intervalle RFC ou brief sans MUST ni SHOULD
  (`RFC6241-8.2` par exemple).
- Une référence invalide, une RFC inconnue ou un identifiant précis inconnu dans une spec est une **erreur**.
- Avec `--jalon`, un périmètre vide (aucune spec `WP<N>*.md`, ou aucune avec un champ `exigences:`) est une
  **erreur** (code 1).
- Une exigence NSO dont la colonne `jalon` n'est ni `J1` à `J8` ni `après v1.0` est une **erreur** (code 1).

## Citations reconnues

Seul un commentaire qui **commence la ligne** compte ; un texte semblable dans une chaîne de caractères est
ignoré.

| Où | Forme |
|---|---|
| Rust : `crates/**/tests/**/*.rs`, `crates/**/src/**/*.rs`, `fuzz/fuzz_targets/*.rs` | commentaire `//` suivi de `exigence: <ID>[, <ID>...]` ou de `exigence-na: <ID> <raison>` |
| Python : `outils/**/test_*.py`, `crates/nos-compat/python/tests/**/*.py` | même chose avec `#` |
| Scénarios : `tests/bout-en-bout/**/*.yaml` | liste `exigences:` à la colonne 0 (`[a, b]` ou liste à tirets) et commentaires `#` |

- Une citation est un identifiant **précis**. Une référence de groupe (`RFC6241-7.5`, `BRIEF-PERF-1..9`) donne
  l'erreur « citation trop large » ; un identifiant absent de `connaissances/exigences/` donne « identifiant
  inconnu » ; une autre forme donne « identifiant invalide ».
- `exigence-na` exige une raison non vide (sinon erreur, et l'exigence reste non couverte). L'exigence passe en
  « non applicable » : elle ne bloque pas, et le rapport donne la raison et l'emplacement pour la validation
  humaine du jalon. Une exigence à la fois citée et déclarée non applicable compte comme couverte.
- `exigence: —` (ou `–`, `-`, `aucune`) dit explicitement qu'un test ne couvre aucune exigence. Admis
  **seulement** dans les fichiers sous `outils/` (ni couverture ni erreur) ; ailleurs (`crates/`, `fuzz/`,
  `tests/`) c'est l'erreur « citation sans exigence » (code 1).
- **Seuls les tests couvrent.** Les citations dans `crates/**/tests/**`, `fuzz/**`, `tests/bout-en-bout/**`,
  `outils/**/test_*.py` et `crates/nos-compat/python/tests/**` couvrent. Une citation dans `crates/**/src/**`
  est lue et contrôlée (identifiant connu et précis) mais ne couvre pas : tout `src/` compte comme code de
  production, les modules `#[cfg(test)]` ne sont pas distingués. L'exigence reste non couverte et le rapport la
  liste aussi sous « Citées seulement dans le code, sans test ».
- Les citations des specs (`agentwork/packages/`), des rapports et de `connaissances/` ne comptent pas.

## Rapport

Markdown sans date, donc identique d'une exécution à l'autre. Rubriques : Résumé, Non couvertes MUST, Non
couvertes SHOULD, Non applicables, Couvertes, Citées seulement dans le code sans test, Références non développées, Erreurs. Les exigences non couvertes
portent le texte (RFC et brief seulement) et les specs qui les citent. Le texte des exigences NSO n'apparaît
jamais. Les couvertes donnent le nombre de citations et les trois premiers emplacements.

## Tests

`python3 -m pytest -q outils/tracabilite` : chaque test fabrique un petit dépôt dans un dossier temporaire et
lance `rapport.py --racine`.
