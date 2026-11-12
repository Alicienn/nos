# Outils communs de vérification (WP004)

Scripts Python (bibliothèque standard) appelés par les `done_when` de tous les WP. Ils travaillent dans le dossier
courant (le dépôt, ou un mini-workspace dans les tests) et marchent avec ou sans `CARGO_TARGET_DIR`.

| Outil | Rôle |
|---|---|
| `rouge.sh -p <crate> --test <nom> [--test <nom>...]` | contrôle de fin des WP `T` : le fichier de tests **compile et échoue** |
| `rouge.sh --py <fichier.py>` | même contrat pour un fichier `pytest` |
| `score_mutants.py <dossier> <seuil>` | score de `cargo mutants` (`<dossier>/mutants.out/`) |
| `mutation_python.py --seuil <n> --tests <tests> <sources>` | même calcul avec `mutmut` pour le code Python |
| `tests_en_attente.py` | écrit `outils/ci/tests_en_attente.txt` (CATALOGUE §1.11) |
| `tests_complets.sh <options nextest>` / `--py <dossier>` | tous les tests, sauf les tests en attente |

## rouge.sh

Étapes : (a) `cargo test -p <crate> --test <nom> --no-run` ; (b) chaque test (`#[test]`, `#[tokio::test]`, fonction
d'un bloc `proptest!`) porte `// exigence: <ID>[, <ID>...]` ou `// exigence-na: <ID> <raison>` dans les 5 lignes
avant son attribut ou dans son corps ; (c) `cargo test ... --no-fail-fast`.

La citation doit être sur sa **propre ligne** de commentaire : une citation sur la ligne du `}` du test précédent
(`} // exigence: X`) n'est pas comptée pour le test suivant, et une citation dans le corps d'un test ne sert pas
au suivant. Un `#[should_panic]` qui panique est « ok » pour libtest, donc compté comme test qui passe (code 1) ;
un test qui s'arrête brutalement (le nombre de résultats diffère du nombre de tests annoncés) donne le code 1.
En Python, un test `xfail` ou sauté est compté comme test qui ne tombe pas (code 1).

| Code | Sens |
|---|---|
| 0 | au moins un test, aucun ne passe, aucun n'est ignoré |
| 1 | un test passe ou est ignoré, ou aucun test (« test trop faible ou ignoré ») |
| 2 | ne compile pas (Python : erreur de syntaxe) |
| 3 | un test sans citation d'exigence (la liste est affichée) |
| 4 | erreur d'usage |

Plusieurs `--test` : le code final est le plus grand. Mode Python : `py_compile`, citations `# exigence:`, puis
`pytest` ; un test passé ou sauté donne le code 1, une erreur de collecte aussi.

## Scores de mutation

`score_mutants.py` : « mutants tués : c / t » ; les délais comptent comme tués, les mutants non viables sont
ignorés ; code 0 si `t > 0` et `c >= seuil % de t`, 1 sinon, 2 si `<dossier>/mutants.out` manque (base de référence
en échec) ou si le seuil est hors de 0..100. `mutation_python.py` distingue tests et sources par leur nom (un
composant `tests`, ou `test_*.py`, `*_test.py`, `conftest.py` = test ; le reste = source), compte les mutants non
vérifiés ou interrompus comme manqués, copie le plus petit dossier commun aux sources et aux tests sous `target/`, écrit
un `pyproject.toml` pour `mutmut` et applique le même calcul. Version attendue : **mutmut 3.x** (installée avec
`pip`, comme `pytest` et `coverage.py`). Python côté `nos-compat` : `grpcio`, `protobuf`, `pytest`, `coverage.py`,
`mutmut` (BRIEF-TECH-16) ; aucune dépendance Cargo.

## Forme commune des `done_when` (CATALOGUE §1.10)

- WP `T` (Rust) : `cargo fmt --all -- --check` ; `cargo clippy -p <crate> --all-targets -- -D warnings` ;
  `outils/verif-rouge/rouge.sh -p <crate> --test <cible>` ; garde `proptest!` sans `failure_persistence: None`.
- WP de code (Rust) : fmt ; clippy `-p` ; `cargo nextest run -p <crate> --no-tests=pass --lib --test <cible>` ;
  `outils/verif-rouge/tests_complets.sh -p <crate>` ; `cargo llvm-cov nextest ... --fail-under-lines <85|75>` ;
  `cargo mutants ... -o target/mutants-<id> ...; python3 outils/verif-rouge/score_mutants.py target/mutants-<id> <80|70>`.
- WP de code (Python) : `pytest`, `coverage`, `mutation_python.py`.
- Toute commande qui lance **tous** les tests d'une crate ou du workspace passe par `tests_complets.sh`
  (`-p <crate>`, `--workspace`, `--profile banc`). Option `--dry-run` : affiche la commande sans la lancer.

## Tests

```sh
python3 -m pytest -q outils/verif-rouge
```

`test_rouge.py` fabrique des mini-workspaces Cargo (compilation réelle, `cargo-nextest` requis) ;
`test_workspace.py` lit les `Cargo.toml` et vérifie les choix techniques du brief.

## `echantillon_mutants.sh` (MVP, décision humaine du 2026-11-12)

Échantillon de mutation de fin de jalon sur le code critique (nos-txn, sécurité, réplication) :
`outils/verif-rouge/echantillon_mutants.sh <crate> <révision de début du jalon> <seuil> [graine] [taille]`.
Environ 50 mutants tirés dans le code changé depuis le début du jalon (`--in-diff`, tranche `--shard k/n`
entrelacée, k = graine mod n), tests de la crate seule. La graine affichée permet de rejouer le tirage.
Remplace, pour le MVP, la mutation complète par paquet ; une passe complète reste due avant la v1.
