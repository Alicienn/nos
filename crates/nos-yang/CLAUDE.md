# nos-yang (M1)

**Rôle** : Lecture des modèles YANG (libyang 3 via yang3), cachée derrière le contrat de M1.

**Contrat** : `contrats/nos-yang/` (protégé : un WP de contrat dépose sa proposition dans `agentwork/propositions/contrats/`).

## Fichiers

Les fichiers de `src/` sont créés par WP004 (squelette minimal : une ligne `//!`). Le contenu vient des WP suivants : chacun possède des fichiers précis, voir `agentwork/CATALOGUE.md` (§1.6 pour le plan des modules, §2 pour le WP propriétaire de chaque fichier).

- `lib.rs`
- `contexte.rs`
- `schema.rs`
- `bibliotheque.rs`
- `extensions.rs`
- `erreurs.rs`

## Tests

- `tests/*.rs` : tests d'acceptation verrouillés (écrits par les WP `T`) ;
- `tests/prop_*.rs` : tests de propriétés (`proptest`, `failure_persistence: None` dans chaque bloc) ;
- `tests/banc_*.rs` : tests qui ont besoin du banc, exclus du profil nextest par défaut (profil `banc` pour les lancer) ; jamais de `#[ignore]` ;
- `tests/pannes_*.rs` : scénarios de panne ;
- tests unitaires libres dans `src/`.

## Seuils

- mutation (`cargo mutants`) : au moins 70 % (mesuré par `outils/verif-rouge/score_mutants.py`);
- couverture des lignes (`cargo llvm-cov`) : au moins 75 % ;
- recul des mesures de plus de 5 % : fusion bloquée.

## Forme commune des `done_when` (CATALOGUE §1.10)

```sh
cargo fmt --all -- --check
cargo clippy -p nos-yang --all-targets -- -D warnings
cargo nextest run -p nos-yang --no-tests=pass --lib --test <cible>
outils/verif-rouge/tests_complets.sh -p nos-yang
```

Un WP `T` termine par `outils/verif-rouge/rouge.sh -p nos-yang --test <cible>` (le test compile et échoue).

## Règles Rust (brief)

- jamais de `unwrap()` / `expect()` en production, jamais de `#![allow(...)]`, pas de `panic!` sur une donnée externe ;
- `unsafe` n'est permis que dans les liaisons libyang, avec validation humaine ;
- erreurs typées avec `thiserror` (pas d'`anyhow`) ;
- chaque fonction publique est documentée (`missing_docs`) ;
- chaque test cite `// exigence: <ID>` (ou `// exigence-na: <ID> <raison>`) ;
- aucune dépendance hors brief sans question dans le rapport du WP ;
- les `Cargo.toml` sont écrits par WP004 seulement.

## libyang

`yang3` est utilisé avec la fonction `bundled` : libyang 3 est compilée par `cmake`. Prérequis système : compilateur C (`gcc`), `cmake`, `make`. `unsafe` n'est permis que dans les liaisons libyang.

## Prérequis système (banc)

Linux ou WSL2 (BRIEF-TECH-11). Outils : Rust stable (voir `rust-toolchain.toml`) et nightly pour `cargo-fuzz`, `cargo-nextest`, `cargo-mutants`, `cargo-llvm-cov`, `gcc`, `cmake`.
