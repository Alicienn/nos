# bench/ : mesures de performance

Ce dossier porte les objectifs chiffrés du brief, les scénarios de mesure et les résultats.
Les mesures de J0 portent sur l'**outillage** (le simulateur d'équipements de `nos-testkit`) :
elles ne disent rien des performances du produit. Les mesures du produit s'y ajoutent jalon par

## Contenu

- `objectifs.yaml` : les 13 objectifs du brief (`id`, `description`, `mesure`, `seuil`, `unite`, `sens`, `jalon`).
- `scenarios/petit.yaml` : mesures rejouées à chaque fusion (moins de 2 minutes). `scenarios/gros.yaml` : mêmes types à plus grande échelle, chaque nuit (moins de 30 minutes).
- `resultats/` : voir `resultats/README.md`.

## Format

Scénario : clé `mesures`, liste de `{id, type, parametres, repetitions}`. Types de J0 :
`demarrage_flotte` et `memoire_flotte` (`nombre`, `lignes`), `traitement_get_config` et
`traitement_edit_config` (`lignes`). Chaque mesure fait une répétition de chauffe non comptée,
puis `repetitions` échantillons.

Résultats : `profile`, `machine`, `commit`, `mesures` (`id`, `unite`, `sens`, `echantillons`),
triées par `id`. Pas de date : deux écritures du même contenu donnent les mêmes octets.

## Commandes

```sh
cargo run --release -p nos-testkit --bin nos-bench -- --petit
cargo run --release -p nos-testkit --bin nos-bench -- --gros --machine banc-1
```

Options : `--scenarios`, `--sortie` (défaut `bench/resultats/local/<profile>.yaml`),
`--reference` (défaut : `bench/resultats/j<N>/<profile>.yaml` au plus grand `N`),
`--machine` (défaut : variable `NOS_BENCH_MACHINE`, sinon le nom d'hôte), `--commit`.

Codes de sortie : 0 aucun recul (ou aucune référence), 1 recul, 2 usage ou erreur, 3 référence
incompatible.

## Règle des 5 %

Les médianes sont comparées à la référence. Un écart strictement supérieur à 5 % dans le mauvais
sens, ou une mesure disparue, est un recul et bloque la fusion. La référence doit venir de la
**même machine** et du même profile, sinon code 3 : la CI doit utiliser un exécuteur dédié, toujours le même.
