# bench/: performance measurements

This folder holds the brief's numeric objectives, the measurement scenarios and the results.
The J0 measurements concern the **tooling** (the device simulator of `nos-testkit`):
they say nothing about the product's performance. Product measurements are added milestone by

## Contents

- `objectifs.yaml`: the 13 objectives of the brief (`id`, `description`, `mesure`, `seuil`, `unite`, `sens`, `jalon`).
- `scenarios/petit.yaml`: measurements replayed at every merge (under 2 minutes). `scenarios/gros.yaml`: the same types at a larger scale, every night (under 30 minutes).
- `resultats/`: see `resultats/README.md`.

## Format

Scenario: key `mesures`, a list of `{id, type, parametres, repetitions}`. J0 types:
`demarrage_flotte` and `memoire_flotte` (`nombre`, `lignes`), `traitement_get_config` and
`traitement_edit_config` (`lignes`). Each measurement does one uncounted warm-up repetition,
then `repetitions` samples.

Results: `profile`, `machine`, `commit`, `mesures` (`id`, `unite`, `sens`, `echantillons`),
sorted by `id`. No date: two writes of the same content give the same bytes.

## Commands

```sh
cargo run --release -p nos-testkit --bin nos-bench -- --small
cargo run --release -p nos-testkit --bin nos-bench -- --bulk --machine banc-1
```

Options: `--scenarios`, `--output` (default `bench/resultats/local/<profile>.yaml`),
`--reference` (default: `bench/resultats/j<N>/<profile>.yaml` with the largest `N`),
`--machine` (default: the `NOS_BENCH_MACHINE` variable, otherwise the host name), `--commit`.

Exit codes: 0 no regression (or no reference), 1 regression, 2 usage or error, 3 incompatible
reference.

## The 5% rule

Medians are compared with the reference. A difference strictly greater than 5% in the wrong
direction, or a measurement that disappeared, is a regression and blocks the merge. The reference must come from the
**same machine** and the same profile, otherwise exit code 3: CI must use a dedicated runner, always the same one.
