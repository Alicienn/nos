# End-to-end scenarios J1 (thin slice) — WP128T

These scenarios describe the expected behavior of `nos-server` on the J0 testbed (SR OS 25.10.R2, Netopeer2, compatibility target).
They are written from the contracts alone (WP107, WP014): until the binary is wired up (WP127, WP128), they are
valid for `--verifier` and **red** at runtime. Targets of WP128.

## Golden rule

**NSO only reads and computes.** It runs `sync-from`, `check-sync`, `compare-config` and `commit dry-run outformat native`
followed by `discard-changes`. It never modifies the SR OS (only the tool and the direct client do). Objects created:
only `nos-j1-*`. No NSO output is copied here: the comparison is done live (`comparer`).

## Prerequisites

1. Testbed started: `testbed/scripts/demarrer.sh j0`, then `eval "$(testbed/scripts/env.sh j0)"` (variables `NOS_BENCH_<NODE>_HOTE` and `_PORT`).
2. Variables from `testbed/README.md` defined (credentials for the SR OS, NSO and Netopeer2); never a password in a file.
3. Variables specific to these scenarios:

| Variable | Role |
|---|---|
| `NOS_J1_SROS_FINGERPRINT`, `NOS_J1_NETOPEER2_FINGERPRINT` | `SHA256:...` fingerprint of the SSH host key (for example `ssh-keyscan` then `ssh-keygen -lf`) |
| `NOS_J1_DATA`, `NOS_J1_CACHE` | data folder and schema cache, **new and outside the repository**, shared by scenarios 01 to 08 (07 reads the history of 01 to 05) |
| `NOS_J1_DATA_NETOPEER2`, `NOS_J1_CACHE_NETOPEER2` | same for scenario 10 |

   Example: `export NOS_J1_DATA=$(mktemp -d) NOS_J1_CACHE=$(mktemp -d) NOS_J1_DATA_NETOPEER2=$(mktemp -d) NOS_J1_CACHE_NETOPEER2=$(mktemp -d)`.
   (absolute paths; they do not depend on the launch folder). A new run requires new folders (`ajouter` of an existing name is refused, code 9).
4. Binary: `cargo build -p nos-server` (the scenario runs `nos-server`; the credentials reach it through the scenario variables).
5. Launch (testkit contract §17: a `programme` runs in the scenario folder, so `fichiers/...` and `profils` are relative to that folder; the launch folder does not matter):
   `cargo run -q -p nos-testkit --bin nos-scenario -- tests/end-to-end/j1_tranche_fine`
   Check without the testbed: `... nos-scenario -- --verifier tests/end-to-end/j1_tranche_fine`.

## Execution order

`00_preparation`, `01_sros_lecture`, `02_sros_creer_interface`, `03_sros_modifier_description`, `04_sros_plan_vide`,
`05_sros_ecart`, `06_sros_valeur_invalide`, `07_sros_historique`, `08_sros_supprimer_interface`, `10_netopeer2_tranche`
(alphabetical order of `nos-scenario` on the folder). There is no `09`. `00` is repeatable; `10` cleans
`nos-j1-eth9` before starting. Temporary folders are never in the repository: check `git status` (no `.yang`).

## Contents

- `fichiers/`: hand-written modification documents (`creer_lo1.xml`, `modifier_description.xml`, `prefixe_invalide.xml`,
  `supprimer_lo1.xml`, `netopeer2_creer.xml`), read filters, direct writes (`*_hors_outil.xml`, `retirer_*`), comparison rules.
- `profils/netopeer2/profile.yaml`: TEST profile for Netopeer2, not published as a supported profile (global option `--profiles`).

## Points to confirm on the testbed (WP128)

These points cannot be verified without the testbed or the binary; any gap is to be fixed in the scenario, not masked.

- `capturer_sous` on `programme` and current folder: fixed by testkit contract §17 (complete standard output; scenario folder). The engine must be up to date.
- Passwords go through `variables` citing `${NOS_BENCH_...}` (§17.3), never in plain text.
- The Netopeer2 profile (candidate, recognition via `ietf-interfaces`).
- Comparison paths: `<configure>` root on both sides.
