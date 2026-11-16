# Tests et qualité

La règle du projet : une chose n'est « faite » que si un test le prouve, et si le test de mutation prouve que
ce test sert à quelque chose.

## Les commandes de tous les jours

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash outils/verif-rouge/tests_complets.sh --workspace     # tout le workspace
bash outils/verif-rouge/tests_complets.sh -p nos-data     # une seule crate
cargo test --workspace --doc                              # exemples de la documentation
```

`tests_complets.sh` lance `cargo nextest` en écartant les tests verrouillés encore en attente. Il faut donc
`cargo-nextest` :

```sh
cargo install --locked cargo-nextest
```

Tests Python de la bibliothèque `ncs` :

```sh
pip install pytest grpcio protobuf
bash outils/verif-rouge/tests_complets.sh --py crates/nos-compat/python/tests
```

Tests des outils du dépôt :

```sh
python3 -m pytest -q outils banc/scripts
```

## Les sept types de tests

| Type | Outil | Où |
|---|---|---|
| Unitaires | `cargo nextest` | `crates/*/src` |
| Acceptation (verrouillés) | `cargo nextest` | `crates/*/tests` |
| Propriétés | `proptest` | au moins une par fonction centrale de M2, M4 et M7 |
| Conformité aux RFC | tests cités par exigence | `crates/*/tests`, `tests/bout-en-bout` |
| Équipements de référence | `nos-sim`, Netopeer2, SR OS, Junos, EOS | `banc/` |
| Pannes et solidité | scénarios de panne, `cargo-fuzz`, `cargo-mutants` | `tests/bout-en-bout`, `fuzz/` |

Exemples de propriétés vérifiées :

- appliquer à A la différence entre A et B donne B ;
- créer puis supprimer un service remet la configuration exactement comme avant ;
- le plan est égal à ce qui est envoyé ;
- deux transactions sur des équipements différents ne se bloquent jamais.

## Les seuils

| Mesure | Cœur (M2, M4, M7), sécurité, réplication | Autres modules |
|---|---|---|
| Score du test de mutation | au moins 80 % | au moins 70 % |
| Couverture des lignes | au moins 85 % (M2, M4, M7) | au moins 75 % |
| Recul des mesures de performance | au plus 5 % | au plus 5 % |

```sh
# Couverture
cargo llvm-cov nextest --workspace --json --summary-only --output-path target/couverture.json
python3 outils/ci/seuils.py couverture target/couverture.json

# Mutation, sur les lignes modifiées
cargo mutants --in-diff <fichier.diff>
```

## Tests verrouillés

Les tests d'acceptation sont écrits **avant** le code, par un autre agent que celui qui code. Ils sont
verrouillés : on ne peut ni les modifier, ni les supprimer, ni les désactiver (`#[ignore]`, `#[cfg]` toujours
faux, `todo!()`). Un contrôle automatique le bloque. Si un test verrouillé semble faux, on pose une question,
on ne le contourne pas.

## Traçabilité des exigences

Chaque exigence a un identifiant : `RFC6241-7.2-MUST-3` pour une RFC, `NSO-SERVICE-DELETE-04` pour un
comportement de référence, `BRIEF-SIG-1` pour un engagement du projet. Les exigences sont dans
`connaissances/exigences/`.

Un test cite ce qu'il couvre :

```rust
// exigence: RFC6241-7.2-MUST-3
#[test]
fn edit_config_refuse_une_cible_inconnue() { /* ... */ }
```

Le rapport liste ce qui est couvert et ce qui ne l'est pas. Une exigence MUST non couverte bloque la fin du
jalon.

```sh
python3 outils/tracabilite/rapport.py --jalon J4
python3 outils/tracabilite/rapport.py --toutes
```

## Scénarios de bout en bout

Les scénarios sont des fichiers YAML dans `tests/bout-en-bout/`, un dossier par jalon. Un scénario déclare
ses cibles (le serveur, les équipements), puis une suite d'étapes avec le résultat attendu.

```sh
# Lire et contrôler les scénarios, sans réseau
cargo run -p nos-testkit --bin nos-scenario -- --verifier tests/bout-en-bout/j4_portes

# Les jouer (banc nécessaire pour ceux marqués `banc: true`)
cargo run -p nos-testkit --bin nos-scenario -- --filtre autonome tests/bout-en-bout/j4_portes
```

Codes de sortie de `nos-scenario` : 0 tout a réussi, 1 une attente n'est pas satisfaite, 2 fichier ou
arguments invalides, 3 erreur d'exécution.

## Le banc de test

Le banc monte, avec Containerlab, les équipements de référence et l'outil de comparaison. Il tourne sous
Linux ou WSL2.

```sh
banc/scripts/prerequis.sh j0        # vérifie la machine
banc/scripts/demarrer.sh j0         # monte le banc
banc/scripts/sante.sh j0            # prouve que chaque nœud répond
banc/scripts/arreter.sh j0          # arrête et nettoie
banc/scripts/avec-banc.sh j0 -- <commande...>   # tout d'un coup, arrêt garanti
```

**Aucune image, licence ni secret n'est dans le dépôt.** Les images propriétaires sont chargées à la main par
un humain, et tout passe par des variables d'environnement. Le détail est dans `banc/README.md`.

La topologie `j0-sim` n'utilise que le simulateur du projet (`nos-sim`) : elle ne demande aucune image
propriétaire.

## Les outils de `nos-testkit`

| Binaire | Rôle |
|---|---|
| `nos-sim` | Équipement simulé en NETCONF sur SSH. Léger, lançable par milliers (`--flotte`), avec lenteur et pannes réglables |
| `nos-scenario` | Rejoue les scénarios de bout en bout |
| `nos-compare` | Compare deux captures (configuration, échanges, plan) |
| `nos-conformite` | Lance le kit de conformité d'un profil d'équipement |
| `nos-bench` | Lance les mesures de performance |

## Mesures de performance

```sh
cargo run --release -p nos-testkit --bin nos-bench -- --petit
cargo run --release -p nos-testkit --bin nos-bench -- --gros --machine banc-1
```

Les médianes sont comparées à une référence prise sur la **même machine**. Un recul de plus de 5 % bloque la
fusion. Les objectifs sont dans `bench/objectifs.yaml`, par exemple :

| Objectif | Seuil |
|---|---|
| Vérifier les écarts de 10 000 équipements inchangés | 120 s au plus |
| Surcoût d'une petite transaction | 50 ms au plus |
| Déployer un service sur 500 équipements | 180 s au plus |
| Modifier un paramètre d'un service sur 500 équipements | 30 s au plus |
| Démarrer avec 10 000 équipements | 30 s au plus |

et ne sont jamais commitées.

## Fuzzing

```sh
cargo +nightly fuzz build <cible>
mkdir -p target/fuzz-corpus/<cible>
cargo +nightly fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=60
```

Onze cibles couvrent les lecteurs : XML, JSON, YANG, XPath, trames NETCONF, URI RESTCONF, CLI, gNMI,
templates, méta-données de paquet. Le corpus ne va jamais dans le dépôt. Voir `fuzz/README.md`.

## Intégration continue

| Workflow | Quand | Contenu |
|---|---|---|
| `ci.yml` | chaque PR et chaque fusion | format, Clippy, tests, couverture, mutation du diff, fuzz court, outils, traçabilité, scénarios, petites mesures |
| `nuit.yml` | chaque nuit | mutation complète, fuzz long, grosses mesures, banc |
| `release.yml` | chaque étiquette `v*` | binaires x86_64 et arm64, SBOM, signatures, release en brouillon |

Les mesures et le banc demandent des exécuteurs dédiés (`self-hosted`). Le détail est dans
`outils/ci/README.md`.
