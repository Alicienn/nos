# Noms visibles de l'extérieur : propositions pour la relecture

Fichier de travail du jalon J9. Chaque ligne de `public-surface.tsv` apparaît ici avec une colonne « Décision » vide pour la relecture humaine (écrire `ok` ou le nom à retenir). Rien ici n'est fixé tant que l'humain n'a pas relu.

Colonne « État » : `appliqué` = le nom anglais est déjà dans le code et aucun nom français ne reste ; `à appliquer` = le nom français est encore dans le code ; `identique` = pas de changement.


## Noms des programmes (`binary-name`)

Les six programmes de `nos-server` et `nos-testkit`. Seul `nos-conformite` change : le mot « conformité » est français.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `nos-bench` | `nos-bench` | `bench/README.md:28` | identique | |
| `nos-compare` | `nos-compare` | `crates/nos-testkit/CLAUDE.md:25` | identique | |
| `nos-conformite` | `nos-conformance` | `crates/nos-testkit/CLAUDE.md:27` | à appliquer | ok |
| `nos-scenario` | `nos-scenario` | `crates/nos-testkit/CLAUDE.md:24` | identique | |
| `nos-server` | `nos-server` | `testbed/scripts/serveur-j4.sh:19` | identique | |
| `nos-sim` | `nos-sim` | `testbed/README.md:52` | identique | |

## Options de la ligne de commande hors ligne (`cli-offline`)

Options de `nos-server` (et des autres programmes). Pas encore appliquées : c'est le travail de WP906 (chaînes) et de WP905/WP930 (scripts).

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `--cache-schemas` | `--schema-cache` | `bench/scenarios/j1_petite_transaction.py:159` | à appliquer | |
| `--config` | `--config` | `testbed/scripts/serveur-j4.sh:105` | identique | |
| `--delai-confirmation` | `--confirm-timeout` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--delai-decision` | `--decision-timeout` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--delai-preparation` | `--prepare-timeout` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--delai-verrou` | `--lock-timeout` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--donnees` | `--data` | `bench/scenarios/j1_petite_transaction.py:159` | à appliquer | |
| `--metriques` | `--metrics` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--metriques-fichier` | `--metrics-file` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--otlp` | `--otlp` | `crates/nos-north/src/commands.rs:3496` | identique | |
| `--paquets` | `--packages` | `crates/nos-server/src/assembly.rs:3490` | à appliquer | |
| `--parallelisme` | `--parallelism` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `--profils` | `--profiles` | `bench/scenarios/j1_petite_transaction.py:159` | à appliquer | |
| `--substitut` | `--service-substitute` | `crates/nos-server/src/config.rs:1208` | à appliquer | |

## Mots de la CLI interactive (SSH) (`cli-interactive`)

Mots propres à NOS. Les mots `profil` et `identifiants` viennent du complément J8 (commande `device ... profil`).

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `grappe statut` | `cluster status` | `crates/nos-north/src/commands.rs:1048` | à appliquer | |
| `identifiants` | `credentials` | `crates/nos-devices/src/identifiers.rs:321` | à appliquer | |
| `mise-a-jour lancer` | `update start` | `crates/nos-north/src/commands.rs:1048` | à appliquer | |
| `profil` | `profile` | `crates/nos-connect/src/openconfig.rs:1189` | à appliquer | |
| `service lister` | `service list` | `crates/nos-north/src/commands.rs:5636` | à appliquer | |
| `servir` | `serve` | `testbed/scripts/serveur-j4.sh:105` | à appliquer | |
| `transaction appliquer` | `transaction apply` | `crates/nos-north/src/commands.rs:3444` | à appliquer | |
| `transaction plan` | `transaction plan` | `crates/nos-north/src/commands.rs:3443` | identique | |
| `utilisateur lister` | `user list` | `crates/nos-north/src/commands.rs:6299` | à appliquer | |

## Clés des fichiers YAML et valeurs d'énumération (`yaml-key`)

Clés déjà renommées dans le code et dans les fichiers de données par le passage J9 (liste produite par `serde-keys` sur l'arbre d'avant J9). Les valeurs en majuscule initiale (par exemple `Relocate`) sont des valeurs d'énumération.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `Deplacer` | `Relocate` | `crates/nos-connect/src/subscriptions.rs:596` | à appliquer | |
| `Fixer` | `Fix` | `crates/nos-compat/src/python_bridge.rs:8` | appliqué | |
| `Ignorer` | `Ignore` | `crates/nos-connect/src/openconfig.rs:1352` | appliqué | |
| `Restreindre` | `Restrict` | `crates/nos-connect/src/openconfig.rs:48` | appliqué | |
| `activee_par_defaut` | `activated_by_default` | `crates/nos-server/src/config.rs:105` | appliqué | |
| `admettre_profils_communautaires` | `admit_community_profiles` | `crates/nos-server/src/assembly.rs:1931` | à appliquer | |
| `adresse` | `address` | `crates/nos-server/src/assembly.rs:1664` | à appliquer | |
| `alarmes` | `alarms` | `crates/nos-compat/yang/nos-alarmes-compat.yang:1` | à appliquer | |
| `ancien` | `old` | `crates/nos-store/src/format.rs:771` | à appliquer | |
| `appliquer` | `apply` | `crates/nos-testkit/src/conformance.rs:944` | à appliquer | |
| `arret` | `stopping` | `crates/nos-server/src/config.rs:225` | à appliquer | |
| `attendu` | `expected` | `crates/nos-testkit/src/bench.rs:1391` | à appliquer | |
| `attributs_ignores` | `ignored_attributes` | `crates/nos-testkit/src/comparison.rs:84` | à appliquer | |
| `audit` | `audit` | `testbed/config/j7.yaml:33` | identique | |
| `authentification` | `authentication` | `crates/nos-server/src/config.rs:311` | à appliquer | |
| `autorite` | `authority` | `crates/nos-server/src/config.rs:74` | à appliquer | |
| `autorite_clients` | `client_authority` | `crates/nos-server/src/config.rs:251` | à appliquer | |
| `battement_ms` | `heartbeat_ms` | `testbed/config/j8.yaml:40` | appliqué | |
| `cache_schemas` | `schema_cache` | `crates/nos-north/src/commands.rs:1160` | à appliquer | |
| `certificat` | `certificate` | `crates/nos-server/src/assembly.rs:5412` | à appliquer | |
| `certificat_client` | `client_certificate` | `crates/nos-server/src/config.rs:253` | à appliquer | |
| `chemin` | `path` | `crates/nos-connect/src/errors.rs:40` | à appliquer | |
| `chemins_paquets` | `package_paths` | `crates/nos-server/src/config.rs:194` | à appliquer | |
| `chemins_recherche` | `search_paths` | `crates/nos-connect/src/profile.rs:448` | à appliquer | |
| `cle` | `key` | `crates/nos-server/src/assembly.rs:1720` | à appliquer | |
| `cle_hote` | `host_key` | `crates/nos-server/src/config.rs:268` | à appliquer | |
| `cles` | `keys` | `crates/nos-testkit/src/bench.rs:1525` | à appliquer | |
| `cli` | `cli` | `testbed/config/j4.yaml:9` | identique | |
| `commande` | `command` | `crates/nos-server/src/assembly.rs:8624` | à appliquer | |
| `commande_redemarrage` | `restart_command` | `crates/nos-server/src/config.rs:153` | appliqué | |
| `commit_confirme` | `confirmed_commit` | `crates/nos-connect/src/netconf_client.rs:116` | à appliquer | |
| `connexion` | `connection` | `crates/nos-server/src/config.rs:217` | à appliquer | |
| `connexion_s` | `connection_s` | `crates/nos-connect/src/profile.rs:2117` | à appliquer | |
| `connexions_max` | `max_connections` | `testbed/config/j8.yaml:52` | appliqué | |
| `creer` | `create` | `crates/nos-server/src/assembly.rs:63` | à appliquer | |
| `curseur` | `cursor` | `crates/nos-store/src/history_log.rs:624` | à appliquer | |
| `datastore_cible` | `target_datastore` | `crates/nos-connect/src/profile.rs:247` | à appliquer | |
| `delai_nouvel_essai_s` | `retry_delay_s` | `crates/nos-server/src/config.rs:107` | appliqué | |
| `delai_s` | `timeout_s` | `crates/nos-connect/src/profile.rs:1917` | à appliquer | |
| `delai_session_jsonrpc_s` | `jsonrpc_session_timeout_s` | `crates/nos-server/src/config.rs:257` | à appliquer | |
| `delais` | `timeouts` | `crates/nos-connect/src/gnmi.rs:3357` | à appliquer | |
| `delais_s` | `timeouts_s` | `crates/nos-server/src/config.rs:204` | à appliquer | |
| `depart` | `departure` | `crates/nos-connect/src/openconfig.rs:1188` | à appliquer | |
| `depot_git` | `git_repository` | `crates/nos-connect/src/profile.rs:2000` | à appliquer | |
| `donnees` | `data` | `testbed/scripts/serveur-j4.sh:90` | à appliquer | |
| `duree_cache_s` | `cache_duration_s` | `crates/nos-server/src/config.rs:26` | à appliquer | |
| `duree_ms` | `duration_ms` | `crates/nos-testkit/src/conformance.rs:335` | à appliquer | |
| `ecarts_direct` | `direct_drifts` | `crates/nos-server/src/config.rs:181` | à appliquer | |
| `echecs_avant_en_echec` | `failures_before_failed` | `crates/nos-server/src/config.rs:236` | appliqué | |
| `ecriture_s` | `write_s` | `tests/bout-en-bout/j0_banc/05_dry_run_nso_rejoue.yaml:111` | à appliquer | |
| `election_max_ms` | `election_max_ms` | `testbed/config/j8.yaml:42` | identique | |
| `election_min_ms` | `election_min_ms` | `testbed/config/j8.yaml:41` | identique | |
| `empreinte` | `fingerprint` | `crates/nos-server/src/assembly.rs:642` | à appliquer | |
| `equipements` | `devices` | `crates/nos-server/src/assembly.rs:642` | à appliquer | |
| `equipements_migres` | `migrated_devices` | `crates/nos-store/src/migration.rs:33` | appliqué | |
| `espaces_de_noms` | `namespaces` | `crates/nos-connect/src/profile.rs:522` | à appliquer | |
| `etapes` | `steps` | `crates/nos-testkit/src/bin/nos-scenario.rs:220` | à appliquer | |
| `exclure` | `exclude` | `crates/nos-connect/src/profile.rs:197` | à appliquer | |
| `explication` | `explanation` | `crates/nos-connect/src/errors.rs:255` | à appliquer | |
| `famille` | `family` | `crates/nos-connect/src/openconfig.rs:455` | à appliquer | |
| `file_commits` | `commit_queue` | `crates/nos-server/src/config.rs:751` | à appliquer | |
| `filtres_lecture` | `read_filters` | `crates/nos-connect/src/profile.rs:260` | à appliquer | |
| `flotte` | `fleet` | `bench/README.md:18` | à appliquer | |
| `fonction` | `function` | `crates/nos-connect/src/errors.rs:334` | à appliquer | |
| `fonctionnalites` | `features` | `crates/nos-connect/src/profile.rs:245` | à appliquer | |
| `grappe` | `cluster` | `testbed/config/j8.yaml:29` | à appliquer | |
| `id_noeud` | `node_id` | `testbed/config/j8.yaml:30` | appliqué | |
| `ignorer` | `ignore` | `crates/nos-testkit/src/comparison.rs:80` | à appliquer | |
| `inclure` | `include` | `crates/nos-connect/src/profile.rs:196` | à appliquer | |
| `initiale_s` | `initial_s` | `crates/nos-server/src/config.rs:232` | appliqué | |
| `invalide` | `invalid` | `crates/nos-testkit/src/bin/nos-scenario.rs:19` | à appliquer | |
| `kit_conformite` | `conformance_kit` | `crates/nos-connect/src/profile.rs:638` | à appliquer | |
| `limite_memoire_mio` | `memory_limit_mib` | `crates/nos-server/src/config.rs:206` | appliqué | |
| `limites` | `limits` | `crates/nos-server/src/config.rs:24` | à appliquer | |
| `listes` | `lists` | `crates/nos-testkit/src/sim_behaviors.rs:596` | à appliquer | |
| `listes_feuilles` | `leaf_lists` | `crates/nos-testkit/src/sim_behaviors.rs:605` | appliqué | |
| `listes_ordonnees` | `ordered_lists` | `crates/nos-testkit/src/comparison.rs:82` | à appliquer | |
| `lots_faits` | `done_batches` | `crates/nos-store/src/migration.rs:31` | appliqué | |
| `lots_total` | `total_batches` | `crates/nos-store/src/migration.rs:32` | appliqué | |
| `marque` | `brand` | `crates/nos-connect/src/profil_genere.rs:14` | à appliquer | |
| `memoire_max_mio` | `max_memory_mib` | `testbed/config/j8.yaml:51` | appliqué | |
| `metriques` | `metrics` | `crates/nos-north/src/commands.rs:3455` | à appliquer | |
| `mise_a_jour` | `update` | `crates/nos-server/CLAUDE.md:18` | à appliquer | |
| `mises_a_jour` | `updates` | `crates/nos-testkit/src/bench.rs:1557` | à appliquer | |
| `mode_defauts` | `defaults_mode` | `crates/nos-connect/src/profile.rs:258` | à appliquer | |
| `mode_par_defaut` | `default_mode` | `crates/nos-server/src/config.rs:111` | appliqué | |
| `modele` | `model` | `crates/nos-connect/src/gnmi.rs:1007` | à appliquer | |
| `motifs_sensibles` | `sensitive_patterns` | `crates/nos-connect/src/profile.rs:530` | à appliquer | |
| `nacm` | `nacm` | `testbed/config/j7.yaml:29` | identique | |
| `ned_id_profils` | `ned_id_profiles` | `crates/nos-server/src/config.rs:200` | à appliquer | |
| `netconf` | `netconf` | `testbed/config/j4.yaml:10` | identique | |
| `niveau_support` | `support_level` | `crates/nos-connect/src/profile.rs:238` | à appliquer | |
| `nom` | `name` | `crates/nos-connect/src/errors.rs:215` | à appliquer | |
| `nom_commun` | `common_name` | `crates/nos-server/src/config.rs:559` | appliqué | |
| `nouveau` | `new` | `crates/nos-store/src/audit.rs:133` | à appliquer | |
| `nouvelle_session` | `new_session` | `crates/nos-server/src/config.rs:219` | à appliquer | |
| `octets` | `bytes` | `crates/nos-testkit/src/bin/nos-sim.rs:219` | à appliquer | |
| `operation_par_defaut` | `default_operation` | `crates/nos-connect/src/netconf_client.rs:544` | à appliquer | |
| `operations_ignorees` | `ignored_operations` | `crates/nos-testkit/src/comparison.rs:86` | à appliquer | |
| `operations_non_supportees` | `unsupported_operations` | `crates/nos-connect/src/profile.rs:526` | à appliquer | |
| `option_erreur_par_defaut` | `default_error_option` | `crates/nos-server/src/config.rs:113` | appliqué | |
| `ordre` | `order` | `crates/nos-connect/src/errors.rs:217` | à appliquer | |
| `ordre_listes` | `list_order` | `crates/nos-connect/src/profile.rs:524` | à appliquer | |
| `origine` | `origin` | `crates/nos-testkit/src/bench.rs:1521` | à appliquer | |
| `paquets` | `packages` | `testbed/README.md:30` | à appliquer | |
| `parallelisme` | `parallelism` | `crates/nos-server/src/assembly.rs:2011` | à appliquer | |
| `parallelisme_max` | `max_parallelism` | `testbed/config/j8.yaml:53` | appliqué | |
| `particularites` | `quirks` | `crates/nos-connect/src/profile.rs:263` | à appliquer | |
| `plafond_s` | `cap_s` | `crates/nos-server/src/config.rs:234` | appliqué | |
| `point_de_service` | `service_point` | `crates/nos-server/src/assembly.rs:2600` | appliqué | |
| `portes` | `listeners` | `crates/nos-compat/proto/pont_python.proto:485` | à appliquer | |
| `profil` | `profile` | `crates/nos-server/src/assembly.rs:15` | à appliquer | |
| `profils` | `profiles` | `testbed/config/j5.yaml:18` | à appliquer | |
| `raison` | `reason` | `crates/nos-testkit/src/bench.rs:285` | à appliquer | |
| `rappels_simultanes` | `simultaneous_callbacks` | `crates/nos-server/src/config.rs:208` | à appliquer | |
| `reconnaissance` | `recognition` | `crates/nos-connect/src/profile.rs:240` | à appliquer | |
| `registre_profils` | `profile_registry` | `crates/nos-server/src/config.rs:321` | à appliquer | |
| `regles` | `rules` | `crates/nos-server/src/assembly.rs:3430` | à appliquer | |
| `regles_certificat` | `certificate_rules` | `crates/nos-server/src/config.rs:255` | à appliquer | |
| `relance` | `relaunch` | `crates/nos-server/src/config.rs:210` | à appliquer | |
| `remplacements` | `replacements` | `crates/nos-testkit/src/conformance.rs:880` | appliqué | |
| `repertoire_etat` | `state_directory` | `crates/nos-server/src/config.rs:196` | à appliquer | |
| `reponse_s` | `response_s` | `crates/nos-connect/src/profile.rs:2118` | à appliquer | |
| `requete` | `request` | `crates/nos-server/src/assembly.rs:1436` | à appliquer | |
| `requetes_par_session_jsonrpc` | `jsonrpc_requests_per_session` | `crates/nos-server/src/config.rs:279` | à appliquer | |
| `restconf` | `restconf` | `testbed/config/j4.yaml:3` | identique | |
| `retour_a_vide` | `return_to_empty` | `crates/nos-testkit/src/conformance.rs:948` | à appliquer | |
| `reussi` | `succeeded` | `crates/nos-testkit/src/bin/nos-scenario.rs:18` | à appliquer | |
| `sens` | `direction` | `crates/nos-testkit/src/bench.rs:68` | à appliquer | |
| `serveur` | `server` | `crates/nos-server/src/assembly.rs:159` | à appliquer | |
| `socket_controle` | `control_socket` | `crates/nos-server/src/config.rs:763` | à appliquer | |
| `statut` | `status` | `crates/nos-store/src/migration.rs:34` | à appliquer | |
| `strategie_ecriture` | `write_strategy` | `crates/nos-connect/src/profile.rs:630` | à appliquer | |
| `substitut` | `service_substitute` | `crates/nos-connect/src/gnmi.rs:2161` | à appliquer | |
| `suppression` | `deletion` | `crates/nos-connect/src/profile.rs:253` | à appliquer | |
| `suppressions` | `deletions` | `crates/nos-testkit/src/conformance.rs:878` | à appliquer | |
| `taille_lot` | `batch_size` | `crates/nos-store/src/migration.rs:35` | appliqué | |
| `taille_max_mio` | `max_size_mib` | `crates/nos-server/src/config.rs:275` | à appliquer | |
| `utilisateur` | `user` | `crates/nos-server/src/assembly.rs:1153` | à appliquer | |
| `vagues` | `waves` | `crates/nos-server/src/config.rs:187` | à appliquer | |
| `valeur` | `value` | `crates/nos-testkit/src/bench.rs:39` | à appliquer | |
| `valider_avant_commit` | `validate_before_commit` | `crates/nos-connect/src/profile.rs:251` | à appliquer | |
| `verrouiller` | `acquire_lock` | `crates/nos-connect/src/netconf_client.rs:2286` | à appliquer | |
| `version_ncs_emulee` | `emulated_ncs_version` | `crates/nos-server/src/config.rs:198` | à appliquer | |
| `versions_logiciel` | `software_versions` | `crates/nos-connect/src/profile.rs:236` | à appliquer | |

## Variables d'environnement `NOS_*` (`env-var`)

Toutes les variables `NOS_*` qui contiennent encore un mot français. Les variables de test (`NOS_WP...T_*`) ne sont lues que par les tests.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `NOS_AUTRE` | `NOS_OTHER` | `crates/nos-testkit/tests/scenario.rs:1197` | à appliquer | |
| `NOS_BAC_NETTOYAGE_ENFANT` | `NOS_SANDBOX_CLEANUP_CHILD` | `crates/nos-services/tests/sandbox.rs:423` | à appliquer | |
| `NOS_BANC_ASKPASS_SECRET` | `NOS_BENCH_ASKPASS_SECRET` | `testbed/scripts/commun.sh:109` | à appliquer | ok |
| `NOS_BANC_EOS_AUTORITE` | `NOS_BENCH_EOS_AUTHORITY` | `crates/nos-connect/tests/banc_eos.rs:12` | à appliquer | ok |
| `NOS_BANC_EOS_CLI` | `NOS_BENCH_EOS_CLI` | `crates/nos-connect/tests/banc_eos.rs:15` | à appliquer | ok |
| `NOS_BANC_EOS_EMPREINTE` | `NOS_BENCH_EOS_FINGERPRINT` | `crates/nos-connect/tests/banc_eos.rs:11` | à appliquer | ok |
| `NOS_BANC_EOS_HOTE` | `NOS_BENCH_EOS_HOST` | `crates/nos-connect/tests/banc_eos.rs:8` | à appliquer | ok |
| `NOS_BANC_EOS_IMAGE` | `NOS_BENCH_EOS_IMAGE` | `testbed/scripts/j5/demarrer.sh:20` | à appliquer | ok |
| `NOS_BANC_EOS_INTERFACE_ACCES` | `NOS_BENCH_EOS_ACCESS_INTERFACE` | `crates/nos-connect/tests/banc_eos.rs:13` | à appliquer | ok |
| `NOS_BANC_EOS_INTERFACE_L3` | `NOS_BENCH_EOS_INTERFACE_L3` | `crates/nos-connect/tests/banc_eos.rs:13` | à appliquer | ok |
| `NOS_BANC_EOS_MOT_DE_PASSE` | `NOS_BENCH_EOS_PASSWORD` | `testbed/scripts/j5/demarrer.sh:20` | à appliquer | ok |
| `NOS_BANC_EOS_NOM_TLS` | `NOS_BENCH_EOS_TLS_NAME` | `crates/nos-connect/tests/banc_eos.rs:10` | à appliquer | ok |
| `NOS_BANC_EOS_PORT` | `NOS_BENCH_EOS_PORT` | `crates/nos-connect/tests/banc_eos.rs:9` | à appliquer | ok |
| `NOS_BANC_EOS_UTILISATEUR` | `NOS_BENCH_EOS_USER` | `testbed/scripts/j5/demarrer.sh:20` | à appliquer | ok |
| `NOS_BANC_DELAI` | `NOS_BENCH_TIMEOUT` | `testbed/README.md:37` | à appliquer | ok |
| `NOS_BANC_DELAI_SROS` | `NOS_BENCH_SROS_TIMEOUT` | `testbed/README.md:37` | à appliquer | ok |
| `NOS_BANC_J5_ASKPASS` | `NOS_BENCH_J5_ASKPASS` | `testbed/scripts/j5/verifier.sh:21` | à appliquer | ok |
| `NOS_BANC_J5_EOS_GNMI_PORT` | `NOS_BENCH_J5_EOS_GNMI_PORT` | `testbed/scripts/j5/env.sh:18` | à appliquer | ok |
| `NOS_BANC_J5_EOS_HOTE` | `NOS_BENCH_J5_EOS_HOST` | `testbed/scripts/j5/env.sh:17` | à appliquer | ok |
| `NOS_BANC_J5_DELAI` | `NOS_BENCH_J5_TIMEOUT` | `testbed/scripts/j5/verifier.sh:7` | à appliquer | ok |
| `NOS_BANC_J5_GNMI_CA` | `NOS_BENCH_J5_GNMI_CA` | `testbed/scripts/j5/env.sh:21` | à appliquer | ok |
| `NOS_BANC_J5_NETOPEER2_HOTE` | `NOS_BENCH_J5_NETOPEER2_HOST` | `testbed/scripts/j5/env.sh:19` | à appliquer | ok |
| `NOS_BANC_J5_NETOPEER2_PORT` | `NOS_BENCH_J5_NETOPEER2_PORT` | `testbed/scripts/j5/env.sh:20` | à appliquer | ok |
| `NOS_BANC_J5_NSO_HOTE` | `NOS_BENCH_J5_NSO_HOST` | `testbed/scripts/j5/env.sh:12` | à appliquer | ok |
| `NOS_BANC_J5_SROS_HOTE` | `NOS_BENCH_J5_SROS_HOST` | `testbed/scripts/j5/env.sh:13` | à appliquer | ok |
| `NOS_BANC_J5_SROS_PORT` | `NOS_BENCH_J5_SROS_PORT` | `testbed/scripts/j5/env.sh:14` | à appliquer | ok |
| `NOS_BANC_J5_JUNOS_HOTE` | `NOS_BENCH_J5_JUNOS_HOST` | `testbed/scripts/j5/env.sh:15` | à appliquer | ok |
| `NOS_BANC_J5_JUNOS_PORT` | `NOS_BENCH_J5_JUNOS_PORT` | `testbed/scripts/j5/env.sh:16` | à appliquer | ok |
| `NOS_BANC_NETOPEER2_HOTE` | `NOS_BENCH_NETOPEER2_HOST` | `testbed/scripts/env.sh:16` | à appliquer | ok |
| `NOS_BANC_NETOPEER2_IMAGE` | `NOS_BENCH_NETOPEER2_IMAGE` | `testbed/README.md:35` | à appliquer | ok |
| `NOS_BANC_NETOPEER2_MOT_DE_PASSE` | `NOS_BENCH_NETOPEER2_PASSWORD` | `testbed/README.md:34` | à appliquer | ok |
| `NOS_BANC_NETOPEER2_PORT` | `NOS_BENCH_NETOPEER2_PORT` | `testbed/scripts/env.sh:17` | à appliquer | ok |
| `NOS_BANC_NETOPEER2_UTILISATEUR` | `NOS_BENCH_NETOPEER2_USER` | `testbed/README.md:34` | à appliquer | ok |
| `NOS_BANC_NOS_SERVER_IMAGE` | `NOS_BENCH_NOS_SERVER_IMAGE` | `testbed/topologies/j8.clab.yml:13` | à appliquer | ok |
| `NOS_BANC_NOS_SIM_HOTE` | `NOS_BENCH_NOS_SIM_HOST` | `testbed/scripts/env.sh:19` | à appliquer | ok |
| `NOS_BANC_NOS_SIM_PORT` | `NOS_BENCH_NOS_SIM_PORT` | `testbed/scripts/env.sh:20` | à appliquer | ok |
| `NOS_BANC_SIM_IMAGE` | `NOS_BENCH_SIM_IMAGE` | `testbed/topologies/j8-sim.clab.yml:10` | à appliquer | ok |
| `NOS_BANC_SROS` | `NOS_BENCH_SROS` | `testbed/README.md:31` | à appliquer | ok |
| `NOS_BANC_SROS_EMPREINTE` | `NOS_BENCH_SROS_FINGERPRINT` | `crates/nos-connect/tests/banc_sros.rs:6` | à appliquer | ok |
| `NOS_BANC_SROS_HOTE` | `NOS_BENCH_SROS_HOST` | `testbed/scripts/env.sh:14` | à appliquer | ok |
| `NOS_BANC_SROS_IMAGE` | `NOS_BENCH_SROS_IMAGE` | `testbed/README.md:31` | à appliquer | ok |
| `NOS_BANC_SROS_KNOWN_HOSTS` | `NOS_BENCH_SROS_KNOWN_HOSTS` | `crates/nos-connect/tests/banc_sros.rs:7` | à appliquer | ok |
| `NOS_BANC_SROS_LICENCE` | `NOS_BENCH_SROS_LICENSE` | `testbed/README.md:32` | à appliquer | ok |
| `NOS_BANC_SROS_MOT_DE_PASSE` | `NOS_BENCH_SROS_PASSWORD` | `testbed/README.md:33` | à appliquer | ok |
| `NOS_BANC_SROS_PORT` | `NOS_BENCH_SROS_PORT` | `testbed/scripts/env.sh:15` | à appliquer | ok |
| `NOS_BANC_SROS_UTILISATEUR` | `NOS_BENCH_SROS_USER` | `testbed/README.md:33` | à appliquer | ok |
| `NOS_BANC_JUNOS_COMMANDE_HORS_BANDE` | `NOS_BENCH_JUNOS_OUT_OF_BAND_COMMAND` | `crates/nos-connect/tests/banc_junos.rs:7` | à appliquer | ok |
| `NOS_BANC_JUNOS_COMMANDE_NETTOYAGE` | `NOS_BENCH_JUNOS_CLEANUP_COMMAND` | `crates/nos-connect/tests/banc_junos.rs:7` | à appliquer | ok |
| `NOS_BANC_JUNOS_EMPREINTE` | `NOS_BENCH_JUNOS_FINGERPRINT` | `crates/nos-connect/tests/banc_junos.rs:6` | à appliquer | ok |
| `NOS_BANC_JUNOS_HOTE` | `NOS_BENCH_JUNOS_HOST` | `crates/nos-connect/tests/banc_junos.rs:4` | à appliquer | ok |
| `NOS_BANC_JUNOS_IMAGE` | `NOS_BENCH_JUNOS_IMAGE` | `testbed/scripts/j5/demarrer.sh:19` | à appliquer | ok |
| `NOS_BANC_JUNOS_KNOWN_HOSTS` | `NOS_BENCH_JUNOS_KNOWN_HOSTS` | `crates/nos-connect/tests/banc_junos.rs:6` | à appliquer | ok |
| `NOS_BANC_JUNOS_MOT_DE_PASSE` | `NOS_BENCH_JUNOS_PASSWORD` | `testbed/scripts/j5/demarrer.sh:19` | à appliquer | ok |
| `NOS_BANC_JUNOS_PORT` | `NOS_BENCH_JUNOS_PORT` | `crates/nos-connect/tests/banc_junos.rs:4` | à appliquer | ok |
| `NOS_BANC_JUNOS_UTILISATEUR` | `NOS_BENCH_JUNOS_USER` | `testbed/scripts/j5/demarrer.sh:19` | à appliquer | ok |
| `NOS_BENCH_NOS_MOT_DE_PASSE` | `NOS_BENCH_NOS_PASSWORD` | `bench/scenarios/j8/README.md:19` | à appliquer | |
| `NOS_BENCH_NOS_UTILISATEUR` | `NOS_BENCH_NOS_USER` | `bench/scenarios/j8/README.md:19` | à appliquer | |
| `NOS_CACHE_SCHEMAS` | `NOS_SCHEMA_CACHE` | `testbed/scripts/serveur-j4.sh:88` | à appliquer | |
| `NOS_CLE_MAITRESSE` | `NOS_MASTER_KEY` | `bench/scenarios/j2_mesure_transaction.py:164` | à appliquer | |
| `NOS_CLE_MAITRESSE_FICHIER` | `NOS_MASTER_KEY_FILE` | `crates/nos-devices/src/errors.rs:200` | à appliquer | |
| `NOS_DELAI_CONFIRMATION` | `NOS_CONFIRM_TIMEOUT` | `crates/nos-server/src/config.rs:1321` | à appliquer | |
| `NOS_DELAI_DECISION` | `NOS_DECISION_TIMEOUT` | `crates/nos-server/src/config.rs:1315` | à appliquer | |
| `NOS_DELAI_PREPARATION` | `NOS_PREPARE_TIMEOUT` | `crates/nos-server/src/config.rs:1309` | à appliquer | |
| `NOS_DELAI_VERROU` | `NOS_LOCK_TIMEOUT` | `crates/nos-server/src/config.rs:1333` | à appliquer | |
| `NOS_DONNEES` | `NOS_DATA` | `testbed/scripts/serveur-j4.sh:88` | à appliquer | |
| `NOS_J1_DATA` | `NOS_J1_DATA` | `tests/bout-en-bout/j1_tranche_fine/01_sros_lecture.yaml:7` | à appliquer | |
| `NOS_J1_DATA_NETOPEER2` | `NOS_J1_DATA_NETOPEER2` | `tests/bout-en-bout/j1_tranche_fine/10_netopeer2_tranche.yaml:7` | à appliquer | |
| `NOS_J1_NETOPEER2_FINGERPRINT` | `NOS_J1_NETOPEER2_FINGERPRINT` | `tests/bout-en-bout/j1_tranche_fine/10_netopeer2_tranche.yaml:12` | à appliquer | |
| `NOS_J1_SROS_FINGERPRINT` | `NOS_J1_SROS_FINGERPRINT` | `tests/bout-en-bout/j1_tranche_fine/00_preparation.yaml:13` | à appliquer | |
| `NOS_J2_KEY_MASTER` | `NOS_J2_MASTER_KEY` | `tests/bout-en-bout/j2_tout_ou_rien/00_preparation.yaml:13` | à appliquer | |
| `NOS_J2_DATA` | `NOS_J2_DATA` | `tests/bout-en-bout/j2_tout_ou_rien/00_preparation.yaml:10` | à appliquer | |
| `NOS_J2_CHILD` | `NOS_J2_CHILD` | `crates/nos-north/tests/commandes_j2.rs:103` | à appliquer | |
| `NOS_J2_NETOPEER2_FINGERPRINT` | `NOS_J2_NETOPEER2_FINGERPRINT` | `tests/bout-en-bout/j2_tout_ou_rien/00_preparation.yaml:21` | à appliquer | |
| `NOS_J2_SIM01_FINGERPRINT` | `NOS_J2_SIM01_FINGERPRINT` | `testbed/scripts/serveur-j4.sh:32` | à appliquer | |
| `NOS_J2_SIM01_HOST` | `NOS_J2_SIM01_HOST` | `testbed/scripts/serveur-j4.sh:38` | à appliquer | |
| `NOS_J2_SIM02_FINGERPRINT` | `NOS_J2_SIM02_FINGERPRINT` | `testbed/scripts/serveur-j4.sh:32` | à appliquer | |
| `NOS_J2_SIM02_HOST` | `NOS_J2_SIM02_HOST` | `testbed/scripts/serveur-j4.sh:40` | à appliquer | |
| `NOS_J2_SIM03_HOST` | `NOS_J2_SIM03_HOST` | `testbed/topologies/j2-flotte.yaml:17` | à appliquer | |
| `NOS_J2_SIM04_HOST` | `NOS_J2_SIM04_HOST` | `testbed/topologies/j2-flotte.yaml:23` | à appliquer | |
| `NOS_J2_SIM05_HOST` | `NOS_J2_SIM05_HOST` | `testbed/topologies/j2-flotte.yaml:29` | à appliquer | |
| `NOS_J2_SIM07_HOST` | `NOS_J2_SIM07_HOST` | `testbed/topologies/j2-flotte.yaml:35` | à appliquer | |
| `NOS_J2_SIM_FINGERPRINT` | `NOS_J2_SIM_FINGERPRINT` | `testbed/scripts/serveur-j4.sh:33` | à appliquer | |
| `NOS_J2_SROS_FINGERPRINT` | `NOS_J2_SROS_FINGERPRINT` | `testbed/scripts/serveur-j4.sh:35` | à appliquer | |
| `NOS_J3_KEY_MASTER` | `NOS_J3_MASTER_KEY` | `tests/bout-en-bout/j3_services/README.md:72` | à appliquer | |
| `NOS_J3_CONTAINER_NSO` | `NOS_J3_CONTAINER_NSO` | `tests/bout-en-bout/j3_services/README.md:74` | à appliquer | |
| `NOS_J3_DATA` | `NOS_J3_DATA` | `tests/bout-en-bout/j3_services/README.md:71` | à appliquer | |
| `NOS_J3_MODELS_NCS` | `NOS_J3_NCS_MODELS` | `tests/bout-en-bout/j3_services/README.md:65` | à appliquer | |
| `NOS_J3_COUNT` | `NOS_J3_COUNT` | `tests/bout-en-bout/j3_services/README.md:73` | à appliquer | |
| `NOS_J3_PACKAGES` | `NOS_J3_PACKAGES` | `testbed/topologies/j3-services-sim.clab.yml:29` | à appliquer | |
| `NOS_J3_PORT_CUT` | `NOS_J3_CUT_PORT` | `testbed/topologies/j3-services-sim.clab.yml:55` | à appliquer | |
| `NOS_J3_PORT_SILENT` | `NOS_J3_SILENT_PORT` | `testbed/topologies/j3-services-sim.clab.yml:56` | à appliquer | |
| `NOS_J3_SERVER` | `NOS_J3_SERVER` | `tests/bout-en-bout/j3_services/preparer.sh:14` | à appliquer | |
| `NOS_J3_SIM_FINGERPRINT` | `NOS_J3_SIM_FINGERPRINT` | `tests/bout-en-bout/j3_services/README.md:70` | à appliquer | |
| `NOS_J3_SIM_HOST` | `NOS_J3_SIM_HOST` | `tests/bout-en-bout/j3_services/README.md:67` | à appliquer | |
| `NOS_J3_SROS_FINGERPRINT` | `NOS_J3_SROS_FINGERPRINT` | `tests/bout-en-bout/j3_services/README.md:70` | à appliquer | |
| `NOS_J4_KEY_MASTER` | `NOS_J4_MASTER_KEY` | `tests/bout-en-bout/j4_portes/README.md:56` | à appliquer | |
| `NOS_J4_DATA` | `NOS_J4_DATA` | `tests/bout-en-bout/j4_portes/README.md:56` | à appliquer | |
| `NOS_J4_DIR` | `NOS_J4_DIRECTORY` | `testbed/config/j4.yaml:6` | à appliquer | |
| `NOS_J4_FINGERPRINT_CERT_CLIENT` | `NOS_J4_CLIENT_CERT_FINGERPRINT` | `testbed/scripts/certificats-j4.sh:44` | à appliquer | |
| `NOS_J4_FINGERPRINT_CLI` | `NOS_J4_CLI_FINGERPRINT` | `testbed/scripts/certificats-j4.sh:43` | à appliquer | |
| `NOS_J4_FINGERPRINT_NETCONF` | `NOS_J4_NETCONF_FINGERPRINT` | `testbed/scripts/certificats-j4.sh:42` | à appliquer | |
| `NOS_J4_PASSWORD_ADMIN` | `NOS_J4_ADMIN_PASSWORD` | `testbed/scripts/serveur-j4.sh:89` | à appliquer | |
| `NOS_J4_PASSWORD_WRONG` | `NOS_J4_WRONG_PASSWORD` | `tests/bout-en-bout/j4_portes/06_comparaison_nso.yaml:20` | à appliquer | |
| `NOS_J4_PROFILES` | `NOS_J4_PROFILES` | `tests/bout-en-bout/j4_portes/README.md:56` | à appliquer | |
| `NOS_J4_SYNC_OPTIONAL` | `NOS_J4_SYNC_OPTIONAL` | `testbed/scripts/serveur-j4.sh:25` | à appliquer | |
| `NOS_J4_VAR_SROS_PASSWORD` | `NOS_J4_VAR_SROS_PASSWORD` | `testbed/scripts/serveur-j4.sh:37` | à appliquer | |
| `NOS_J4_VAR_SROS_USER` | `NOS_J4_VAR_SROS_USER` | `testbed/scripts/serveur-j4.sh:36` | à appliquer | |
| `NOS_J5_EOS_CONTAINER` | `NOS_J5_EOS_CONTAINER` | `tests/bout-en-bout/j5_multi/README.md:56` | à appliquer | |
| `NOS_J5_EOS_FINGERPRINT_CLI` | `NOS_J5_EOS_CLI_FINGERPRINT` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:53` | à appliquer | |
| `NOS_J5_EOS_FINGERPRINT_TLS` | `NOS_J5_EOS_TLS_FINGERPRINT` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:27` | à appliquer | |
| `NOS_J5_EOS_NAME_TLS` | `NOS_J5_EOS_TLS_NAME` | `tests/bout-en-bout/j5_multi/07_kit_conformite_trois_profils.yaml:40` | à appliquer | |
| `NOS_J5_KEY_MASTER` | `NOS_J5_MASTER_KEY` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:14` | à appliquer | |
| `NOS_J5_DATA` | `NOS_J5_DATA` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:11` | à appliquer | |
| `NOS_J5_TOKEN` | `NOS_J5_TOKEN` | `tests/bout-en-bout/j5_multi/07_kit_conformite_trois_profils.yaml:18` | à appliquer | |
| `NOS_J5_SROS_FINGERPRINT` | `NOS_J5_SROS_FINGERPRINT` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:17` | à appliquer | |
| `NOS_J5_SROS_FINGERPRINT_CLI` | `NOS_J5_SROS_CLI_FINGERPRINT` | `tests/bout-en-bout/j5_multi/02_bgp_trois_marques.yaml:38` | à appliquer | |
| `NOS_J5_JUNOS_FINGERPRINT` | `NOS_J5_JUNOS_FINGERPRINT` | `tests/bout-en-bout/j5_multi/00_preparation.yaml:22` | à appliquer | |
| `NOS_J5_JUNOS_FINGERPRINT_CLI` | `NOS_J5_JUNOS_CLI_FINGERPRINT` | `tests/bout-en-bout/j5_multi/02_bgp_trois_marques.yaml:45` | à appliquer | |
| `NOS_J6_DIR` | `NOS_J6_DIRECTORY` | `testbed/scripts/serveur-j6.sh:7` | à appliquer | |
| `NOS_J6_STATE` | `NOS_J6_STATE` | `testbed/config/j6-pannes.yaml:33` | à appliquer | |
| `NOS_J6_PACKAGES` | `NOS_J6_PACKAGES` | `testbed/config/j6-pannes.yaml:31` | à appliquer | |
| `NOS_J6_PACKAGES_TEST` | `NOS_J6_TEST_PACKAGES` | `testbed/config/j6-pannes.yaml:32` | à appliquer | |
| `NOS_J6_PORT_METRICS` | `NOS_J6_PORT_METRICS` | `testbed/scripts/serveur-j6.sh:18` | à appliquer | |
| `NOS_J7_PASSWORD_ADMIN` | `NOS_J7_ADMIN_PASSWORD` | `tests/bout-en-bout/j7_exploitation/E01_nacm_ecriture_refusee.yaml:13` | à appliquer | |
| `NOS_J8_CAPTURE_OBJECTIVES` | `NOS_J8_CAPTURE_OBJECTIVES` | `tests/bout-en-bout/j8_echelle/04_objectifs_du_brief.yaml:22` | à appliquer | |
| `NOS_J8_CAPTURE_SMALL` | `NOS_J8_CAPTURE_SMALL` | `tests/bout-en-bout/j8_echelle/05_petit_volume_sans_recul.yaml:14` | à appliquer | |
| `NOS_J8_LEADER_ADDRESS` | `NOS_J8_LEADER_ADDRESS` | `tests/bout-en-bout/j8_echelle/01_grappe_lectures_coherentes.yaml:68` | à appliquer | |
| `NOS_J8_LEADER_FINGERPRINT` | `NOS_J8_LEADER_FINGERPRINT` | `tests/bout-en-bout/j8_echelle/02_mise_a_jour_sous_charge.yaml:24` | à appliquer | |
| `NOS_J8_LEADER_HOST` | `NOS_J8_LEADER_HOST` | `tests/bout-en-bout/j8_echelle/01_grappe_lectures_coherentes.yaml:13` | à appliquer | |
| `NOS_J8_LEADER_HTTP_PORT` | `NOS_J8_LEADER_HTTP_PORT` | `tests/bout-en-bout/j8_echelle/01_grappe_lectures_coherentes.yaml:14` | à appliquer | |
| `NOS_J8_LEADER_SSH_PORT` | `NOS_J8_LEADER_SSH_PORT` | `tests/bout-en-bout/j8_echelle/02_mise_a_jour_sous_charge.yaml:21` | à appliquer | |
| `NOS_J8_PASSWORD` | `NOS_J8_PASSWORD` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:14` | à appliquer | |
| `NOS_J8_N1_FINGERPRINT` | `NOS_J8_N1_FINGERPRINT` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:36` | à appliquer | |
| `NOS_J8_N1_HOST` | `NOS_J8_N1_HOST` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:11` | à appliquer | |
| `NOS_J8_N2_FINGERPRINT` | `NOS_J8_N2_FINGERPRINT` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:43` | à appliquer | |
| `NOS_J8_N2_HOST` | `NOS_J8_N2_HOST` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:18` | à appliquer | |
| `NOS_J8_N3_FINGERPRINT` | `NOS_J8_N3_FINGERPRINT` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:50` | à appliquer | |
| `NOS_J8_N3_HOST` | `NOS_J8_N3_HOST` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:25` | à appliquer | |
| `NOS_J8_PAIR4_ADDRESS` | `NOS_J8_PAIR4_ADDRESS` | `tests/bout-en-bout/j8_echelle/03_certificat_refuse.yaml:29` | à appliquer | |
| `NOS_J8_FOLLOWER_HOST` | `NOS_J8_FOLLOWER_HOST` | `tests/bout-en-bout/j8_echelle/01_grappe_lectures_coherentes.yaml:20` | à appliquer | |
| `NOS_J8_FOLLOWER_HTTP_PORT` | `NOS_J8_FOLLOWER_HTTP_PORT` | `tests/bout-en-bout/j8_echelle/01_grappe_lectures_coherentes.yaml:21` | à appliquer | |
| `NOS_J8_USER` | `NOS_J8_USER` | `tests/bout-en-bout/j8_echelle/00_preparation.yaml:13` | à appliquer | |
| `NOS_J8_VALUE_LOAD` | `NOS_J8_LOAD_VALUE` | `tests/bout-en-bout/j8_echelle/02_mise_a_jour_sous_charge.yaml:39` | à appliquer | |
| `NOS_MDP` | `NOS_PASSWORD` | `crates/nos-connect/src/gnmi.rs:99` | à appliquer | |
| `NOS_MDP_EOS1` | `NOS_PASSWORD_EOS1` | `crates/nos-connect/src/gnmi.rs:99` | à appliquer | |
| `NOS_MDP_EXEMPLE` | `NOS_EXAMPLE_PASSWORD` | `crates/nos-connect/src/netconf_client.rs:42` | à appliquer | |
| `NOS_METRIQUES` | `NOS_METRICS` | `crates/nos-server/src/config.rs:1338` | à appliquer | |
| `NOS_METRIQUES_FICHIER` | `NOS_METRICS_FILE` | `crates/nos-server/src/config.rs:1350` | à appliquer | |
| `NOS_MODELES_NCS` | `NOS_NCS_MODELS` | `crates/nos-compat/src/errors.rs:70` | à appliquer | |
| `NOS_MOT_DE_PASSE` | `NOS_PASSWORD` | `testbed/scripts/j5/demarrer.sh:19` | à appliquer | |
| `NOS_OTLP_ENDPOINT` | `NOS_OTLP_ENDPOINT` | `crates/nos-server/src/config.rs:1351` | identique | |
| `NOS_PAQUETS` | `NOS_PACKAGES` | `crates/nos-server/src/config.rs:1272` | à appliquer | |
| `NOS_PARALLELISME` | `NOS_PARALLELISM` | `crates/nos-server/src/config.rs:1327` | à appliquer | |
| `NOS_PONT_ADRESSE` | `NOS_BRIDGE_ADDRESS` | `crates/nos-compat/python/ncs/_pont.py:7` | à appliquer | |
| `NOS_PONT_JETON` | `NOS_BRIDGE_TOKEN` | `crates/nos-compat/python/ncs/_pont.py:8` | à appliquer | |
| `NOS_PROFILS` | `NOS_PROFILES` | `testbed/scripts/serveur-j4.sh:88` | à appliquer | |
| `NOS_R1_MOT_DE_PASSE` | `NOS_R1_PASSWORD` | `crates/nos-devices/src/inventory.rs:76` | à appliquer | |
| `NOS_R1_UTILISATEUR` | `NOS_R1_USER` | `crates/nos-devices/src/inventory.rs:75` | à appliquer | |
| `NOS_REFERENCE_SECRETE` | `NOS_REFERENCE_SECRET` | `crates/nos-testkit/tests/scenario.rs:643` | à appliquer | |
| `NOS_SCENARIO_JETON` | `NOS_SCENARIO_TOKEN` | `crates/nos-testkit/src/scenario/kit.rs:26` | à appliquer | |
| `NOS_SECONDES` | `NOS_SECONDS` | `crates/nos-testkit/tests/scenario.rs:1165` | à appliquer | |
| `NOS_SIM_FLOTTE` | `NOS_SIM_FLEET` | `testbed/topologies/j2.clab.yml:46` | à appliquer | |
| `NOS_SIM_MOT_DE_PASSE` | `NOS_SIM_PASSWORD` | `testbed/README.md:36` | à appliquer | |
| `NOS_SIM_UTILISATEUR` | `NOS_SIM_USER` | `testbed/README.md:36` | à appliquer | |
| `NOS_STOCKAGE_DIR` | `NOS_STORAGE_DIR` | `crates/nos-store/benches/storage.rs:54` | à appliquer | |
| `NOS_STOCKAGE_SCENARIO` | `NOS_STORAGE_SCENARIO` | `crates/nos-store/benches/storage.rs:2` | à appliquer | |
| `NOS_SUBSTITUT` | `NOS_SERVICE_SUBSTITUTE` | `crates/nos-server/src/config.rs:1274` | à appliquer | |
| `NOS_TESTKIT_AUDIT_SECRET_ENFANT` | `NOS_TESTKIT_AUDIT_CHILD_SECRET` | `crates/nos-testkit/src/conformance.rs:6142` | à appliquer | |
| `NOS_TESTKIT_CANCEL_REFUSE_MDP` | `NOS_TESTKIT_CANCEL_REFUSE_PASSWORD` | `crates/nos-testkit/src/conformance.rs:5598` | à appliquer | |
| `NOS_TESTKIT_KIT09_RESTAURATION_MDP` | `NOS_TESTKIT_KIT09_RESTORATION_PASSWORD` | `crates/nos-testkit/src/conformance.rs:5435` | à appliquer | |
| `NOS_TESTKIT_RESTAURATION_MDP` | `NOS_TESTKIT_RESTORATION_PASSWORD` | `crates/nos-testkit/src/conformance.rs:6414` | à appliquer | |
| `NOS_TESTKIT_SONDE_NETCONF_ENFANT` | `NOS_TESTKIT_PROBE_NETCONF_CHILD` | `crates/nos-testkit/src/conformance.rs:6322` | à appliquer | |
| `NOS_TESTKIT_SONDE_NETCONF_MDP` | `NOS_TESTKIT_PROBE_NETCONF_PASSWORD` | `crates/nos-testkit/src/conformance.rs:6333` | à appliquer | |
| `NOS_TEST_MOT_DE_PASSE` | `NOS_TEST_PASSWORD` | `crates/nos-testkit/tests/scenario.rs:1209` | à appliquer | |
| `NOS_TEST_SORTIE` | `NOS_TEST_OUTPUT` | `crates/nos-compat/python/tests/test_application.py:12` | à appliquer | |
| `NOS_TEST_UTILISATEUR` | `NOS_TEST_USER` | `crates/nos-testkit/tests/scenario.rs:1209` | à appliquer | |
| `NOS_VARIABLE_MOT_DE_PASSE_TEST` | `NOS_VARIABLE_PASSWORD_TEST` | `crates/nos-testkit/tests/conformance.rs:926` | à appliquer | |
| `NOS_VM_NOM` | `NOS_VM_NAME` | `crates/nos-compat/python/ncs/_pont.py:9` | à appliquer | |
| `NOS_WP121T_ENFANT` | `NOS_WP121T_CHILD` | `crates/nos-devices/tests/inventory.rs:36` | à appliquer | |
| `NOS_WP121T_MOT_DE_PASSE` | `NOS_WP121T_PASSWORD` | `crates/nos-devices/tests/inventory.rs:35` | à appliquer | |
| `NOS_WP121T_UTILISATEUR` | `NOS_WP121T_USER` | `crates/nos-devices/tests/inventory.rs:34` | à appliquer | |
| `NOS_WP124T_ABSENTE_M` | `NOS_WP124T_ABSENT_M` | `crates/nos-txn/tests/prop_plan_applique.rs:1131` | à appliquer | |
| `NOS_WP124T_ABSENTE_U` | `NOS_WP124T_ABSENT_U` | `crates/nos-txn/tests/prop_plan_applique.rs:1130` | à appliquer | |
| `NOS_WP124T_ENFANT` | `NOS_WP124T_CHILD` | `crates/nos-txn/tests/application.rs:76` | à appliquer | |
| `NOS_WP124T_MOT_DE_PASSE` | `NOS_WP124T_PASSWORD` | `crates/nos-txn/tests/application.rs:75` | à appliquer | |
| `NOS_WP124T_UTILISATEUR` | `NOS_WP124T_USER` | `crates/nos-txn/tests/application.rs:74` | à appliquer | |
| `NOS_WP215T_CLE_HEX` | `NOS_WP215T_HEX_KEY` | `crates/nos-devices/tests/identifiers.rs:37` | à appliquer | |
| `NOS_WP215T_ENFANT` | `NOS_WP215T_CHILD` | `crates/nos-devices/tests/identifiers.rs:36` | à appliquer | |
| `NOS_WP215T_MOT_DE_PASSE` | `NOS_WP215T_PASSWORD` | `crates/nos-devices/tests/inventaire_multi.rs:135` | à appliquer | |
| `NOS_WP215T_UTILISATEUR` | `NOS_WP215T_USER` | `crates/nos-devices/tests/inventaire_multi.rs:134` | à appliquer | |
| `NOS_WP216T_ENFANT` | `NOS_WP216T_CHILD` | `crates/nos-txn/tests/pannes_transaction.rs:75` | à appliquer | |
| `NOS_WP216T_MOT_DE_PASSE` | `NOS_WP216T_PASSWORD` | `crates/nos-txn/tests/pannes_transaction.rs:74` | à appliquer | |
| `NOS_WP216T_UTILISATEUR` | `NOS_WP216T_USER` | `crates/nos-txn/tests/pannes_transaction.rs:73` | à appliquer | |
| `NOS_WP217T_ENFANT` | `NOS_WP217T_CHILD` | `crates/nos-txn/tests/confirmed.rs:72` | à appliquer | |
| `NOS_WP217T_MOT_DE_PASSE` | `NOS_WP217T_PASSWORD` | `crates/nos-txn/tests/confirmed.rs:71` | à appliquer | |
| `NOS_WP217T_UTILISATEUR` | `NOS_WP217T_USER` | `crates/nos-txn/tests/confirmed.rs:70` | à appliquer | |
| `NOS_WP316T_ENFANT` | `NOS_WP316T_CHILD` | `crates/nos-services/tests/cycle.rs:75` | à appliquer | |
| `NOS_WP316T_MOT_DE_PASSE` | `NOS_WP316T_PASSWORD` | `crates/nos-services/tests/cycle.rs:74` | à appliquer | |
| `NOS_WP316T_UTILISATEUR` | `NOS_WP316T_USER` | `crates/nos-services/tests/cycle.rs:73` | à appliquer | |
| `NOS_WP325T_ENFANT` | `NOS_WP325T_CHILD` | `crates/nos-txn/tests/annex.rs:59` | à appliquer | |
| `NOS_WP325T_MOT_DE_PASSE` | `NOS_WP325T_PASSWORD` | `crates/nos-txn/tests/annex.rs:58` | à appliquer | |
| `NOS_WP325T_UTILISATEUR` | `NOS_WP325T_USER` | `crates/nos-txn/tests/annex.rs:57` | à appliquer | |
| `NOS_WP423_VARIABLE_ABSENTE` | `NOS_WP423_VARIABLE_ABSENT` | `crates/nos-server/src/config.rs:1826` | à appliquer | |
| `NOS_X_DELAI` | `NOS_X_TIMEOUT` | `crates/nos-testkit/tests/fixtures/scenario/valides/variable_env.yaml:12` | à appliquer | |
| `NOS_X_SECONDES` | `NOS_X_SECONDS` | `crates/nos-testkit/tests/fixtures/scenario/valides/variable_env.yaml:31` | à appliquer | |
| `NOS_X_UTILISATEUR` | `NOS_X_USER` | `crates/nos-testkit/tests/fixtures/scenario/invalides/mot_de_passe_litteral.yaml:10` | à appliquer | |

## Codes d'erreur propres à NOS (`error-code`)

Les `error-tag` NETCONF et RESTCONF de la norme ne changent pas.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `candidate-perime` | `candidate-expired` | `crates/nos-north/tests/cli_session.rs:538` | à appliquer | |

## Métriques (`metric`)

Noms des métriques exposées. Les suffixes `_total` et `_seconds` suivent la convention des métriques et restent.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `nos_abonnements_actifs` | `nos_subscriptions_active` | `crates/nos-server/src/observability.rs:942` | à appliquer | |
| `nos_alarmes_actives` | `nos_alarms_active` | `crates/nos-server/src/observability.rs:912` | à appliquer | |
| `nos_attente_verrou_secondes` | `nos_lock_wait_seconds` | `crates/nos-server/src/observability.rs:855` | à appliquer | |
| `nos_audit_retard_secondes` | `nos_audit_lag_seconds` | `crates/nos-server/src/observability.rs:932` | à appliquer | |
| `nos_demarrage_secondes` | `nos_startup_seconds` | `crates/nos-server/src/observability.rs:1024` | à appliquer | |
| `nos_ecarts_detectes_total` | `nos_drifts_detected_total` | `crates/nos-server/src/observability.rs:955` | à appliquer | |
| `nos_equipement_erreurs_reseau_total` | `nos_device_network_errors_total` | `crates/nos-server/src/observability.rs:693` | à appliquer | |
| `nos_equipement_reponse_duree_secondes` | `nos_device_response_duration_seconds` | `crates/nos-server/src/observability.rs:700` | à appliquer | |
| `nos_equipement_transactions_total` | `nos_device_transactions_total` | `crates/nos-server/src/observability.rs:686` | à appliquer | |
| `nos_erreurs_total` | `nos_errors_total` | `crates/nos-server/src/observability.rs:779` | à appliquer | |
| `nos_etape_duree_secondes` | `nos_step_duration_seconds` | `crates/nos-server/src/observability.rs:859` | à appliquer | |
| `nos_file_commits_elements` | `nos_commit_queue_items` | `crates/nos-server/src/observability.rs:998` | à appliquer | |
| `nos_flotte_connexions` | `nos_fleet_connections` | `crates/nos-server/src/observability.rs:1019` | à appliquer | |
| `nos_flotte_memoire_octets` | `nos_fleet_memory_bytes` | `crates/nos-server/src/observability.rs:1014` | à appliquer | |
| `nos_git_retard_commits` | `nos_git_lag_commits` | `crates/nos-server/src/observability.rs:937` | à appliquer | |
| `nos_grappe_elections_total` | `nos_cluster_elections_total` | `crates/nos-server/src/observability.rs:993` | à appliquer | |
| `nos_grappe_retard_entrees` | `nos_cluster_lag_entries` | `crates/nos-server/src/observability.rs:984` | à appliquer | |
| `nos_grappe_role` | `nos_cluster_role` | `crates/nos-server/src/observability.rs:975` | à appliquer | |
| `nos_memoire_residente_octets` | `nos_memory_resident_bytes` | `crates/nos-server/src/observability.rs:1029` | à appliquer | |
| `nos_nacm_refus_total` | `nos_nacm_denials_total` | `crates/nos-server/src/assembly.rs:8683` | à appliquer | |
| `nos_paquets_etat` | `nos_packages_state` | `testbed/scripts/serveur-j6.sh:134` | à appliquer | |
| `nos_python_rappel_duree_secondes` | `nos_python_callback_duration_seconds` | `testbed/scripts/serveur-j6.sh:135` | à appliquer | |
| `nos_python_vm_relances_total` | `nos_python_vm_restarts_total` | `testbed/scripts/serveur-j6.sh:133` | à appliquer | |
| `nos_requete_duree_secondes` | `nos_request_duration_seconds` | `crates/nos-server/src/observability.rs:790` | à appliquer | |
| `nos_requetes_total` | `nos_requests_total` | `crates/nos-server/src/assembly.rs:6447` | à appliquer | |
| `nos_services_equipements_touches_total` | `nos_services_devices_touched_total` | `crates/nos-server/src/observability.rs:1278` | à appliquer | |
| `nos_services_evaluation_template_secondes` | `nos_services_template_evaluation_seconds` | `crates/nos-server/src/observability.rs:1277` | à appliquer | |
| `nos_services_instances_actives` | `nos_services_active_instances` | `crates/nos-server/src/main.rs:1079` | à appliquer | |
| `nos_sessions_ouvertes` | `nos_sessions_open` | `crates/nos-server/src/observability.rs:784` | à appliquer | |
| `nos_transaction_duree_secondes` | `nos_transaction_duration_seconds` | `crates/nos-server/src/observability.rs:851` | à appliquer | |
| `nos_transactions_total` | `nos_transactions_total` | `crates/nos-server/src/main.rs:1078` | identique | |
| `nos_vagues_en_cours` | `nos_waves_in_progress` | `crates/nos-server/src/observability.rs:960` | à appliquer | |

## Modules YANG propres à NOS (`yang-module`)

Un seul nom change.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `nos-alarmes-compat` | `nos-alarms-compat` | `crates/nos-compat/yang/nos-alarmes-compat.yang:1` | à appliquer | |
| `nos-server` | `nos-server` | `testbed/scripts/serveur-j4.sh:19` | identique | |

## Fichiers et dossiers que l'utilisateur appelle (`file-name`)

Scripts de la démo, du banc et du déploiement, profils, socket de contrôle. Les noms des fichiers de test sont dans `files.tsv`.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `RAPPORT.md` | `report.md` | `demo/RAPPORT.md:1` | à vérifier | |
| `arreter.sh` | `stop.sh` | `testbed/scripts/arreter.sh:1` | à appliquer | |
| `banc` | `testbed` | `banc:1` | à appliquer | ok |
| `catalogue.yaml` | `catalog.yaml` | `profils/openconfig/catalogue.yaml:1` | à appliquer | |
| `commun.sh` | `common.sh` | `testbed/scripts/commun.sh:1` | à appliquer | |
| `conteneur` | `container` | `demo/conteneur:1` | à appliquer | |
| `demarrer.sh` | `start.sh` | `testbed/scripts/demarrer.sh:1` | à appliquer | |
| `deploiement` | `deployment` | `deploiement:1` | à appliquer | |
| `nos-controle.sock` | `nos-control.sock` | `crates/nos-server/src/config.rs:166` | à appliquer | |
| `nos-donnees` | `nos-data` | `bench/scenarios/stockage/couverture.log:6330` | à appliquer | |
| `profil.yaml` | `profile.yaml` | `bench/scenarios/j1_petite_transaction.py:149` | à appliquer | |
| `profils` | `profiles` | `demo/profils:1` | à appliquer | |
| `profils/` | `profiles/` | `testbed/config/j5.yaml:19` | à appliquer | |
| `registre.yaml` | `registry.yaml` | `testbed/config/j5.yaml:19` | à appliquer | |
| `sante.sh` | `health.sh` | `testbed/scripts/sante.sh:1` | à appliquer | |

## Chemins HTTP (`http-path`)

Les chemins RESTCONF viennent de la norme et ne changent pas.

| Nom français | Nom anglais proposé | Exemple | État | Décision |
|---|---|---|---|---|
| `/restconf` | `/restconf` | `testbed/scripts/serveur-j4.sh:153` | identique | |
| `/restconf/data` | `/restconf/data` | `testbed/scripts/serveur-j4.sh:153` | identique | |
| `/restconf/operations` | `/restconf/operations` | `crates/nos-north/src/restconf.rs:228` | identique | |

## Lignes discutables

- `nos-conformite` devient `nos-conformance` : c'est le seul programme au nom français ; la décision touche les scripts de test et la documentation.
- `NOS_BANC_*` et `NOS_BENCH_*` coexistent dans le dépôt (le passage J9 a déjà remplacé `banc` par `bench` dans certains noms). La proposition ramène tout à `NOS_BENCH_*`.
- `testbed/` (dossier) devient `testbed/` dans `files.tsv` parce que `bench/` existe déjà ; les scripts internes gardent `bench` dans leurs noms (`bench_eos.rs`).
- Les variables de test `NOS_WP...T_*` n'ont aucun usage extérieur : leur traduction est mécanique.
- `NOS_J8_VALUE_LOAD` devient `NOS_J8_LOAD_VALUE` (« valeur de charge »).
- Métriques : `nos_flotte_*` devient `nos_fleet_*` et `nos_grappe_*` devient `nos_cluster_*`, d'après le vocabulaire fixé du contrat.
- La ligne `--verifier-config` proposée par WP904 n'existe plus dans le code : elle est retirée.

