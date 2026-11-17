# Command line

```text
nos-server [global options] <command> [arguments]
```

The help of the binary is authoritative: `nos-server --help`. This page repeats it and explains it. The command
words (`equipement`, `appliquer`, `servir`, `historique`, ...) are written here exactly as the binary reads them.

## Common rules

- Results go to standard output. Errors and warnings go to standard error, preceded by `erreur : ` or
  `avertissement : `.
- **No option takes a secret.** Passwords come from environment variables, from standard input or from a file.
- An error never copies the value of an option.
- An `<instant>` is written in ISO 8601 with a time zone, for example `2026-03-03T14:00:00Z`.

## Global options

They go **before** the command.

| Option | Role |
|---|---|
| `--config <file>` | Server configuration file |
| `--donnees <folder>` | Data folder (store) |
| `--cache-schemas <folder>` | Cache folder of the YANG schemas |
| `--profils <folder>` | Folder of the device profiles |
| `--paquets <folder>` | Load the service packages at start |
| `--substitut <file>` | Load the declarative service substitute |
| `--delai-preparation <s>`, `--delai-decision <s>`, `--delai-confirmation <s>` | Transaction delays |
| `--parallelisme <n>` | Number of devices handled at the same time |
| `--delai-verrou <s>` | Maximum wait for a lock |
| `--metriques-fichier <path>` | Write the metrics to a file at the end of the command |
| `--otlp <destination>` | Send the OpenTelemetry traces |

## General commands

| Command | Role |
|---|---|
| `nos-server aide`, `--help`, `-h` | Show the help |
| `nos-server --version`, `-V` | Show the version |
| `nos-server --verify-config <file.yaml>` | Check a configuration file without starting |
| `nos-server servir --config <file.yaml>` | Start RESTCONF, JSON-RPC, NETCONF and the CLI |

`servir` also accepts `--donnees`, `--cache-schemas` and `--profils`. The options `--with-package-reload`,
`--with-package-reload-force` and `--with-reload-packages` are accepted for script compatibility and have no
effect: packages are read again at each start. The `SIGHUP` signal reloads the packages; `SIGINT` and `SIGTERM`
stop the server cleanly.

## Changes

The `plan` and `appliquer` commands take one or several changes:

```text
<change> := --set <path>=<value> | --delete <path> | --fichier <edit.xml>
```

- `--set`: the path ends at the first `=` placed outside a `[...]` predicate and outside quotes. The value is
  parsed with the YANG type of the leaf.
- `--delete`: the node must exist.
- `--fichier`: an XML edit in the `edit-config` format.

## Devices

| Command | Role |
|---|---|
| `equipements` | List the inventory: `<id>  <host>:<port>  <profile>` |
| `equipement <id> ajouter --hote <a> [--port <n>] --profil <name> --empreinte-hote <sha256> --var-utilisateur <VAR> --var-mot-de-passe <VAR>` | Add a device |
| `equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <name>]` | Change its record |
| `equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <name>]` | Change its credentials |
| `equipement <id> retirer` | Remove it from the inventory |
| `equipement <id> charger-modeles` | Download its YANG models |
| `equipement <id> sync-from` | Read its configuration and update the copy |
| `equipement <id> check-sync` | Tell whether the device is in step with the copy (code 0) or not (code 1) |
| `equipement <id> compare-config` | Show the differences: `-` in the copy only, `+` on the device only |
| `equipement <id> show-config [<path>] [--a <instant>] [--version <n>]` | Show the copy, now or in the past. No connection |
| `equipement <id> plan <change>... [--format texte\|xml]` | Compute and show the plan. No connection |
| `equipement <id> appliquer <change>... [--empreinte <hex>] [--message <text>] [--auteur <name>]` | Recompute the plan, show it, then apply it |
| `equipement <id> acquitter [--raison <text>] [--confirmer] [--auteur <name>]` | Close by hand a transaction whose effect is uncertain |

`--empreinte` (the fingerprint of the plan) protects against a change between the plan you read and the plan
that is applied: if the recomputed plan has another fingerprint, nothing is sent (code 5).

## Transactions on several devices

```text
<block> := --equipement <id> <change>...
```

| Command | Role |
|---|---|
| `transaction plan <block>... [--format texte\|xml]` | Plan on several devices |
| `transaction appliquer <block>... [--empreinte <hex>] [--message <text>] [--auteur <name>] [--confirme [<seconds>]] [--persist <token>]` | All-or-nothing application |
| `transaction confirmer [<id>] [--persist-id <token>] [--message <text>] [--auteur <name>]` | Confirm a confirmed commit |
| `transaction annuler [<id>] [--persist-id <token>] [--auteur <name>]` | Cancel a confirmed commit |
| `transaction etat [<id>]` | List the pending or expired confirmations |
| `transaction reprendre [--auteur <name>] [--ecraser]` | Conclude an interrupted transaction |

With `--confirme`, the devices go back to their previous state if the transaction is not confirmed before the
delay ends.

```sh
nos-server transaction plan \
  --equipement r1 --set /ex-conf:conf/description=new \
  --equipement r2 --set /ex-conf:conf/description=new
```

## History and rollback

| Command | Role |
|---|---|
| `historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <name>] [--chemin <path>] [--limite <n>] [--marqueurs]` | List the changes |
| `historique <number> [--equipement <id>]` | Detail of one change |
| `retour <number> [--equipement <id>]... [--plan] [--message <text>] [--auteur <name>]` | Restore an earlier version. `--plan` shows without applying |

## Services

| Command | Role |
|---|---|
| `service lister` | List the loaded service points |
| `service creer <point> --fichier <data.xml>` | Create an instance |
| `service modifier <point> <key> --fichier <data.xml>` | Change an instance |
| `service supprimer <point> <key>` | Delete an instance and everything it created |
| `service re-deploy <point> <key>` | Restore what the service must have configured |
| `service check-sync <point> <key>` | Tell whether the devices still hold what the service created |
| `service get-modifications <point> <key> [--inverse] [--format cli\|xml]` | Show what the service created |

`creer`, `modifier`, `supprimer` and `re-deploy` accept `--plan [--format natif|xml|diff]` (preview without
sending anything), `--meta-donnees`, `--message` and `--auteur`. `creer`, `modifier` and `supprimer` also accept
`--empreinte <hex>`.

## Users

| Command | Role |
|---|---|
| `utilisateur lister` | List the users |
| `utilisateur ajouter <name> (--mot-de-passe-stdin \| --mot-de-passe-fichier <file>)` | Create a user |
| `utilisateur mot-de-passe <name> (--mot-de-passe-stdin \| --mot-de-passe-fichier <file>)` | Change a password |
| `utilisateur supprimer <name>` | Delete a user |
| `utilisateur ajouter-cle <name> --fichier <public-key>` | Add a public SSH key |
| `utilisateur supprimer-cle <name> --empreinte <SHA256:...>` | Remove a key |
| `utilisateur lister-cles <name>` | List its keys |

## Packages and Python

| Command | Role |
|---|---|
| `paquets lister` | List the loaded packages and their state |
| `paquets recharger [--forcer]` | Reload the packages |
| `python etat [--composants]` | State of the Python VMs |

## Scale (J8)

The `nos-north` module also defines the families `file` (commit queue), `grappe` (status, adding and removing
nodes, handing over the leader role) and `mise-a-jour` (start, status, cancel). They talk to a running server.
Milestone J8 is not finished: check their availability in `nos-server --help` before relying on them.

## Layered architecture and adapters

The layered architecture (J10) and the southbound adapters (J11) add configuration sections and profile
settings rather than new `nos-server` command families: see [Layered architecture](lsa.md) and
[Southbound adapters](adapters.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or device in step |
| 1 | Drift detected |
| 2 | Usage error, or general program error |
| 3 | Connection or device error. Its configuration in service is unchanged |
| 4 | Check failed after applying: the device was modified |
| 5 | Stale plan, different fingerprint, or transaction to resolve |
| 6 | Storage error |
| 7 | Validation refused |
| 8 | YANG model error |
| 9 | Unknown device, duplicate, unknown profile, device without a copy |
| 10 | Unknown effect on the device (commit with no answer): run `check-sync` |
| 11 | Package or Python VM error |
| 20 | Write refused on a cluster follower |
| 21 | Cluster unavailable or action refused |
| 22 | Action error on a queue item |
| 23 | Wait time of an item exceeded |
| 130 | Stop requested during a command. If the effect is uncertain, run `transaction reprendre` |

The exact grammar and the output of each command are in `contrats/nos-north/commandes.md`.
