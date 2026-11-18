# Scénarios de bout en bout J1 (tranche fine) — WP128T

Ces scénarios décrivent le comportement attendu de `nos-server` sur le banc J0 (SR OS 25.10.R2, Netopeer2, compatibility target).
Ils sont écrits à partir des contrats seuls (WP107, WP014) : tant que le binaire n'est pas câblé (WP127, WP128), ils sont
valides pour `--verifier` et **rouges** à l'exécution. Cibles de WP128.

## Règle d'or

**NSO ne fait que lire et calculer.** Il fait `sync-from`, `check-sync`, `compare-config` et des `commit dry-run outformat native`
suivis de `discard-changes`. Il ne modifie jamais le SR OS (seul l'outil et le client direct le font). Objets créés :
uniquement `nos-j1-*`. Aucune sortie de NSO n'est recopiée ici : la comparaison se fait en direct (`comparer`).

## Prérequis

1. Banc démarré : `testbed/scripts/demarrer.sh j0`, puis `eval "$(testbed/scripts/env.sh j0)"` (variables `NOS_BENCH_<NOEUD>_HOTE` et `_PORT`).
2. Variables de `testbed/README.md` définies (identifiants du SR OS, de NSO et de Netopeer2) ; jamais de mot de passe dans un fichier.
3. Variables propres à ces scénarios :

| Variable | Rôle |
|---|---|
| `NOS_J1_SROS_FINGERPRINT`, `NOS_J1_NETOPEER2_FINGERPRINT` | empreinte `SHA256:...` de la clé d'hôte SSH (par exemple `ssh-keyscan` puis `ssh-keygen -lf`) |
| `NOS_J1_DATA`, `NOS_J1_CACHE` | dossier de données et cache de schémas, **neufs et hors du dépôt**, partagés par les scénarios 01 à 08 (le 07 lit l'historique des 01 à 05) |
| `NOS_J1_DATA_NETOPEER2`, `NOS_J1_CACHE_NETOPEER2` | idem pour le scénario 10 |

   Exemple : `export NOS_J1_DATA=$(mktemp -d) NOS_J1_CACHE=$(mktemp -d) NOS_J1_DATA_NETOPEER2=$(mktemp -d) NOS_J1_CACHE_NETOPEER2=$(mktemp -d)`.
   (chemins absolus ; ils ne dépendent pas du dossier de lancement). Un nouveau passage demande de nouveaux dossiers (`ajouter` d'un nom existant est refusé, code 9).
4. Binaire : `cargo build -p nos-server` (le scénario lance `nos-server` ; les identifiants lui arrivent par les variables du scénario).
5. Lancement (contrat testkit §17 : un `programme` tourne dans le dossier du scénario, donc `fichiers/...` et `profils` sont relatifs à ce dossier ; le dossier de lancement n'importe pas) :
   `cargo run -q -p nos-testkit --bin nos-scenario -- tests/end-to-end/j1_tranche_fine`
   Contrôle sans banc : `... nos-scenario -- --verifier tests/end-to-end/j1_tranche_fine`.

## Ordre d'exécution

`00_preparation`, `01_sros_lecture`, `02_sros_creer_interface`, `03_sros_modifier_description`, `04_sros_plan_vide`,
`05_sros_ecart`, `06_sros_valeur_invalide`, `07_sros_historique`, `08_sros_supprimer_interface`, `10_netopeer2_tranche`
(ordre alphabétique de `nos-scenario` sur le dossier). Il n'y a pas de `09`. Le 00 est rejouable ; le 10 nettoie
`nos-j1-eth9` avant de commencer. Les dossiers temporaires ne sont jamais dans le dépôt : contrôle `git status` (aucun `.yang`).

## Contenu

- `fichiers/` : documents de modification écrits à la main (`creer_lo1.xml`, `modifier_description.xml`, `prefixe_invalide.xml`,
  `supprimer_lo1.xml`, `netopeer2_creer.xml`), filtres de lecture, écritures directes (`*_hors_outil.xml`, `retirer_*`), règles de comparaison.
- `profils/netopeer2/profile.yaml` : profile de TEST pour Netopeer2, non publié comme profile supporté (option globale `--profiles`).

## Points à confirmer sur le banc (WP128)

Ces points ne peuvent pas être vérifiés sans le banc ni le binaire ; l'écart éventuel est à corriger dans le scénario, pas à masquer.

- `capturer_sous` sur `programme` et dossier courant : fixés par le contrat testkit §17 (sortie standard complète ; dossier du scénario). Le moteur doit être à niveau.
- Les mots de passe passent par `variables` citant `${NOS_BENCH_...}` (§17.3), jamais en clair.
- Le profile Netopeer2 (candidate, reconnaissance par `ietf-interfaces`).
- Chemins de comparaison : racine `<configure>` des deux côtés.
