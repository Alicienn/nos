# Contribuer

Ce dépôt est construit par des agents IA, sous le contrôle d'une équipe humaine. Les règles ci-dessous
valent pour les humains comme pour les agents. Les textes de référence sont
[BRIEF-AGENTS.md](../BRIEF-AGENTS.md) et [AGENTS.md](../AGENTS.md).

## Avant de proposer un changement

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash outils/verif-rouge/tests_complets.sh --workspace
python3 outils/juridique/verifier_proprete.py
```

Travailler sous Linux ou WSL2. Les agents ne tournent jamais sous Windows natif.

## Les règles de code

- **Pas de `unsafe`** : interdit dans tout le workspace.
- **Pas de `unwrap()` ni de `expect()`** dans le code : Clippy les refuse. Une erreur se propage avec un type
  d'erreur (`thiserror` dans les bibliothèques, `anyhow` dans le binaire).
- **Chaque élément public est documenté.**
- **Une dépendance nouvelle** doit être listée dans le brief. Sinon, poser la question d'abord.
- **Aucun secret** dans le code, les tests, les journaux ni les messages d'erreur. Une erreur ne recopie
  jamais la valeur d'une option.
- Le code, les commentaires et la documentation sont en **français**.

## Ce qu'on ne modifie pas

| Fichiers | Raison |
|---|---|
| `contrats/**` | Un contrat ne change qu'avec une validation humaine |
| Les tests verrouillés (`crates/*/tests`, `tests/bout-en-bout`) | Ils définissent ce que « terminé » veut dire |
| `agentwork/config/**`, `agentwork/state/DECISIONS.md` | Configuration et décisions du pilotage |
| `.github/**`, `.claude/**`, `.codex/**`, `.agents/**` | Intégration continue et réglages des agents |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `rustfmt.toml` | Sauf si le paquet de travail les possède |

Il est interdit d'affaiblir un test : pas de `#[ignore]`, pas de test vide ou sans assertion, pas de
`todo!()` dans un test, pas de `#![allow(...)]` au niveau d'une crate.

## Le cycle d'un paquet de travail

Le travail est découpé en paquets (`agentwork/packages/WP<NN>-*.md`). Un paquet tient en une à trois sessions
d'agent.

```text
Spec écrite → validation humaine → paquet « tests » (tests verrouillés, en échec)
  → paquet « code » → contrôle automatique → test de mutation
  → relecture → fusion → tests de bout en bout et mesures
```

| Rôle | Ce qu'il fait | Ce qu'il ne fait pas |
|---|---|---|
| Spécificateur | Écrit la spec en citant les exigences | Écrire du code |
| Testeur | Écrit les tests avant le code | Lire le code en cours |
| Codeur | Écrit le code jusqu'à ce que les tests passent | Modifier les tests verrouillés |
| Relecteur | Relit, lance le test de mutation, classe les problèmes | Corriger lui-même |
| Intégrateur | Assemble, lance les tests de bout en bout et les mesures | Toucher au code des modules |

Règles d'un paquet :

- il déclare les fichiers qu'il possède (`owns`) et ne touche à rien d'autre ;
- l'agent commite dans son worktree et ne pousse jamais ;
- il écrit un rapport dans `agentwork/reports/<wp>.md` : ce qui a changé, la preuve que ça marche, les choix
  qui ne vont pas de soi.

Trois validations humaines sont obligatoires : la spec de chaque paquet, tout changement de contrat, la fin
de chaque jalon.

## Ce que « terminé » veut dire

- les commandes `done_when` du paquet passent ;
- le contrôle automatique passe (fichiers possédés, tests verrouillés, fichiers protégés) ;
- les seuils de mutation et de couverture sont tenus (voir [Tests et qualité](tests-et-qualite.md)) ;
- les mesures n'ont pas reculé de plus de 5 % ;
- le rapport est écrit.

« Je pense que c'est bon » ne veut pas dire terminé.

## Quand s'arrêter et poser une question

**Non précisé ne veut pas dire permis d'inventer.** On s'arrête et on écrit la question dans
`agentwork/state/QUESTIONS.md`, avec les options et leurs conséquences, quand :

- la spec contredit le brief, une décision ou un contrat ;
- il faut changer un contrat ou une API publique ;
- il faut ajouter une dépendance ;
- un point touche à la sécurité ;
- une information manque.

On continue ensuite le travail qui ne dépend pas de la réponse.

## Propreté juridique

Le dépôt ne doit contenir **rien** qui appartienne à un constructeur. Un contrôle automatique refuse :

- la documentation et le code de Cisco, et tout fichier généré par NSO (`ncsc-out`, `.fxs`, `.jar`) ;
- les modèles YANG de constructeurs (ils sont téléchargés depuis l'équipement au moment des tests) ;
- les images, archives et licences propriétaires ;
- les clés privées et les secrets ;
- tout résultat de décompilation.

```sh
python3 outils/juridique/verifier_proprete.py            # fichiers suivis par git
python3 outils/juridique/verifier_proprete.py --arbre    # aussi les fichiers pas encore suivis
```

Deux conséquences pratiques :

- le dossier `docs/` n'est pas versionné, sauf `docs/rfc/`. La documentation du projet va dans
  `documentation/` ;

Les règles et leurs exceptions sont dans `outils/juridique/README.md`.

## Messages de commit

```text
type(portée): résumé court
```

Types utilisés : `feat`, `fix`, `docs`, `test`, `chore`. Exemple :
`fix(nos-store): marqueurs PEM écrits en deux morceaux`.

## Où trouver quoi

| Besoin | Fichier |
|---|---|
| Les décisions du projet | `BRIEF-AGENTS.md`, `agentwork/state/DECISIONS.md` |
| Les questions ouvertes | `agentwork/state/QUESTIONS.md` |
| Ce qu'un humain doit encore valider | `agentwork/state/A-VALIDER-PAR-HUMAIN.md` |
| La liste des paquets de travail | `agentwork/CATALOGUE.md` |
| Le rapport d'un jalon | `agentwork/reports/jalons/` |
| Les contrats des modules | `contrats/` |
| Les exigences | `connaissances/exigences/` |
