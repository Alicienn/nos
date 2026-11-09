# RFC — normes de référence

Un dossier par RFC, un fichier par section. Ces RFC définissent les protocoles et le langage
que NSO implémente : NETCONF, RESTCONF, YANG, NACM, notifications, datastores.

Contrairement à la documentation Cisco, les RFC sont publiées librement.

## Modélisation (YANG)

| Dossier | RFC | Sujet | Sections |
|---------|-----|-------|----------|
| [`rfc7950/`](./rfc7950/) | 7950 | YANG 1.1 — le langage de modélisation de référence | 21 |
| [`rfc6020/`](./rfc6020/) | 6020 | YANG 1.0 — ancienne version, encore utilisée par certains modèles | 291 |
| [`rfc7951/`](./rfc7951/) | 7951 | Encodage JSON des données YANG (pour RESTCONF) | 31 |
| [`rfc8525/`](./rfc8525/) | 8525 | YANG Library — la liste des modèles d'un serveur | 12 |

## Protocoles

| Dossier | RFC | Sujet | Sections |
|---------|-----|-------|----------|
| [`rfc6241/`](./rfc6241/) | 6241 | NETCONF — opérations, datastores, verrous, commit confirmé | 129 |
| [`rfc6242/`](./rfc6242/) | 6242 | NETCONF sur SSH — transport et découpage des messages | 13 |
| [`rfc6243/`](./rfc6243/) | 6243 | Gestion des valeurs par défaut (with-defaults) | 14 |
| [`rfc8040/`](./rfc8040/) | 8040 | RESTCONF — NETCONF en HTTP | 104 |
| [`rfc8342/`](./rfc8342/) | 8342 | NMDA — les différents datastores (running, candidate, intended, operational) | 30 |

## Sécurité

| Dossier | RFC | Sujet | Sections |
|---------|-----|-------|----------|
| [`rfc8341/`](./rfc8341/) | 8341 | NACM — qui a le droit de faire quoi | 59 |

## Notifications et abonnements

| Dossier | RFC | Sujet | Sections |
|---------|-----|-------|----------|
| [`rfc5277/`](./rfc5277/) | 5277 | Notifications NETCONF (ancienne méthode, encore répandue) | 47 |
| [`rfc8639/`](./rfc8639/) | 8639 | Abonnements aux notifications YANG | 50 |
| [`rfc8641/`](./rfc8641/) | 8641 | YANG-Push — être prévenu quand une donnée change | 44 |

## Comment chercher

Ouvrez le dossier de la RFC, puis son `index.md` qui liste les sections dans l'ordre du document.
Chaque fichier a un en-tête YAML avec `rfc`, `section` et `titre`.

## Voisins

- [`../nso/`](../nso/) — documentation NSO qui cite ces RFC
- [`../nso-api/`](../nso-api/) — API qui implémente ces protocoles