# Index des RFC

Les RFC qui servent de référence au projet. **Priorité** : ★★★ = à connaître en détail, ★★ = à bien connaître, ★ = à connaître dans les grandes lignes.

## Modélisation (YANG)

| Fichier | RFC | Sujet | Priorité | Notes |
|---|---|---|---|---|
| [rfc7950_yang_1.1.html](rfc7950_yang_1.1.html) | 7950 | YANG 1.1, le langage qui décrit les configs | ★★★ | Version de référence |
| [rfc6020.html](rfc6020.html) | 6020 | YANG 1.0 | ★ | Remplacé par 7950, mais encore utilisé par certains modèles d'équipements |
| [rfc7951.html](rfc7951.html) | 7951 | Encodage JSON des données YANG | ★★ | Indispensable pour RESTCONF |
| [rfc8525.html](rfc8525.html) | 8525 | YANG Library : la liste des modèles d'un serveur | ★★ | Le Nokia SR OS utilise aussi l'ancienne version (RFC 7895) |
| [rfc7895.txt](rfc7895.txt) | 7895 | YANG Library, ancienne version (`modules-state`) | ★★ | Utilisée par le Nokia SR OS ; remplacée par 8525 |

## Protocoles

| Fichier | RFC | Sujet | Priorité | Notes |
|---|---|---|---|---|
| [rfc6241_netconf.html](rfc6241_netconf.html) | 6241 | NETCONF : lire et écrire les configs | ★★★ | Opérations, datastores, verrous, commit confirmé |
| [rfc6242.html](rfc6242.html) | 6242 | NETCONF sur SSH | ★★ | Transport et découpage des messages |
| [rfc6022.txt](rfc6022.txt) | 6022 | Supervision NETCONF (`ietf-netconf-monitoring`) | ★★ | Dont `get-schema`, pour télécharger les modèles d'un équipement |
| [rfc6243.txt](rfc6243.txt) | 6243 | Gestion des valeurs par défaut (with-defaults) | ★★ | Source fréquente d'écarts entre équipements |
| [rfc8040_restconf.html](rfc8040_restconf.html) | 8040 | RESTCONF : NETCONF en HTTP | ★★ | Porte d'entrée nord |
| [rfc8342.html](rfc8342.html) | 8342 | NMDA : les différents datastores (running, candidate, intended, operational) | ★★★ | Change la façon de voir la config et l'état |

## Sécurité

| Fichier | RFC | Sujet | Priorité | Notes |
|---|---|---|---|---|
| [rfc8341.html](rfc8341.html) | 8341 | NACM : qui a le droit de faire quoi | ★★ | |

## Notifications et subscriptions

| Fichier | RFC | Sujet | Priorité | Notes |
|---|---|---|---|---|
| [rfc5277.txt](rfc5277.txt) | 5277 | Notifications NETCONF (ancienne méthode) | ★ | Encore très répandue sur les équipements |
| [rfc8639.html](rfc8639.html) | 8639 | Abonnements aux notifications YANG | ★ | Remplace en partie 5277 |
| [rfc8641.html](rfc8641.html) | 8641 | YANG-Push : être prévenu quand une donnée change | ★★ | Utile pour détecter les écarts en direct (performance) |

## À ajouter éventuellement

- **8526** (NETCONF avec NMDA) et **8527** (RESTCONF avec NMDA)
- **8072** (YANG Patch, pour RESTCONF)
- **6470** (notifications de base NETCONF)
- **8071** (NETCONF Call Home)
