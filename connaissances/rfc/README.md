# RFC découpées par section (WP007)

Chaque RFC de [`docs/rfc/index.md`](../../docs/rfc/index.md) est découpée en une fiche par section numérotée
(`rfc<n>/<section>-<slug>.md`), plus une fiche `0-preambule` (page de titre, résumé, table des matières).
L'en-tête d'une fiche donne la RFC, le numéro de section, le titre et les pages RFC. Le découpage est produit
par `outils/connaissances/decouper_rfc.py` (WP005) ; les fiches ne sont jamais retouchées à la main. Le
manifeste `manifeste.json` déclare les sources et le nombre de pages ; `couverture.py --sources rfc` prouve que
chaque page est rattachée à une fiche.

| RFC | Titre | Fiches (sections) | Pages |
|---|---|---|---|
| 5277 | NETCONF Event Notifications | 47 | 35 |
| 6020 | YANG 1.0 | 290 | 173 |
| 6022 | YANG Module for NETCONF Monitoring (`get-schema`) | 22 | 28 |
| 6241 | NETCONF | 152 | 113 |
| 6242 | NETCONF sur SSH | 17 | 11 |
| 6243 | With-defaults Capability for NETCONF | 47 | 26 |
| 7895 | YANG Module Library (ancienne bibliothèque YANG) | 15 | 13 |
| 7950 | YANG 1.1 | 320 | 217 |
| 7951 | JSON Encoding of Data Modeled with YANG | 31 | 20 |
| 8040 | RESTCONF | 126 | 137 |
| 8341 | NETCONF Access Control Model (NACM) | 64 | 58 |
| 8342 | NMDA (Network Management Datastore Architecture) | 46 | 44 |
| 8525 | YANG Library (version NMDA) | 14 | 32 |
| 8639 | Subscription to YANG Notifications | 50 | 77 |
| 8641 | Subscription to YANG Notifications for Datastore Updates (YANG-Push) | 40 | 58 |

Total : 1281 fiches. Les nombres de fiches comptent aussi la fiche `0-preambule`.

## Licence

Les RFC sont publiées par l'IETF (RFC Editor) ; leur reproduction est permise avec les mentions d'origine
(droits d'auteur IETF Trust et personnes indiquées, conditions de la BCP 78 et de la licence « Trust Legal
Provisions »). Le texte est gardé tel quel, sans en-têtes ni pieds de page ; les mots-clés MUST / SHOULD restent en
majuscules.

## Régénérer

`decouper_rfc.py` n'efface rien : supprimer d'abord `connaissances/rfc/rfc*` avant de relancer, pour ne pas laisser
d'anciennes fiches.
