# J8 — échelle, grappe et résultats de performance

Ces scénarios décrivent les vérifications externes du jalon J8. Les scénarios qui ont besoin du banc sont
marqués `banc: true`; `05_petit_volume_sans_recul.yaml` peut tourner sans banc. Aucun scénario n'est lancé
automatiquement par le portail : le profile lourd est réservé à la machine de mesures.

## Topologie et variables

La topologie de référence attendue est `testbed/topologies/j8.clab.yml` : trois serveurs du projet, compatibility target
et dix conteneurs de simulateurs. Ce fichier n'est pas présent dans ce clone; il est attendu du paquet WP816.
Les scénarios utilisent les noms d'hôtes et ports transmis par l'environnement, jamais les adresses du réseau
interne du banc.

Variables `NOS_J8_*` :

- `NOS_J8_N1_HOST`, `NOS_J8_N2_HOST`, `NOS_J8_N3_HOST` et leurs ports `*_HTTP_PORT` et `*_SSH_PORT`;
- `NOS_J8_N1_FINGERPRINT`, `NOS_J8_N2_FINGERPRINT`, `NOS_J8_N3_FINGERPRINT`, `NOS_J8_LEADER_HOST`,
  `NOS_J8_LEADER_HTTP_PORT`, `NOS_J8_LEADER_SSH_PORT` et
  `NOS_J8_FOLLOWER_HOST`, `NOS_J8_FOLLOWER_HTTP_PORT`;
- `NOS_J8_USER`, `NOS_J8_PASSWORD`, `NOS_J8_CA`, `NOS_J8_N1_FINGERPRINT` et
  `NOS_J8_LEADER_FINGERPRINT`;
- `NOS_J8_LEADER_ADDRESS`, `NOS_J8_PAIR4_ADDRESS`, `NOS_J8_VALUE_LOAD`,
  `NOS_J8_CAPTURE_OBJECTIVES` et `NOS_J8_CAPTURE_SMALL`.

toujours référencés par variables; aucun secret ni certificat privé n'est stocké ici.

Avant chaque campagne, noter dans le rapport de mesure le processeur, la mémoire, le disque et le noyau de la
machine de référence. Les captures comparatives restent sur la machine et ne sont jamais commitées.

## Couverture des cas H

| Cas | Vérification | Couverture |
|---|---|---|
| H1 | Écriture sur le meneur, lectures convergentes sur les trois membres et refus d'écriture sur le suiveur | `01_grappe_lectures_coherentes.yaml` |
| H2 | Arrêt brutal du meneur pendant les commits | `panne_arret_du_meneur_nouveau_meneur_en_trois_delais` (WP811T) et `cl_arret_brutal_du_meneur_pendant_un_deploiement_dix_equipements` (WP815T) |
| H3 | Meneur isolé : la minorité ne valide pas, puis la grappe se répare | `panne_meneur_isole_minorite_ne_valide_rien` (WP811T) et `cl_meneur_isole_jeton_quorum_perdu` (WP815T) |
| H4 | Disque plein sur un suiveur, continuité à deux puis rattrapage | `panne_disque_plein_sur_un_suiveur_la_grappe_continue` (WP811T) |
| H5 | Nœud neuf ajouté comme apprenant puis promu après rattrapage | `rr_ajouter_quatrieme_noeud_apprenant_puis_votant` et `rr_rattrapage_par_instantane_noeud_en_retard` (WP811T) |
| H6 | Charge de lectures/écritures pendant la mise à jour et écriture acceptée après activation | `02_mise_a_jour_sous_charge.yaml` |
| H7 | Reprise de 200 éléments en attente après arrêt du meneur | `cl_espace_auxiliaire_file_replique_et_visible_apres_changement_de_meneur` (WP815T) et `fc_arret_brutal_deux_cents_en_attente_cinq_en_cours_aucun_perdu` (WP814T) |
| H8 | Refus d'un pair avec une autorité de certificat différente | `03_certificat_refuse.yaml` |

Les actions `nos-scenario` ne savent pas tuer un processus, couper un lien réseau ou remplir un disque.
Ces pannes sont couvertes par les tests Rust indiqués; aucun faux scénario d'injection n'est ajouté ici.

## Couverture des mesures

`04_objectifs_du_brief.yaml` lance le profile lourd et exige une sortie sans échec pour les treize mesures,
avec une ligne `atteint` pour chacune. La correspondance des neuf familles d'exigences (les identifiants
`BRIEF-PERF-2` et `BRIEF-PERF-5` couvrent chacun plusieurs mesures) est la suivante :

| Mesure | Résultat vérifié | Fichier |
|---|---|---|
| M1 | écarts sur 10 000 équipements inchangés | `04_objectifs_du_brief.yaml` |
| M2 | synchronisation de 1 000 × 50 000 lignes | `04_objectifs_du_brief.yaml` |
| M3 | surcoût de l'outil pendant la synchronisation | `04_objectifs_du_brief.yaml` |
| M4 | surcoût d'une petite transaction | `04_objectifs_du_brief.yaml` |
| M5 | déploiement d'un service sur 500 équipements | `04_objectifs_du_brief.yaml` |
| M6 | modification de service sur 500 équipements | `04_objectifs_du_brief.yaml` |
| M7 | aucun équipement non concerné touché | `04_objectifs_du_brief.yaml` |
| M8 | démarrage de 10 000 équipements | `04_objectifs_du_brief.yaml` |

Le groupe M9 rassemble cinq des treize sorties car plusieurs mesures partagent un même identifiant
`BRIEF-PERF-*` dans le tableau des objectifs.

La mesure petite sans référence et la vérification des profils de rejeu sont couvertes par
`05_petit_volume_sans_recul.yaml`. Le scénario `06_file_des_commits_comparaison_nso.yaml` compare les captures
de configuration, d'échanges et de plan pour une demande identique déposée sur NSO et sur le projet; les
écarts de format de réponse ou de présentation doivent être consignés dans le rapport du jalon.

## Préparation humaine

La machine de mesures doit fournir le profile lourd, les dix simulateurs, compatibility target et les variables
d'environnement ci-dessus. L'humain relève les caractéristiques matérielles et conserve les résultats
bruts. Les tests Rust H2–H5 et H7
restent exécutés par leurs paquets propriétaires.
