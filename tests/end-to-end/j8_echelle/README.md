# J8 — scale, cluster and performance results

These scenarios describe the external checks of milestone J8. The scenarios that need the testbed are
marked `banc: true`; `05_petit_volume_sans_recul.yaml` can run without the testbed. No scenario is launched
automatically by the gate: the heavy profile is reserved for the measurement machine.

## Topology and variables

The expected reference topology is `testbed/topologies/j8.clab.yml`: three project servers, compatibility target
and ten simulator containers. This file is not present in this clone; it is expected from package WP816.
The scenarios use the host names and ports passed by the environment, never the addresses of the testbed's
internal network.

`NOS_J8_*` variables:

- `NOS_J8_N1_HOST`, `NOS_J8_N2_HOST`, `NOS_J8_N3_HOST` and their ports `*_HTTP_PORT` and `*_SSH_PORT`;
- `NOS_J8_N1_FINGERPRINT`, `NOS_J8_N2_FINGERPRINT`, `NOS_J8_N3_FINGERPRINT`, `NOS_J8_LEADER_HOST`,
  `NOS_J8_LEADER_HTTP_PORT`, `NOS_J8_LEADER_SSH_PORT` and
  `NOS_J8_FOLLOWER_HOST`, `NOS_J8_FOLLOWER_HTTP_PORT`;
- `NOS_J8_USER`, `NOS_J8_PASSWORD`, `NOS_J8_CA`, `NOS_J8_N1_FINGERPRINT` and
  `NOS_J8_LEADER_FINGERPRINT`;
- `NOS_J8_LEADER_ADDRESS`, `NOS_J8_PAIR4_ADDRESS`, `NOS_J8_VALUE_LOAD`,
  `NOS_J8_CAPTURE_OBJECTIVES` and `NOS_J8_CAPTURE_SMALL`.

always referenced by variables; no secret or private certificate is stored here.

Before each campaign, record in the measurement report the processor, memory, disk and kernel of the
reference machine. Comparative captures stay local and are never committed.

## Coverage of H cases

| Case | Check | Coverage |
|---|---|---|
| H1 | Write on the leader, converging reads on all three members, and write refusal on the follower | `01_grappe_lectures_coherentes.yaml` |
| H2 | Abrupt stop of the leader during commits | `panne_arret_du_meneur_nouveau_meneur_en_trois_delais` (WP811T) and `cl_arret_brutal_du_meneur_pendant_un_deploiement_dix_equipements` (WP815T) |
| H3 | Isolated leader: the minority does not validate, then the cluster repairs itself | `panne_meneur_isole_minorite_ne_valide_rien` (WP811T) and `cl_meneur_isole_jeton_quorum_perdu` (WP815T) |
| H4 | Disk full on a follower, continuity with two nodes, then catch-up | `panne_disque_plein_sur_un_suiveur_la_grappe_continue` (WP811T) |
| H5 | New node added as a learner, then promoted after catch-up | `rr_ajouter_quatrieme_noeud_apprenant_puis_votant` and `rr_rattrapage_par_instantane_noeud_en_retard` (WP811T) |
| H6 | Read/write load during the update and write accepted after activation | `02_mise_a_jour_sous_charge.yaml` |
| H7 | Resumption of 200 pending items after leader stop | `cl_espace_auxiliaire_file_replique_et_visible_apres_changement_de_meneur` (WP815T) and `fc_arret_brutal_deux_cents_en_attente_cinq_en_cours_aucun_perdu` (WP814T) |
| H8 | Refusal of a peer with a different certificate authority | `03_certificat_refuse.yaml` |

The `nos-scenario` actions cannot kill a process, cut a network link or fill a disk.
These faults are covered by the Rust tests listed above; no fake injection scenario is added here.

## Coverage of measurements

`04_objectifs_du_brief.yaml` runs the heavy profile and requires a failure-free output for the thirteen measurements,
with an `atteint` line for each one. The mapping of the nine requirement families (the identifiers
`BRIEF-PERF-2` and `BRIEF-PERF-5` each cover several measurements) is as follows:

| Measurement | Verified result | File |
|---|---|---|
| M1 | differences on 10,000 devices unchanged | `04_objectifs_du_brief.yaml` |
| M2 | synchronization of 1,000 × 50,000 rows | `04_objectifs_du_brief.yaml` |
| M3 | tool overhead during synchronization | `04_objectifs_du_brief.yaml` |
| M4 | overhead of a small transaction | `04_objectifs_du_brief.yaml` |
| M5 | deployment of a service on 500 devices | `04_objectifs_du_brief.yaml` |
| M6 | service modification on 500 devices | `04_objectifs_du_brief.yaml` |
| M7 | no unaffected device touched | `04_objectifs_du_brief.yaml` |
| M8 | startup of 10,000 devices | `04_objectifs_du_brief.yaml` |

The M9 group gathers five of the thirteen outputs because several measurements share the same
`BRIEF-PERF-*` identifier in the objectives table.

The small-volume measurement without reference and the check of replay profiles are covered by
`05_petit_volume_sans_recul.yaml`. The scenario `06_file_des_commits_comparaison_nso.yaml` compares the captures
of configuration, exchanges and plan for an identical request submitted to NSO and to the project; the
differences in response format or presentation must be recorded in the milestone report.

## Human preparation

The measurement machine must provide the heavy profile, the ten simulators, compatibility target and the variables
of the environment above. The human records the hardware characteristics and keeps the
raw results. The Rust tests H2–H5 and H7
are still run by their owning packages.
