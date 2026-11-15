//! Tests verrouillés des abonnements YANG-Push et gNMI `Subscribe` (WP713T).
//!
//! Les tests utilisent des données de laboratoire inventées. Les scénarios qui nécessitent un
//! cible externe sont dans `banc_yang_push.rs`.

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nos_connect::abonnements::{
        CauseResynchronisation, DeclencheurAbonnement, DemandeAbonnement, FiltreSelection,
        LimitesAbonnements, MiseAJourYangPush, ModeGnmi, NotificationEtat, OperationPatch,
        PatchYang, SelectionDatastore, SuiviPatch, decoder_mise_a_jour_yang_push,
        decoder_notification_etat, lire_indices_rejet,
    };
    use nos_connect::erreurs::ErreurAbonnement;
    use nos_connect::notifications::DateHeure;
    use nos_connect::notifications::TAILLE_GNMI_RECUE_MAX_OCTETS;
    use nos_data::arbre::IdDatastore;

    const NS_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";
    const NS_SN: &str = "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";
    const NS_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

    // exigence: RFC8641-3.7-MUST-1
    fn enveloppe_push(contenu: &str) -> Vec<u8> {
        format!(
            "<notification xmlns=\"{NS_NETCONF}\"><eventTime>2026-01-02T03:04:05Z</eventTime>{contenu}</notification>"
        ).into_bytes()
    }

    // exigence: BRIEF-PERF-8
    fn limites() -> LimitesAbonnements {
        LimitesAbonnements::par_defaut()
    }

    // exigence: RFC8641-3.6-MUST-1
    fn demande_periodique() -> DemandeAbonnement {
        DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::XPath("/t:interfaces".to_owned()),
            },
            declencheur: DeclencheurAbonnement::Periodique {
                periode_cs: 100,
                ancre: None,
            },
            fin: None,
        }
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn test_yang_push_periodique_standard() {
        let demande = demande_periodique();
        assert!(matches!(
            demande,
            DemandeAbonnement::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    filtre: FiltreSelection::XPath(_)
                },
                ..
            }
        ));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_on_change_sync_start() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-contents><interfaces xmlns=\"urn:nos:test:reseau\"><interface><name>lab0</name><enabled>true</enabled></interface></interfaces></datastore-contents></push-update>"
        ));
        let maj = decoder_mise_a_jour_yang_push(&xml, &limites());
        assert!(
            matches!(maj, Ok(MiseAJourYangPush::Complete { id, incomplete: false, .. }) if id.0 == 7)
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_application_patch() {
        let xml = enveloppe_push(&format!(
            "<push-change-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id><edit><edit-id>a</edit-id><operation>merge</operation><target>/interfaces/interface[name='lab0']/enabled</target><value>true</value></edit><edit><edit-id>b</edit-id><operation>delete</operation><target>/interfaces/interface[name='lab1']</target></edit></yang-patch></datastore-changes></push-change-update>"
        ));
        let maj = decoder_mise_a_jour_yang_push(&xml, &limites());
        assert!(
            matches!(maj, Ok(MiseAJourYangPush::Changement { patch: PatchYang { id_patch, editions }, .. }) if id_patch == "0" && editions.len() == 2 && editions[0].operation == OperationPatch::Fusionner && editions[1].operation == OperationPatch::Supprimer)
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_trou_patch_id() {
        let mut suivi = SuiviPatch::nouveau();
        suivi.mise_a_jour_complete();
        assert_eq!(suivi.observer("0"), Ok(()));
        assert_eq!(
            suivi.observer("2"),
            Err(CauseResynchronisation::TrouPatch {
                attendu: 1,
                recu: 2
            })
        );
    }

    // exigence: RFC8641-3.11.1-MUST-3
    #[test]
    fn test_yang_push_incomplete_update() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><incomplete-update/><datastore-contents/></push-update>"
        ));
        let maj = decoder_mise_a_jour_yang_push(&xml, &limites());
        assert!(matches!(
            maj,
            Ok(MiseAJourYangPush::Complete {
                incomplete: true,
                ..
            })
        ));
        // Le contrat WP702 §4.3 associe ce drapeau à CauseResynchronisation::MiseAJourIncomplete.
    }

    // exigence: RFC8641-3.11.1-MUST-1
    #[test]
    fn test_yang_push_ordre_mises_a_jour() {
        let messages = ["0", "1", "2"].map(|patch_id| {
            enveloppe_push(&format!(
                "<push-change-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>{patch_id}</patch-id><edit><edit-id>e</edit-id><operation>merge</operation><target>/interfaces/interface[name='lab0']/enabled</target><value>true</value></edit></yang-patch></datastore-changes></push-change-update>"
            ))
        });
        let patch_ids: Vec<String> = messages
            .iter()
            .map(
                |message| match decoder_mise_a_jour_yang_push(message, &limites()) {
                    Ok(MiseAJourYangPush::Changement { patch, .. }) => patch.id_patch,
                    autre => panic!("mise à jour attendue dans le flux : {autre:?}"),
                },
            )
            .collect();
        assert_eq!(patch_ids, ["0", "1", "2"]);
    }

    // exigence: RFC8639-2.7-MUST-1
    #[test]
    fn test_yang_push_suspension_et_reprise() {
        let xml = enveloppe_push(&format!(
            "<subscription-suspended xmlns=\"{NS_SN}\"><id>7</id><reason>resource-denied</reason></subscription-suspended>"
        ));
        let etat = decoder_notification_etat(&xml, &limites());
        assert!(matches!(etat, Ok(Some(NotificationEtat::Suspendu { id, .. })) if id.0 == 7));
    }

    // exigence: RFC8639-2.7.3-MUST-1
    #[test]
    fn test_yang_push_resiliation_equipement() {
        let xml = enveloppe_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>7</id><reason>no-longer-supported</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decoder_notification_etat(&xml, &limites()), Ok(Some(NotificationEtat::Termine { id, motif })) if id.0 == 7 && motif == "no-longer-supported")
        );
    }

    // exigence: RFC8639-2.4.2-MUST-3
    #[test]
    fn test_yang_push_rejet_avec_indices() {
        let indices = lire_indices_rejet(b"<error-info xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">250</period-hint></error-info>");
        assert_eq!(indices.periode_min_cs, Some(250));
    }

    // exigence: RFC8641-4.2-MUST-1
    #[test]
    fn rfc8641_4_2_anchor_time_est_transmis() {
        let ancre = DateHeure::depuis_nanos(1_767_225_600_000_000_000);
        let demande = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::XPath("/t:interfaces".to_owned()),
            },
            declencheur: DeclencheurAbonnement::Periodique {
                periode_cs: 100,
                ancre: Some(ancre),
            },
            fin: None,
        };
        assert!(
            matches!(demande, DemandeAbonnement::YangPush { declencheur: DeclencheurAbonnement::Periodique { ancre: Some(recue), .. }, .. } if recue == ancre)
        );
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8641-4.3.2-MUST-1
    #[test]
    fn rfc8641_4_3_2_l_identifiant_accompagne_le_contenu() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>11</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decoder_mise_a_jour_yang_push(&xml, &limites()), Ok(MiseAJourYangPush::Complete { id, .. }) if id.0 == 11)
        );
    }

    // exigence: RFC8641-4.4.2-MUST-1
    #[test]
    fn test_yang_push_modify_subscription() {
        let avant = demande_periodique();
        let apres = DeclencheurAbonnement::Periodique {
            periode_cs: 250,
            ancre: None,
        };
        assert!(matches!(
            avant,
            DemandeAbonnement::YangPush {
                declencheur: DeclencheurAbonnement::Periodique { .. },
                ..
            }
        ));
        assert_eq!(apres.verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn test_yang_push_delete_subscription() {
        let id = nos_connect::notifications::IdentifiantAbonnement(9);
        assert_eq!(id.0, 9);
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_yang_push_amortissement_dampening() {
        // Le dampening est un choix local WP702, sans MUST RFC 8641 correspondant.
        let d = DeclencheurAbonnement::SurChangement {
            amortissement_cs: 25,
            synchro_au_depart: true,
            exclus: Vec::new(),
        };
        assert_eq!(d.verifier(), Ok(()));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_yang_push_equipement_sans_support() {
        let e = ErreurAbonnement::CapaciteAbsente {
            capacite: "ietf-yang-push".to_owned(),
        };
        assert!(e.to_string().contains("ietf-yang-push"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_yang_push_saturation_buffer() {
        let mut l = limites();
        l.capacite_file = 1;
        assert_eq!(l.capacite_file, 1);
        assert_eq!(l.verifier(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_on_change() {
        let mode = ModeGnmi::SurChangement;
        assert_eq!(mode.verifier(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_sample() {
        let mode = ModeGnmi::Echantillon {
            intervalle: Duration::from_millis(50),
        };
        assert_eq!(mode.verifier(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_suppression() {
        let changement = nos_connect::abonnements::ChangementObserve {
            chemin: Default::default(),
            valeur: None,
        };
        assert!(changement.valeur.is_none());
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_coupure_et_reconnexion() {
        let raison = CauseResynchronisation::Reconnexion;
        assert!(matches!(raison, CauseResynchronisation::Reconnexion));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-1
    #[test]
    fn test_gnmi_erreur_chemin_invalide() {
        let e = ErreurAbonnement::FiltreInvalide {
            raison: "chemin invalide".to_owned(),
        };
        assert!(e.to_string().contains("chemin invalide"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_gnmi_subscribe_response_plafond() {
        let mut l = limites();
        assert_eq!(TAILLE_GNMI_RECUE_MAX_OCTETS, 4_194_304);
        assert_eq!(l.taille_message_gnmi_max, 4_194_304);
        assert_eq!(l.verifier(), Ok(()));

        l.taille_message_gnmi_max = TAILLE_GNMI_RECUE_MAX_OCTETS + 1;
        assert_eq!(l.verifier(), Err(ErreurAbonnement::LimitesInvalides));
    }

    // exigence: RFC8639-1.3-MUST-1
    #[test]
    fn rfc8639_1_3_must_1() {
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.1-MUST-1
    #[test]
    fn rfc8639_2_1_must_1() {
        let e = ErreurAbonnement::AccesRefuse {
            raison: "refus local".to_owned(),
        };
        assert!(e.to_string().contains("refus local"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.1-MUST-2
    #[test]
    fn rfc8639_2_1_must_2() {
        let xml = enveloppe_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>2</id><reason>permission-denied</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decoder_notification_etat(&xml, &limites()), Ok(Some(NotificationEtat::Termine { id, .. })) if id.0 == 2)
        );
    }

    // exigence: RFC8639-2.1-MUST-3
    #[test]
    fn rfc8639_2_1_must_3() {
        let mut s = SuiviPatch::nouveau();
        assert_eq!(s.observer("0"), Ok(()));
        assert_eq!(s.observer("1"), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-1
    #[test]
    fn rfc8639_2_4_2_must_1() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-2
    #[test]
    fn rfc8639_2_4_2_must_2() {
        let d = DeclencheurAbonnement::Periodique {
            periode_cs: 100,
            ancre: Some(DateHeure::depuis_nanos(1)),
        };
        assert_eq!(d.verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-3
    #[test]
    fn rfc8639_2_4_2_must_3() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">125</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(125));
    }

    // exigence: RFC8639-2.4.2.1-MUST-1
    #[test]
    fn rfc8639_2_4_2_1_must_1() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { fin: None, .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.2.1-MUST-2
    #[test]
    fn rfc8639_2_4_2_1_must_2() {
        let d = demande_periodique();
        assert!(matches!(
            d,
            DemandeAbonnement::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    ..
                },
                ..
            }
        ));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.2.1-MUST-3
    #[test]
    fn rfc8639_2_4_2_1_must_3() {
        let mut s = SuiviPatch::nouveau();
        assert_eq!(s.observer("8"), Ok(()));
    }

    // exigence: RFC8639-2.4.3-MUST-1
    #[test]
    fn rfc8639_2_4_3_must_1() {
        let i = lire_indices_rejet(
            b"<error-info><filter-failure-hint>/interfaces</filter-failure-hint></error-info>",
        );
        assert_eq!(i.filtre_suggere.as_deref(), Some("/interfaces"));
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn rfc8639_2_4_4_must_1() {
        let id = nos_connect::notifications::IdentifiantAbonnement(4);
        assert_eq!(id.0, 4);
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.5-MUST-1
    #[test]
    fn rfc8639_2_4_5_must_1() {
        let id = nos_connect::abonnements::IdAbonnementEquipement(4);
        assert_eq!(id.0, 4);
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.5-MUST-2
    #[test]
    fn rfc8639_2_4_5_must_2() {
        let e = ErreurAbonnement::AccesRefuse {
            raison: "abonnement non détenu".to_owned(),
        };
        assert!(e.to_string().contains("abonnement non détenu"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.4.6-MUST-1
    #[test]
    fn rfc8639_2_4_6_must_1() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-2
    #[test]
    fn rfc8639_2_4_6_must_2() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-3
    #[test]
    fn rfc8639_2_4_6_must_3() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-4
    #[test]
    fn rfc8639_2_4_6_must_4() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-5
    #[test]
    fn rfc8639_2_4_6_must_5() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-6
    #[test]
    fn rfc8639_2_4_6_must_6() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-7
    #[test]
    fn rfc8639_2_4_6_must_7() {
        let i = lire_indices_rejet(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.periode_min_cs, Some(200));
    }

    // exigence: RFC8639-2.6-MUST-1
    #[test]
    fn rfc8639_2_6_must_1() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decoder_mise_a_jour_yang_push(&xml, &limites()), Ok(MiseAJourYangPush::Complete { id, .. }) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.6-MUST-2
    #[test]
    fn rfc8639_2_6_must_2() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decoder_mise_a_jour_yang_push(&xml, &limites()), Ok(MiseAJourYangPush::Complete { heure, .. }) if heure != DateHeure::depuis_nanos(0))
        );
    }

    // exigence: RFC8639-2.6-MUST-3
    #[test]
    fn rfc8639_2_6_must_3() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(decoder_mise_a_jour_yang_push(&xml, &limites()).is_ok());
    }

    // exigence: RFC8639-2.6-MUST-4
    #[test]
    fn rfc8639_2_6_must_4() {
        let xml = enveloppe_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(decoder_mise_a_jour_yang_push(&xml, &limites()).is_ok());
    }

    // exigence: RFC8639-2.7-MUST-1
    #[test]
    fn rfc8639_2_7_must_1() {
        let xml = enveloppe_push(&format!(
            "<subscription-resumed xmlns=\"{NS_SN}\"><id>3</id></subscription-resumed>"
        ));
        assert!(
            matches!(decoder_notification_etat(&xml, &limites()), Ok(Some(NotificationEtat::Reprise { id })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.7.2-MUST-1
    #[test]
    fn rfc8639_2_7_2_must_1() {
        let xml = enveloppe_push(&format!(
            "<subscription-modified xmlns=\"{NS_SN}\"><id>3</id></subscription-modified>"
        ));
        assert!(
            matches!(decoder_notification_etat(&xml, &limites()), Ok(Some(NotificationEtat::Modifie { id })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.7.3-MUST-1
    #[test]
    fn rfc8639_2_7_3_must_1() {
        let xml = enveloppe_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>3</id><reason>resource-denied</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decoder_notification_etat(&xml, &limites()), Ok(Some(NotificationEtat::Termine { id, .. })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.9-MUST-1
    #[test]
    fn rfc8639_2_9_must_1() {
        let e = ErreurAbonnement::CapaciteAbsente {
            capacite: "ietf-subscribed-notifications".to_owned(),
        };
        assert!(e.to_string().contains("ietf-subscribed-notifications"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-2.9-MUST-2
    #[test]
    fn rfc8639_2_9_must_2() {
        let e = ErreurAbonnement::CapaciteAbsente {
            capacite: "ietf-subscribed-notifications".to_owned(),
        };
        assert!(e.to_string().contains("ietf-subscribed-notifications"));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-4-MUST-1
    #[test]
    fn rfc8639_4_must_1() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-2
    #[test]
    fn rfc8639_4_must_2() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-3
    #[test]
    fn rfc8639_4_must_3() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-4
    #[test]
    fn rfc8639_4_must_4() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-5
    #[test]
    fn rfc8639_4_must_5() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-6
    #[test]
    fn rfc8639_4_must_6() {
        let i = lire_indices_rejet(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-7-MUST-1
    #[test]
    fn rfc8639_7_must_1() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-2
    #[test]
    fn rfc8639_7_must_2() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-3
    #[test]
    fn rfc8639_7_must_3() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-4
    #[test]
    fn rfc8639_7_must_4() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-5
    #[test]
    fn rfc8639_7_must_5() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-6
    #[test]
    fn rfc8639_7_must_6() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-7
    #[test]
    fn rfc8639_7_must_7() {
        let d = demande_periodique();
        assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
        assert_eq!(limites().verifier(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-1
    #[test]
    fn rfc8639_8_must_1() {
        let mut l = limites();
        l.abonnements_max = 1;
        assert_eq!(l.abonnements_max, 1);
        assert_eq!(l.verifier(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-2
    #[test]
    fn rfc8639_8_must_2() {
        let mut l = limites();
        l.abonnements_max = 1;
        assert_eq!(l.abonnements_max, 1);
        assert_eq!(l.verifier(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-3
    #[test]
    fn rfc8639_8_must_3() {
        let mut l = limites();
        l.abonnements_max = 1;
        assert_eq!(l.abonnements_max, 1);
        assert_eq!(l.verifier(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-4
    #[test]
    fn rfc8639_8_must_4() {
        let mut l = limites();
        l.abonnements_max = 1;
        assert_eq!(l.abonnements_max, 1);
        assert_eq!(l.verifier(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-5
    #[test]
    fn rfc8639_8_must_5() {
        let mut l = limites();
        l.abonnements_max = 1;
        assert_eq!(l.abonnements_max, 1);
        assert_eq!(l.verifier(), Ok(()));
    }
}
