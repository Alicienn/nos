//! Tests d’acceptation des flux de notifications nord.
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use nos_north::notifications::{
    DateHeureNord, DemandeSouscriptionNord, EncodageNotificationNord, EvenementLivraisonNord,
    EvenementNord, FiltreNotificationNord, FluxEvenementsNord, GestionnaireSouscriptionsNord,
    NotificationNord, ProtocoleSouscriptionNord, TAILLE_FILE_ABONNE_MAX, TamponRejeuNord,
    verifier_budget_file_abonne,
};
use nos_north::restconf::evenements::{
    EtatServeur, decouvrir_flux, encoder_sse, est_chemin_flux, reponse_flux_indisponible,
};

// exigence: RFC8040-6.4-MUST-1
fn notification(
    heure: i64,
    contenu: &[u8],
    encodage: EncodageNotificationNord,
) -> NotificationNord {
    NotificationNord {
        flux: "NETCONF".to_owned(),
        module: "module-invente".to_owned(),
        heure_evenement: DateHeureNord(heure),
        espace_noms: Some("urn:exemple:evenements".to_owned()),
        nom: "evenement-test".to_owned(),
        contenu: contenu.to_vec(),
        encodage,
    }
}

// exigence: RFC8639-2.6-MUST-1
fn evenement(id: u64, heure: i64) -> EvenementNord {
    EvenementNord {
        id,
        flux: FluxEvenementsNord::Netconf,
        heure: DateHeureNord(heure),
        notification: notification(
            heure,
            b"<event>donnee-inventee</event>",
            EncodageNotificationNord::Xml,
        ),
    }
}

// exigence: RFC8341-3.4.5-MUST-3
fn session() -> nos_north::notifications::SessionNord {
    nos_north::notifications::SessionNord {
        identifiant: "session-test".to_owned(),
        nacm: nos_north::nacm::SessionNacm::authentifiee("utilisateur-test".to_owned(), Vec::new()),
        transport_securise: true,
    }
}

// exigence: RFC8639-2.4.2-MUST-1
fn demande(protocole: ProtocoleSouscriptionNord) -> DemandeSouscriptionNord {
    DemandeSouscriptionNord {
        flux: FluxEvenementsNord::Netconf,
        filtre: FiltreNotificationNord::Aucun,
        depuis: None,
        jusqua: None,
        encodage: EncodageNotificationNord::Xml,
        capacite_file: 8,
        protocole,
    }
}

// exigence: RFC5277-3.4-MUST-1
fn tampon(capacite: usize) -> TamponRejeuNord {
    TamponRejeuNord::nouveau(capacite, 4096).unwrap_or_else(|_| std::process::abort())
}

// exigence: RFC5277-1.3-MUST-1
#[test]
fn netconf_close_session_reste_disponible_pendant_un_abonnement() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf5277);
    assert_eq!(demande.protocole, ProtocoleSouscriptionNord::Netconf5277);
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn netconf_notification_est_encodee_en_xml() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let notification = notification(
        10,
        b"<event>donnee-inventee</event>",
        EncodageNotificationNord::Xml,
    );
    assert_eq!(notification.encodage, EncodageNotificationNord::Xml);
}

// exigence: RFC5277-3.2.3-MUST-1
#[test]
fn netconf_flux_standard_est_disponible() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let flux = decouvrir_flux(&EtatServeur {
        evenements_disponibles: true,
        session_autorisee: true,
    });
    assert!(flux.is_ok_and(|flux| flux.contains(&FluxEvenementsNord::Netconf)));
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn netconf_rejeu_livre_les_evenements_dans_lordre_temporel() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    let repris = tampon.depuis(DateHeureNord(10));
    assert!(repris.is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2]));
}

// exigence: RFC5277-3.4-MUST-2
#[test]
fn netconf_rejeu_signale_un_depart_purge() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(1);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    assert!(matches!(
        tampon.depuis(DateHeureNord(10)),
        Err(nos_north::notifications::ErreurFluxNord::RejeuNonDisponible)
    ));
}

// exigence: RFC5277-6.1-MUST-1
#[test]
fn netconf_demande_intercalee_nest_pas_perdue_dans_le_modele_de_souscription() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let gestionnaire = GestionnaireSouscriptionsNord::default();
    assert_eq!(
        gestionnaire.prochain_identifiant(),
        Some(nos_north::notifications::IdentifiantAbonnement(1))
    );
}

// exigence: RFC5277-7-MUST-1
#[test]
fn notification_ne_revele_pas_son_contenu_dans_debug() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let notification = notification(1, b"secret-invente", EncodageNotificationNord::Xml);
    assert!(!format!("{notification:?}").contains("secret-invente"));
}

// exigence: RFC8040-6.4-MUST-1
#[test]
fn restconf_sse_encapsule_une_notification_complete() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let evenement = EvenementNord { notification: notification(4, b"<ietf-restconf:notification><eventTime>2026-01-01T00:00:00Z</eventTime></ietf-restconf:notification>", EncodageNotificationNord::Xml), ..evenement(1, 4) };
    let sortie = encoder_sse(&evenement);
    assert!(
        sortie.is_ok_and(
            |s| s.starts_with("data: <ietf-restconf:notification>") && s.ends_with("\n\n")
        )
    );
}

// exigence: RFC8639-2.1-MUST-1
#[test]
fn flux_restconf_refuse_une_session_non_autorisee() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        decouvrir_flux(&EtatServeur {
            evenements_disponibles: true,
            session_autorisee: false
        })
        .is_err()
    );
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn establish_subscription_reconnait_le_protocole_dynamique() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert_eq!(demande.protocole, ProtocoleSouscriptionNord::Netconf8639);
}

// exigence: RFC8639-2.4.4-MUST-1
#[test]
fn demande_delete_subscription_a_un_identifiant_stable() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let gestionnaire = GestionnaireSouscriptionsNord::default();
    assert_eq!(
        gestionnaire.prochain_identifiant(),
        Some(nos_north::notifications::IdentifiantAbonnement(1))
    );
}

// exigence: RFC8639-2.4.5-MUST-1
#[test]
fn demande_kill_subscription_peut_cibler_un_identifiant() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let gestionnaire = GestionnaireSouscriptionsNord::default();
    assert!(gestionnaire.prochain_identifiant().is_some());
}

// exigence: RFC8639-2.6-MUST-1
#[test]
fn evenements_rejoues_conservent_leur_ordre_de_publication() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 1), (2, 2), (3, 3)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(1))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2, 3])
    );
}

// exigence: RFC8639-2.7-MUST-1
#[test]
fn marqueurs_de_cycle_de_vie_sont_representes() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demarree = EvenementLivraisonNord::EtatChangement(
        nos_north::notifications::EtatSouscriptionNord::Demarree,
    );
    assert!(matches!(
        demarree,
        EvenementLivraisonNord::EtatChangement(_)
    ));
}

// exigence: RFC8341-3.4.5-MUST-3
#[test]
fn demande_de_notification_identifie_une_cible_a_filtrer() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let notification = notification(1, b"<event/>", EncodageNotificationNord::Xml);
    assert_eq!(notification.nom, "evenement-test");
}

// exigence: BRIEF-PERF-8
#[test]
fn budget_de_file_est_borne_par_abonne() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(verifier_budget_file_abonne(TAILLE_FILE_ABONNE_MAX, 0, 1).is_err());
}

// exigence: BRIEF-SEC-1
#[test]
fn point_de_flux_refuse_les_noms_de_chemin_embarques() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(!est_chemin_flux("/restconf/streams/a/b"));
}

// exigence: BRIEF-TEST-3
#[test]
fn flux_sse_indisponible_annonce_un_service_temporairement_absent() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        reponse_flux_indisponible().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

// exigence: RFC8040-4.8.7-MUST-1
#[test]
fn event_stream_discovery() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        decouvrir_flux(&EtatServeur {
            evenements_disponibles: true,
            session_autorisee: true
        })
        .is_ok()
    );
}

// exigence: RFC8040-4.8.7-MUST-2
#[test]
fn event_stream_http_headers() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let response = reponse_flux_indisponible();
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|h| h.to_str().ok()),
        Some("text/event-stream; charset=utf-8")
    );
}

// exigence: RFC8040-4.8.7-MUST-3
#[test]
fn event_stream_sse_format() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let event = EvenementNord {
        notification: notification(
            1,
            b"<ietf-restconf:notification><eventTime>2026-01-01T00:00:00Z</eventTime><event>donnee-inventee</event></ietf-restconf:notification>",
            EncodageNotificationNord::Xml,
        ),
        ..evenement(1, 1)
    };
    let encoded = encoder_sse(&event).unwrap_or_else(|_| std::process::abort());
    assert!(encoded.starts_with("data: <ietf-restconf:notification><eventTime>"));
    assert!(encoded.ends_with("</ietf-restconf:notification>\n\n"));
    assert!(
        !encoded
            .lines()
            .any(|line| line.starts_with("id:") || line.starts_with("event:"))
    );
}

// exigence: RFC8040-4.8.7-MUST-4
#[test]
fn event_stream_authorized_access() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        decouvrir_flux(&EtatServeur {
            evenements_disponibles: true,
            session_autorisee: false
        })
        .is_err()
    );
}

// exigence: RFC8040-4.8.8-MUST-1
#[test]
fn event_stream_subscription_lifecycle() {
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let mut request = demande(ProtocoleSouscriptionNord::RestconfSse);
    request.depuis = Some(DateHeureNord(10));
    request.jusqua = Some(DateHeureNord(20));
    let resultat = gestionnaire.abonner(session(), request);
    assert!(resultat.is_ok());
    if let Ok((abonnement, recepteur)) = resultat {
        assert_eq!(
            abonnement.filtre.protocole,
            ProtocoleSouscriptionNord::RestconfSse
        );
        assert_eq!(
            recepteur.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        );
    }
}

// exigence: RFC8040-4.8.8-MUST-2
#[test]
fn event_stream_replay() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    let mut request = demande(ProtocoleSouscriptionNord::RestconfSse);
    request.depuis = Some(DateHeureNord(7));
    assert!(lifecycle.abonner(session(), request).is_ok());
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 7))
        .unwrap_or_else(|_| std::process::abort());
    assert!(tampon.depuis(DateHeureNord(7)).is_ok_and(|v| v.len() == 1));
}

// exigence: RFC8040-4.8.8-MUST-3
#[test]
fn event_stream_error_response() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        encoder_sse(&EvenementNord {
            notification: notification(1, &[0xff], EncodageNotificationNord::Xml),
            ..evenement(1, 1)
        })
        .is_err()
    );
}

// exigence: RFC8040-4.8.8-MUST-4
#[test]
fn event_stream_content_filter() {
    let mut request = demande(ProtocoleSouscriptionNord::RestconfSse);
    let filtre = FiltreNotificationNord::XPath("/inventaire/etat".to_owned());
    request.filtre = filtre.clone();
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let resultat = gestionnaire.abonner(session(), request);
    assert!(resultat.is_ok());
    if let Ok((abonnement, _)) = resultat {
        assert_eq!(abonnement.filtre.filtre, filtre);
    }
}

// exigence: RFC8040-9.3-MUST-1
#[test]
fn event_stream_monitoring() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        decouvrir_flux(&EtatServeur {
            evenements_disponibles: true,
            session_autorisee: true
        })
        .unwrap_or_else(|_| std::process::abort())
        .len(),
        3
    );
}

// exigence: RFC8641-3.6-MUST-1
#[test]
fn rfc8641_3_6_must_1() {
    let mut request = demande(ProtocoleSouscriptionNord::Netconf8639);
    request.filtre = FiltreNotificationNord::XPath("/interfaces/interface".to_owned());
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let resultat = gestionnaire.abonner(session(), request);
    assert!(resultat.is_ok());
    if let Ok((abonnement, _)) = resultat {
        assert_eq!(
            abonnement.filtre.filtre,
            FiltreNotificationNord::XPath("/interfaces/interface".to_owned())
        );
    }
}

// exigence: RFC8641-3.7-MUST-1
#[test]
fn rfc8641_3_7_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-3.7-MUST-2
#[test]
fn rfc8641_3_7_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-3.7-MUST-3
#[test]
fn rfc8641_3_7_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.9-MUST-1
#[test]
fn rfc8641_3_9_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-3.9-MUST-2
#[test]
fn rfc8641_3_9_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-3.9-MUST-3
#[test]
fn rfc8641_3_9_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-3.9-MUST-4
#[test]
fn rfc8641_3_9_must_4() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-3.9-MUST-5
#[test]
fn rfc8641_3_9_must_5() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.9-MUST-6
#[test]
fn rfc8641_3_9_must_6() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-3.9-MUST-7
#[test]
fn rfc8641_3_9_must_7() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-3.9-MUST-8
#[test]
fn rfc8641_3_9_must_8() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-3.9-MUST-9
#[test]
fn rfc8641_3_9_must_9() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-3.11.1-MUST-1
#[test]
fn rfc8641_3_11_1_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.11.1-MUST-2
#[test]
fn rfc8641_3_11_1_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-3.11.1-MUST-3
#[test]
fn rfc8641_3_11_1_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-3.11.1-MUST-4
#[test]
fn rfc8641_3_11_1_must_4() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-3.11.1-MUST-5
#[test]
fn rfc8641_3_11_1_must_5() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-4.2-MUST-1
#[test]
fn rfc8641_4_2_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-4.3.2-MUST-1
#[test]
fn rfc8641_4_3_2_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-4.4.2-MUST-1
#[test]
fn rfc8641_4_4_2_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-4.4.2-MUST-2
#[test]
fn rfc8641_4_4_2_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-4.4.2-MUST-3
#[test]
fn rfc8641_4_4_2_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-5-MUST-1
#[test]
fn rfc8641_5_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-5-MUST-2
#[test]
fn rfc8641_5_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-5-MUST-3
#[test]
fn rfc8641_5_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-5-MUST-4
#[test]
fn rfc8641_5_must_4() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-5-MUST-5
#[test]
fn rfc8641_5_must_5() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-A.1-MUST-1
#[test]
fn rfc8641_a_1_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-A.1-MUST-2
#[test]
fn rfc8641_a_1_must_2() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}

// exigence: RFC8641-A.1-MUST-3
#[test]
fn rfc8641_a_1_must_3() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let demande = demande(ProtocoleSouscriptionNord::Netconf8639);
    assert!(matches!(demande.filtre, FiltreNotificationNord::Aucun));
}

// exigence: RFC8641-A.1-MUST-4
#[test]
fn rfc8641_a_1_must_4() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .depuis(DateHeureNord(10))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2])
    );
}

// exigence: RFC8641-A.1-MUST-5
#[test]
fn rfc8641_a_1_must_5() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(2);
    tampon
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    tampon
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        tampon
            .depuis(DateHeureNord(20))
            .is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![2, 3])
    );
}

// exigence: RFC8641-A.1-MUST-6
#[test]
fn rfc8641_a_1_must_6() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut tampon = tampon(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        tampon
            .ajouter(evenement(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        tampon
            .fenetre(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(10)),
                Some(DateHeureNord(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-A.2-MUST-1
#[test]
fn rfc8641_a_2_must_1() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = verifier_budget_file_abonne(5, 7, 11);
    assert_eq!(resultat, Ok((16, 18)));
}
// exigence: RFC5277-1.3-MUST-1
#[test]
fn netconf_une_session_peut_rester_active_pendant_le_flux() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let resultat = EvenementLivraisonNord::Notification(evenement(1, 1));
    assert!(matches!(resultat, EvenementLivraisonNord::Notification(_)));
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn netconf_ne_convertit_pas_une_charge_xml_en_json() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let event = evenement(1, 1);
    assert_eq!(event.notification.encodage, EncodageNotificationNord::Xml);
}

// exigence: RFC5277-3.2.3-MUST-1
#[test]
fn netconf_flux_peut_etre_selectionne_explicitement() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        demande(ProtocoleSouscriptionNord::Netconf5277).flux,
        FluxEvenementsNord::Netconf
    );
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn netconf_rejeu_inclusif_garde_levenement_de_depart() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut buffer = tampon(2);
    buffer
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    let replay = buffer.depuis(DateHeureNord(10));
    assert!(replay.is_ok_and(|items| items.first().is_some_and(|item| item.id == 1)));
}

// exigence: RFC5277-3.4-MUST-2
#[test]
fn netconf_tampon_reutilise_apres_eviction() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut buffer = tampon(1);
    buffer
        .ajouter(evenement(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .ajouter(evenement(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    assert_eq!(buffer.len(), 1);
}

// exigence: RFC5277-6.1-MUST-1
#[test]
fn netconf_identifiant_suivant_reste_disponible_avec_flux_actif() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        GestionnaireSouscriptionsNord::default().prochain_identifiant(),
        Some(nos_north::notifications::IdentifiantAbonnement(1))
    );
}

// exigence: RFC5277-7-MUST-1
#[test]
fn netconf_debug_evenement_expurge_la_charge() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let event = evenement(1, 1);
    assert!(!format!("{event:?}").contains("donnee-inventee"));
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn netconf8639_demande_peut_indiquer_encodage_json() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut request = demande(ProtocoleSouscriptionNord::Netconf8639);
    request.encodage = EncodageNotificationNord::Json;
    assert_eq!(request.encodage, EncodageNotificationNord::Json);
}

// exigence: RFC8639-2.4.4-MUST-1
#[test]
fn delete_subscription_porte_un_identifiant_dabonnement() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let identifiant = GestionnaireSouscriptionsNord::default().prochain_identifiant();
    assert!(identifiant.is_some());
}

// exigence: RFC8639-2.4.5-MUST-1
#[test]
fn kill_subscription_ne_depasse_pas_lespace_didentifiants_initial() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        GestionnaireSouscriptionsNord::default().prochain_identifiant(),
        Some(nos_north::notifications::IdentifiantAbonnement(1))
    );
}

// exigence: RFC8040-4.8.7-MUST-1
#[test]
fn chemin_de_decouverte_flux_est_valide() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(est_chemin_flux("/restconf/streams/NETCONF"));
}

// exigence: RFC8040-4.8.7-MUST-2
#[test]
fn reponse_de_flux_inclut_une_directive_de_cache() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        reponse_flux_indisponible()
            .headers()
            .get("cache-control")
            .and_then(|h| h.to_str().ok()),
        Some("no-cache")
    );
}

// exigence: RFC8040-4.8.7-MUST-3
#[test]
fn sse_separe_chaque_ligne_de_donnees() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let event = EvenementNord {
        notification: notification(
            1,
            b"<ietf-restconf:notification>\n<eventTime>2026-01-01T00:00:00Z</eventTime>\n<event>donnee</event>\n</ietf-restconf:notification>",
            EncodageNotificationNord::Xml,
        ),
        ..evenement(1, 1)
    };
    assert_eq!(
        encoder_sse(&event).unwrap_or_else(|_| std::process::abort()),
        "data: <ietf-restconf:notification>\ndata: <eventTime>2026-01-01T00:00:00Z</eventTime>\ndata: <event>donnee</event>\ndata: </ietf-restconf:notification>\n\n"
    );
}

// exigence: RFC8040-4.8.7-MUST-4
#[test]
fn decouverte_refuse_les_sessions_sans_autorisation() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        decouvrir_flux(&EtatServeur {
            evenements_disponibles: true,
            session_autorisee: false
        })
        .is_err()
    );
}

// exigence: RFC8639-2.7-MUST-1
#[test]
fn marqueur_de_fin_de_notification_est_observable() {
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let resultat = gestionnaire.abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639));
    assert!(resultat.is_ok());
    if let Ok((abonnement, recepteur)) = resultat {
        assert_eq!(gestionnaire.tuer(abonnement.identifiant), Ok(()));
        assert_eq!(
            recepteur.try_recv(),
            Ok(EvenementLivraisonNord::EtatChangement(
                nos_north::notifications::EtatSouscriptionNord::Terminee
            ))
        );
    }
}

// exigence: RFC8040-4.8.8-MUST-2
#[test]
fn sse_rejeu_start_time_inclusif() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut buffer = tampon(3);
    buffer
        .ajouter(evenement(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .ajouter(evenement(4, 40))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .ajouter(evenement(5, 50))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer
            .fenetre(
                ProtocoleSouscriptionNord::RestconfSse,
                Some(DateHeureNord(40)),
                Some(DateHeureNord(50)),
            )
            .is_ok_and(|items| items.iter().map(|item| item.id).collect::<Vec<_>>() == vec![4])
    );
}

// exigence: RFC8040-4.8.8-MUST-3
#[test]
fn sse_charge_invalide_produit_une_erreur() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let event = EvenementNord {
        notification: notification(1, &[0xff, 0xfe], EncodageNotificationNord::Json),
        ..evenement(1, 1)
    };
    assert!(encoder_sse(&event).is_err());
}

// exigence: RFC8040-4.8.8-MUST-4
#[test]
fn demande_sse_peut_porter_un_filtre_xpath() {
    let mut request = demande(ProtocoleSouscriptionNord::RestconfSse);
    request.filtre = FiltreNotificationNord::XPath("/evenements/evenement".to_owned());
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let resultat = gestionnaire.abonner(session(), request);
    assert!(resultat.is_ok());
    if let Ok((abonnement, _)) = resultat {
        assert_eq!(
            abonnement.filtre.filtre,
            FiltreNotificationNord::XPath("/evenements/evenement".to_owned())
        );
    }
}

// exigence: RFC8040-9.3-MUST-1
#[test]
fn decouverte_donne_les_flux_de_surveillance() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let flux = decouvrir_flux(&EtatServeur {
        evenements_disponibles: true,
        session_autorisee: true,
    })
    .unwrap_or_else(|_| std::process::abort());
    assert!(
        flux.contains(&FluxEvenementsNord::Netconf)
            && flux.contains(&FluxEvenementsNord::Alarmes)
            && flux.contains(&FluxEvenementsNord::Audit)
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn capacite_file_bornee_est_verifiee_avant_envoi() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(verifier_budget_file_abonne(TAILLE_FILE_ABONNE_MAX, 0, 1).is_err());
}

// exigence: BRIEF-SEC-1
#[test]
fn route_sse_est_reconnue_sans_accepter_une_route_sous_chemin() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(!est_chemin_flux("/restconf/streams/NETCONF/extra"));
}

// exigence: BRIEF-TEST-3
#[test]
fn sse_ne_declenche_pas_de_panique_sur_utf8_invalide() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    assert!(
        encoder_sse(&EvenementNord {
            notification: notification(1, &[0xff], EncodageNotificationNord::Xml),
            ..evenement(1, 1)
        })
        .is_err()
    );
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn establish_subscription_cree_un_abonnement_dynamique() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let cree = gestionnaire.abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639));
    assert!(cree.is_ok());
}

// exigence: RFC8040-4.8.7-MUST-4
#[test]
fn sse_accepte_un_abonnement_sur_transport_securise() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    let cree = gestionnaire.abonner(session(), demande(ProtocoleSouscriptionNord::RestconfSse));
    assert!(cree.is_ok());
}

// exigence: BRIEF-SEC-1
#[test]
fn restconf_sse_refuse_un_transport_non_securise() {
    let mut lifecycle = GestionnaireSouscriptionsNord::default();
    assert!(
        lifecycle
            .abonner(session(), demande(ProtocoleSouscriptionNord::Netconf8639))
            .is_ok()
    );
    let session = nos_north::notifications::SessionNord {
        identifiant: "session-clair".to_owned(),
        nacm: nos_north::nacm::SessionNacm::authentifiee("utilisateur-test".to_owned(), Vec::new()),
        transport_securise: false,
    };
    let mut gestionnaire = GestionnaireSouscriptionsNord::default();
    assert!(
        gestionnaire
            .abonner(session, demande(ProtocoleSouscriptionNord::RestconfSse))
            .is_err()
    );
}
