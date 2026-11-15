//! Tests verrouillés des notifications NETCONF et de leur répartiteur borné.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use nos_connect::erreurs::{ErreurConnexion, ErreurNotification, EtiquetteRpc};
use nos_connect::netconf_client::{CAP_BASE_1_0, Capacites, Filtre};
use nos_connect::netconf_transport::{
    DecodeurTrames, DelaisTransport, FIN_DE_MESSAGE, ModeTrames, TransportNetconf,
};
use nos_connect::notifications::{
    CAP_INTERLEAVE, CAP_NOTIFICATION, DateHeure, DemandeAbonnement5277, EvenementNotification,
    FLUX_NETCONF, FluxNotifications, LimitesNotifications, NotificationNetconf, OuvreurSession,
    RecepteurDurable, ReglagesReconnexion, SessionId,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CADRE: &[u8] = b"]]>]]>";
const NS_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NS_NOTIF: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";
const NS_NETMOD: &str = "urn:ietf:params:xml:ns:netmod:notification";

// exigence: RFC5277-3.2.2-MUST-1
async fn lire_message(pair: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut message = Vec::new();
    let mut octet = [0u8; 1];
    loop {
        tokio::time::timeout(Duration::from_secs(15), pair.read_exact(&mut octet))
            .await
            .unwrap_or_else(|e| panic!("lecture du pair bornée : {e:?}"))
            .unwrap_or_else(|e| panic!("le client écrit une trame complète : {e:?}"));
        message.push(octet[0]);
        if message.ends_with(CADRE) {
            message.truncate(message.len() - CADRE.len());
            return message;
        }
    }
}

// exigence: RFC5277-3.2.2-MUST-1
async fn ecrire_message(pair: &mut (impl tokio::io::AsyncWrite + Unpin), xml: &[u8]) {
    tokio::time::timeout(Duration::from_secs(15), async {
        pair.write_all(xml).await?;
        pair.write_all(CADRE).await
    })
    .await
    .unwrap_or_else(|e| panic!("écriture du pair bornée : {e:?}"))
    .unwrap_or_else(|e| panic!("le pair écrit une trame complète : {e:?}"));
}

// exigence: RFC5277-3.2.3-MUST-1
fn hello(capacites: &[&str]) -> Vec<u8> {
    let liste = capacites
        .iter()
        .map(|c| format!("<capability>{c}</capability>"))
        .collect::<String>();
    format!("<hello xmlns=\"{NS_NETCONF}\"><capabilities>{liste}</capabilities><session-id>17</session-id></hello>").into_bytes()
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification(nom: &str, heure: i64) -> NotificationNetconf {
    NotificationNetconf {
        equipement: "sim-routeur".to_owned(),
        flux: FLUX_NETCONF.to_owned(),
        heure_evenement: DateHeure::depuis_nanos(heure),
        espace_noms: Some("urn:exemple:reseau".to_owned()),
        nom: nom.to_owned(),
        contenu: format!("<{} xmlns=\"urn:exemple:reseau\"/>", nom).into_bytes(),
    }
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification_xml(heure: &str, contenu: &str) -> Vec<u8> {
    format!(
        "<notification xmlns=\"{NS_NOTIF}\"><eventTime>{heure}</eventTime>{contenu}</notification>"
    )
    .into_bytes()
}

struct OuvreurTest {
    transports: Mutex<VecDeque<tokio::io::DuplexStream>>,
}

impl OuvreurSession for OuvreurTest {
    type Flux = tokio::io::DuplexStream;

    // exigence: RFC5277-3.2.3-MUST-1
    fn ouvrir(
        &self,
    ) -> impl Future<Output = Result<TransportNetconf<Self::Flux>, ErreurConnexion>> + Send {
        let transport = self
            .transports
            .lock()
            .ok()
            .and_then(|mut file| file.pop_front());
        async move {
            transport
                .map(|flux| TransportNetconf::sur_flux(flux, DelaisTransport::default()))
                .ok_or_else(|| ErreurConnexion::Reseau {
                    hote: "sim-routeur".to_owned(),
                    message: "aucun transport de test restant".to_owned(),
                })
        }
    }
}

// exigence: RFC5277-3.2.3-MUST-1, NSO-DEVICE-NOTIF-01
#[tokio::test]
async fn test_notif_detection_capacite() {
    let capacites =
        Capacites::depuis_uris(&[CAP_NOTIFICATION.to_owned(), CAP_INTERLEAVE.to_owned()])
            .expect("URI de capacités valides");
    let detectees = nos_connect::notifications::CapacitesNotification::depuis_capacites(&capacites);
    assert!(detectees.notification && detectees.interleave);

    let (client, mut pair) = tokio::io::duplex(4096);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(&mut pair, &hello(&[CAP_BASE_1_0])).await;
        let ferme = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&ferme).contains("close-session"));
    });
    let transport = TransportNetconf::sur_flux(
        client,
        DelaisTransport {
            connexion: Duration::from_secs(5),
            reponse: Duration::from_secs(5),
        },
    );
    let ouverture = nos_connect::notifications::SessionNotifications::ouvrir(
        transport,
        LimitesNotifications::par_defaut(),
    )
    .await;
    assert!(
        matches!(ouverture, Err(ErreurNotification::CapaciteAbsente { capacite }) if capacite == "notification")
    );
    tokio::time::timeout(Duration::from_secs(15), pair_script)
        .await
        .expect("script pair borné")
        .expect("tâche pair réussie");
}

// exigence: RFC5277-3.2.3-MUST-1, NSO-OPS-NOTIF-01
#[test]
fn test_notif_create_subscription_defaut() {
    let demande = DemandeAbonnement5277::defaut();
    assert!(demande.verifier().is_ok());
    let xml = demande.vers_xml().expect("demande par défaut encodable");
    let xml = String::from_utf8(xml).expect("XML UTF-8");
    assert!(!xml.contains("<stream>"));
    assert_eq!(FLUX_NETCONF, "NETCONF");
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[tokio::test]
async fn test_notif_decouverte_flux() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let requete = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&requete).contains("<get>"));
        ecrire_message(&mut pair, format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><data><netconf xmlns=\"{NS_NETMOD}\"><streams><stream><name>NETCONF</name><replaySupport>true</replaySupport><replayLogCreationTime>2026-01-01T00:00:00Z</replayLogCreationTime></stream><stream><name>alarme-simulee</name></stream></streams></netconf></data></rpc-reply>").as_bytes()).await;
    });
    let transport = TransportNetconf::sur_flux(client, DelaisTransport::default());
    let session = nos_connect::notifications::SessionNotifications::ouvrir(
        transport,
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("session de notification établie");
    let mut session = session;
    let flux = session
        .flux_disponibles()
        .await
        .expect("liste des flux lue");
    assert!(flux.iter().any(|f| f.nom == FLUX_NETCONF));
    assert!(flux.iter().any(|f| f.nom == "alarme-simulee"));
    assert!(
        flux.iter()
            .find(|f| f.nom == FLUX_NETCONF)
            .is_some_and(|f| f.rejeu_possible)
    );
    drop(session);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-3.2.2-MUST-1, NSO-OPS-NOTIF-04
#[tokio::test]
async fn test_notif_filtres_subtree_xpath() {
    let limites = LimitesNotifications {
        capacite_file: 2,
        ..LimitesNotifications::par_defaut()
    };
    let flux = FluxNotifications::nouveau(limites);
    flux.declarer_flux(FLUX_NETCONF, false)
        .expect("flux déclaré");
    let demande = DemandeAbonnement5277 {
        filtre: Some(Filtre::SousArbre(
            b"<lien xmlns=\"urn:exemple:reseau\"><etat>down</etat></lien>".to_vec(),
        )),
        ..DemandeAbonnement5277::defaut()
    };
    let id = flux
        .abonner(demande, SessionId(1))
        .expect("abonnement filtré");
    let mut hors_filtre = notification("lien", 1);
    hors_filtre.contenu = b"<lien xmlns=\"urn:exemple:reseau\"><etat>up</etat></lien>".to_vec();
    assert_eq!(
        flux.publier(hors_filtre).expect("publication hors filtre"),
        0
    );
    let mut dans_filtre = notification("lien", 2);
    dans_filtre.contenu = b"<lien xmlns=\"urn:exemple:reseau\"><etat>down</etat></lien>".to_vec();
    assert_eq!(
        flux.publier(dans_filtre).expect("publication dans filtre"),
        1
    );
    let xpath = DemandeAbonnement5277 {
        filtre: Some(Filtre::XPath("/lien[etat='down']".to_owned())),
        ..DemandeAbonnement5277::defaut()
    };
    assert!(
        String::from_utf8(xpath.vers_xml().expect("filtre XPath encodable"))
            .is_ok_and(|xml| xml.contains("type=\"xpath\""))
    );
    assert!(matches!(
        flux.rejouer(id, DateHeure::depuis_nanos(0)),
        Err(ErreurNotification::RejeuNonDisponible { .. })
    ));
}

// exigence: RFC5277-3.2.2-MUST-1, NSO-DEVICE-NOTIF-03
#[test]
fn test_notif_analyse_event_time() {
    let xml = notification_xml(
        "2026-11-14T12:30:45.123456789+02:00",
        "<lien xmlns=\"urn:exemple:reseau\"/>",
    );
    let analyse = NotificationNetconf::analyser(
        "sim-routeur",
        FLUX_NETCONF,
        &xml,
        &LimitesNotifications::par_defaut(),
    );
    let evenement = analyse.expect("notification XML valide");
    assert_eq!(evenement.nom, "lien");
    assert_eq!(
        evenement.heure_evenement.to_string(),
        "2026-11-14T10:30:45.123456789Z"
    );
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[tokio::test]
async fn test_notif_rejeu_avec_replay_complete() {
    let flux = FluxNotifications::nouveau(LimitesNotifications::par_defaut());
    flux.declarer_flux(FLUX_NETCONF, true)
        .expect("flux avec rejeu déclaré");
    flux.publier(notification("evenement-a", 10))
        .expect("première publication");
    flux.publier(notification("evenement-b", 20))
        .expect("seconde publication");
    let demande = DemandeAbonnement5277 {
        debut: Some(DateHeure::depuis_nanos(0)),
        ..DemandeAbonnement5277::defaut()
    };
    let id = flux
        .abonner(demande, SessionId(2))
        .expect("abonnement avec rejeu");
    let rejouees = flux
        .rejouer(id, DateHeure::depuis_nanos(0))
        .expect("historique disponible");
    assert_eq!(
        rejouees.iter().map(|n| n.nom.as_str()).collect::<Vec<_>>(),
        ["evenement-a", "evenement-b"]
    );
    let mut ordre = Vec::new();
    for _ in 0..3 {
        let evenement = tokio::time::timeout(Duration::from_secs(15), flux.recevoir(id))
            .await
            .expect("lecture bornée")
            .expect("événement de rejeu disponible");
        match evenement {
            EvenementNotification::Notification(n) => ordre.push(n.nom),
            EvenementNotification::RejeuTermine => ordre.push("replayComplete".to_owned()),
            autre => panic!("événement de rejeu inattendu : {autre:?}"),
        }
    }
    assert_eq!(ordre, ["evenement-a", "evenement-b", "replayComplete"]);
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[test]
fn test_notif_rejeu_non_supporte() {
    let flux = FluxNotifications::nouveau(LimitesNotifications::par_defaut());
    flux.declarer_flux(FLUX_NETCONF, false)
        .expect("flux déclaré");
    let demande = DemandeAbonnement5277 {
        debut: Some(DateHeure::depuis_nanos(0)),
        ..DemandeAbonnement5277::defaut()
    };
    assert!(
        matches!(flux.abonner(demande, SessionId(3)), Err(ErreurNotification::RejeuNonDisponible { flux }) if flux == FLUX_NETCONF)
    );
}

// exigence: RFC5277-1.3-MUST-1, NSO-OPS-NOTIF-05
#[tokio::test]
async fn test_notif_stop_time_borne() {
    let depart = DateHeure::depuis_nanos(1_000_000_000);
    let fin = DateHeure::depuis_nanos(2_000_000_000);
    let demande = DemandeAbonnement5277 {
        debut: Some(depart),
        fin: Some(fin),
        ..DemandeAbonnement5277::defaut()
    };
    assert!(demande.verifier().is_ok());
    let xml = String::from_utf8(demande.vers_xml().expect("demande bornée encodable"))
        .expect("XML UTF-8");
    assert!(xml.contains("<stopTime>"));
    assert!(fin > depart);

    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let requete = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&requete).contains("<stopTime>"));
        ecrire_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        ecrire_message(
            &mut pair,
            format!("<notification xmlns=\"{NS_NETMOD}\"><notificationComplete/></notification>")
                .as_bytes(),
        )
        .await;
    });
    let session = nos_connect::notifications::SessionNotifications::ouvrir(
        TransportNetconf::sur_flux(client, DelaisTransport::default()),
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("session ouverte");
    let mut abonnee = session
        .abonner(demande)
        .await
        .expect("abonnement borné actif");
    let termine = tokio::time::timeout(Duration::from_secs(15), abonnee.recevoir())
        .await
        .expect("réception bornée");
    assert!(matches!(
        termine,
        Some(EvenementNotification::FinNotifications)
    ));
    drop(abonnee);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn test_notif_stop_time_sans_start_time() {
    let demande = DemandeAbonnement5277 {
        fin: Some(DateHeure::depuis_nanos(10)),
        ..DemandeAbonnement5277::defaut()
    };
    assert!(matches!(
        demande.verifier(),
        Err(ErreurNotification::DemandeInvalide { .. })
    ));
}

// exigence: RFC5277-1.3-MUST-2
#[tokio::test]
async fn test_notif_refus_double_subscription() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let premier = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&premier).contains("<create-subscription"));
        ecrire_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        let second = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&second).contains("<create-subscription"));
        ecrire_message(&mut pair, format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><rpc-error><error-type>protocol</error-type><error-tag>resource-denied</error-tag><error-severity>error</error-severity><error-message>commande refusée pendant la souscription</error-message></rpc-error></rpc-reply>").as_bytes()).await;
    });
    let session = nos_connect::notifications::SessionNotifications::ouvrir(
        TransportNetconf::sur_flux(client, DelaisTransport::default()),
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("session ouverte");
    let mut abonnee = session
        .abonner(DemandeAbonnement5277::defaut())
        .await
        .expect("premier abonnement actif");
    let resultat = abonnee
        .rpc(format!("<create-subscription xmlns=\"{NS_NOTIF}\"/>").as_bytes())
        .await;
    assert!(
        matches!(resultat, Err(ErreurNotification::Connexion(ErreurConnexion::Rpc { erreurs, .. })) if erreurs.first().is_some_and(|e| e.etiquette == EtiquetteRpc::ResourceDenied))
    );
    drop(abonnee);
    tokio::time::timeout(Duration::from_secs(15), pair_script)
        .await
        .expect("script borné")
        .expect("script exécuté");
}

// exigence: RFC5277-6.1-MUST-1, NSO-OPS-NOTIF-04
#[tokio::test]
async fn test_notif_interleave_support() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(
            &mut pair,
            &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION, CAP_INTERLEAVE]),
        )
        .await;
        let souscription = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&souscription).contains("<create-subscription"));
        ecrire_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        let rpc = lire_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&rpc).contains("<get"));
        ecrire_message(
            &mut pair,
            notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"/>",
            )
            .as_slice(),
        )
        .await;
        ecrire_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><data><etat>ok</etat></data></rpc-reply>")
                .as_bytes(),
        )
        .await;
    });
    let session = nos_connect::notifications::SessionNotifications::ouvrir(
        TransportNetconf::sur_flux(client, DelaisTransport::default()),
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("session ouverte");
    let mut abonnee = session
        .abonner(DemandeAbonnement5277::defaut())
        .await
        .expect("abonnement actif");
    let reponse = abonnee
        .rpc(b"<get/>")
        .await
        .expect("RPC entrelacée acquittée");
    assert!(String::from_utf8_lossy(&reponse).contains("ok"));
    let notification_recue = tokio::time::timeout(Duration::from_secs(15), abonnee.recevoir())
        .await
        .expect("notification entrelacée reçue dans le délai");
    assert!(matches!(
        notification_recue,
        Some(EvenementNotification::Notification(_))
    ));
    drop(abonnee);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-1.3-MUST-1, NSO-DEVICE-NOTIF-01
#[tokio::test]
async fn test_notif_deconnexion_session() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = lire_message(&mut pair).await;
        ecrire_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let _ = lire_message(&mut pair).await;
        ecrire_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        drop(pair);
    });
    let session = nos_connect::notifications::SessionNotifications::ouvrir(
        TransportNetconf::sur_flux(client, DelaisTransport::default()),
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("session ouverte");
    let mut abonnee = session
        .abonner(DemandeAbonnement5277::defaut())
        .await
        .expect("abonnement actif");
    let interruption = tokio::time::timeout(Duration::from_secs(15), abonnee.recevoir())
        .await
        .expect("signal de coupure borné");
    assert!(matches!(
        interruption,
        Some(EvenementNotification::FluxInterrompu { .. })
    ));
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: WP702-2.3, NSO-DEVICE-NOTIF-03
#[tokio::test]
async fn test_notif_reconnexion_et_reprise() {
    let reglages = ReglagesReconnexion::par_defaut();
    assert!(reglages.verifier().is_ok());
    let (client_initial, mut pair_initial) = tokio::io::duplex(8192);
    let (client_reprise, mut pair_reprise) = tokio::io::duplex(8192);
    let session_initiale = tokio::spawn(async move {
        let _ = lire_message(&mut pair_initial).await;
        ecrire_message(&mut pair_initial, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let _ = lire_message(&mut pair_initial).await;
        ecrire_message(
            &mut pair_initial,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        ecrire_message(
            &mut pair_initial,
            &notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"><etat>avant</etat></lien>",
            ),
        )
        .await;
        drop(pair_initial);
    });
    let session_reprise = tokio::spawn(async move {
        let _ = lire_message(&mut pair_reprise).await;
        ecrire_message(&mut pair_reprise, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let requete = lire_message(&mut pair_reprise).await;
        assert!(
            String::from_utf8_lossy(&requete)
                .contains("<startTime>2026-11-14T12:00:00Z</startTime>")
        );
        ecrire_message(
            &mut pair_reprise,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        ecrire_message(
            &mut pair_reprise,
            &notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"><etat>apres</etat></lien>",
            ),
        )
        .await;
        ecrire_message(
            &mut pair_reprise,
            format!("<notification xmlns=\"{NS_NETMOD}\"><replayComplete/></notification>")
                .as_bytes(),
        )
        .await;
    });
    let ouvreur = OuvreurTest {
        transports: Mutex::new(VecDeque::from([client_initial, client_reprise])),
    };
    let mut recepteur = RecepteurDurable::demarrer(
        ouvreur,
        DemandeAbonnement5277::defaut(),
        reglages,
        LimitesNotifications::par_defaut(),
    )
    .await
    .expect("première session établie");
    let mut vu_evenement = false;
    let mut contenu_avant = false;
    let mut contenu_apres = false;
    let mut vu_coupure = false;
    let mut vu_reprise = false;
    for _ in 0..5 {
        let evenement = tokio::time::timeout(Duration::from_secs(15), recepteur.recevoir())
            .await
            .expect("réception de l'événement bornée")
            .expect("le récepteur durable émet un événement");
        match evenement {
            EvenementNotification::Notification(n) => {
                assert_eq!(n.nom, "lien");
                contenu_avant |= String::from_utf8_lossy(&n.contenu).contains("avant");
                contenu_apres |= String::from_utf8_lossy(&n.contenu).contains("apres");
                vu_evenement = true;
            }
            EvenementNotification::FluxInterrompu { .. } => vu_coupure = true,
            EvenementNotification::FluxRepris { sans_trou } => {
                assert!(!sans_trou);
                vu_reprise = true;
            }
            EvenementNotification::RejeuTermine => break,
            autre => panic!("reprise inattendue : {autre:?}"),
        }
    }
    assert!(vu_evenement && vu_coupure && vu_reprise);
    assert!(
        contenu_avant && contenu_apres,
        "deux contenus distincts partageant eventTime doivent tous deux être livrés"
    );
    let _ = tokio::time::timeout(Duration::from_secs(15), session_initiale).await;
    let _ = tokio::time::timeout(Duration::from_secs(15), session_reprise).await;
    recepteur
        .arreter()
        .await
        .expect("récepteur arrêté proprement");
}

// exigence: BRIEF-PERF-8, NSO-OPS-NOTIF-01
#[tokio::test]
async fn test_notif_rafale_memoire_bornee() {
    let limites = LimitesNotifications {
        capacite_file: 3,
        octets_file_max: 4096,
        ..LimitesNotifications::par_defaut()
    };
    let flux = FluxNotifications::nouveau(limites);
    flux.declarer_flux(FLUX_NETCONF, false)
        .expect("flux déclaré");
    let id = flux
        .abonner(DemandeAbonnement5277::defaut(), SessionId(5))
        .expect("abonnement créé");
    for numero in 0..100_000 {
        let publication = flux.publier(notification("rafale", numero));
        assert!(
            matches!(
                publication,
                Ok(_) | Err(ErreurNotification::TamponPlein { .. })
            ),
            "publication #{numero} : seule une saturation du tampon est admise"
        );
    }
    assert_eq!(
        flux.etat(id).expect("état connu"),
        nos_connect::notifications::EtatAbonnement::Perdu
    );
    for _ in 0..3 {
        let premier = tokio::time::timeout(Duration::from_secs(15), flux.recevoir(id))
            .await
            .expect("lecture bornée")
            .expect("événement conservé dans la file bornée");
        assert!(matches!(premier, EvenementNotification::Notification(_)));
    }
    let perte = tokio::time::timeout(Duration::from_secs(15), flux.recevoir(id))
        .await
        .expect("signal de perte borné")
        .expect("signal de perte disponible");
    assert!(
        matches!(perte, EvenementNotification::PerteNotifications { perdues } if perdues >= 99_997)
    );
}

// exigence: BRIEF-TEST-7, BRIEF-TEST-3
#[test]
fn test_notif_document_malforme_borne() {
    let limites = LimitesNotifications {
        taille_notification_max: 128,
        ..LimitesNotifications::par_defaut()
    };
    let trop_grand = vec![b'x'; limites.taille_notification_max + 1];
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage)
        .avec_limite(limites.taille_notification_max);
    let mut trame_trop_grande = trop_grand.clone();
    trame_trop_grande.extend_from_slice(FIN_DE_MESSAGE);
    assert!(matches!(
        decodeur.pousser(&trame_trop_grande),
        Err(ErreurConnexion::MessageTropGrand { limite: 128 })
    ));
    assert!(matches!(
        decodeur.pousser(b"<notification/>"),
        Err(ErreurConnexion::MessageTropGrand { limite: 128 })
    ));
    assert!(matches!(
        NotificationNetconf::analyser("sim-routeur", FLUX_NETCONF, &trop_grand, &limites),
        Err(ErreurNotification::NotificationTropGrande { .. })
    ));

    let marqueur_sensible = "MARQUEUR_CONFIDENTIEL";
    let tronque = notification_xml(
        "2026-11-14T12:30:45Z",
        &format!("<lien>{marqueur_sensible}"),
    );
    let limites_tronquees = LimitesNotifications::par_defaut();
    let erreur =
        NotificationNetconf::analyser("sim-routeur", FLUX_NETCONF, &tronque, &limites_tronquees)
            .expect_err("XML tronqué rejeté");
    assert!(matches!(
        &erreur,
        ErreurNotification::NotificationInvalide { .. }
    ));
    assert!(!erreur.to_string().contains(marqueur_sensible));
}
