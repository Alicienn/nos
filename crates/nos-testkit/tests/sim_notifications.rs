//! Tests verrouillés du moteur de notifications et de YANG-Push du simulateur.

use std::error::Error;
use std::time::Duration;

use nos_testkit::sim_notifications::{
    ConfigNotificationsSimulees, GenreAbonnementSimule, NS_NETMOD_NOTIFICATION, NS_NOTIFICATION,
    NS_SUBSCRIBED_NOTIFICATIONS, NS_YANG_PATCH, NS_YANG_PUSH, NotificationSimulee,
    SimNotifications, notification_xml,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml};

const NS_TEST: &str = "urn:exemple:test:notifications";

// exigence: RFC5277-3.2.2-MUST-1
fn xml(texte: &str) -> Result<NoeudXml, nos_testkit::sim_store::ErreurXml> {
    NoeudXml::analyser(texte)
}

// exigence: BRIEF-BANC-2
fn moteur() -> Result<SimNotifications, nos_testkit::sim_notifications::ErreurSimulation> {
    SimNotifications::nouveau(ConfigNotificationsSimulees::par_defaut())
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification(nom: &str, heure: Duration) -> NotificationSimulee {
    NotificationSimulee {
        flux: "NETCONF".to_owned(),
        heure: Some(heure),
        contenu: NoeudXml::element(Some(NS_TEST), nom)
            .avec_enfant(NoeudXml::element(Some(NS_TEST), "valeur").avec_texte("exemple")),
    }
}

// exigence: RFC8639-2.4.2-MUST-1
fn rpc(contenu: &str) -> NoeudXml {
    match xml(&format!(
        "<rpc xmlns=\"{NS_NETCONF_BASE}\" xmlns:sn=\"{NS_SUBSCRIBED_NOTIFICATIONS}\" xmlns:yp=\"{NS_YANG_PUSH}\">{contenu}</rpc>"
    )) {
        Ok(requete) => requete,
        Err(_) => NoeudXml::element(Some(NS_NETCONF_BASE), "rpc"),
    }
}

// exigence: RFC5277-3.2.3-MUST-1, RFC8639-2.1-MUST-1, BRIEF-TEST-1, BRIEF-TEST-3
#[tokio::test]
async fn test_sim_create_subscription_standard() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut flux = sim.ouvrir_session(11);
    let reponse = sim.traiter_rpc(
        11,
        &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream></create-subscription>"),
        false,
        Duration::from_secs(100),
    );
    assert!(reponse.is_some_and(|r| r.is_ok()));
    assert!(sim.abonnements().iter().any(
        |a| matches!(a.genre, GenreAbonnementSimule::Rfc5277 { ref flux } if flux == "NETCONF")
    ));
    assert!(
        sim.emettre(notification("evenement", Duration::from_secs(101)))
            .is_ok()
    );
    let message = flux.try_recv()?;
    let racine = NoeudXml::analyser(&message)?;
    assert_eq!(racine.nom, "notification");
    Ok(())
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn test_sim_notification_xml_structure() -> Result<(), Box<dyn Error>> {
    let enveloppe = notification_xml(
        Duration::from_secs(1),
        notification("evenement", Duration::ZERO).contenu,
    );
    assert_eq!(enveloppe.espace_noms.as_deref(), Some(NS_NOTIFICATION));
    assert_eq!(
        enveloppe
            .enfant(Some(NS_NOTIFICATION), "eventTime")
            .and_then(|n| n.texte.as_deref()),
        Some("1970-01-01T00:00:01Z")
    );
    assert_eq!(
        enveloppe
            .enfant(Some(NS_TEST), "evenement")
            .map(|n| n.nom.as_str()),
        Some("evenement")
    );
    assert!(NoeudXml::analyser(&enveloppe.serialiser()).is_ok());
    Ok(())
}

// exigence: RFC5277-3.4-MUST-1
#[tokio::test]
async fn test_sim_rejeu_historique() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    assert!(
        sim.emettre(notification("premier", Duration::from_secs(10)))
            .is_err()
    );
    assert!(
        sim.emettre(notification("second", Duration::from_secs(20)))
            .is_err()
    );
    let mut flux = sim.ouvrir_session(12);
    let reponse = sim.traiter_rpc(
        12,
        &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream><startTime>1970-01-01T00:00:00Z</startTime></create-subscription>"),
        false,
        Duration::from_secs(30),
    );
    assert!(reponse.is_some_and(|r| r.is_ok()));
    let un = flux.try_recv()?;
    let deux = flux.try_recv()?;
    let fin = flux.try_recv()?;
    assert!(un.contains("premier"));
    assert!(!un.contains("second"));
    assert!(deux.contains("second"));
    assert!(!deux.contains("premier"));
    let fin = NoeudXml::analyser(&fin)?;
    assert_eq!(
        fin.enfant(Some(NS_NETMOD_NOTIFICATION), "replayComplete")
            .map(|n| n.nom.as_str()),
        Some("replayComplete")
    );
    Ok(())
}

// exigence: RFC5277-1.3-MUST-1
#[tokio::test]
async fn test_sim_interleave_close_session() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let _flux = sim.ouvrir_session(13);
    let souscription = sim.traiter_rpc(13, &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream></create-subscription>"), false, Duration::ZERO);
    assert!(souscription.is_some_and(|r| r.is_ok()));
    let fermeture = sim.traiter_rpc(13, &rpc("<close-session/>"), true, Duration::from_secs(1));
    assert!(fermeture.is_none());
    sim.fermer_session(13);
    assert!(!sim.abonnements().iter().any(|a| a.session == 13));
    Ok(())
}

// exigence: RFC8639-2.4.2-MUST-1
#[tokio::test]
async fn test_sim_establish_subscription_rfc8639() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    sim.ouvrir_session(21);
    let reponse = sim.traiter_rpc(21, &rpc("<sn:establish-subscription><stream>NETCONF</stream><stream-filter><type>subtree</type><select xmlns=\"urn:exemple:test:notifications\">evenement</select></stream-filter></sn:establish-subscription>"), false, Duration::ZERO);
    let reponse = reponse.ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = reponse
        .enfant(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.texte.as_deref());
    assert!(id.is_some_and(|s| s.parse::<u32>().is_ok()));
    assert_eq!(sim.abonnements().len(), 1);
    Ok(())
}

// exigence: RFC8639-2.4.6-MUST-1
#[tokio::test]
async fn test_sim_delete_subscription_rfc8639() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut flux = sim.ouvrir_session(22);
    let rep = sim
        .traiter_rpc(
            22,
            &rpc("<sn:establish-subscription><stream>NETCONF</stream></sn:establish-subscription>"),
            false,
            Duration::ZERO,
        )
        .ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = rep
        .enfant(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.texte.as_deref())
        .ok_or_else(|| std::io::Error::other("id absent"))?;
    let suppression = sim.traiter_rpc(22, &rpc(&format!("<sn:delete-subscription><sn:del-subscription>{id}</sn:del-subscription></sn:delete-subscription>")), false, Duration::ZERO);
    assert!(suppression.is_some_and(|r| r.is_ok()));
    assert!(sim.abonnements().is_empty());
    assert!(
        sim.emettre(notification("apres", Duration::from_secs(1)))
            .is_err()
    );
    assert!(flux.try_recv().is_err());
    Ok(())
}

// exigence: RFC8639-2.4.6-MUST-1
#[tokio::test]
async fn test_sim_kill_subscription_concurrente() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut cible = sim.ouvrir_session(23);
    sim.ouvrir_session(24);
    let rep = sim
        .traiter_rpc(
            23,
            &rpc("<sn:establish-subscription><stream>NETCONF</stream></sn:establish-subscription>"),
            false,
            Duration::ZERO,
        )
        .ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = rep
        .enfant(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.texte.as_deref())
        .ok_or_else(|| std::io::Error::other("id absent"))?;
    let termine = sim.traiter_rpc(24, &rpc(&format!("<sn:kill-subscription><sn:subscription-id>{id}</sn:subscription-id></sn:kill-subscription>")), false, Duration::ZERO);
    assert!(termine.is_some_and(|r| r.is_ok()));
    let etat = cible.try_recv()?;
    assert!(etat.contains("subscription-terminated"));
    assert!(sim.abonnements().is_empty());
    Ok(())
}

// exigence: RFC8641-3.6-MUST-1
#[tokio::test]
async fn test_sim_yang_push_periodique() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut flux = sim.ouvrir_session(31);
    let rep = sim.traiter_rpc(31, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:periodic xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:period>100</yp:period></yp:periodic></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    assert_eq!(sim.tic(Duration::from_millis(999)), 0);
    assert!(sim.tic(Duration::from_secs(1)) >= 1);
    let message = flux.try_recv()?;
    let n = NoeudXml::analyser(&message)?;
    assert_eq!(
        n.enfant(Some(NS_YANG_PUSH), "push-update")
            .map(|e| e.nom.as_str()),
        Some("push-update")
    );
    Ok(())
}

// exigence: RFC8641-3.9-MUST-1
#[tokio::test]
async fn test_sim_yang_push_on_change_dampening() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut flux = sim.ouvrir_session(32);
    let rep = sim.traiter_rpc(32, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:on-change xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:selection-filter><yp:datastore-subtree-filter><interfaces xmlns=\"urn:exemple:test:notifications\"/></yp:datastore-subtree-filter></yp:selection-filter><yp:dampening-period>50</yp:dampening-period></yp:on-change></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    let avant = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe0</name><mtu>1500</mtu></interface></interfaces>"
    ))?;
    let apres = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe0</name><mtu>1600</mtu></interface></interfaces>"
    ))?;
    assert_eq!(
        sim.changement_datastore(Datastore::Running, &avant, &apres, Duration::from_secs(1)),
        1
    );
    assert!(flux.try_recv().is_err());
    assert!(sim.tic(Duration::from_millis(1499)) == 0);
    assert!(sim.tic(Duration::from_millis(1500)) >= 1);
    let message = flux.try_recv()?;
    assert!(message.contains("push-change-update"));
    Ok(())
}

// exigence: RFC8641-3.7-MUST-1
#[tokio::test]
async fn test_sim_yang_push_patch_format() -> Result<(), Box<dyn Error>> {
    let sim = moteur()?;
    let mut flux = sim.ouvrir_session(33);
    let rep = sim.traiter_rpc(33, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:on-change xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:selection-filter><yp:datastore-subtree-filter><interfaces xmlns=\"urn:exemple:test:notifications\"/></yp:datastore-subtree-filter></yp:selection-filter></yp:on-change></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    let avant = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe1</name><mtu>1500</mtu></interface></interfaces>"
    ))?;
    let apres = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe1</name><mtu>1600</mtu></interface></interfaces>"
    ))?;
    assert_eq!(
        sim.changement_datastore(Datastore::Running, &avant, &apres, Duration::from_secs(5)),
        1
    );
    let message = flux.try_recv()?;
    let n = NoeudXml::analyser(&message)?;
    assert!(n.enfant(Some(NS_YANG_PUSH), "push-change-update").is_some());
    assert!(message.contains(NS_YANG_PATCH));
    Ok(())
}
