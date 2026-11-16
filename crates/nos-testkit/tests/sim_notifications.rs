//! Tests verrouillés du moteur de notifications et de YANG-Push du simulateur.

use std::error::Error;
use std::time::Duration;

use nos_testkit::sim_notifications::{
    ConfigSimulatedNotifications, SimulatedSubscriptionKind, NS_NETMOD_NOTIFICATION, NS_NOTIFICATION,
    NS_SUBSCRIBED_NOTIFICATIONS, NS_YANG_PATCH, NS_YANG_PUSH, SimulatedNotification,
    SimNotifications, notification_xml,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml};

const NS_TEST: &str = "urn:exemple:test:notifications";

// exigence: RFC5277-3.2.2-MUST-1
fn xml(text: &str) -> Result<NodeXml, nos_testkit::sim_store::XmlError> {
    NodeXml::parse(text)
}

// exigence: BRIEF-BANC-2
fn engine() -> Result<SimNotifications, nos_testkit::sim_notifications::SimulationError> {
    SimNotifications::new(ConfigSimulatedNotifications::by_default())
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification(name: &str, time: Duration) -> SimulatedNotification {
    SimulatedNotification {
        flow: "NETCONF".to_owned(),
        time: Some(time),
        content: NodeXml::element(Some(NS_TEST), name)
            .with_child(NodeXml::element(Some(NS_TEST), "valeur").with_text("exemple")),
    }
}

// exigence: RFC8639-2.4.2-MUST-1
fn rpc(content: &str) -> NodeXml {
    match xml(&format!(
        "<rpc xmlns=\"{NS_NETCONF_BASE}\" xmlns:sn=\"{NS_SUBSCRIBED_NOTIFICATIONS}\" xmlns:yp=\"{NS_YANG_PUSH}\">{content}</rpc>"
    )) {
        Ok(request) => request,
        Err(_) => NodeXml::element(Some(NS_NETCONF_BASE), "rpc"),
    }
}

// exigence: RFC5277-3.2.3-MUST-1, RFC8639-2.1-MUST-1, BRIEF-TEST-1, BRIEF-TEST-3
#[tokio::test]
async fn test_sim_create_subscription_standard() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut flow = sim.open_session(11);
    let response = sim.process_rpc(
        11,
        &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream></create-subscription>"),
        false,
        Duration::from_secs(100),
    );
    assert!(response.is_some_and(|r| r.is_ok()));
    assert!(sim.subscriptions().iter().any(
        |a| matches!(a.kind, SimulatedSubscriptionKind::Rfc5277 { ref flow } if flow == "NETCONF")
    ));
    assert!(
        sim.emit(notification("evenement", Duration::from_secs(101)))
            .is_ok()
    );
    let message = flow.try_recv()?;
    let root = NodeXml::parse(&message)?;
    assert_eq!(root.name, "notification");
    Ok(())
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn test_sim_notification_xml_structure() -> Result<(), Box<dyn Error>> {
    let envelope = notification_xml(
        Duration::from_secs(1),
        notification("evenement", Duration::ZERO).content,
    );
    assert_eq!(envelope.namespace_names.as_deref(), Some(NS_NOTIFICATION));
    assert_eq!(
        envelope
            .child(Some(NS_NOTIFICATION), "eventTime")
            .and_then(|n| n.text.as_deref()),
        Some("1970-01-01T00:00:01Z")
    );
    assert_eq!(
        envelope
            .child(Some(NS_TEST), "evenement")
            .map(|n| n.name.as_str()),
        Some("evenement")
    );
    assert!(NodeXml::parse(&envelope.serialize()).is_ok());
    Ok(())
}

// exigence: RFC5277-3.4-MUST-1
#[tokio::test]
async fn test_sim_replay_history() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    assert!(
        sim.emit(notification("premier", Duration::from_secs(10)))
            .is_err()
    );
    assert!(
        sim.emit(notification("second", Duration::from_secs(20)))
            .is_err()
    );
    let mut flow = sim.open_session(12);
    let response = sim.process_rpc(
        12,
        &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream><startTime>1970-01-01T00:00:00Z</startTime></create-subscription>"),
        false,
        Duration::from_secs(30),
    );
    assert!(response.is_some_and(|r| r.is_ok()));
    let one = flow.try_recv()?;
    let two = flow.try_recv()?;
    let end = flow.try_recv()?;
    assert!(one.contains("premier"));
    assert!(!one.contains("second"));
    assert!(two.contains("second"));
    assert!(!two.contains("premier"));
    let end = NodeXml::parse(&end)?;
    assert_eq!(
        end.child(Some(NS_NETMOD_NOTIFICATION), "replayComplete")
            .map(|n| n.name.as_str()),
        Some("replayComplete")
    );
    Ok(())
}

// exigence: RFC5277-1.3-MUST-1
#[tokio::test]
async fn test_sim_interleave_close_session() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let _flow = sim.open_session(13);
    let subscription = sim.process_rpc(13, &rpc("<create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><stream>NETCONF</stream></create-subscription>"), false, Duration::ZERO);
    assert!(subscription.is_some_and(|r| r.is_ok()));
    let closing = sim.process_rpc(13, &rpc("<close-session/>"), true, Duration::from_secs(1));
    assert!(closing.is_none());
    sim.close_session(13);
    assert!(!sim.subscriptions().iter().any(|a| a.session == 13));
    Ok(())
}

// exigence: RFC8639-2.4.2-MUST-1
#[tokio::test]
async fn test_sim_establish_subscription_rfc8639() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    sim.open_session(21);
    let response = sim.process_rpc(21, &rpc("<sn:establish-subscription><stream>NETCONF</stream><stream-filter><type>subtree</type><select xmlns=\"urn:exemple:test:notifications\">evenement</select></stream-filter></sn:establish-subscription>"), false, Duration::ZERO);
    let response = response.ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = response
        .child(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.text.as_deref());
    assert!(id.is_some_and(|s| s.parse::<u32>().is_ok()));
    assert_eq!(sim.subscriptions().len(), 1);
    Ok(())
}

// exigence: RFC8639-2.4.6-MUST-1
#[tokio::test]
async fn test_sim_delete_subscription_rfc8639() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut flow = sim.open_session(22);
    let rep = sim
        .process_rpc(
            22,
            &rpc("<sn:establish-subscription><stream>NETCONF</stream></sn:establish-subscription>"),
            false,
            Duration::ZERO,
        )
        .ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = rep
        .child(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.text.as_deref())
        .ok_or_else(|| std::io::Error::other("id absent"))?;
    let deletion = sim.process_rpc(22, &rpc(&format!("<sn:delete-subscription><sn:del-subscription>{id}</sn:del-subscription></sn:delete-subscription>")), false, Duration::ZERO);
    assert!(deletion.is_some_and(|r| r.is_ok()));
    assert!(sim.subscriptions().is_empty());
    assert!(
        sim.emit(notification("apres", Duration::from_secs(1)))
            .is_err()
    );
    assert!(flow.try_recv().is_err());
    Ok(())
}

// exigence: RFC8639-2.4.6-MUST-1
#[tokio::test]
async fn test_sim_kill_concurrent_subscription() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut target = sim.open_session(23);
    sim.open_session(24);
    let rep = sim
        .process_rpc(
            23,
            &rpc("<sn:establish-subscription><stream>NETCONF</stream></sn:establish-subscription>"),
            false,
            Duration::ZERO,
        )
        .ok_or_else(|| std::io::Error::other("RPC non reconnue"))??;
    let id = rep
        .child(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
        .and_then(|n| n.text.as_deref())
        .ok_or_else(|| std::io::Error::other("id absent"))?;
    let terminated = sim.process_rpc(24, &rpc(&format!("<sn:kill-subscription><sn:subscription-id>{id}</sn:subscription-id></sn:kill-subscription>")), false, Duration::ZERO);
    assert!(terminated.is_some_and(|r| r.is_ok()));
    let state = target.try_recv()?;
    assert!(state.contains("subscription-terminated"));
    assert!(sim.subscriptions().is_empty());
    Ok(())
}

// exigence: RFC8641-3.6-MUST-1
#[tokio::test]
async fn test_sim_yang_push_periodic() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut flow = sim.open_session(31);
    let rep = sim.process_rpc(31, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:periodic xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:period>100</yp:period></yp:periodic></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    assert_eq!(sim.tick(Duration::from_millis(999)), 0);
    assert!(sim.tick(Duration::from_secs(1)) >= 1);
    let message = flow.try_recv()?;
    let n = NodeXml::parse(&message)?;
    assert_eq!(
        n.child(Some(NS_YANG_PUSH), "push-update")
            .map(|e| e.name.as_str()),
        Some("push-update")
    );
    Ok(())
}

// exigence: RFC8641-3.9-MUST-1
#[tokio::test]
async fn test_sim_yang_push_on_change_dampening() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut flow = sim.open_session(32);
    let rep = sim.process_rpc(32, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:on-change xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:selection-filter><yp:datastore-subtree-filter><interfaces xmlns=\"urn:exemple:test:notifications\"/></yp:datastore-subtree-filter></yp:selection-filter><yp:dampening-period>50</yp:dampening-period></yp:on-change></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    let prior = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe0</name><mtu>1500</mtu></interface></interfaces>"
    ))?;
    let after = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe0</name><mtu>1600</mtu></interface></interfaces>"
    ))?;
    assert_eq!(
        sim.change_datastore(Datastore::Running, &prior, &after, Duration::from_secs(1)),
        1
    );
    assert!(flow.try_recv().is_err());
    assert!(sim.tick(Duration::from_millis(1499)) == 0);
    assert!(sim.tick(Duration::from_millis(1500)) >= 1);
    let message = flow.try_recv()?;
    assert!(message.contains("push-change-update"));
    Ok(())
}

// exigence: RFC8641-3.7-MUST-1
#[tokio::test]
async fn test_sim_yang_push_patch_format() -> Result<(), Box<dyn Error>> {
    let sim = engine()?;
    let mut flow = sim.open_session(33);
    let rep = sim.process_rpc(33, &rpc("<sn:establish-subscription><datastore xmlns=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">running</datastore><yp:on-change xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><yp:selection-filter><yp:datastore-subtree-filter><interfaces xmlns=\"urn:exemple:test:notifications\"/></yp:datastore-subtree-filter></yp:selection-filter></yp:on-change></sn:establish-subscription>"), false, Duration::ZERO);
    assert!(rep.is_some_and(|r| r.is_ok()));
    let prior = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe1</name><mtu>1500</mtu></interface></interfaces>"
    ))?;
    let after = xml(&format!(
        "<interfaces xmlns=\"{NS_TEST}\"><interface><name>xe1</name><mtu>1600</mtu></interface></interfaces>"
    ))?;
    assert_eq!(
        sim.change_datastore(Datastore::Running, &prior, &after, Duration::from_secs(5)),
        1
    );
    let message = flow.try_recv()?;
    let n = NodeXml::parse(&message)?;
    assert!(n.child(Some(NS_YANG_PUSH), "push-change-update").is_some());
    assert!(message.contains(NS_YANG_PATCH));
    Ok(())
}
