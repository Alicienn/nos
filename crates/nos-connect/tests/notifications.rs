//! Tests verrouillés des notifications NETCONF et de leur répartiteur borné.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use nos_connect::errors::{ConnectionError, NotificationError, RpcLabel};
use nos_connect::netconf_client::{CAP_BASE_1_0, Capabilities, Filter};
use nos_connect::netconf_transport::{
    FrameDecoder, TransportTimeouts, END_OF_MESSAGE, FrameMode, TransportNetconf,
};
use nos_connect::notifications::{
    CAP_INTERLEAVE, CAP_NOTIFICATION, DateTime, SubscriptionRequest5277, NotificationEvent,
    NETCONF_FLOW, NotificationsFlow, NotificationLimits, NotificationNetconf, SessionOpener,
    DurableReceiver, ReconnectionSettings, SessionId,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FRAME: &[u8] = b"]]>]]>";
const NS_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NS_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";
const NS_NETMOD: &str = "urn:ietf:params:xml:ns:netmod:notification";

// exigence: RFC5277-3.2.2-MUST-1
async fn read_message(pair: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut message = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        tokio::time::timeout(Duration::from_secs(15), pair.read_exact(&mut byte))
            .await
            .unwrap_or_else(|e| panic!("lecture du pair bornée : {e:?}"))
            .unwrap_or_else(|e| panic!("le client écrit une trame complète : {e:?}"));
        message.push(byte[0]);
        if message.ends_with(FRAME) {
            message.truncate(message.len() - FRAME.len());
            return message;
        }
    }
}

// exigence: RFC5277-3.2.2-MUST-1
async fn write_message(pair: &mut (impl tokio::io::AsyncWrite + Unpin), xml: &[u8]) {
    tokio::time::timeout(Duration::from_secs(15), async {
        pair.write_all(xml).await?;
        pair.write_all(FRAME).await
    })
    .await
    .unwrap_or_else(|e| panic!("écriture du pair bornée : {e:?}"))
    .unwrap_or_else(|e| panic!("le pair écrit une trame complète : {e:?}"));
}

// exigence: RFC5277-3.2.3-MUST-1
fn hello(capabilities: &[&str]) -> Vec<u8> {
    let list = capabilities
        .iter()
        .map(|c| format!("<capability>{c}</capability>"))
        .collect::<String>();
    format!("<hello xmlns=\"{NS_NETCONF}\"><capabilities>{list}</capabilities><session-id>17</session-id></hello>").into_bytes()
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification(name: &str, time: i64) -> NotificationNetconf {
    NotificationNetconf {
        device: "sim-routeur".to_owned(),
        flow: NETCONF_FLOW.to_owned(),
        event_time: DateTime::from_nanos(time),
        namespace_names: Some("urn:exemple:reseau".to_owned()),
        name: name.to_owned(),
        content: format!("<{} xmlns=\"urn:exemple:reseau\"/>", name).into_bytes(),
    }
}

// exigence: RFC5277-3.2.2-MUST-1
fn notification_xml(time: &str, content: &str) -> Vec<u8> {
    format!(
        "<notification xmlns=\"{NS_NOTIFICATION}\"><eventTime>{time}</eventTime>{content}</notification>"
    )
    .into_bytes()
}

struct TestOpener {
    transports: Mutex<VecDeque<tokio::io::DuplexStream>>,
}

impl SessionOpener for TestOpener {
    type Flow = tokio::io::DuplexStream;

    // exigence: RFC5277-3.2.3-MUST-1
    fn open(
        &self,
    ) -> impl Future<Output = Result<TransportNetconf<Self::Flow>, ConnectionError>> + Send {
        let transport = self
            .transports
            .lock()
            .ok()
            .and_then(|mut file| file.pop_front());
        async move {
            transport
                .map(|flow| TransportNetconf::on_flow(flow, TransportTimeouts::default()))
                .ok_or_else(|| ConnectionError::Network {
                    host: "sim-routeur".to_owned(),
                    message: "aucun transport de test restant".to_owned(),
                })
        }
    }
}

// exigence: RFC5277-3.2.3-MUST-1, NSO-DEVICE-NOTIF-01
#[tokio::test]
async fn test_notification_detection_capability() {
    let capabilities =
        Capabilities::from_uris(&[CAP_NOTIFICATION.to_owned(), CAP_INTERLEAVE.to_owned()])
            .expect("URI de capacités valides");
    let detected_all = nos_connect::notifications::NotificationCapabilities::from_capabilities(&capabilities);
    assert!(detected_all.notification && detected_all.interleave);

    let (client, mut pair) = tokio::io::duplex(4096);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(&mut pair, &hello(&[CAP_BASE_1_0])).await;
        let closed = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&closed).contains("close-session"));
    });
    let transport = TransportNetconf::on_flow(
        client,
        TransportTimeouts {
            connection: Duration::from_secs(5),
            response: Duration::from_secs(5),
        },
    );
    let opening = nos_connect::notifications::SessionNotifications::open(
        transport,
        NotificationLimits::by_default(),
    )
    .await;
    assert!(
        matches!(opening, Err(NotificationError::AbsentCapability { capability }) if capability == "notification")
    );
    tokio::time::timeout(Duration::from_secs(15), pair_script)
        .await
        .expect("script pair borné")
        .expect("tâche pair réussie");
}

// exigence: RFC5277-3.2.3-MUST-1, NSO-OPS-NOTIF-01
#[test]
fn test_notification_create_subscription_default() {
    let request = SubscriptionRequest5277::default_value();
    assert!(request.verify().is_ok());
    let xml = request.to_xml().expect("demande par défaut encodable");
    let xml = String::from_utf8(xml).expect("XML UTF-8");
    assert!(!xml.contains("<stream>"));
    assert_eq!(NETCONF_FLOW, "NETCONF");
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[tokio::test]
async fn test_notification_flow_discovery() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let request = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&request).contains("<get>"));
        write_message(&mut pair, format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><data><netconf xmlns=\"{NS_NETMOD}\"><streams><stream><name>NETCONF</name><replaySupport>true</replaySupport><replayLogCreationTime>2026-01-01T00:00:00Z</replayLogCreationTime></stream><stream><name>alarme-simulee</name></stream></streams></netconf></data></rpc-reply>").as_bytes()).await;
    });
    let transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
    let session = nos_connect::notifications::SessionNotifications::open(
        transport,
        NotificationLimits::by_default(),
    )
    .await
    .expect("session de notification établie");
    let mut session = session;
    let flow = session
        .flows_available()
        .await
        .expect("liste des flux lue");
    assert!(flow.iter().any(|f| f.name == NETCONF_FLOW));
    assert!(flow.iter().any(|f| f.name == "alarme-simulee"));
    assert!(
        flow.iter()
            .find(|f| f.name == NETCONF_FLOW)
            .is_some_and(|f| f.replay_possible)
    );
    drop(session);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-3.2.2-MUST-1, NSO-OPS-NOTIF-04
#[tokio::test]
async fn test_notification_subtree_xpath_filters() {
    let limits = NotificationLimits {
        capability_queue: 2,
        ..NotificationLimits::by_default()
    };
    let flow = NotificationsFlow::new(limits);
    flow.declare_flow(NETCONF_FLOW, false)
        .expect("flux déclaré");
    let request = SubscriptionRequest5277 {
        filter: Some(Filter::Subtree(
            b"<lien xmlns=\"urn:exemple:reseau\"><etat>down</etat></lien>".to_vec(),
        )),
        ..SubscriptionRequest5277::default_value()
    };
    let id = flow
        .subscribe(request, SessionId(1))
        .expect("abonnement filtré");
    let mut out_of_filter = notification("lien", 1);
    out_of_filter.content = b"<lien xmlns=\"urn:exemple:reseau\"><etat>up</etat></lien>".to_vec();
    assert_eq!(
        flow.publish(out_of_filter).expect("publication hors filtre"),
        0
    );
    let mut in_filter = notification("lien", 2);
    in_filter.content = b"<lien xmlns=\"urn:exemple:reseau\"><etat>down</etat></lien>".to_vec();
    assert_eq!(
        flow.publish(in_filter).expect("publication dans filtre"),
        1
    );
    let xpath = SubscriptionRequest5277 {
        filter: Some(Filter::XPath("/lien[etat='down']".to_owned())),
        ..SubscriptionRequest5277::default_value()
    };
    assert!(
        String::from_utf8(xpath.to_xml().expect("filtre XPath encodable"))
            .is_ok_and(|xml| xml.contains("type=\"xpath\""))
    );
    assert!(matches!(
        flow.replay(id, DateTime::from_nanos(0)),
        Err(NotificationError::ReplayUnavailable { .. })
    ));
}

// exigence: RFC5277-3.2.2-MUST-1, NSO-DEVICE-NOTIF-03
#[test]
fn test_notification_analysis_event_time() {
    let xml = notification_xml(
        "2026-11-14T12:30:45.123456789+02:00",
        "<lien xmlns=\"urn:exemple:reseau\"/>",
    );
    let analysis = NotificationNetconf::parse(
        "sim-routeur",
        NETCONF_FLOW,
        &xml,
        &NotificationLimits::by_default(),
    );
    let event = analysis.expect("notification XML valide");
    assert_eq!(event.name, "lien");
    assert_eq!(
        event.event_time.to_string(),
        "2026-11-14T10:30:45.123456789Z"
    );
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[tokio::test]
async fn test_notification_replay_with_complete_replay() {
    let flow = NotificationsFlow::new(NotificationLimits::by_default());
    flow.declare_flow(NETCONF_FLOW, true)
        .expect("flux avec rejeu déclaré");
    flow.publish(notification("evenement-a", 10))
        .expect("première publication");
    flow.publish(notification("evenement-b", 20))
        .expect("seconde publication");
    let request = SubscriptionRequest5277 {
        start: Some(DateTime::from_nanos(0)),
        ..SubscriptionRequest5277::default_value()
    };
    let id = flow
        .subscribe(request, SessionId(2))
        .expect("abonnement avec rejeu");
    let replayed_entries = flow
        .replay(id, DateTime::from_nanos(0))
        .expect("historique disponible");
    assert_eq!(
        replayed_entries.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        ["evenement-a", "evenement-b"]
    );
    let mut order = Vec::new();
    for _ in 0..3 {
        let event = tokio::time::timeout(Duration::from_secs(15), flow.receive(id))
            .await
            .expect("lecture bornée")
            .expect("événement de rejeu disponible");
        match event {
            NotificationEvent::Notification(n) => order.push(n.name),
            NotificationEvent::ReplayTerminated => order.push("replayComplete".to_owned()),
            other => panic!("événement de rejeu inattendu : {other:?}"),
        }
    }
    assert_eq!(order, ["evenement-a", "evenement-b", "replayComplete"]);
}

// exigence: RFC5277-3.4-MUST-1, NSO-OPS-NOTIF-02
#[test]
fn test_notification_replay_not_supported() {
    let flow = NotificationsFlow::new(NotificationLimits::by_default());
    flow.declare_flow(NETCONF_FLOW, false)
        .expect("flux déclaré");
    let request = SubscriptionRequest5277 {
        start: Some(DateTime::from_nanos(0)),
        ..SubscriptionRequest5277::default_value()
    };
    assert!(
        matches!(flow.subscribe(request, SessionId(3)), Err(NotificationError::ReplayUnavailable { flow }) if flow == NETCONF_FLOW)
    );
}

// exigence: RFC5277-1.3-MUST-1, NSO-OPS-NOTIF-05
#[tokio::test]
async fn test_notification_stop_time_bound() {
    let departure = DateTime::from_nanos(1_000_000_000);
    let end = DateTime::from_nanos(2_000_000_000);
    let request = SubscriptionRequest5277 {
        start: Some(departure),
        end: Some(end),
        ..SubscriptionRequest5277::default_value()
    };
    assert!(request.verify().is_ok());
    let xml = String::from_utf8(request.to_xml().expect("demande bornée encodable"))
        .expect("XML UTF-8");
    assert!(xml.contains("<stopTime>"));
    assert!(end > departure);

    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let request = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&request).contains("<stopTime>"));
        write_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        write_message(
            &mut pair,
            format!("<notification xmlns=\"{NS_NETMOD}\"><notificationComplete/></notification>")
                .as_bytes(),
        )
        .await;
    });
    let session = nos_connect::notifications::SessionNotifications::open(
        TransportNetconf::on_flow(client, TransportTimeouts::default()),
        NotificationLimits::by_default(),
    )
    .await
    .expect("session ouverte");
    let mut subscribed = session
        .subscribe(request)
        .await
        .expect("abonnement borné actif");
    let terminated = tokio::time::timeout(Duration::from_secs(15), subscribed.receive())
        .await
        .expect("réception bornée");
    assert!(matches!(
        terminated,
        Some(NotificationEvent::NotificationsEnd)
    ));
    drop(subscribed);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn test_notification_stop_time_without_start_time() {
    let request = SubscriptionRequest5277 {
        end: Some(DateTime::from_nanos(10)),
        ..SubscriptionRequest5277::default_value()
    };
    assert!(matches!(
        request.verify(),
        Err(NotificationError::InvalidRequest { .. })
    ));
}

// exigence: RFC5277-1.3-MUST-2
#[tokio::test]
async fn test_notification_denial_double_subscription() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let first = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&first).contains("<create-subscription"));
        write_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        let second = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&second).contains("<create-subscription"));
        write_message(&mut pair, format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><rpc-error><error-type>protocol</error-type><error-tag>resource-denied</error-tag><error-severity>error</error-severity><error-message>commande refusée pendant la souscription</error-message></rpc-error></rpc-reply>").as_bytes()).await;
    });
    let session = nos_connect::notifications::SessionNotifications::open(
        TransportNetconf::on_flow(client, TransportTimeouts::default()),
        NotificationLimits::by_default(),
    )
    .await
    .expect("session ouverte");
    let mut subscribed = session
        .subscribe(SubscriptionRequest5277::default_value())
        .await
        .expect("premier abonnement actif");
    let outcome = subscribed
        .rpc(format!("<create-subscription xmlns=\"{NS_NOTIFICATION}\"/>").as_bytes())
        .await;
    assert!(
        matches!(outcome, Err(NotificationError::Connection(ConnectionError::Rpc { errors, .. })) if errors.first().is_some_and(|e| e.label == RpcLabel::ResourceDenied))
    );
    drop(subscribed);
    tokio::time::timeout(Duration::from_secs(15), pair_script)
        .await
        .expect("script borné")
        .expect("script exécuté");
}

// exigence: RFC5277-6.1-MUST-1, NSO-OPS-NOTIF-04
#[tokio::test]
async fn test_notification_interleave_support() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(
            &mut pair,
            &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION, CAP_INTERLEAVE]),
        )
        .await;
        let subscription = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&subscription).contains("<create-subscription"));
        write_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        let rpc = read_message(&mut pair).await;
        assert!(String::from_utf8_lossy(&rpc).contains("<get"));
        write_message(
            &mut pair,
            notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"/>",
            )
            .as_slice(),
        )
        .await;
        write_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><data><etat>ok</etat></data></rpc-reply>")
                .as_bytes(),
        )
        .await;
    });
    let session = nos_connect::notifications::SessionNotifications::open(
        TransportNetconf::on_flow(client, TransportTimeouts::default()),
        NotificationLimits::by_default(),
    )
    .await
    .expect("session ouverte");
    let mut subscribed = session
        .subscribe(SubscriptionRequest5277::default_value())
        .await
        .expect("abonnement actif");
    let response = subscribed
        .rpc(b"<get/>")
        .await
        .expect("RPC entrelacée acquittée");
    assert!(String::from_utf8_lossy(&response).contains("ok"));
    let notification_received = tokio::time::timeout(Duration::from_secs(15), subscribed.receive())
        .await
        .expect("notification entrelacée reçue dans le délai");
    assert!(matches!(
        notification_received,
        Some(NotificationEvent::Notification(_))
    ));
    drop(subscribed);
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: RFC5277-1.3-MUST-1, NSO-DEVICE-NOTIF-01
#[tokio::test]
async fn test_notification_session_disconnection() {
    let (client, mut pair) = tokio::io::duplex(8192);
    let pair_script = tokio::spawn(async move {
        let _ = read_message(&mut pair).await;
        write_message(&mut pair, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let _ = read_message(&mut pair).await;
        write_message(
            &mut pair,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        drop(pair);
    });
    let session = nos_connect::notifications::SessionNotifications::open(
        TransportNetconf::on_flow(client, TransportTimeouts::default()),
        NotificationLimits::by_default(),
    )
    .await
    .expect("session ouverte");
    let mut subscribed = session
        .subscribe(SubscriptionRequest5277::default_value())
        .await
        .expect("abonnement actif");
    let interruption = tokio::time::timeout(Duration::from_secs(15), subscribed.receive())
        .await
        .expect("signal de coupure borné");
    assert!(matches!(
        interruption,
        Some(NotificationEvent::InterruptedFlow { .. })
    ));
    let _ = tokio::time::timeout(Duration::from_secs(15), pair_script).await;
}

// exigence: NSO-DEVICE-NOTIF-03
#[tokio::test]
async fn test_notification_reconnection_and_resumption() {
    let settings = ReconnectionSettings::by_default();
    assert!(settings.verify().is_ok());
    let (client_initial, mut pair_initial) = tokio::io::duplex(8192);
    let (client_reprise, mut pair_reprise) = tokio::io::duplex(8192);
    let session_initial = tokio::spawn(async move {
        let _ = read_message(&mut pair_initial).await;
        write_message(&mut pair_initial, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let _ = read_message(&mut pair_initial).await;
        write_message(
            &mut pair_initial,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        write_message(
            &mut pair_initial,
            &notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"><etat>avant</etat></lien>",
            ),
        )
        .await;
        drop(pair_initial);
    });
    let session_resumption = tokio::spawn(async move {
        let _ = read_message(&mut pair_reprise).await;
        write_message(&mut pair_reprise, &hello(&[CAP_BASE_1_0, CAP_NOTIFICATION])).await;
        let request = read_message(&mut pair_reprise).await;
        assert!(
            String::from_utf8_lossy(&request)
                .contains("<startTime>2026-11-14T12:00:00Z</startTime>")
        );
        write_message(
            &mut pair_reprise,
            format!("<rpc-reply xmlns=\"{NS_NETCONF}\"><ok/></rpc-reply>").as_bytes(),
        )
        .await;
        write_message(
            &mut pair_reprise,
            &notification_xml(
                "2026-11-14T12:00:00Z",
                "<lien xmlns=\"urn:exemple:reseau\"><etat>apres</etat></lien>",
            ),
        )
        .await;
        write_message(
            &mut pair_reprise,
            format!("<notification xmlns=\"{NS_NETMOD}\"><replayComplete/></notification>")
                .as_bytes(),
        )
        .await;
    });
    let opener = TestOpener {
        transports: Mutex::new(VecDeque::from([client_initial, client_reprise])),
    };
    let mut receiver = DurableReceiver::start(
        opener,
        SubscriptionRequest5277::default_value(),
        settings,
        NotificationLimits::by_default(),
    )
    .await
    .expect("première session établie");
    let mut seen_event = false;
    let mut content_before = false;
    let mut content_after = false;
    let mut seen_outage = false;
    let mut seen_resumption = false;
    for _ in 0..5 {
        let event = tokio::time::timeout(Duration::from_secs(15), receiver.receive())
            .await
            .expect("réception de l'événement bornée")
            .expect("le récepteur durable émet un événement");
        match event {
            NotificationEvent::Notification(n) => {
                assert_eq!(n.name, "lien");
                content_before |= String::from_utf8_lossy(&n.content).contains("avant");
                content_after |= String::from_utf8_lossy(&n.content).contains("apres");
                seen_event = true;
            }
            NotificationEvent::InterruptedFlow { .. } => seen_outage = true,
            NotificationEvent::ResumedFlow { without_gap } => {
                assert!(!without_gap);
                seen_resumption = true;
            }
            NotificationEvent::ReplayTerminated => break,
            other => panic!("reprise inattendue : {other:?}"),
        }
    }
    assert!(seen_event && seen_outage && seen_resumption);
    assert!(
        content_before && content_after,
        "deux contenus distincts partageant eventTime doivent tous deux être livrés"
    );
    let _ = tokio::time::timeout(Duration::from_secs(15), session_initial).await;
    let _ = tokio::time::timeout(Duration::from_secs(15), session_resumption).await;
    receiver
        .stop()
        .await
        .expect("récepteur arrêté proprement");
}

// exigence: BRIEF-PERF-8, NSO-OPS-NOTIF-01
#[tokio::test]
async fn test_notification_burst_memory_bounded() {
    let limits = NotificationLimits {
        capability_queue: 3,
        queue_max_bytes: 4096,
        ..NotificationLimits::by_default()
    };
    let flow = NotificationsFlow::new(limits);
    flow.declare_flow(NETCONF_FLOW, false)
        .expect("flux déclaré");
    let id = flow
        .subscribe(SubscriptionRequest5277::default_value(), SessionId(5))
        .expect("abonnement créé");
    for number_value in 0..100_000 {
        let publication = flow.publish(notification("rafale", number_value));
        assert!(
            matches!(
                publication,
                Ok(_) | Err(NotificationError::FullBuffer { .. })
            ),
            "publication #{number_value} : seule une saturation du tampon est admise"
        );
    }
    assert_eq!(
        flow.state(id).expect("état connu"),
        nos_connect::notifications::SubscriptionState::Lost
    );
    for _ in 0..3 {
        let first = tokio::time::timeout(Duration::from_secs(15), flow.receive(id))
            .await
            .expect("lecture bornée")
            .expect("événement conservé dans la file bornée");
        assert!(matches!(first, NotificationEvent::Notification(_)));
    }
    let loss = tokio::time::timeout(Duration::from_secs(15), flow.receive(id))
        .await
        .expect("signal de perte borné")
        .expect("signal de perte disponible");
    assert!(
        matches!(loss, NotificationEvent::NotificationLoss { lost_items } if lost_items >= 99_997)
    );
}

// exigence: BRIEF-TEST-7, BRIEF-TEST-3
#[test]
fn test_notification_document_malformed_bound() {
    let limits = NotificationLimits {
        max_notification_size: 128,
        ..NotificationLimits::by_default()
    };
    let too_big = vec![b'x'; limits.max_notification_size + 1];
    let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage)
        .with_limit(limits.max_notification_size);
    let mut frame_too_big = too_big.clone();
    frame_too_big.extend_from_slice(END_OF_MESSAGE);
    assert!(matches!(
        decoder.push(&frame_too_big),
        Err(ConnectionError::MessageTooBig { limit: 128 })
    ));
    assert!(matches!(
        decoder.push(b"<notification/>"),
        Err(ConnectionError::MessageTooBig { limit: 128 })
    ));
    assert!(matches!(
        NotificationNetconf::parse("sim-routeur", NETCONF_FLOW, &too_big, &limits),
        Err(NotificationError::NotificationTooBig { .. })
    ));

    let sensitive_marker = "MARQUEUR_CONFIDENTIEL";
    let truncated = notification_xml(
        "2026-11-14T12:30:45Z",
        &format!("<lien>{sensitive_marker}"),
    );
    let truncated_limits = NotificationLimits::by_default();
    let error =
        NotificationNetconf::parse("sim-routeur", NETCONF_FLOW, &truncated, &truncated_limits)
            .expect_err("XML tronqué rejeté");
    assert!(matches!(
        &error,
        NotificationError::InvalidNotification { .. }
    ));
    assert!(!error.to_string().contains(sensitive_marker));
}
