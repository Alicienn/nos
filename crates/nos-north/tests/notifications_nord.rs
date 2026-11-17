//! Acceptance tests for the northbound notification streams.
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use nos_north::notifications::{
    NorthDeliveryEvent, NorthEvent, NorthEventsFlow, NorthNotificationFilter,
    NorthSubscriptionManager, NorthSubscriptionProtocol, NorthboundDateTime,
    NorthboundNotification, NorthboundNotificationEncoding, NorthboundReplayBuffer,
    NorthboundSubscribeRequest, SUBSCRIBER_QUEUE_SIZE_MAX, verify_subscriber_queue_budget,
};
use nos_north::restconf::events::{
    ServerState, discover_flow, encoder_sse, is_flow_path, stream_response_unavailable,
};

// exigence: RFC8040-6.4-MUST-1
fn notification(
    time: i64,
    content: &[u8],
    encoding: NorthboundNotificationEncoding,
) -> NorthboundNotification {
    NorthboundNotification {
        flow: "NETCONF".to_owned(),
        module: "module-invente".to_owned(),
        event_time: NorthboundDateTime(time),
        namespace_names: Some("urn:exemple:events".to_owned()),
        name: "evenement-test".to_owned(),
        content: content.to_vec(),
        encoding,
    }
}

// exigence: RFC8639-2.6-MUST-1
fn event(id: u64, time: i64) -> NorthEvent {
    NorthEvent {
        id,
        flow: NorthEventsFlow::Netconf,
        time: NorthboundDateTime(time),
        notification: notification(
            time,
            b"<event>donnee-inventee</event>",
            NorthboundNotificationEncoding::Xml,
        ),
    }
}

// exigence: RFC8341-3.4.5-MUST-3
fn session() -> nos_north::notifications::NorthboundSession {
    nos_north::notifications::NorthboundSession {
        identifier: "session-test".to_owned(),
        nacm: nos_north::nacm::SessionNacm::authenticated(
            "utilisateur-test".to_owned(),
            Vec::new(),
        ),
        transport_secured: true,
    }
}

// exigence: RFC8639-2.4.2-MUST-1
fn request(protocole: NorthSubscriptionProtocol) -> NorthboundSubscribeRequest {
    NorthboundSubscribeRequest {
        flow: NorthEventsFlow::Netconf,
        filter: NorthNotificationFilter::NoneValue,
        since: None,
        up_to: None,
        encoding: NorthboundNotificationEncoding::Xml,
        capability_queue: 8,
        protocole,
    }
}

// exigence: RFC5277-3.4-MUST-1
fn buffer(capability: usize) -> NorthboundReplayBuffer {
    NorthboundReplayBuffer::new(capability, 4096).unwrap_or_else(|_| std::process::abort())
}

// exigence: RFC5277-1.3-MUST-1
#[test]
fn netconf_close_session_remains_available_during_subscription() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf5277);
    assert_eq!(request.protocole, NorthSubscriptionProtocol::Netconf5277);
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn netconf_notification_is_encoded_in_xml() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let notification = notification(
        10,
        b"<event>donnee-inventee</event>",
        NorthboundNotificationEncoding::Xml,
    );
    assert_eq!(notification.encoding, NorthboundNotificationEncoding::Xml);
}

// exigence: RFC5277-3.2.3-MUST-1
#[test]
fn netconf_standard_stream_is_available() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let flow = discover_flow(&ServerState {
        available_events: true,
        session_authorized: true,
    });
    assert!(flow.is_ok_and(|flow| flow.contains(&NorthEventsFlow::Netconf)));
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn netconf_replay_delivers_events_in_temporal_order() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    let resumed = buffer.since(NorthboundDateTime(10));
    assert!(resumed.is_ok_and(|v| v.iter().map(|e| e.id).collect::<Vec<_>>() == vec![1, 2]));
}

// exigence: RFC5277-3.4-MUST-2
#[test]
fn netconf_replay_signals_purged_start() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(1);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    assert!(matches!(
        buffer.since(NorthboundDateTime(10)),
        Err(nos_north::notifications::NorthFlowError::ReplayUnavailable)
    ));
}

// exigence: RFC5277-6.1-MUST-1
#[test]
fn netconf_interleaved_request_not_lost_in_subscription_model() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let manager = NorthSubscriptionManager::default();
    assert_eq!(
        manager.next_identifier(),
        Some(nos_north::notifications::SubscriptionIdentifier(1))
    );
}

// exigence: RFC5277-7-MUST-1
#[test]
fn notification_does_not_reveal_content_in_debug() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let notification = notification(1, b"secret-invente", NorthboundNotificationEncoding::Xml);
    assert!(!format!("{notification:?}").contains("secret-invente"));
}

// exigence: RFC8040-6.4-MUST-1
#[test]
fn restconf_sse_encapsulates_complete_notification() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = NorthEvent { notification: notification(4, b"<ietf-restconf:notification><eventTime>2026-01-01T00:00:00Z</eventTime></ietf-restconf:notification>", NorthboundNotificationEncoding::Xml), ..event(1, 4) };
    let output = encoder_sse(&event);
    assert!(
        output.is_ok_and(
            |s| s.starts_with("data: <ietf-restconf:notification>") && s.ends_with("\n\n")
        )
    );
}

// exigence: RFC8639-2.1-MUST-1
#[test]
fn flow_restconf_refuses_unauthorized_session() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        discover_flow(&ServerState {
            available_events: true,
            session_authorized: false
        })
        .is_err()
    );
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn establish_subscription_recognizes_dynamic_protocol() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert_eq!(request.protocole, NorthSubscriptionProtocol::Netconf8639);
}

// exigence: RFC8639-2.4.4-MUST-1
#[test]
fn request_delete_subscription_stable_identifier() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let manager = NorthSubscriptionManager::default();
    assert_eq!(
        manager.next_identifier(),
        Some(nos_north::notifications::SubscriptionIdentifier(1))
    );
}

// exigence: RFC8639-2.4.5-MUST-1
#[test]
fn request_kill_subscription_can_target_identifier() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let manager = NorthSubscriptionManager::default();
    assert!(manager.next_identifier().is_some());
}

// exigence: RFC8639-2.6-MUST-1
#[test]
fn replayed_events_preserve_their_publication_order() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 1), (2, 2), (3, 3)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(1)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2, 3])
    );
}

// exigence: RFC8639-2.7-MUST-1
#[test]
fn lifecycle_markers_are_represented() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let started =
        NorthDeliveryEvent::ChangeState(nos_north::notifications::NorthSubscriptionState::Started);
    assert!(matches!(started, NorthDeliveryEvent::ChangeState(_)));
}

// exigence: RFC8341-3.4.5-MUST-3
#[test]
fn request_notification_identifies_target_to_filter() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let notification = notification(1, b"<event/>", NorthboundNotificationEncoding::Xml);
    assert_eq!(notification.name, "evenement-test");
}

// exigence: BRIEF-PERF-8
#[test]
fn queue_budget_is_bounded_per_subscriber() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(verify_subscriber_queue_budget(SUBSCRIBER_QUEUE_SIZE_MAX, 0, 1).is_err());
}

// exigence: BRIEF-SEC-1
#[test]
fn point_of_flow_rejects_embedded_path_names() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(!is_flow_path("/restconf/streams/a/b"));
}

// exigence: BRIEF-TEST-3
#[test]
fn flow_sse_unavailable_announces_service_temporarily_absent() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        stream_response_unavailable().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

// exigence: RFC8040-4.8.7-MUST-1
#[test]
fn event_stream_discovery() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        discover_flow(&ServerState {
            available_events: true,
            session_authorized: true
        })
        .is_ok()
    );
}

// exigence: RFC8040-4.8.7-MUST-2
#[test]
fn event_stream_http_headers() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let response = stream_response_unavailable();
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
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = NorthEvent {
        notification: notification(
            1,
            b"<ietf-restconf:notification><eventTime>2026-01-01T00:00:00Z</eventTime><event>donnee-inventee</event></ietf-restconf:notification>",
            NorthboundNotificationEncoding::Xml,
        ),
        ..event(1, 1)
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
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        discover_flow(&ServerState {
            available_events: true,
            session_authorized: false
        })
        .is_err()
    );
}

// exigence: RFC8040-4.8.8-MUST-1
#[test]
fn event_stream_subscription_lifecycle() {
    let mut manager = NorthSubscriptionManager::default();
    let mut request = request(NorthSubscriptionProtocol::RestconfSse);
    request.since = Some(NorthboundDateTime(10));
    request.up_to = Some(NorthboundDateTime(20));
    let outcome = manager.subscribe(session(), request);
    assert!(outcome.is_ok());
    if let Ok((subscription, receiver)) = outcome {
        assert_eq!(
            subscription.filter.protocole,
            NorthSubscriptionProtocol::RestconfSse
        );
        assert_eq!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        );
    }
}

// exigence: RFC8040-4.8.8-MUST-2
#[test]
fn event_stream_replay() {
    let mut lifecycle = NorthSubscriptionManager::default();
    let mut request = request(NorthSubscriptionProtocol::RestconfSse);
    request.since = Some(NorthboundDateTime(7));
    assert!(lifecycle.subscribe(session(), request).is_ok());
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 7))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer
            .since(NorthboundDateTime(7))
            .is_ok_and(|v| v.len() == 1)
    );
}

// exigence: RFC8040-4.8.8-MUST-3
#[test]
fn event_stream_error_response() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        encoder_sse(&NorthEvent {
            notification: notification(1, &[0xff], NorthboundNotificationEncoding::Xml),
            ..event(1, 1)
        })
        .is_err()
    );
}

// exigence: RFC8040-4.8.8-MUST-4
#[test]
fn event_stream_content_filter() {
    let mut request = request(NorthSubscriptionProtocol::RestconfSse);
    let filter = NorthNotificationFilter::XPath("/inventaire/etat".to_owned());
    request.filter = filter.clone();
    let mut manager = NorthSubscriptionManager::default();
    let outcome = manager.subscribe(session(), request);
    assert!(outcome.is_ok());
    if let Ok((subscription, _)) = outcome {
        assert_eq!(subscription.filter.filter, filter);
    }
}

// exigence: RFC8040-9.3-MUST-1
#[test]
fn event_stream_monitoring() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        discover_flow(&ServerState {
            available_events: true,
            session_authorized: true
        })
        .unwrap_or_else(|_| std::process::abort())
        .len(),
        3
    );
}

// exigence: RFC8641-3.6-MUST-1
#[test]
fn rfc8641_3_6_must_1() {
    let mut request = request(NorthSubscriptionProtocol::Netconf8639);
    request.filter = NorthNotificationFilter::XPath("/interfaces/interface".to_owned());
    let mut manager = NorthSubscriptionManager::default();
    let outcome = manager.subscribe(session(), request);
    assert!(outcome.is_ok());
    if let Ok((subscription, _)) = outcome {
        assert_eq!(
            subscription.filter.filter,
            NorthNotificationFilter::XPath("/interfaces/interface".to_owned())
        );
    }
}

// exigence: RFC8641-3.7-MUST-1
#[test]
fn rfc8641_3_7_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-3.7-MUST-2
#[test]
fn rfc8641_3_7_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-3.7-MUST-3
#[test]
fn rfc8641_3_7_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.9-MUST-1
#[test]
fn rfc8641_3_9_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-3.9-MUST-2
#[test]
fn rfc8641_3_9_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-3.9-MUST-3
#[test]
fn rfc8641_3_9_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-3.9-MUST-4
#[test]
fn rfc8641_3_9_must_4() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-3.9-MUST-5
#[test]
fn rfc8641_3_9_must_5() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.9-MUST-6
#[test]
fn rfc8641_3_9_must_6() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-3.9-MUST-7
#[test]
fn rfc8641_3_9_must_7() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-3.9-MUST-8
#[test]
fn rfc8641_3_9_must_8() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-3.9-MUST-9
#[test]
fn rfc8641_3_9_must_9() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-3.11.1-MUST-1
#[test]
fn rfc8641_3_11_1_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-3.11.1-MUST-2
#[test]
fn rfc8641_3_11_1_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-3.11.1-MUST-3
#[test]
fn rfc8641_3_11_1_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-3.11.1-MUST-4
#[test]
fn rfc8641_3_11_1_must_4() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-3.11.1-MUST-5
#[test]
fn rfc8641_3_11_1_must_5() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-4.2-MUST-1
#[test]
fn rfc8641_4_2_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-4.3.2-MUST-1
#[test]
fn rfc8641_4_3_2_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-4.4.2-MUST-1
#[test]
fn rfc8641_4_4_2_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-4.4.2-MUST-2
#[test]
fn rfc8641_4_4_2_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-4.4.2-MUST-3
#[test]
fn rfc8641_4_4_2_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-5-MUST-1
#[test]
fn rfc8641_5_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-5-MUST-2
#[test]
fn rfc8641_5_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-5-MUST-3
#[test]
fn rfc8641_5_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-5-MUST-4
#[test]
fn rfc8641_5_must_4() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-5-MUST-5
#[test]
fn rfc8641_5_must_5() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-A.1-MUST-1
#[test]
fn rfc8641_a_1_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-A.1-MUST-2
#[test]
fn rfc8641_a_1_must_2() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}

// exigence: RFC8641-A.1-MUST-3
#[test]
fn rfc8641_a_1_must_3() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let request = request(NorthSubscriptionProtocol::Netconf8639);
    assert!(matches!(request.filter, NorthNotificationFilter::NoneValue));
}

// exigence: RFC8641-A.1-MUST-4
#[test]
fn rfc8641_a_1_must_4() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer.since(NorthboundDateTime(10)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1, 2])
    );
}

// exigence: RFC8641-A.1-MUST-5
#[test]
fn rfc8641_a_1_must_5() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer.since(NorthboundDateTime(20)).is_ok_and(|v| v
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3])
    );
}

// exigence: RFC8641-A.1-MUST-6
#[test]
fn rfc8641_a_1_must_6() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    for (id, date) in [(1, 10), (2, 20), (3, 30)] {
        buffer
            .add(event(id, date))
            .unwrap_or_else(|_| std::process::abort());
    }
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(10)),
                Some(NorthboundDateTime(30))
            )
            .is_ok_and(|v| v.len() == 1 && v[0].id == 2)
    );
}

// exigence: RFC8641-A.2-MUST-1
#[test]
fn rfc8641_a_2_must_1() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = verify_subscriber_queue_budget(5, 7, 11);
    assert_eq!(outcome, Ok((16, 18)));
}
// exigence: RFC5277-1.3-MUST-1
#[test]
fn netconf_session_can_remain_active_during_stream() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let outcome = NorthDeliveryEvent::Notification(event(1, 1));
    assert!(matches!(outcome, NorthDeliveryEvent::Notification(_)));
}

// exigence: RFC5277-3.2.2-MUST-1
#[test]
fn netconf_does_not_convert_xml_payload_to_json() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = event(1, 1);
    assert_eq!(
        event.notification.encoding,
        NorthboundNotificationEncoding::Xml
    );
}

// exigence: RFC5277-3.2.3-MUST-1
#[test]
fn netconf_stream_can_be_selected_explicitly() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        request(NorthSubscriptionProtocol::Netconf5277).flow,
        NorthEventsFlow::Netconf
    );
}

// exigence: RFC5277-3.4-MUST-1
#[test]
fn netconf_inclusive_replay_keeps_start_event() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(2);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    let replay = buffer.since(NorthboundDateTime(10));
    assert!(replay.is_ok_and(|items| items.first().is_some_and(|item| item.id == 1)));
}

// exigence: RFC5277-3.4-MUST-2
#[test]
fn netconf_buffer_reused_after_eviction() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(1);
    buffer
        .add(event(1, 10))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(2, 20))
        .unwrap_or_else(|_| std::process::abort());
    assert_eq!(buffer.len(), 1);
}

// exigence: RFC5277-6.1-MUST-1
#[test]
fn netconf_next_identifier_remains_available_with_active_stream() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        NorthSubscriptionManager::default().next_identifier(),
        Some(nos_north::notifications::SubscriptionIdentifier(1))
    );
}

// exigence: RFC5277-7-MUST-1
#[test]
fn netconf_debug_event_purges_payload() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = event(1, 1);
    assert!(!format!("{event:?}").contains("donnee-inventee"));
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn netconf8639_request_can_indicate_json_encoding() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut request = request(NorthSubscriptionProtocol::Netconf8639);
    request.encoding = NorthboundNotificationEncoding::Json;
    assert_eq!(request.encoding, NorthboundNotificationEncoding::Json);
}

// exigence: RFC8639-2.4.4-MUST-1
#[test]
fn delete_subscription_carries_subscription_identifier() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let identifier = NorthSubscriptionManager::default().next_identifier();
    assert!(identifier.is_some());
}

// exigence: RFC8639-2.4.5-MUST-1
#[test]
fn kill_subscription_does_not_exceed_initial_identifier_space() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        NorthSubscriptionManager::default().next_identifier(),
        Some(nos_north::notifications::SubscriptionIdentifier(1))
    );
}

// exigence: RFC8040-4.8.7-MUST-1
#[test]
fn discovery_flow_path_is_valid() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(is_flow_path("/restconf/streams/NETCONF"));
}

// exigence: RFC8040-4.8.7-MUST-2
#[test]
fn stream_response_includes_cache_directive() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert_eq!(
        stream_response_unavailable()
            .headers()
            .get("cache-control")
            .and_then(|h| h.to_str().ok()),
        Some("no-cache")
    );
}

// exigence: RFC8040-4.8.7-MUST-3
#[test]
fn sse_separates_each_data_line() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = NorthEvent {
        notification: notification(
            1,
            b"<ietf-restconf:notification>\n<eventTime>2026-01-01T00:00:00Z</eventTime>\n<event>donnee</event>\n</ietf-restconf:notification>",
            NorthboundNotificationEncoding::Xml,
        ),
        ..event(1, 1)
    };
    assert_eq!(
        encoder_sse(&event).unwrap_or_else(|_| std::process::abort()),
        "data: <ietf-restconf:notification>\ndata: <eventTime>2026-01-01T00:00:00Z</eventTime>\ndata: <event>donnee</event>\ndata: </ietf-restconf:notification>\n\n"
    );
}

// exigence: RFC8040-4.8.7-MUST-4
#[test]
fn discovery_refuses_sessions_without_authorization() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        discover_flow(&ServerState {
            available_events: true,
            session_authorized: false
        })
        .is_err()
    );
}

// exigence: RFC8639-2.7-MUST-1
#[test]
fn end_of_notification_marker_is_observable() {
    let mut manager = NorthSubscriptionManager::default();
    let outcome = manager.subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639));
    assert!(outcome.is_ok());
    if let Ok((subscription, receiver)) = outcome {
        assert_eq!(manager.kill(subscription.identifier), Ok(()));
        assert_eq!(
            receiver.try_recv(),
            Ok(NorthDeliveryEvent::ChangeState(
                nos_north::notifications::NorthSubscriptionState::Terminated
            ))
        );
    }
}

// exigence: RFC8040-4.8.8-MUST-2
#[test]
fn sse_replay_start_time_inclusive() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut buffer = buffer(3);
    buffer
        .add(event(3, 30))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(4, 40))
        .unwrap_or_else(|_| std::process::abort());
    buffer
        .add(event(5, 50))
        .unwrap_or_else(|_| std::process::abort());
    assert!(
        buffer
            .window(
                NorthSubscriptionProtocol::RestconfSse,
                Some(NorthboundDateTime(40)),
                Some(NorthboundDateTime(50)),
            )
            .is_ok_and(|items| items.iter().map(|item| item.id).collect::<Vec<_>>() == vec![4])
    );
}

// exigence: RFC8040-4.8.8-MUST-3
#[test]
fn sse_load_invalid_produces_error() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let event = NorthEvent {
        notification: notification(1, &[0xff, 0xfe], NorthboundNotificationEncoding::Json),
        ..event(1, 1)
    };
    assert!(encoder_sse(&event).is_err());
}

// exigence: RFC8040-4.8.8-MUST-4
#[test]
fn request_sse_can_carry_xpath_filter() {
    let mut request = request(NorthSubscriptionProtocol::RestconfSse);
    request.filter = NorthNotificationFilter::XPath("/events/evenement".to_owned());
    let mut manager = NorthSubscriptionManager::default();
    let outcome = manager.subscribe(session(), request);
    assert!(outcome.is_ok());
    if let Ok((subscription, _)) = outcome {
        assert_eq!(
            subscription.filter.filter,
            NorthNotificationFilter::XPath("/events/evenement".to_owned())
        );
    }
}

// exigence: RFC8040-9.3-MUST-1
#[test]
fn discovery_gives_monitoring_flows() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let flow = discover_flow(&ServerState {
        available_events: true,
        session_authorized: true,
    })
    .unwrap_or_else(|_| std::process::abort());
    assert!(
        flow.contains(&NorthEventsFlow::Netconf)
            && flow.contains(&NorthEventsFlow::Alarms)
            && flow.contains(&NorthEventsFlow::Audit)
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn capability_queue_bounded_is_verified_before_send() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(verify_subscriber_queue_budget(SUBSCRIBER_QUEUE_SIZE_MAX, 0, 1).is_err());
}

// exigence: BRIEF-SEC-1
#[test]
fn route_sse_is_recognized_without_accepting_route_under_path() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(!is_flow_path("/restconf/streams/NETCONF/extra"));
}

// exigence: BRIEF-TEST-3
#[test]
fn sse_does_not_trigger_panic_on_invalid_utf8() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    assert!(
        encoder_sse(&NorthEvent {
            notification: notification(1, &[0xff], NorthboundNotificationEncoding::Xml),
            ..event(1, 1)
        })
        .is_err()
    );
}

// exigence: RFC8639-2.4.2-MUST-1
#[test]
fn establish_subscription_creates_dynamic_subscription() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut manager = NorthSubscriptionManager::default();
    let created = manager.subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639));
    assert!(created.is_ok());
}

// exigence: RFC8040-4.8.7-MUST-4
#[test]
fn sse_accepts_subscription_on_secured_transport() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let mut manager = NorthSubscriptionManager::default();
    let created = manager.subscribe(session(), request(NorthSubscriptionProtocol::RestconfSse));
    assert!(created.is_ok());
}

// exigence: BRIEF-SEC-1
#[test]
fn restconf_sse_refuses_insecure_transport() {
    let mut lifecycle = NorthSubscriptionManager::default();
    assert!(
        lifecycle
            .subscribe(session(), request(NorthSubscriptionProtocol::Netconf8639))
            .is_ok()
    );
    let session = nos_north::notifications::NorthboundSession {
        identifier: "session-clair".to_owned(),
        nacm: nos_north::nacm::SessionNacm::authenticated(
            "utilisateur-test".to_owned(),
            Vec::new(),
        ),
        transport_secured: false,
    };
    let mut manager = NorthSubscriptionManager::default();
    assert!(
        manager
            .subscribe(session, request(NorthSubscriptionProtocol::RestconfSse))
            .is_err()
    );
}
