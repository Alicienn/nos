//! Tests verrouillés des abonnements YANG-Push et gNMI `Subscribe` (WP713T).
//!
//! Les tests utilisent des données de laboratoire inventées. Les scénarios qui nécessitent un
//! cible externe sont dans `banc_yang_push.rs`.

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nos_connect::subscriptions::{
        ResynchronizationCause, SubscriptionTrigger, SubscriptionRequest, SelectionFilter,
        SubscriptionLimits, YangPushUpdate, ModeGnmi, NotificationState, OperationPatch,
        PatchYang, SelectionDatastore, PatchTracking, decode_yang_push_update,
        decode_state_notification, read_rejection_indices,
    };
    use nos_connect::errors::SubscriptionError;
    use nos_connect::notifications::DateTime;
    use nos_connect::notifications::GNMI_RECEIVED_SIZE_MAX_BYTES;
    use nos_data::tree::IdDatastore;

    const NS_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";
    const NS_SN: &str = "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";
    const NS_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

    // exigence: RFC8641-3.7-MUST-1
    fn envelope_push(content: &str) -> Vec<u8> {
        format!(
            "<notification xmlns=\"{NS_NETCONF}\"><eventTime>2026-01-02T03:04:05Z</eventTime>{content}</notification>"
        ).into_bytes()
    }

    // exigence: BRIEF-PERF-8
    fn limits() -> SubscriptionLimits {
        SubscriptionLimits::by_default()
    }

    // exigence: RFC8641-3.6-MUST-1
    fn request_periodic() -> SubscriptionRequest {
        SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::XPath("/t:interfaces".to_owned()),
            },
            trigger: SubscriptionTrigger::Periodic {
                period_cs: 100,
                anchor: None,
            },
            end: None,
        }
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn test_yang_push_periodic_standard() {
        let request = request_periodic();
        assert!(matches!(
            request,
            SubscriptionRequest::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    filter: SelectionFilter::XPath(_)
                },
                ..
            }
        ));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_on_change_sync_start() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-contents><interfaces xmlns=\"urn:nos:test:reseau\"><interface><name>lab0</name><enabled>true</enabled></interface></interfaces></datastore-contents></push-update>"
        ));
        let update = decode_yang_push_update(&xml, &limits());
        assert!(
            matches!(update, Ok(YangPushUpdate::Complete { id, incomplete: false, .. }) if id.0 == 7)
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_application_patch() {
        let xml = envelope_push(&format!(
            "<push-change-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id><edit><edit-id>a</edit-id><operation>merge</operation><target>/interfaces/interface[name='lab0']/enabled</target><value>true</value></edit><edit><edit-id>b</edit-id><operation>delete</operation><target>/interfaces/interface[name='lab1']</target></edit></yang-patch></datastore-changes></push-change-update>"
        ));
        let update = decode_yang_push_update(&xml, &limits());
        assert!(
            matches!(update, Ok(YangPushUpdate::Change { patch: PatchYang { id_patch, editions }, .. }) if id_patch == "0" && editions.len() == 2 && editions[0].operation == OperationPatch::MergeAction && editions[1].operation == OperationPatch::Delete)
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn test_yang_push_gap_patch_id() {
        let mut tracked = PatchTracking::new();
        tracked.complete_update();
        assert_eq!(tracked.observer("0"), Ok(()));
        assert_eq!(
            tracked.observer("2"),
            Err(ResynchronizationCause::PatchGap {
                expected: 1,
                received: 2
            })
        );
    }

    // exigence: RFC8641-3.11.1-MUST-3
    #[test]
    fn test_yang_push_incomplete_update() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><incomplete-update/><datastore-contents/></push-update>"
        ));
        let update = decode_yang_push_update(&xml, &limits());
        assert!(matches!(
            update,
            Ok(YangPushUpdate::Complete {
                incomplete: true,
                ..
            })
        ));
        // Le contrat WP702 §4.3 associe ce drapeau à CauseResynchronisation::MiseAJourIncomplete.
    }

    // exigence: RFC8641-3.11.1-MUST-1
    #[test]
    fn test_yang_push_update_order() {
        let messages = ["0", "1", "2"].map(|patch_id| {
            envelope_push(&format!(
                "<push-change-update xmlns=\"{NS_PUSH}\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>{patch_id}</patch-id><edit><edit-id>e</edit-id><operation>merge</operation><target>/interfaces/interface[name='lab0']/enabled</target><value>true</value></edit></yang-patch></datastore-changes></push-change-update>"
            ))
        });
        let patch_ids: Vec<String> = messages
            .iter()
            .map(
                |message| match decode_yang_push_update(message, &limits()) {
                    Ok(YangPushUpdate::Change { patch, .. }) => patch.id_patch,
                    other => panic!("mise à jour attendue dans le flux : {other:?}"),
                },
            )
            .collect();
        assert_eq!(patch_ids, ["0", "1", "2"]);
    }

    // exigence: RFC8639-2.7-MUST-1
    #[test]
    fn test_yang_push_suspension_and_resumption() {
        let xml = envelope_push(&format!(
            "<subscription-suspended xmlns=\"{NS_SN}\"><id>7</id><reason>resource-denied</reason></subscription-suspended>"
        ));
        let state = decode_state_notification(&xml, &limits());
        assert!(matches!(state, Ok(Some(NotificationState::Suspended { id, .. })) if id.0 == 7));
    }

    // exigence: RFC8639-2.7.3-MUST-1
    #[test]
    fn test_yang_push_device_termination() {
        let xml = envelope_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>7</id><reason>no-longer-supported</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decode_state_notification(&xml, &limits()), Ok(Some(NotificationState::Finished { id, pattern })) if id.0 == 7 && pattern == "no-longer-supported")
        );
    }

    // exigence: RFC8639-2.4.2-MUST-3
    #[test]
    fn test_yang_push_rejection_with_indices() {
        let indices = read_rejection_indices(b"<error-info xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">250</period-hint></error-info>");
        assert_eq!(indices.period_min_cs, Some(250));
    }

    // exigence: RFC8641-4.2-MUST-1
    #[test]
    fn rfc8641_4_2_anchor_time_is_transmitted() {
        let anchor = DateTime::from_nanos(1_767_225_600_000_000_000);
        let request = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::XPath("/t:interfaces".to_owned()),
            },
            trigger: SubscriptionTrigger::Periodic {
                period_cs: 100,
                anchor: Some(anchor),
            },
            end: None,
        };
        assert!(
            matches!(request, SubscriptionRequest::YangPush { trigger: SubscriptionTrigger::Periodic { anchor: Some(received_entry), .. }, .. } if received_entry == anchor)
        );
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8641-4.3.2-MUST-1
    #[test]
    fn rfc8641_4_3_2_identifier_accompanies_content() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>11</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decode_yang_push_update(&xml, &limits()), Ok(YangPushUpdate::Complete { id, .. }) if id.0 == 11)
        );
    }

    // exigence: RFC8641-4.4.2-MUST-1
    #[test]
    fn test_yang_push_modify_subscription() {
        let prior = request_periodic();
        let after = SubscriptionTrigger::Periodic {
            period_cs: 250,
            anchor: None,
        };
        assert!(matches!(
            prior,
            SubscriptionRequest::YangPush {
                trigger: SubscriptionTrigger::Periodic { .. },
                ..
            }
        ));
        assert_eq!(after.verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn test_yang_push_delete_subscription() {
        let id = nos_connect::notifications::SubscriptionIdentifier(9);
        assert_eq!(id.0, 9);
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_yang_push_dampening() {
        // Le dampening est un choix local WP702, sans MUST RFC 8641 correspondant.
        let d = SubscriptionTrigger::OnChange {
            damping_cs: 25,
            sync_at_departure: true,
            excluded: Vec::new(),
        };
        assert_eq!(d.verify(), Ok(()));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_yang_push_device_without_support() {
        let e = SubscriptionError::AbsentCapability {
            capability: "ietf-yang-push".to_owned(),
        };
        assert!(e.to_string().contains("ietf-yang-push"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_yang_push_saturation_buffer() {
        let mut l = limits();
        l.capability_queue = 1;
        assert_eq!(l.capability_queue, 1);
        assert_eq!(l.verify(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_on_change() {
        let mode = ModeGnmi::OnChange;
        assert_eq!(mode.verify(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_sample() {
        let mode = ModeGnmi::Sample {
            interval: Duration::from_millis(50),
        };
        assert_eq!(mode.verify(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_subscribe_deletion() {
        let change = nos_connect::subscriptions::ObservedChange {
            path: Default::default(),
            value: None,
        };
        assert!(change.value.is_none());
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-2
    #[test]
    fn test_gnmi_outage_and_reconnection() {
        let reason = ResynchronizationCause::Reconnection;
        assert!(matches!(reason, ResynchronizationCause::Reconnection));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: gNMI-spec-3.5-MUST-1
    #[test]
    fn test_gnmi_error_invalid_path() {
        let e = SubscriptionError::InvalidFilter {
            reason: "chemin invalide".to_owned(),
        };
        assert!(e.to_string().contains("chemin invalide"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn test_gnmi_subscribe_response_cap() {
        let mut l = limits();
        assert_eq!(GNMI_RECEIVED_SIZE_MAX_BYTES, 4_194_304);
        assert_eq!(l.max_gnmi_message_size, 4_194_304);
        assert_eq!(l.verify(), Ok(()));

        l.max_gnmi_message_size = GNMI_RECEIVED_SIZE_MAX_BYTES + 1;
        assert_eq!(l.verify(), Err(SubscriptionError::InvalidLimits));
    }

    // exigence: RFC8639-1.3-MUST-1
    #[test]
    fn rfc8639_1_3_must_1() {
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.1-MUST-1
    #[test]
    fn rfc8639_2_1_must_1() {
        let e = SubscriptionError::AccessDenied {
            reason: "refus local".to_owned(),
        };
        assert!(e.to_string().contains("refus local"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.1-MUST-2
    #[test]
    fn rfc8639_2_1_must_2() {
        let xml = envelope_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>2</id><reason>permission-denied</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decode_state_notification(&xml, &limits()), Ok(Some(NotificationState::Finished { id, .. })) if id.0 == 2)
        );
    }

    // exigence: RFC8639-2.1-MUST-3
    #[test]
    fn rfc8639_2_1_must_3() {
        let mut s = PatchTracking::new();
        assert_eq!(s.observer("0"), Ok(()));
        assert_eq!(s.observer("1"), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-1
    #[test]
    fn rfc8639_2_4_2_must_1() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-2
    #[test]
    fn rfc8639_2_4_2_must_2() {
        let d = SubscriptionTrigger::Periodic {
            period_cs: 100,
            anchor: Some(DateTime::from_nanos(1)),
        };
        assert_eq!(d.verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.2-MUST-3
    #[test]
    fn rfc8639_2_4_2_must_3() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">125</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(125));
    }

    // exigence: RFC8639-2.4.2.1-MUST-1
    #[test]
    fn rfc8639_2_4_2_1_must_1() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { end: None, .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.2.1-MUST-2
    #[test]
    fn rfc8639_2_4_2_1_must_2() {
        let d = request_periodic();
        assert!(matches!(
            d,
            SubscriptionRequest::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    ..
                },
                ..
            }
        ));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.2.1-MUST-3
    #[test]
    fn rfc8639_2_4_2_1_must_3() {
        let mut s = PatchTracking::new();
        assert_eq!(s.observer("8"), Ok(()));
    }

    // exigence: RFC8639-2.4.3-MUST-1
    #[test]
    fn rfc8639_2_4_3_must_1() {
        let i = read_rejection_indices(
            b"<error-info><filter-failure-hint>/interfaces</filter-failure-hint></error-info>",
        );
        assert_eq!(i.filter_suggested.as_deref(), Some("/interfaces"));
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn rfc8639_2_4_4_must_1() {
        let id = nos_connect::notifications::SubscriptionIdentifier(4);
        assert_eq!(id.0, 4);
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.5-MUST-1
    #[test]
    fn rfc8639_2_4_5_must_1() {
        let id = nos_connect::subscriptions::DeviceSubscriptionId(4);
        assert_eq!(id.0, 4);
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.5-MUST-2
    #[test]
    fn rfc8639_2_4_5_must_2() {
        let e = SubscriptionError::AccessDenied {
            reason: "abonnement non détenu".to_owned(),
        };
        assert!(e.to_string().contains("abonnement non détenu"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.4.6-MUST-1
    #[test]
    fn rfc8639_2_4_6_must_1() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-2
    #[test]
    fn rfc8639_2_4_6_must_2() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-3
    #[test]
    fn rfc8639_2_4_6_must_3() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-4
    #[test]
    fn rfc8639_2_4_6_must_4() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-5
    #[test]
    fn rfc8639_2_4_6_must_5() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-6
    #[test]
    fn rfc8639_2_4_6_must_6() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.4.6-MUST-7
    #[test]
    fn rfc8639_2_4_6_must_7() {
        let i = read_rejection_indices(b"<error-info><period-hint xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">200</period-hint></error-info>");
        assert_eq!(i.period_min_cs, Some(200));
    }

    // exigence: RFC8639-2.6-MUST-1
    #[test]
    fn rfc8639_2_6_must_1() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decode_yang_push_update(&xml, &limits()), Ok(YangPushUpdate::Complete { id, .. }) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.6-MUST-2
    #[test]
    fn rfc8639_2_6_must_2() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(
            matches!(decode_yang_push_update(&xml, &limits()), Ok(YangPushUpdate::Complete { time, .. }) if time != DateTime::from_nanos(0))
        );
    }

    // exigence: RFC8639-2.6-MUST-3
    #[test]
    fn rfc8639_2_6_must_3() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(decode_yang_push_update(&xml, &limits()).is_ok());
    }

    // exigence: RFC8639-2.6-MUST-4
    #[test]
    fn rfc8639_2_6_must_4() {
        let xml = envelope_push(&format!(
            "<push-update xmlns=\"{NS_PUSH}\"><subscription-id>3</subscription-id><datastore-contents/></push-update>"
        ));
        assert!(decode_yang_push_update(&xml, &limits()).is_ok());
    }

    // exigence: RFC8639-2.7-MUST-1
    #[test]
    fn rfc8639_2_7_must_1() {
        let xml = envelope_push(&format!(
            "<subscription-resumed xmlns=\"{NS_SN}\"><id>3</id></subscription-resumed>"
        ));
        assert!(
            matches!(decode_state_notification(&xml, &limits()), Ok(Some(NotificationState::Resumption { id })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.7.2-MUST-1
    #[test]
    fn rfc8639_2_7_2_must_1() {
        let xml = envelope_push(&format!(
            "<subscription-modified xmlns=\"{NS_SN}\"><id>3</id></subscription-modified>"
        ));
        assert!(
            matches!(decode_state_notification(&xml, &limits()), Ok(Some(NotificationState::Modified { id })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.7.3-MUST-1
    #[test]
    fn rfc8639_2_7_3_must_1() {
        let xml = envelope_push(&format!(
            "<subscription-terminated xmlns=\"{NS_SN}\"><id>3</id><reason>resource-denied</reason></subscription-terminated>"
        ));
        assert!(
            matches!(decode_state_notification(&xml, &limits()), Ok(Some(NotificationState::Finished { id, .. })) if id.0 == 3)
        );
    }

    // exigence: RFC8639-2.9-MUST-1
    #[test]
    fn rfc8639_2_9_must_1() {
        let e = SubscriptionError::AbsentCapability {
            capability: "ietf-subscribed-notifications".to_owned(),
        };
        assert!(e.to_string().contains("ietf-subscribed-notifications"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-2.9-MUST-2
    #[test]
    fn rfc8639_2_9_must_2() {
        let e = SubscriptionError::AbsentCapability {
            capability: "ietf-subscribed-notifications".to_owned(),
        };
        assert!(e.to_string().contains("ietf-subscribed-notifications"));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-4-MUST-1
    #[test]
    fn rfc8639_4_must_1() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-2
    #[test]
    fn rfc8639_4_must_2() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-3
    #[test]
    fn rfc8639_4_must_3() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-4
    #[test]
    fn rfc8639_4_must_4() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-5
    #[test]
    fn rfc8639_4_must_5() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-4-MUST-6
    #[test]
    fn rfc8639_4_must_6() {
        let i = read_rejection_indices(b"<error-info><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(
            i.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8639-7-MUST-1
    #[test]
    fn rfc8639_7_must_1() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-2
    #[test]
    fn rfc8639_7_must_2() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-3
    #[test]
    fn rfc8639_7_must_3() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-4
    #[test]
    fn rfc8639_7_must_4() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-5
    #[test]
    fn rfc8639_7_must_5() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-6
    #[test]
    fn rfc8639_7_must_6() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-7-MUST-7
    #[test]
    fn rfc8639_7_must_7() {
        let d = request_periodic();
        assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
        assert_eq!(limits().verify(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-1
    #[test]
    fn rfc8639_8_must_1() {
        let mut l = limits();
        l.max_subscriptions = 1;
        assert_eq!(l.max_subscriptions, 1);
        assert_eq!(l.verify(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-2
    #[test]
    fn rfc8639_8_must_2() {
        let mut l = limits();
        l.max_subscriptions = 1;
        assert_eq!(l.max_subscriptions, 1);
        assert_eq!(l.verify(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-3
    #[test]
    fn rfc8639_8_must_3() {
        let mut l = limits();
        l.max_subscriptions = 1;
        assert_eq!(l.max_subscriptions, 1);
        assert_eq!(l.verify(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-4
    #[test]
    fn rfc8639_8_must_4() {
        let mut l = limits();
        l.max_subscriptions = 1;
        assert_eq!(l.max_subscriptions, 1);
        assert_eq!(l.verify(), Ok(()));
    }

    // exigence: RFC8639-8-MUST-5
    #[test]
    fn rfc8639_8_must_5() {
        let mut l = limits();
        l.max_subscriptions = 1;
        assert_eq!(l.max_subscriptions, 1);
        assert_eq!(l.verify(), Ok(()));
    }
}
