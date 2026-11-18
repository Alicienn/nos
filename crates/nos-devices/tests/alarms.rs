//! Acceptance tests for the J7 alarm lifecycle.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_connect::errors::ConnectionError;
use nos_connect::notifications::DateTime;
use nos_data::path::DataPath;
use nos_devices::alarms::{
    Alarm, AlarmEvent, AlarmEventKind, AlarmFilter, AlarmKey, AlarmProcessingAuthorization,
    AlarmSettings, AlarmSeverity, AlarmSignal, AlarmTable, AlarmType, LiftResult, ManagedObject,
    PurgeCriteria, device_key, signal_connection_lost, signal_out_of_sync,
    signal_subscription_lost,
};
use nos_devices::direct_drifts::{ChangeSource, DirectDriftDetected};
use nos_devices::errors::AlarmError;
use nos_store::engine::{DeviceId, Store};

macro_rules! assert_result_equal {
    ($outcome:expr, Ok($expected:expr)) => {
        match $outcome {
            Ok(value) => assert_eq!(value, $expected),
            Err(error) => panic!("result in error: {error}"),
        }
    };
}

// exigence: BRIEF-PROD-10
fn id(name: &str) -> DeviceId {
    DeviceId::new(name).unwrap_or_else(|e| panic!("invalid test identifier: {e}"))
}

// exigence: BRIEF-PROD-10
fn key(name: &str, problem: &str) -> AlarmKey {
    AlarmKey {
        device: id(name),
        managed_object: ManagedObject::Text(format!("ressource-{name}")),
        alarm_type: AlarmType::Other("ex-test:incident".to_owned()),
        specific_problem: problem.to_owned(),
    }
}

// exigence: BRIEF-PROD-10
fn signal(key: AlarmKey, severity: AlarmSeverity, text: &str, time: i64) -> AlarmSignal {
    AlarmSignal {
        key,
        severity,
        text: text.to_owned(),
        event_time: DateTime::from_nanos(time),
    }
}

// exigence: BRIEF-PROD-10
fn table() -> AlarmTable {
    AlarmTable::in_memory(AlarmSettings::by_default())
}

// The signature compiles only with a NACM proof; its construction stays opaque for
// this integration crate and is verified by the access control tests.
// exigence: BRIEF-SEC-1
fn _verify_nacm_signature_processing() {
    let _: fn(
        &AlarmTable,
        AlarmKey,
        String,
        AlarmProcessingAuthorization,
    ) -> Result<Alarm, AlarmError> = AlarmTable::acknowledge;
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-JUR-2
#[test]
fn test_alarm_raise_new() {
    let t = table();
    let k = key("routeur-a", "perte-lien-7");
    let outcome = t.raise(signal(
        k.clone(),
        AlarmSeverity::Minor,
        "link unavailable",
        10,
    ));
    assert_result_equal!(outcome, Ok(LiftResult::New));
    let alarm = t.obtain(&k).expect("alarm created");
    assert!(!alarm.is_erased);
    assert_eq!(alarm.last_severity, AlarmSeverity::Minor);
    assert_eq!(alarm.history_log.len(), 1);
    assert_eq!(alarm.history_log[0].event_time, DateTime::from_nanos(10));
    assert!(alarm.history_log[0].receive_time.nanos() >= 0);
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-TEST-3
#[test]
fn test_alarm_transition_severity() {
    let t = table();
    let k = key("routeur-b", "temperature");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Minor, "hot", 1)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Major, "very hot", 2)),
        Ok(LiftResult::ModifiedSeverity)
    );
    let alarm = t.obtain(&k).expect("alarm kept");
    assert_eq!(alarm.last_severity, AlarmSeverity::Major);
    assert_eq!(alarm.history_log.len(), 2);
    assert!(alarm.history_log[0].event_time < alarm.history_log[1].event_time);
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-03
#[test]
fn test_alarm_specific_problem_distinct() {
    let t = table();
    let a = key("routeur-c", "port-1");
    let b = key("routeur-c", "port-2");
    assert_result_equal!(
        t.raise(signal(a.clone(), AlarmSeverity::Major, "outage", 1)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.raise(signal(b.clone(), AlarmSeverity::Major, "outage", 2)),
        Ok(LiftResult::New)
    );
    let list = t
        .list_entries(AlarmFilter::default())
        .expect("list available");
    assert_eq!(list.len(), 2);
    assert_ne!(list[0].key, list[1].key);
    assert!(t.obtain(&a).is_some() && t.obtain(&b).is_some());
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-02
// exigence: NSO-OPS-ALARME-04
#[test]
fn test_alarm_erase() {
    let t = table();
    let k = key("routeur-d", "perte-paquet");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Critical, "loss", 3)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.erase(&k, DateTime::from_nanos(4), "service restored"),
        Ok(true)
    );
    let alarm = t.obtain(&k).expect("cleared alarm kept");
    assert!(alarm.is_erased);
    assert_eq!(alarm.last_severity, AlarmSeverity::Critical);
    assert_eq!(
        alarm.history_log.back().map(|h| h.severity),
        Some(AlarmSeverity::Erased)
    );
    assert_eq!(
        t.list_entries(AlarmFilter::default())
            .expect("list available")
            .len(),
        1
    );
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-02
#[test]
fn test_alarm_reappearance_after_erasure() {
    let t = table();
    let k = key("routeur-e", "tunnel");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Minor, "loss", 1)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(t.erase(&k, DateTime::from_nanos(2), "restored"), Ok(true));
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Major, "new loss", 3)),
        Ok(LiftResult::Reappeared)
    );
    let alarm = t.obtain(&k).expect("reappeared alarm kept");
    assert!(!alarm.is_erased);
    assert_eq!(alarm.last_severity, AlarmSeverity::Major);
    assert_eq!(alarm.history_log.len(), 3);
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-06
// exigence: BRIEF-SEC-1
#[test]
fn test_alarm_operator_processing() {
    let t = table();
    let k = key("routeur-f", "battery");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Major, "low battery", 1)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.erase(&k, DateTime::from_nanos(2), "source restored"),
        Ok(true)
    );
    let alarm = t.obtain(&k).expect("alarm available");
    assert!(alarm.is_erased);
    assert_eq!(alarm.last_severity, AlarmSeverity::Major);
    assert!(alarm.processing.is_none());
    // A resource operation must neither acknowledge nor modify the operator state. The permitted path
    // and the NACM denial are exercised by the control crate, the only one able to issue
    // the opaque proof.
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-TEST-3
#[test]
fn test_alarm_purge_criteria() {
    let t = table();
    let former = key("routeur-g", "former");
    let recent_alarm = key("routeur-g", "recent");
    let active = key("routeur-g", "active");
    assert_result_equal!(
        t.raise(signal(former.clone(), AlarmSeverity::Minor, "a", 10)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.raise(signal(recent_alarm.clone(), AlarmSeverity::Major, "b", 30)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.raise(signal(active.clone(), AlarmSeverity::Critical, "c", 5)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(t.erase(&former, DateTime::from_nanos(11), "end"), Ok(true));
    assert_result_equal!(
        t.erase(&recent_alarm, DateTime::from_nanos(31), "end"),
        Ok(true)
    );
    let criteria = PurgeCriteria {
        erased_only: true,
        prior: Some(DateTime::from_nanos(20)),
        filter: AlarmFilter::default(),
    };
    assert_result_equal!(t.purge(criteria), Ok(1));
    assert!(t.obtain(&former).is_none());
    assert!(t.obtain(&recent_alarm).is_some() && t.obtain(&active).is_some());
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarm_compress_history() {
    let t = AlarmTable::in_memory(AlarmSettings {
        history_max: 8,
        ..AlarmSettings::by_default()
    });
    let k = key("routeur-h", "load");
    for n in 0..4 {
        let severity = if n % 2 == 0 {
            AlarmSeverity::Minor
        } else {
            AlarmSeverity::Major
        };
        assert!(
            t.raise(signal(k.clone(), severity, &format!("state-{n}"), n))
                .is_ok()
        );
    }
    assert_result_equal!(t.compress(AlarmFilter::default()), Ok(3));
    let alarm = t.obtain(&k).expect("alarm kept");
    assert_eq!(alarm.history_log.len(), 1);
    assert_eq!(alarm.history_log[0].event_time, DateTime::from_nanos(3));
}

// exigence: BRIEF-PROD-10
#[test]
fn test_alarm_filter_xpath() {
    let t = table();
    let k1 = key("routeur-i", "incident-1");
    let k2 = key("routeur-j", "incident-2");
    assert!(
        t.raise(signal(k1, AlarmSeverity::Critical, "critical", 1))
            .is_ok()
    );
    assert!(
        t.raise(signal(k2, AlarmSeverity::Minor, "minor", 2))
            .is_ok()
    );
    // The contract requires the XPath projection schema, which is absent from the repository in this clone.
    // Without this schema, the contract must explicitly reject the XPath predicate.
    let filter = AlarmFilter {
        xpath: Some("//*".to_owned()),
        ..AlarmFilter::default()
    };
    assert!(matches!(
        t.list_entries(filter),
        Err(nos_devices::errors::AlarmError::InvalidFilter { .. })
    ));
}

// exigence: BRIEF-PROD-10
#[tokio::test]
async fn test_alarm_filter_types_silence() {
    let t = table();
    t.set_silent_types(vec![AlarmType::LostSubscription]);
    let mut rx = t.subscribe().expect("subscription created");
    let k = key("routeur-k", "flow");
    assert_result_equal!(
        t.raise(signal(
            AlarmKey {
                alarm_type: AlarmType::LostSubscription,
                ..k.clone()
            },
            AlarmSeverity::Warning,
            "flow lost",
            1
        )),
        Ok(LiftResult::New)
    );
    assert!(
        t.obtain(&AlarmKey {
            alarm_type: AlarmType::LostSubscription,
            ..k
        })
        .is_some()
    );
    let outcome = tokio::time::timeout(Duration::from_secs(3), rx.receive()).await;
    assert!(
        outcome.is_err(),
        "a silent type must not notify the subscriber"
    );
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_alarm_source_connection_failure() {
    let device = id("routeur-l");
    let source = signal_connection_lost(
        &device,
        &ConnectionError::ClosedSession,
        DateTime::from_nanos(7),
    );
    assert_eq!(source.key, device_key(&device, AlarmType::LostConnection));
    assert_eq!(source.severity, AlarmSeverity::Major);
    let t = table();
    assert_result_equal!(t.raise(source), Ok(LiftResult::New));
    let k = device_key(&device, AlarmType::LostConnection);
    assert!(t.obtain(&k).is_some_and(|a| !a.is_erased));
    assert_result_equal!(
        t.erase(&k, DateTime::from_nanos(8), "connection restored"),
        Ok(true)
    );
    assert!(t.obtain(&k).is_some_and(|a| a.is_erased));
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_alarm_source_out_of_sync() {
    let device = id("routeur-m");
    let drift = DirectDriftDetected {
        device: device.clone(),
        path: DataPath::parse("/ex-test:systeme/nom").unwrap_or_default(),
        expected: None,
        observe: None,
        first_seen: DateTime::from_nanos(9),
        confirmed: DateTime::from_nanos(10),
        source: ChangeSource::Poll {
            period: Duration::from_secs(30),
        },
    };
    let source = signal_out_of_sync(&drift);
    assert_eq!(source.key, device_key(&device, AlarmType::OutOfSync));
    assert_eq!(source.severity, AlarmSeverity::Major);
    let t = table();
    assert_result_equal!(t.raise(source), Ok(LiftResult::New));
    let k = device_key(&device, AlarmType::OutOfSync);
    assert!(t.obtain(&k).is_some_and(|a| !a.is_erased));
    assert_result_equal!(t.erase(&k, DateTime::from_nanos(11), "aligned"), Ok(true));
}

// exigence: BRIEF-PROD-10
#[test]
fn test_alarm_source_subscription_lost() {
    let device = id("routeur-n");
    let source = signal_subscription_lost(&device, "flow interrupted", DateTime::from_nanos(12));
    assert_eq!(source.key, device_key(&device, AlarmType::LostSubscription));
    assert_eq!(source.severity, AlarmSeverity::Warning);
    assert_eq!(source.text, "flow interrupted");
    assert_result_equal!(table().raise(source), Ok(LiftResult::New));
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarm_history_bounded() {
    let t = AlarmTable::in_memory(AlarmSettings {
        history_max: 5,
        ..AlarmSettings::by_default()
    });
    let k = key("routeur-o", "burst");
    for n in 0..1000 {
        let severity = if n % 2 == 0 {
            AlarmSeverity::Minor
        } else {
            AlarmSeverity::Major
        };
        assert!(
            t.raise(signal(k.clone(), severity, &format!("transition-{n}"), n))
                .is_ok()
        );
    }
    let history_log = &t.obtain(&k).expect("alarm kept").history_log;
    assert_eq!(history_log.len(), 5);
    assert_eq!(history_log.back().map(|h| h.event_time.nanos()), Some(999));
}

// exigence: BRIEF-TEST-6
#[test]
fn test_alarm_persistence_restart() {
    let store = Arc::new(Store::in_memory().expect("in-memory store created"));
    let t =
        AlarmTable::open(Arc::clone(&store), AlarmSettings::by_default()).expect("table opened");
    let k = key("routeur-p", "restart");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Major, "alert", 21)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(t.erase(&k, DateTime::from_nanos(22), "resolved"), Ok(true));
    assert_result_equal!(t.persist(), Ok(1));
    let resumption =
        AlarmTable::open(store, AlarmSettings::by_default()).expect("table reread after restart");
    let reread_entry = resumption.obtain(&k).expect("persisted alarm reread");
    assert!(reread_entry.is_erased);
    assert_eq!(reread_entry.last_severity, AlarmSeverity::Major);
    assert_eq!(reread_entry.history_log.len(), 2);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn test_alarm_persistence_resumption_timeout() {
    let store = Arc::new(Store::in_memory().expect("in-memory store created"));
    let table = Arc::new(
        AlarmTable::open(Arc::clone(&store), AlarmSettings::by_default()).expect("table opened"),
    );
    let k = key("routeur-r", "resumption-delay");
    assert_result_equal!(
        table.raise(signal(
            k.clone(),
            AlarmSeverity::Major,
            "change to persist",
            41,
        )),
        Ok(LiftResult::New)
    );

    let table_for_persistence = Arc::clone(&table);
    let persistence = tokio::task::spawn_blocking(move || table_for_persistence.persist());
    let outcome = tokio::time::timeout(Duration::from_secs(1), persistence)
        .await
        .expect("persistence responds within a second")
        .expect("persistence task finished");
    assert_result_equal!(outcome, Ok(1));

    let resumption = AlarmTable::open(store, AlarmSettings::by_default())
        .expect("table reread after persistence");
    assert!(resumption.obtain(&k).is_some_and(|alarm| !alarm.is_erased));
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-16
#[tokio::test]
async fn test_alarm_flow_events_order() {
    let t = table();
    let mut rx = t.subscribe().expect("subscription created");
    let k = key("routeur-q", "order");
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Minor, "initial", 30)),
        Ok(LiftResult::New)
    );
    assert_result_equal!(
        t.raise(signal(k.clone(), AlarmSeverity::Major, "aggravated", 31)),
        Ok(LiftResult::ModifiedSeverity)
    );
    assert_result_equal!(t.erase(&k, DateTime::from_nanos(32), "resolved"), Ok(true));
    let mut number_list = Vec::new();
    let mut kinds = Vec::new();
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_secs(3), rx.receive())
            .await
            .expect("event before timeout")
        {
            Some(AlarmEvent::Change {
                number_value, kind, ..
            }) => {
                number_list.push(number_value);
                kinds.push(kind);
            }
            other => panic!("alarm change expected, received {other:?}"),
        }
    }
    assert!(number_list.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        kinds,
        vec![
            AlarmEventKind::Lift,
            AlarmEventKind::ModifiedSeverity,
            AlarmEventKind::Erased
        ]
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarm_storm_10k_devices() {
    let t = table();
    let start = Instant::now();
    for n in 0..10_000 {
        let name = format!("device-{n:05}");
        assert_result_equal!(
            t.raise(signal(
                key(&name, "connection"),
                AlarmSeverity::Major,
                "offline",
                n
            )),
            Ok(LiftResult::New)
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the storm must stay under five seconds"
    );
    assert_eq!(
        t.list_entries(AlarmFilter::default())
            .expect("table readable")
            .len(),
        10_000
    );
}
