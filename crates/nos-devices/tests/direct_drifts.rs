//! Tests d’acceptation de la détection des écarts en direct (WP714T).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::subscriptions::{ResynchronizationCause, ObservedChange};
use nos_connect::notifications::DateTime;
use nos_data::path::DataPath;
use nos_data::value::DataValue;
use nos_devices::direct_drifts::{
    ExpectedConfiguration, ChangeContent, DirectDriftDetector, DriftEvent,
    LocalTransactionId, ResynchronizationPattern, ChangeNotification, TelemetryOffer,
    DetectorSettings, Resynchronizer, ChangeSource, ExpectedValue, choose_source,
};
use nos_devices::errors::DriftError;
use nos_store::engine::DeviceId;

#[derive(Default)]
struct ExpectedMemory {
    values: Mutex<HashMap<(DeviceId, DataPath), ExpectedValue>>,
    configuration: Mutex<HashMap<(DeviceId, DataPath), bool>>,
    reads: Mutex<Vec<(DeviceId, DataPath)>>,
}

impl ExpectedMemory {
    // exigence: BRIEF-TEST-3
    fn fix(&self, eq: &DeviceId, path: &DataPath, value: ExpectedValue) {
        self.values
            .lock()
            .unwrap_or_else(|e| panic!("verrou des valeurs: {e:?}"))
            .insert((eq.clone(), path.clone()), value);
        self.configuration
            .lock()
            .unwrap_or_else(|e| panic!("verrou des chemins: {e:?}"))
            .insert((eq.clone(), path.clone()), true);
    }

    // exigence: BRIEF-TEST-3
    fn mark_state(&self, eq: &DeviceId, path: &DataPath) {
        self.configuration
            .lock()
            .unwrap_or_else(|e| panic!("verrou des chemins: {e:?}"))
            .insert((eq.clone(), path.clone()), false);
    }
}

impl ExpectedConfiguration for ExpectedMemory {
    // exigence: BRIEF-TEST-3
    fn value_expected(
        &self,
        eq: &DeviceId,
        path: &DataPath,
    ) -> Result<ExpectedValue, DriftError> {
        self.reads
            .lock()
            .map_err(|_| DriftError::ReadConfiguration {
                device: eq.clone(),
                reason: "verrou empoisonné".to_owned(),
            })?
            .push((eq.clone(), path.clone()));
        Ok(self
            .values
            .lock()
            .map_err(|_| DriftError::ReadConfiguration {
                device: eq.clone(),
                reason: "verrou empoisonné".to_owned(),
            })?
            .get(&(eq.clone(), path.clone()))
            .cloned()
            .unwrap_or(ExpectedValue::Absent))
    }

    // exigence: BRIEF-TEST-3
    fn is_configuration(&self, eq: &DeviceId, path: &DataPath) -> bool {
        self.configuration
            .lock()
            .map(|c| {
                c.get(&(eq.clone(), path.clone()))
                    .copied()
                    .unwrap_or(true)
            })
            .unwrap_or(false)
    }
}

#[derive(Default)]
struct MemoryResync(Mutex<Vec<(DeviceId, ResynchronizationPattern)>>);

impl Resynchronizer for MemoryResync {
    // exigence: BRIEF-TEST-3
    fn schedule_at(
        &self,
        eq: &DeviceId,
        pattern: ResynchronizationPattern,
    ) -> Result<(), DriftError> {
        self.0
            .lock()
            .map_err(|_| DriftError::Application {
                device: eq.clone(),
                reason: "verrou empoisonné".to_owned(),
            })?
            .push((eq.clone(), pattern));
        Ok(())
    }
}

// exigence: BRIEF-TEST-3
fn eq(name: &str) -> DeviceId {
    DeviceId::new(name).unwrap_or_else(|e| panic!("identifiant de test valide: {e:?}"))
}

// exigence: BRIEF-TEST-3
fn path(name: &str) -> DataPath {
    DataPath::parse(&format!(
        "/ex-reseau:interfaces/interface[nom='eth0']/{name}"
    ))
    .unwrap_or_else(|e| panic!("chemin de test valide: {e:?}"))
}

// exigence: BRIEF-TEST-3
fn instant(ms: i64) -> DateTime {
    DateTime::from_nanos(ms * 1_000_000)
}

// exigence: BRIEF-TEST-3
fn notification(
    device: &DeviceId,
    received: DateTime,
    changes: Vec<ObservedChange>,
) -> ChangeNotification {
    ChangeNotification {
        device: device.clone(),
        received,
        content: ChangeContent::Delta(changes),
    }
}

// exigence: BRIEF-TEST-3
fn change(path: &DataPath, value: Option<DataValue>) -> ObservedChange {
    ObservedChange {
        path: path.clone(),
        value,
    }
}

// exigence: BRIEF-TEST-3
fn detector(
    damping: Duration,
) -> (
    DirectDriftDetector,
    Arc<ExpectedMemory>,
    Arc<MemoryResync>,
) {
    let expected_value = Arc::new(ExpectedMemory::default());
    let resync = Arc::new(MemoryResync::default());
    let mut settings = DetectorSettings::by_default();
    settings.damping = damping;
    (
        DirectDriftDetector::new(settings, expected_value.clone(), resync.clone()),
        expected_value,
        resync,
    )
}

// exigence: BRIEF-PERF-1
// exigence: BRIEF-TEST-3
// exigence: NSO-OPS-CONFORMITE-01
#[test]
fn test_drift_leaf_out_of_band() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-a");
    let path = path("mtu");
    expected_value.fix(
        &device,
        &path,
        ExpectedValue::Explicit(DataValue::Uint16(1500)),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let start = Instant::now();
    let events = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("notification traitée: {e:?}"));

    assert!(start.elapsed() < Duration::from_secs(1));
    let Some(DriftEvent::Drift(drift)) = events.first() else {
        panic!("un écart de feuille devait être émis");
    };
    assert_eq!(drift.device, device);
    assert_eq!(drift.path, path);
    assert_eq!(drift.expected, Some(DataValue::Uint16(1500)));
    assert_eq!(drift.observe, Some(DataValue::Uint16(9000)));
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-CONFORMITE-02
#[test]
fn test_drift_damping_rollback() {
    let (mut detector, expected_value, _) = detector(Duration::from_millis(500));
    let device = eq("routeur-b");
    let path = path("mtu");
    expected_value.fix(
        &device,
        &path,
        ExpectedValue::Explicit(DataValue::Uint16(1500)),
    );
    detector
        .start(device.clone(), ChangeSource::GnmiOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let first_one = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("première notification: {e:?}"));
    let returned = detector
        .process(notification(
            &device,
            instant(1_200),
            vec![change(&path, Some(DataValue::Uint16(1500)))],
        ))
        .unwrap_or_else(|e| panic!("notification de retour: {e:?}"));
    let after_timeout = detector.deadline(instant(2_000));

    assert!(first_one.is_empty());
    assert!(returned.is_empty());
    assert!(after_timeout.is_empty());
}

// exigence: BRIEF-PERF-1
// exigence: NSO-TXN-VALIDATION-06
#[test]
fn test_drift_ignore_orchestrator_commit() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-c");
    let path = path("mtu");
    expected_value.fix(
        &device,
        &path,
        ExpectedValue::Explicit(DataValue::Uint16(9000)),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let tx = LocalTransactionId(11);
    detector
        .transaction_start(&device, tx, vec![path.clone()], instant(1_000))
        .unwrap_or_else(|e| panic!("début de transaction: {e:?}"));
    detector
        .transaction_end(&device, tx, instant(1_100))
        .unwrap_or_else(|e| panic!("fin de transaction: {e:?}"));

    let events = detector
        .process(notification(
            &device,
            instant(1_200),
            vec![change(&path, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("écho de commit traité: {e:?}"));

    assert!(events.is_empty());
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-CONFORMITE-04
#[test]
fn test_drift_mixed_commit_and_out_of_band() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-d");
    let path_a = path("mtu");
    let path_b = path("description");
    expected_value.fix(
        &device,
        &path_a,
        ExpectedValue::Explicit(DataValue::Uint16(9000)),
    );
    expected_value.fix(
        &device,
        &path_b,
        ExpectedValue::Explicit(DataValue::Chain("attendue".to_owned())),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let tx = LocalTransactionId(12);
    detector
        .transaction_start(&device, tx, vec![path_a.clone()], instant(1_000))
        .unwrap_or_else(|e| panic!("début de transaction: {e:?}"));
    let events = detector
        .process(notification(
            &device,
            instant(1_100),
            vec![
                change(&path_a, Some(DataValue::Uint16(9000))),
                change(&path_b, Some(DataValue::Chain("hors-bande".to_owned()))),
            ],
        ))
        .unwrap_or_else(|e| panic!("notification mixte traitée: {e:?}"));

    assert_eq!(events.len(), 1);
    let DriftEvent::Drift(drift) = &events[0] else {
        panic!("seul le changement hors bande doit produire un écart");
    };
    assert_eq!(drift.path, path_b);
}

// exigence: RFC8641-3.6-MUST-1
// exigence: NSO-OPS-CONFORMITE-05
#[test]
fn test_drift_ignore_data_state() {
    let (mut detector, expected_value, resync) = detector(Duration::ZERO);
    let device = eq("routeur-e");
    let path = path("compteur-paquets");
    expected_value.mark_state(&device, &path);
    detector
        .start(device.clone(), ChangeSource::GnmiOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let events = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path, Some(DataValue::Uint64(42)))],
        ))
        .unwrap_or_else(|e| panic!("donnée d'état traitée: {e:?}"));

    assert!(events.is_empty());
    assert!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .is_empty()
    );
}

// exigence: RFC6243-3-MUST-1
#[test]
fn test_drift_with_defaults_semantic() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-f");
    let path = path("mtu");
    expected_value.fix(
        &device,
        &path,
        ExpectedValue::DefaultValue(DataValue::Uint16(1500)),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let events = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path, Some(DataValue::Uint16(1500)))],
        ))
        .unwrap_or_else(|e| panic!("valeur par défaut traitée: {e:?}"));

    assert!(events.is_empty());
}

// exigence: RFC8641-3.11.1-MUST-1
#[test]
fn test_drift_arrival_order_events() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-ordre");
    let path_z = path("z-mtu");
    let path_a = path("a-description");
    expected_value.fix(
        &device,
        &path_z,
        ExpectedValue::Explicit(DataValue::Uint16(1500)),
    );
    expected_value.fix(
        &device,
        &path_a,
        ExpectedValue::Explicit(DataValue::Chain("attendue".to_owned())),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let events = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![
                change(&path_z, Some(DataValue::Uint16(9000))),
                change(&path_a, Some(DataValue::Chain("hors-bande".to_owned()))),
            ],
        ))
        .unwrap_or_else(|e| panic!("mises à jour ordonnées traitées: {e:?}"));

    assert_eq!(events.len(), 2);
    let observed_paths: Vec<_> = events
        .iter()
        .map(|event| match event {
            DriftEvent::Drift(drift) => drift.path.clone(),
            other => panic!("un écart était attendu, reçu {other:?}"),
        })
        .collect();
    assert_eq!(observed_paths, vec![path_z, path_a]);
}

// exigence: BRIEF-TEST-3
#[test]
fn test_drift_request_resync_source() {
    let (mut detector, _, resync) = detector(Duration::from_secs(1));
    let device = eq("routeur-g");
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let events = detector
        .process(ChangeNotification {
            device: device.clone(),
            received: instant(1_000),
            content: ChangeContent::Resynchronize(ResynchronizationCause::IncompleteUpdate),
        })
        .unwrap_or_else(|e| panic!("signal incomplet traité: {e:?}"));

    assert!(matches!(
        events.as_slice(),
        [DriftEvent::ScheduledResynchronization {
            pattern: ResynchronizationPattern::Source(ResynchronizationCause::IncompleteUpdate),
            ..
        }]
    ));
    assert_eq!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .len(),
        1,
        "une relecture complète doit être demandée"
    );
}

// exigence: BRIEF-PERF-1
#[test]
fn test_drift_fallback_periodic_polling() {
    let offer = TelemetryOffer::default();
    let settings = DetectorSettings::by_default();
    assert_eq!(
        choose_source(&offer, &settings),
        ChangeSource::Poll {
            period: settings.period_poll
        }
    );

    let (mut detector, _, resync) = detector(Duration::ZERO);
    let device = eq("routeur-h");
    detector
        .start(
            device.clone(),
            ChangeSource::Poll {
                period: Duration::from_secs(30),
            },
        )
        .unwrap_or_else(|e| panic!("démarrage du sondage: {e:?}"));
    assert!(detector.deadline(instant(29_000)).is_empty());
    let events = detector.deadline(instant(30_000));

    assert!(matches!(
        events.as_slice(),
        [DriftEvent::ScheduledResynchronization {
            pattern: ResynchronizationPattern::Poll,
            ..
        }]
    ));
    assert_eq!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .len(),
        1
    );
}

// exigence: BRIEF-PERF-1
// exigence: BRIEF-PERF-8
#[test]
fn test_drift_fleet_10k_without_change() {
    let expected_value = Arc::new(ExpectedMemory::default());
    let resync = Arc::new(MemoryResync::default());
    let mut detector =
        DirectDriftDetector::new(DetectorSettings::by_default(), expected_value, resync.clone());
    for n in 0..10_000 {
        detector
            .start(
                eq(&format!("routeur-{n}")),
                ChangeSource::GnmiOnChange,
            )
            .unwrap_or_else(|e| panic!("démarrage du suivi de flotte: {e:?}"));
    }

    let events = detector.deadline(instant(120_000));

    assert_eq!(detector.tracked_count(), 10_000);
    assert!(events.is_empty());
    assert!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .is_empty()
    );
}

// exigence: BRIEF-PERF-1
#[test]
fn test_drift_fleet_100_modifications() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let path = path("mtu");
    let mut devices = Vec::with_capacity(10_000);
    for n in 0..10_000 {
        let device = eq(&format!("routeur-{n}"));
        detector
            .start(device.clone(), ChangeSource::YangPushOnChange)
            .unwrap_or_else(|e| panic!("démarrage du suivi de flotte: {e:?}"));
        devices.push(device);
    }
    for device in devices.iter().take(100) {
        expected_value.fix(
            device,
            &path,
            ExpectedValue::Explicit(DataValue::Uint16(1500)),
        );
    }

    let mut drifts = 0;
    for device in devices.iter().take(100) {
        let events = detector
            .process(notification(
                device,
                instant(1_000),
                vec![change(&path, Some(DataValue::Uint16(9000)))],
            ))
            .unwrap_or_else(|e| panic!("modification de flotte traitée: {e:?}"));
        drifts += events
            .iter()
            .filter(|e| matches!(e, DriftEvent::Drift(_)))
            .count();
    }

    assert_eq!(drifts, 100);
}

// exigence: BRIEF-PERF-8
#[test]
fn test_drift_memory_partial_fingerprints() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-gros");
    let path_target = path("mtu");
    for n in 0..50_000 {
        let line_path = DataPath::parse(&format!("/ex-reseau:interfaces/ligne-{n}"))
            .unwrap_or_else(|e| panic!("chemin inventé valide: {e:?}"));
        expected_value.fix(
            &device,
            &line_path,
            ExpectedValue::Explicit(DataValue::Uint64(n)),
        );
    }
    expected_value.fix(
        &device,
        &path_target,
        ExpectedValue::Explicit(DataValue::Uint16(1500)),
    );
    detector
        .start(device.clone(), ChangeSource::GnmiOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let events = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path_target, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("changement ciblé traité: {e:?}"));
    let reads = expected_value
        .reads
        .lock()
        .unwrap_or_else(|e| panic!("verrou lectures: {e:?}"));

    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].1, path_target);
    assert!(matches!(events.first(), Some(DriftEvent::Drift(_))));
}

// exigence: BRIEF-PERF-8
#[test]
fn test_drift_stop_tracked_device() {
    let (mut detector, _, _) = detector(Duration::from_secs(1));
    let device = eq("routeur-stop");
    detector
        .start(device.clone(), ChangeSource::GnmiOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    assert_eq!(detector.tracked_count(), 1);

    detector
        .stop(&device)
        .unwrap_or_else(|e| panic!("arrêt du suivi: {e:?}"));

    assert_eq!(detector.tracked_count(), 0);
    assert_eq!(detector.source(&device), None);
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_drift_idempotence_notification() {
    let (mut detector, expected_value, _) = detector(Duration::ZERO);
    let device = eq("routeur-idem");
    let path = path("mtu");
    expected_value.fix(
        &device,
        &path,
        ExpectedValue::Explicit(DataValue::Uint16(1500)),
    );
    detector
        .start(device.clone(), ChangeSource::YangPushOnChange)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let initial_event = detector
        .process(notification(
            &device,
            instant(1_000),
            vec![change(&path, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("première notification: {e:?}"));
    let repeated_event = detector
        .process(notification(
            &device,
            instant(1_100),
            vec![change(&path, Some(DataValue::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("notification répétée: {e:?}"));

    assert_eq!(
        initial_event
            .iter()
            .filter(|e| matches!(e, DriftEvent::Drift(_)))
            .count(),
        1
    );
    assert!(repeated_event.is_empty());
}
