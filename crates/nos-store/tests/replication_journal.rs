//! Tests verrouillés du journal Raft, de son application et des instantanés.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use nos_store::{
    errors::StorageError,
    format::{SchemasProvider, VERSION_FORMAT},
    history_log::LogFilter,
    engine::{
        DeviceChange, ReplicatedWrite, Timestamp, DeviceId, Store, NewCommit,
        CommitNumber, Operation, GatewayWrite, ApplicationResult, AuxiliaryValue,
    },
    replication::log::{
        SnapshotBuilder, RaftLogEntry, ReplicatedEntry, RaftLog, StateMachine,
        LogOptions, PersistentVote, decode_replicated_entry, encode_replicated_entry,
    },
};
use nos_yang::context::SchemaFingerprint;

struct NoSchema;

impl SchemasProvider for NoSchema {
    fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<nos_yang::context::YangContext>> {
        None
    }
}

fn schemas() -> Arc<dyn SchemasProvider> {
    Arc::new(NoSchema)
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "testeur".into(),
        message: "changement de test".into(),
        timestamp: Timestamp(123),
        changes,
    }
}

fn record(id: &str, bytes: &[u8]) -> Result<ReplicatedEntry, StorageError> {
    Ok(ReplicatedEntry::Write(ReplicatedWrite {
        commit: commit(vec![DeviceChange::Record {
            device: DeviceId::new(id)?,
            record: Some(bytes.to_vec()),
        }]),
        auxiliaries: Vec::new(),
        audit: Vec::new(),
    }))
}

fn entry(index: u64, term: u64, load: &[u8]) -> RaftLogEntry {
    RaftLogEntry {
        index,
        term,
        load: load.to_vec(),
    }
}

fn temp_path(name: &str) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "nos-store-wp810t-{name}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

fn apply(
    machine: &StateMachine,
    index: u64,
    value: &ReplicatedEntry,
) -> Result<ApplicationResult, StorageError> {
    machine.apply(index, value)
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_encoding_deterministic_and_round_trip() {
    let entries = [
        ReplicatedEntry::Empty,
        ReplicatedEntry::Join { members: vec![] },
        record("edge-a", "fiche-échantillon".as_bytes()).unwrap(),
        ReplicatedEntry::ProtocolActivation(2),
        ReplicatedEntry::ReadOnly(true),
        ReplicatedEntry::Scope {
            version_min: 1,
            data: b"extension".to_vec(),
        },
    ];
    for e in entries {
        let a = encode_replicated_entry(&e).unwrap();
        let b = encode_replicated_entry(&e).unwrap();
        assert_eq!(a, b);
        assert_eq!(u16::from_le_bytes([a[0], a[1]]), VERSION_FORMAT);
        let crc = u32::from_le_bytes(a[a.len() - 4..].try_into().unwrap());
        assert_eq!(crc, nos_store::format::checksum_control(&a[..a.len() - 4]));
        let reread_entry = decode_replicated_entry(&a, schemas().as_ref()).unwrap();
        assert_eq!(std::mem::discriminant(&reread_entry), std::mem::discriminant(&e));
        assert_eq!(encode_replicated_entry(&reread_entry).unwrap(), a);
    }
}

// exigence: BRIEF-TRACE-1
// exigence: BRIEF-TEST-7
#[test]
fn rj_decoding_refused_truncation_and_crc() {
    let bytes = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
    for end in 0..bytes.len() {
        assert!(matches!(
            decode_replicated_entry(&bytes[..end], schemas().as_ref()),
            Err(StorageError::Corrupted { .. })
        ));
    }
    let mut altered_items = bytes.clone();
    let position = altered_items.len() / 2;
    altered_items[position] ^= 0x40;
    assert!(matches!(
        decode_replicated_entry(&altered_items, schemas().as_ref()),
        Err(StorageError::Corrupted { .. })
    ));
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_decoding_unknown_version_unknown_format() {
    let mut bytes = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
    bytes[0..2].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        decode_replicated_entry(&bytes, schemas().as_ref()),
        Err(StorageError::UnknownFormat { found_entry: 99, .. })
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn rj_decoding_huge_length_without_allocation() {
    let mut bytes = vec![0u8; 40];
    bytes[..2].copy_from_slice(&VERSION_FORMAT.to_le_bytes());
    bytes[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
    let start = Instant::now();
    let outcome = decode_replicated_entry(&bytes, schemas().as_ref());
    assert!(matches!(outcome, Err(StorageError::Corrupted { .. })));
    assert!(start.elapsed() < std::time::Duration::from_millis(100));
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_log_add_and_reread_by_interval() {
    let log = RaftLog::in_memory(LogOptions::default());
    let load = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
    let values: Vec<_> = (1..=20).map(|index| entry(index, 1, &load)).collect();
    log.add(&values).unwrap();
    let reread_entries = log.read(5, 12).unwrap();
    assert_eq!(
        reread_entries.iter().map(|e| e.index).collect::<Vec<_>>(),
        (5..12).collect::<Vec<_>>()
    );
    assert!(log.read(30, 40).unwrap().is_empty());
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_log_truncation_after_index() {
    let log = RaftLog::in_memory(LogOptions::default());
    let load = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
    log
        .add(&(1..=10).map(|i| entry(i, 1, &load)).collect::<Vec<_>>())
        .unwrap();
    log.truncate_after(6).unwrap();
    log
        .add(&(7..=9).map(|i| entry(i, 2, &load)).collect::<Vec<_>>())
        .unwrap();
    let reread_entries = log.read(1, 10).unwrap();
    assert_eq!(
        reread_entries
            .iter()
            .map(|e| (e.index, e.term))
            .collect::<Vec<_>>(),
        (1..=6)
            .map(|i| (i, 1))
            .chain((7..=9).map(|i| (i, 2)))
            .collect::<Vec<_>>()
    );
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_log_purge_before_index() {
    let path = temp_path("purge");
    {
        let log = RaftLog::open(&path, LogOptions::default()).unwrap();
        let load = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
        log
            .add(&(1..=10).map(|i| entry(i, 1, &load)).collect::<Vec<_>>())
            .unwrap();
        log.purge_until(4).unwrap();
    }
    let log = RaftLog::open(&path, LogOptions::default()).unwrap();
    assert_eq!(log.last_index_purge().unwrap(), Some(4));
    assert_eq!(log.read(1, 5).unwrap().len(), 0);
    assert_eq!(log.read(5, 11).unwrap().len(), 6);
    let _ = std::fs::remove_file(path);
}

// exigence: NSO-HA-RAFT-05
#[test]
fn rj_vote_reread_after_reopening() {
    let path = temp_path("vote");
    let vote = PersistentVote {
        term: 3,
        candidate: Some(2),
    };
    {
        let log = RaftLog::open(&path, LogOptions::default()).unwrap();
        log.record_vote(vote).unwrap();
    }
    let log = RaftLog::open(&path, LogOptions::default()).unwrap();
    assert_eq!(log.read_vote().unwrap(), Some(vote));
    let _ = std::fs::remove_file(path);
}

// exigence: BRIEF-TEST-6
#[test]
fn rj_add_durable_after_simulated_abrupt_stop() {
    let path = temp_path("arret");
    std::thread::spawn({
        let path = path.clone();
        move || {
            let log = RaftLog::open(&path, LogOptions::default()).unwrap();
            let load = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
            log
                .add(&(1..=5).map(|i| entry(i, 1, &load)).collect::<Vec<_>>())
                .unwrap();
        }
    })
    .join()
    .unwrap();
    let log = RaftLog::open(&path, LogOptions::default()).unwrap();
    assert_eq!(log.read(1, 6).unwrap().len(), 5);
    let _ = std::fs::remove_file(path);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_apply_one_commit_per_entry() {
    let store = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&store), schemas());
    let values = [
        ReplicatedEntry::Empty,
        ReplicatedEntry::Join { members: vec![] },
        record("rj-a", b"a").unwrap(),
        ReplicatedEntry::ProtocolActivation(1),
        ReplicatedEntry::ReadOnly(false),
        ReplicatedEntry::Scope {
            version_min: 1,
            data: vec![],
        },
    ];
    for (index, value) in values.iter().enumerate() {
        apply(&machine, index as u64, value).unwrap();
    }
    assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(6)));
    let log = store.log(&LogFilter::default()).unwrap();
    assert_eq!(log.len(), 6);
    assert!(log.iter().all(|r| r.number_value.0 > 0));
}

// exigence: BRIEF-SIG-1
#[test]
fn rj_apply_identical_write_to_local_commit() {
    let schemas = schemas();
    let a = Arc::new(Store::in_memory().unwrap());
    let b = Store::in_memory().unwrap();
    let c = commit(vec![DeviceChange::Record {
        device: DeviceId::new("same").unwrap(),
        record: Some(b"identique".to_vec()),
    }]);
    let e = ReplicatedWrite {
        commit: c.clone(),
        auxiliaries: vec![],
        audit: vec![],
    };
    StateMachine::new_value(Arc::clone(&a), Arc::clone(&schemas))
        .apply(0, &ReplicatedEntry::Write(e))
        .unwrap();
    b.validate_commit(c).unwrap();
    assert_eq!(
        a.log(&LogFilter::default()).unwrap(),
        b.log(&LogFilter::default()).unwrap()
    );
    assert!(a.rebuild_from_log(schemas.as_ref()).is_ok());
    assert!(b.rebuild_from_log(schemas.as_ref()).is_ok());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_apply_twice_idempotent() {
    let store = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&store), schemas());
    let value = record("idem", b"valeur").unwrap();
    assert_eq!(
        apply(&machine, 0, &value).unwrap(),
        ApplicationResult::WasApplied
    );
    let prior = store.log(&LogFilter::default()).unwrap();
    assert_eq!(
        apply(&machine, 0, &value).unwrap(),
        ApplicationResult::AlreadyApplicable
    );
    assert_eq!(store.log(&LogFilter::default()).unwrap(), prior);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_apply_gap_refused_nothing_written() {
    let store = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&store), schemas());
    let outcome = apply(&machine, 5, &ReplicatedEntry::Empty);
    assert!(
        matches!(outcome, Err(StorageError::Engine { message }) if message.contains("trou"))
    );
    assert_eq!(store.last_commit().unwrap(), None);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_offset_on_existing_store() {
    let store = Arc::new(Store::in_memory().unwrap());
    for n in 0..5 {
        store
            .validate_commit(commit(vec![DeviceChange::Record {
                device: DeviceId::new(&format!("offset-{n}")).unwrap(),
                record: Some(vec![n as u8]),
            }]))
            .unwrap();
    }
    let machine = StateMachine::new_with_offset(Arc::clone(&store), schemas(), 5);
    apply(&machine, 0, &ReplicatedEntry::Empty).unwrap();
    apply(&machine, 1, &ReplicatedEntry::Empty).unwrap();
    assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(7)));
    assert_eq!(store.log(&LogFilter::default()).unwrap().len(), 7);
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_auxiliary_written_with_commit() {
    let store = Store::in_memory().unwrap();
    let reading = store.reading().unwrap();
    let ops = ["42", "43"]
        .iter()
        .map(|key| Operation {
            space: "file".into(),
            key: (*key).into(),
            value: Some(format!("val-{key}").into_bytes()),
            expected_version: None,
        })
        .collect();
    store
        .validate_commit_with(commit(vec![]), ops)
        .unwrap();
    assert_eq!(
        store.read_auxiliary("file", "42").unwrap(),
        Some(AuxiliaryValue {
            bytes: b"val-42".to_vec(),
            version: 1
        })
    );
    assert_eq!(
        store
            .list_items("file", "4", None)
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["42", "43"]
    );
    assert!(reading.last_commit().unwrap().is_none());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_expected_version_conflict_nothing_written() {
    let store = Store::in_memory().unwrap();
    store
        .validate_commit_with(
            commit(vec![]),
            vec![Operation {
                space: "file".into(),
                key: "42".into(),
                value: Some(vec![1]),
                expected_version: None,
            }],
        )
        .unwrap();
    let prior = store.last_commit().unwrap();
    let outcome = store.validate_commit_with(
        commit(vec![]),
        vec![Operation {
            space: "file".into(),
            key: "42".into(),
            value: Some(vec![2]),
            expected_version: Some(7),
        }],
    );
    assert!(
        matches!(outcome, Err(StorageError::WithConflict { space, key, expected_value: Some(7), found_entry: Some(1) }) if space == "file" && key == "42")
    );
    assert_eq!(
        store.read_auxiliary("file", "42").unwrap().unwrap().bytes,
        vec![1]
    );
    assert_eq!(store.last_commit().unwrap(), prior);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_deletion_and_list_by_prefix() {
    let store = Store::in_memory().unwrap();
    let additions = (0..5)
        .map(|n| Operation {
            space: "file".into(),
            key: format!("k{n}"),
            value: Some(vec![n]),
            expected_version: None,
        })
        .collect();
    store
        .validate_commit_with(commit(vec![]), additions)
        .unwrap();
    store
        .validate_commit_with(
            commit(vec![]),
            vec![Operation {
                space: "file".into(),
                key: "k1".into(),
                value: None,
                expected_version: Some(1),
            }],
        )
        .unwrap();
    assert!(store.read_auxiliary("file", "k1").unwrap().is_none());
    let keys: Vec<_> = store
        .list_items("file", "k", Some(2))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(keys, vec!["k0", "k2"]);
}

#[derive(Debug)]
struct TestGateway {
    response: Option<CommitNumber>,
    received_items: std::sync::Mutex<Vec<ReplicatedWrite>>,
}
impl GatewayWrite for TestGateway {
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
        self.received_items
            .lock()
            .map_err(|e| StorageError::Engine {
                message: e.to_string(),
            })?
            .push(writing);
        match self.response {
            Some(number_value) => Ok(number_value),
            None => Err(StorageError::LeaderStep {
                known_leader: Some("b:7001".into()),
            }),
        }
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_gateway_validate_commit_delegated() {
    let store = Store::in_memory().unwrap();
    let gateway = Arc::new(TestGateway {
        response: Some(CommitNumber(17)),
        received_items: Default::default(),
    });
    store.attach_replication(gateway.clone()).unwrap();
    assert_eq!(
        store.validate_commit(commit(vec![])).unwrap(),
        CommitNumber(17)
    );
    assert_eq!(gateway.received_items.lock().unwrap().len(), 1);
    assert!(store.last_commit().unwrap().is_none());
}

// exigence: NSO-HA-REPLICATION-04
#[test]
fn rj_gateway_denial_not_leader_nothing_written() {
    let store = Store::in_memory().unwrap();
    let gateway = Arc::new(TestGateway {
        response: None,
        received_items: Default::default(),
    });
    store.attach_replication(gateway).unwrap();
    assert!(
        matches!(store.validate_commit(commit(vec![])), Err(StorageError::LeaderStep { known_leader: Some(a) }) if a == "b:7001")
    );
    assert!(store.last_commit().unwrap().is_none());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_gateway_transaction_buffered() {
    let store = Store::in_memory().unwrap();
    let gateway = Arc::new(TestGateway {
        response: Some(CommitNumber(1)),
        received_items: Default::default(),
    });
    store.attach_replication(gateway.clone()).unwrap();
    let mut tx = store.writing().unwrap();
    tx.add(DeviceChange::Record {
        device: DeviceId::new("buffer").unwrap(),
        record: Some(b"x".to_vec()),
    })
    .unwrap();
    assert!(store.records().unwrap().is_empty());
    assert!(matches!(
        tx.add(DeviceChange::Config {
            device: DeviceId::new("absent").unwrap(),
            base: None,
            difference: difference_empty().unwrap()
        }),
        Err(StorageError::UnknownDevice { .. })
    ));
    tx.validate("testeur".into(), "tampon".into(), Timestamp(1))
        .unwrap();
    assert_eq!(gateway.received_items.lock().unwrap().len(), 1);
}

fn difference_empty() -> Result<nos_data::diff::Difference, StorageError> {
    // Produit une différence vide valide à partir d'un contexte de test minimal.
    let context = Arc::new(
        nos_yang::context::ContextBuilder::new()
            .compile()
            .map_err(|e| StorageError::Engine {
                message: e.to_string(),
            })?,
    );
    Ok(nos_data::diff::Difference::empty(context))
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_gateway_attach_twice_refused() {
    let store = Store::in_memory().unwrap();
    let p = Arc::new(TestGateway {
        response: Some(CommitNumber(1)),
        received_items: Default::default(),
    });
    store.attach_replication(p.clone()).unwrap();
    assert!(matches!(
        store.attach_replication(p),
        Err(StorageError::Engine { .. })
    ));
    store.disconnect_replication();
    assert_eq!(
        store.validate_commit(commit(vec![])).unwrap(),
        CommitNumber(1)
    );
}

// exigence: NSO-HA-REPLICATION-04
#[test]
fn rj_read_only_refuses_writes() {
    let store = Store::in_memory().unwrap();
    store.define_read_only(true);
    assert!(matches!(
        store.validate_commit(commit(vec![])),
        Err(StorageError::ReadOnly)
    ));
    let context = Arc::new(
        nos_yang::context::ContextBuilder::new()
            .compile()
            .unwrap(),
    );
    assert!(
        store
            .read_config(&DeviceId::new("read").unwrap(), &context)
            .is_ok()
    );
    assert!(
        store
            .log(&LogFilter::default())
            .unwrap()
            .is_empty()
    );
    assert!(store.read_auxiliary("file", "42").unwrap().is_none());
    store.define_read_only(false);
    assert_eq!(
        store.validate_commit(commit(vec![])).unwrap(),
        CommitNumber(1)
    );
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_snapshot_installed_on_empty_store() {
    let source = Arc::new(Store::in_memory().unwrap());
    for n in 0..30 {
        let op = Operation {
            space: "snap".into(),
            key: format!("{n:02}"),
            value: Some(vec![n]),
            expected_version: None,
        };
        source
            .validate_commit_with(
                commit(if n % 3 == 0 {
                    vec![DeviceChange::Record {
                        device: DeviceId::new(&format!("snap-{n}")).unwrap(),
                        record: Some(vec![n]),
                    }]
                } else {
                    vec![]
                }),
                vec![op],
            )
            .unwrap();
    }
    let flow = SnapshotBuilder::new(Arc::clone(&source), 0)
        .build()
        .unwrap();
    let target = Arc::new(Store::in_memory().unwrap());
    StateMachine::new_value(Arc::clone(&target), schemas())
        .install_snapshot(flow)
        .unwrap();
    assert_eq!(target.records().unwrap(), source.records().unwrap());
    assert_eq!(
        target.log(&LogFilter::default()).unwrap(),
        source.log(&LogFilter::default()).unwrap()
    );
    assert!(
        target
            .rebuild_from_log(schemas().as_ref())
            .is_ok()
    );
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_snapshot_installed_on_prefix() {
    let source = Arc::new(Store::in_memory().unwrap());
    for n in 0..30 {
        source
            .validate_commit(commit(vec![DeviceChange::Record {
                device: DeviceId::new(&format!("pre-{n}")).unwrap(),
                record: Some(vec![n]),
            }]))
            .unwrap();
    }
    let target = Arc::new(Store::in_memory().unwrap());
    for n in 0..20 {
        target
            .validate_commit(commit(vec![DeviceChange::Record {
                device: DeviceId::new(&format!("pre-{n}")).unwrap(),
                record: Some(vec![n]),
            }]))
            .unwrap();
    }
    let flow = SnapshotBuilder::new(Arc::clone(&source), 0)
        .build()
        .unwrap();
    let path_prefix = target
        .log(&LogFilter {
            since: Some(CommitNumber(1)),
            limit: Some(20),
            device: None,
        })
        .unwrap();
    StateMachine::new_value(Arc::clone(&target), schemas())
        .install_snapshot(flow)
        .unwrap();
    assert_eq!(target.last_commit().unwrap(), Some(CommitNumber(30)));
    // Correction de l'orchestrateur (2026-11-16) : `limit` rend les plus récents d'abord ; on relit tout le
    // journal et on ne garde que les commits 1 à 20 pour comparer le même intervalle.
    let after: Vec<_> = target
        .log(&LogFilter {
            since: Some(CommitNumber(1)),
            limit: None,
            device: None,
        })
        .unwrap()
        .into_iter()
        .filter(|r| r.number_value <= CommitNumber(20))
        .collect();
    assert_eq!(path_prefix.len(), 20);
    assert_eq!(after, path_prefix);
}

// exigence: NSO-HA-RAFT-10
#[test]
fn rj_snapshot_corrupted_or_unknown_version() {
    let source = Arc::new(Store::in_memory().unwrap());
    source.validate_commit(commit(vec![])).unwrap();
    let flow = SnapshotBuilder::new(Arc::clone(&source), 0)
        .build()
        .unwrap();
    let target = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&target), schemas());
    let mut corrupted = flow.clone();
    if let Some(chunk) = corrupted.chunks.first_mut()
        && let Some(byte) = chunk.first_mut()
    {
        *byte ^= 1;
    }
    assert!(matches!(
        machine.install_snapshot(corrupted),
        Err(StorageError::SnapshotInvalid { .. })
    ));
    let mut unknown = flow;
    unknown.version_format = 99;
    assert!(matches!(
        machine.install_snapshot(unknown),
        Err(StorageError::SnapshotInvalid { .. })
    ));
    assert!(target.last_commit().unwrap().is_none());
}

// exigence: NSO-HA-RAFT-10
#[test]
fn rj_snapshot_store_diverging_refused() {
    let source = Arc::new(Store::in_memory().unwrap());
    for n in 0..6 {
        source
            .validate_commit(commit(vec![DeviceChange::Record {
                device: DeviceId::new(&format!("div-{n}")).unwrap(),
                record: Some(vec![n]),
            }]))
            .unwrap();
    }
    let flow = SnapshotBuilder::new(Arc::clone(&source), 0)
        .build()
        .unwrap();
    let target = Arc::new(Store::in_memory().unwrap());
    for n in 0..5 {
        target
            .validate_commit(commit(vec![DeviceChange::Record {
                device: DeviceId::new(&format!("div-{n}")).unwrap(),
                record: Some(if n == 4 { vec![99] } else { vec![n] }),
            }]))
            .unwrap();
    }
    let prior = target.log(&LogFilter::default()).unwrap();
    assert!(matches!(
        StateMachine::new_value(Arc::clone(&target), schemas()).install_snapshot(flow),
        Err(StorageError::SnapshotInvalid { .. })
    ));
    assert_eq!(target.log(&LogFilter::default()).unwrap(), prior);
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_snapshot_chunks_of_thousand_entries() {
    let source = Arc::new(Store::in_memory().unwrap());
    for _ in 0..2500 {
        source.validate_commit(commit(vec![])).unwrap();
    }
    let flow = SnapshotBuilder::new(source, 0)
        .build()
        .unwrap();
    assert_eq!(flow.chunks.len(), 3);
    assert!(flow.chunks.iter().all(|m| m.len() <= 8 * 1024 * 1024));
}

// exigence: BRIEF-PERF-7
#[test]
fn rj_protocol_scope_refused_before_activation() {
    let store = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&store), schemas());
    let scope = ReplicatedEntry::Scope {
        version_min: 2,
        data: vec![1],
    };
    assert!(matches!(
        apply(&machine, 0, &scope),
        Err(StorageError::ProtocolVersion {
            local: 1,
            remote: 2
        })
    ));
    assert!(store.last_commit().unwrap().is_none());
    apply(&machine, 0, &ReplicatedEntry::ProtocolActivation(2)).unwrap();
    apply(&machine, 1, &scope).unwrap();
    assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));
}

// exigence: BRIEF-PERF-7
#[test]
fn rj_protocol_activation_does_not_regress() {
    let store = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&store), schemas());
    apply(&machine, 0, &ReplicatedEntry::ProtocolActivation(2)).unwrap();
    assert!(matches!(
        apply(&machine, 1, &ReplicatedEntry::ProtocolActivation(1)),
        Err(StorageError::ProtocolVersion { .. })
    ));
    assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(1)));
}

// exigence: BRIEF-TEST-6
#[test]
fn rj_cap_log_disk_full() {
    let path = temp_path("plafond");
    let log = RaftLog::open(
        &path,
        LogOptions {
            bytes_cap: Some(4096),
        },
    )
    .unwrap();
    let load = encode_replicated_entry(&ReplicatedEntry::Empty).unwrap();
    let mut confirmed_entries = 0;
    for index in 1..1000 {
        if log.add(&[entry(index, 1, &load)]).is_err() {
            break;
        }
        confirmed_entries += 1;
    }
    assert!(confirmed_entries > 0);
    assert_eq!(log.last_index().unwrap(), Some(confirmed_entries));
    log.purge_until(confirmed_entries).unwrap();
    assert!(
        log
            .add(&[entry(confirmed_entries + 1, 1, &load)])
            .is_ok()
    );
    let _ = std::fs::remove_file(path);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_no_regression_validate_commit_without_replication() {
    let store = Store::in_memory().unwrap();
    let number_value = store
        .validate_commit(commit(vec![DeviceChange::Record {
            device: DeviceId::new("local").unwrap(),
            record: Some(b"fiche".to_vec()),
        }]))
        .unwrap();
    assert_eq!(number_value, CommitNumber(1));
    assert_eq!(
        store
            .read_record(&DeviceId::new("local").unwrap())
            .unwrap(),
        Some(b"fiche".to_vec())
    );
    assert_eq!(
        store.log(&LogFilter::default()).unwrap()[0].number_value,
        CommitNumber(1)
    );
    let replica = Arc::new(Store::in_memory().unwrap());
    let machine = StateMachine::new_value(Arc::clone(&replica), schemas());
    apply(&machine, 0, &ReplicatedEntry::Empty).unwrap();
    let summary = replica.log(&LogFilter::default()).unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].author, "raft");
    assert!(summary[0].message.starts_with("raft : "));
}
