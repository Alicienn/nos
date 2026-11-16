//! Propriétés de déterminisme, d'idempotence et d'atomicité de la réplication Raft.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nos_store::{
    errors::StorageError,
    format::SchemasProvider,
    history_log::LogFilter,
    engine::{
        DeviceChange, ReplicatedWrite, Timestamp, DeviceId, Store, NewCommit,
        Operation,
    },
    replication::log::{
        SnapshotBuilder, ReplicatedEntry, StateMachine, decode_replicated_entry,
        encode_replicated_entry,
    },
};
use nos_yang::context::SchemaFingerprint;
use proptest::prelude::*;

struct NoSchema;

impl SchemasProvider for NoSchema {
    fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<nos_yang::context::YangContext>> {
        None
    }
}

fn schemas() -> Arc<dyn SchemasProvider> {
    Arc::new(NoSchema)
}

fn temporary_path() -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "nos-store-wp810t-prop-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "propriete".into(),
        message: "suite générée".into(),
        timestamp: Timestamp(42),
        changes,
    }
}

fn writing(id: &str, value: &[u8]) -> Result<ReplicatedEntry, StorageError> {
    Ok(ReplicatedEntry::Write(ReplicatedWrite {
        commit: commit(vec![DeviceChange::Record {
            device: DeviceId::new(id)?,
            record: Some(value.to_vec()),
        }]),
        auxiliaries: vec![],
        audit: vec![],
    }))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, .. ProptestConfig::default() })]

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_application_sequentielle_avec_instantanes_et_redemarrages(values in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 1..61)) {
        let source = Arc::new(Store::in_memory().unwrap());
        let copy = Arc::new(Store::in_memory().unwrap());
        let machine = StateMachine::new_value(Arc::clone(&source), schemas());
        for (index, bytes) in values.iter().enumerate() {
            let entry = writing(&format!("equip-{index}"), bytes).unwrap();
            machine.apply(index as u64, &entry).unwrap();
            if let ReplicatedEntry::Write(e) = entry {
                copy.validate_commit(e.commit).unwrap();
            } else {
                prop_assert!(false, "le générateur doit produire une écriture");
            }
        }
        let path = temporary_path();
        {
            let log = nos_store::replication::log::RaftLog::open(
                &path,
                nos_store::replication::log::LogOptions::default(),
            )
            .unwrap();
            let entries: Vec<_> = values
                .iter()
                .enumerate()
                .map(|(index, bytes)| {
                    let load = encode_replicated_entry(
                        &writing(&format!("equip-{index}"), bytes).unwrap(),
                    )
                    .unwrap();
                    nos_store::replication::log::RaftLogEntry {
                        index: index as u64 + 1,
                        term: 1,
                        load,
                    }
                })
                .collect();
            log.add(&entries).unwrap();
        }
        {
            let log = nos_store::replication::log::RaftLog::open(
                &path,
                nos_store::replication::log::LogOptions::default(),
            )
            .unwrap();
            prop_assert_eq!(log.read(1, values.len() as u64 + 1).unwrap().len(), values.len());
        }
        let _ = std::fs::remove_file(path);
        assert_eq!(source.records().unwrap(), copy.records().unwrap());
        assert_eq!(source.log(&LogFilter::default()).unwrap(), copy.log(&LogFilter::default()).unwrap());
        let flow = SnapshotBuilder::new(Arc::clone(&source), 0).build().unwrap();
        let restauree = Arc::new(Store::in_memory().unwrap());
        StateMachine::new_value(Arc::clone(&restauree), schemas()).install_snapshot(flow).unwrap();
        assert_eq!(restauree.records().unwrap(), source.records().unwrap());
        assert_eq!(restauree.last_commit().unwrap(), source.last_commit().unwrap());
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn prop_deux_machines_memes_octets(values in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..48), 1..41)) {
        let a = Arc::new(Store::in_memory().unwrap());
        let b = Arc::new(Store::in_memory().unwrap());
        let my = StateMachine::new_value(Arc::clone(&a), schemas());
        let mb = StateMachine::new_value(Arc::clone(&b), schemas());
        for (index, bytes) in values.iter().enumerate() {
            let entry = writing(&format!("noeud-{index}"), bytes).unwrap();
            my.apply(index as u64, &entry).unwrap();
            mb.apply(index as u64, &entry).unwrap();
        }
        assert_eq!(a.log(&LogFilter::default()).unwrap(), b.log(&LogFilter::default()).unwrap());
        assert_eq!(a.records().unwrap(), b.records().unwrap());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_rejouer_un_prefixe_ne_change_rien(values in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..32), 1..41)) {
        let store = Arc::new(Store::in_memory().unwrap());
        let machine = StateMachine::new_value(Arc::clone(&store), schemas());
        let entries: Vec<_> = values.iter().enumerate().map(|(i, v)| writing(&format!("rejeu-{i}"), v).unwrap()).collect();
        for (i, entry) in entries.iter().enumerate() { machine.apply(i as u64, entry).unwrap(); }
        let prior = store.log(&LogFilter::default()).unwrap();
        for (i, entry) in entries.iter().enumerate() { machine.apply(i as u64, entry).unwrap(); }
        assert_eq!(store.log(&LogFilter::default()).unwrap(), prior);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_aller_retour_entree(id in 0u16..1000, value in prop::collection::vec(any::<u8>(), 0..1024)) {
        let entry = writing(&format!("equip-{id}"), &value).unwrap();
        let bytes = encode_replicated_entry(&entry).unwrap();
        let decoded = decode_replicated_entry(&bytes, schemas().as_ref()).unwrap();
        assert_eq!(std::mem::discriminant(&decoded), std::mem::discriminant(&entry));
        assert_eq!(encode_replicated_entry(&decoded).unwrap(), bytes);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_octets_quelconques(bytes in prop::collection::vec(any::<u8>(), 0..4097)) {
        let outcome = std::panic::catch_unwind(|| decode_replicated_entry(&bytes, schemas().as_ref()));
        assert!(outcome.is_ok());
        let target = Arc::new(Store::in_memory().unwrap());
        let prior = target.log(&LogFilter::default()).unwrap();
        let flow = nos_store::replication::log::SnapshotFlow { version_format: 99, offset: 0, last_applied: nos_store::engine::CommitNumber(0), chunks: vec![bytes] };
        let installation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            StateMachine::new_value(Arc::clone(&target), schemas()).install_snapshot(flow)
        }));
        assert!(installation.is_ok());
        if matches!(installation, Ok(Err(_))) { assert_eq!(target.log(&LogFilter::default()).unwrap(), prior); }
    }

    // exigence: NSO-HA-RAFT-17
    #[test]
    fn prop_instantane_egal_source(values in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..41)) {
        let source = Arc::new(Store::in_memory().unwrap());
        let machine_source = StateMachine::new_value(Arc::clone(&source), schemas());
        for (i, bytes) in values.iter().enumerate() { machine_source.apply(i as u64, &writing(&format!("snap-{i}"), bytes).unwrap()).unwrap(); }
        let flow = SnapshotBuilder::new(Arc::clone(&source), 0).build().unwrap();
        let target = Arc::new(Store::in_memory().unwrap());
        StateMachine::new_value(Arc::clone(&target), schemas()).install_snapshot(flow).unwrap();
        assert_eq!(target.records().unwrap(), source.records().unwrap());
        assert_eq!(target.log(&LogFilter::default()).unwrap(), source.log(&LogFilter::default()).unwrap());
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn prop_aux_atomique_avec_le_commit(operations in prop::collection::vec((any::<u8>(), any::<bool>()), 1..41)) {
        let store = Store::in_memory().unwrap();
        let mut expected_all = Vec::new();
        for (i, (byte, reussit)) in operations.iter().enumerate() {
            let key = format!("aux-{i}");
            let operation = Operation {
                space: "file".into(), key: key.clone(), value: Some(vec![*byte]),
                expected_version: if *reussit { None } else { Some(999) },
            };
            let outcome = store.validate_commit_with(commit(vec![]), vec![operation]);
            if *reussit { prop_assert!(outcome.is_ok()); expected_all.push((key, vec![*byte])); }
            else {
                let conflict = matches!(outcome, Err(StorageError::WithConflict { .. }));
                prop_assert!(conflict);
            }
        }
        // Correction de l'orchestrateur (2026-11-16) : `list_items` rend les clés triées lexicographiquement
        // (contrat WP801) ; « aux-10 » vient avant « aux-2 ».
        expected_all.sort_by(|a, b| a.0.cmp(&b.0));
        let found_items: Vec<_> = store.list_items("file", "aux-", None).unwrap().into_iter().map(|(key, value)| (key, value.bytes)).collect();
        prop_assert_eq!(found_items, expected_all);
    }
}
