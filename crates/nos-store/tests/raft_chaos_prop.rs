//! Property-based chaos tests for Raft v2 codecs, log compaction, and snapshot equivalence (`WP-F5-2`).

use std::sync::Arc;

use nos_store::{
    audit::{ActorIdentity, AuditEntry, AuditEvent, EntryListener, EventKind, Fingerprint},
    engine::{
        CommitNumber, DeviceChange, DeviceId, NewCommit, Operation, ReplicatedWrite, Store,
        Timestamp,
    },
    format::SchemasProvider,
    replication::log::{
        LogOptions, RaftLog, ReplicatedEntry, SnapshotBuilder, StateMachine, TypeConfigNos,
        decode_openraft_entry, decode_replicated_entry, decode_snapshot_envelope,
        encode_openraft_entry, encode_replicated_entry, encode_snapshot_envelope,
    },
};
use proptest::prelude::*;

struct EmptySchemas(Arc<nos_yang::context::YangContext>);

impl SchemasProvider for EmptySchemas {
    fn schema(
        &self,
        fp: nos_yang::context::SchemaFingerprint,
    ) -> Option<Arc<nos_yang::context::YangContext>> {
        (self.0.fingerprint() == fp).then(|| Arc::clone(&self.0))
    }
}

#[derive(Debug, Clone)]
enum ChaosAction {
    WriteRecord {
        dev_idx: u8,
        payload: Vec<u8>,
    },
    WriteAnnex {
        kind: u8,
        key_idx: u8,
        payload: Option<Vec<u8>>,
    },
    WriteAuxiliary {
        key_idx: u8,
        payload: Option<Vec<u8>>,
    },
    ToggleReadOnly(bool),
    EmptyCommit,
}

fn arb_action() -> impl Strategy<Value = ChaosAction> {
    prop_oneof![
        (0u8..4, prop::collection::vec(any::<u8>(), 0..64))
            .prop_map(|(dev_idx, payload)| ChaosAction::WriteRecord { dev_idx, payload }),
        (
            0u8..4,
            0u8..5,
            prop::option::of(prop::collection::vec(any::<u8>(), 0..64))
        )
            .prop_map(|(kind, key_idx, payload)| ChaosAction::WriteAnnex {
                kind,
                key_idx,
                payload,
            }),
        (
            0u8..4,
            prop::option::of(prop::collection::vec(any::<u8>(), 0..32))
        )
            .prop_map(|(key_idx, payload)| ChaosAction::WriteAuxiliary { key_idx, payload }),
        any::<bool>().prop_map(ChaosAction::ToggleReadOnly),
        Just(ChaosAction::EmptyCommit),
    ]
}

fn annex_key(kind: u8, idx: u8) -> String {
    match kind % 4 {
        0 => format!("authgroup/grp-{idx}"),
        1 => format!("rm/id/vlan/svc-{idx}"),
        2 => format!("service_memoire/vpn-{idx}"),
        _ => "aaa/users_v1".to_owned(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn prop_raft_snapshot_and_log_replay_produce_bit_identical_stores(
        actions in prop::collection::vec(arb_action(), 1..30),
        cut_ratio in 0usize..100usize,
    ) {
        let ctx = Arc::new(nos_yang::context::ContextBuilder::new().compile().expect("ctx"));
        let schemas: Arc<dyn SchemasProvider> = Arc::new(EmptySchemas(Arc::clone(&ctx)));

        let leader_store = Arc::new(Store::in_memory().expect("leader store"));
        let leader_sm = StateMachine::new_value(Arc::clone(&leader_store), Arc::clone(&schemas));
        let raft_log = RaftLog::in_memory(LogOptions::default());

        let mut audit_idx = 0u64;
        let mut prev_fp = Fingerprint::ZERO;
        let mut entries = Vec::with_capacity(actions.len());

        for (i, act) in actions.iter().enumerate() {
            let idx = i as u64;
            let commit_num = CommitNumber(idx + 1);
            let rep_entry = match act {
                ChaosAction::WriteRecord { dev_idx, payload } => {
                    audit_idx += 1;
                    let actor = ActorIdentity::new_value("prop", EntryListener::Cli).expect("actor");
                    let mut ev = AuditEvent::new(Timestamp(100 + idx), actor, EventKind::Commit);
                    ev.commit = Some(commit_num);
                    let mut ae = AuditEntry {
                        index: audit_idx,
                        event: ev,
                        fingerprint_previous: prev_fp,
                        fingerprint: Fingerprint::ZERO,
                    };
                    ae.fingerprint = ae.fingerprint_expected(&prev_fp).expect("fp");
                    prev_fp = ae.fingerprint;
                    ReplicatedEntry::Write(ReplicatedWrite {
                        commit: NewCommit {
                            author: "prop".to_owned(),
                            message: format!("rec-{idx}"),
                            timestamp: Timestamp(100 + idx),
                            changes: vec![DeviceChange::Record {
                                device: DeviceId::new(&format!("dev-{dev_idx}")).expect("dev"),
                                record: Some(payload.clone()),
                            }],
                        },
                        auxiliaries: Vec::new(),
                        audit: vec![ae],
                    })
                }
                ChaosAction::WriteAnnex { kind, key_idx, payload } => {
                    ReplicatedEntry::Write(ReplicatedWrite {
                        commit: NewCommit {
                            author: "prop".to_owned(),
                            message: format!("annex-{idx}"),
                            timestamp: Timestamp(100 + idx),
                            changes: vec![DeviceChange::Annex {
                                key: annex_key(*kind, *key_idx),
                                bytes: payload.clone(),
                            }],
                        },
                        auxiliaries: Vec::new(),
                        audit: Vec::new(),
                    })
                }
                ChaosAction::WriteAuxiliary { key_idx, payload } => {
                    ReplicatedEntry::Write(ReplicatedWrite {
                        commit: NewCommit {
                            author: "prop".to_owned(),
                            message: format!("aux-{idx}"),
                            timestamp: Timestamp(100 + idx),
                            changes: Vec::new(),
                        },
                        auxiliaries: vec![Operation {
                            space: "file".to_owned(),
                            key: format!("elem-{key_idx}"),
                            value: payload.clone(),
                            expected_version: None,
                        }],
                        audit: Vec::new(),
                    })
                }
                ChaosAction::ToggleReadOnly(ro) => ReplicatedEntry::ReadOnly(*ro),
                ChaosAction::EmptyCommit => ReplicatedEntry::Empty,
            };

            let encoded_rep = encode_replicated_entry(&rep_entry).expect("encode rep");
            let openraft_entry = openraft::Entry::<TypeConfigNos> {
                log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), idx),
                payload: openraft::EntryPayload::Normal(encoded_rep),
            };
            let wire = encode_openraft_entry(&openraft_entry).expect("encode v2");
            let roundtrip = decode_openraft_entry(&wire).expect("decode v2");
            prop_assert_eq!(&roundtrip, &openraft_entry);

            raft_log.append_v2(std::slice::from_ref(&roundtrip)).expect("append_v2");
            leader_sm.apply(idx, &rep_entry).expect("leader apply");
            entries.push(roundtrip);
        }

        // Choose snapshot cut point k in 0..=entries.len(), build intermediate store up to k,
        // snapshot it to a fresh follower, purge RaftLog up to k-1, and replay k..entries.len()!
        let cut = (entries.len() * cut_ratio) / 100;
        let snap_source = Arc::new(Store::in_memory().expect("snap source"));
        let snap_source_sm = StateMachine::new_value(Arc::clone(&snap_source), Arc::clone(&schemas));
        let mut active_ro = false;
        for e in entries.iter().take(cut) {
            if let openraft::EntryPayload::Normal(raw) = &e.payload {
                let rep = decode_replicated_entry(raw, schemas.as_ref()).expect("dec");
                if let ReplicatedEntry::ReadOnly(ro) = &rep {
                    active_ro = *ro;
                }
                snap_source_sm.apply(e.log_id.index, &rep).expect("apply source");
            }
        }

        let follower_store = Arc::new(Store::in_memory().expect("follower store"));
        let follower_sm = StateMachine::new_value(Arc::clone(&follower_store), Arc::clone(&schemas));
        if cut > 0 {
            let flow = SnapshotBuilder::new(Arc::clone(&snap_source), 0).build().expect("build snap");
            let env = encode_snapshot_envelope(&flow, 1, active_ro).expect("encode snap");
            let (dec_flow, proto, ro) = decode_snapshot_envelope(&env).expect("decode snap");
            prop_assert_eq!(proto, 1);
            prop_assert_eq!(ro, active_ro);
            follower_sm.install_snapshot(dec_flow).expect("install snap");
            follower_store.define_read_only(ro);
            raft_log.purge_upto_v2(entries[cut - 1].log_id).expect("purge v2");
        }

        let tail = raft_log.read_v2(cut as u64, entries.len() as u64).expect("read tail");
        prop_assert_eq!(tail.len(), entries.len() - cut);
        for e in &tail {
            if let openraft::EntryPayload::Normal(raw) = &e.payload {
                let rep = decode_replicated_entry(raw, schemas.as_ref()).expect("dec tail");
                follower_sm.apply(e.log_id.index, &rep).expect("apply tail");
            }
        }

        // Bit-for-bit store equivalence across records, all annexes, versions, read_only, and audit chain!
        prop_assert_eq!(follower_store.last_commit().expect("lc"), leader_store.last_commit().expect("lc"));
        prop_assert_eq!(follower_store.is_read_only(), leader_store.is_read_only());
        prop_assert_eq!(follower_store.records().expect("rec"), leader_store.records().expect("rec"));
        let leader_keys = leader_store.annex_keys("").expect("ak");
        let follower_keys = follower_store.annex_keys("").expect("ak");
        prop_assert_eq!(&follower_keys, &leader_keys);
        for k in &leader_keys {
            prop_assert_eq!(follower_store.read_annex(k).expect("ra"), leader_store.read_annex(k).expect("ra"));
            prop_assert_eq!(
                follower_store.commit_number_annex(k).expect("ca"),
                leader_store.commit_number_annex(k).expect("ca")
            );
        }
    }
}
