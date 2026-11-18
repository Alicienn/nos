//! Locked tests of the J7 audit log (contract WP701 §2).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_store::audit::{
    ActorIdentity, AuditEvent, AuditFilter, AuditLog, ConfigAudit, EntryListener, EventKind,
    Outcome, annex_entry_key,
};
use nos_store::engine::{DeviceChange, DeviceId, NewCommit, Store, StoreOptions, Timestamp};
use nos_store::errors::AuditError;

// exigence: BRIEF-SIG-3
fn store() -> Arc<Store> {
    Arc::new(Store::in_memory().unwrap_or_else(|e| panic!("in-memory store: {e:?}")))
}

// exigence: BRIEF-SIG-3
fn actor(name: &str) -> ActorIdentity {
    ActorIdentity::new_value(name, EntryListener::Restconf)
        .unwrap_or_else(|e| panic!("identity {name}: {e:?}"))
}

// exigence: BRIEF-SIG-3
fn log(m: &Arc<Store>) -> AuditLog {
    AuditLog::open(Arc::clone(m), ConfigAudit::default())
        .unwrap_or_else(|e| panic!("audit journal: {e:?}"))
}

// exigence: BRIEF-SIG-3
fn event(name: &str, time: u64, kind: EventKind) -> AuditEvent {
    AuditEvent::new(Timestamp(time), actor(name), kind)
}

// exigence: BRIEF-SIG-4
fn commit_empty(author: &str, time: u64) -> NewCommit {
    NewCommit {
        author: author.to_owned(),
        message: "test commit".to_owned(),
        timestamp: Timestamp(time),
        changes: Vec::new(),
    }
}

// exigence: NSO-OPS-AUDIT-06
#[test]
fn audit_redacts_unfiltered_ned_trace() {
    let m = store();
    let j = log(&m);
    let secret = "value-test-ned-72d4";
    let mut e = event("operateur", 10, EventKind::Action);
    e.details = vec![format!("device response password {secret}\nnormal state")];

    let proof = j.record(&e);
    assert!(proof.is_ok(), "the event must be accepted");
    let entries = j.list_entries(&AuditFilter::page(10));
    assert!(entries.is_ok(), "the query must succeed");
    let rendered = format!("{:?}", entries);
    assert!(
        !rendered.contains(secret),
        "the raw trace must not be returned"
    );
    let lines = entries.unwrap_or_default();
    assert_eq!(lines.len(), 1);
    assert!(
        !lines[0].event.details[0].contains(secret),
        "the stored trace must be masked"
    );
    assert!(lines[0].event.details[0].contains("password ***"));
}

// exigence: BRIEF-SIG-4
#[test]
fn test_audit_write_complete() {
    let m = store();
    let j = log(&m);
    let mut e = event("alice", 1_801_234_567_890, EventKind::Commit);
    e.transaction = Some("txn-test-01".to_owned());
    e.trace = Some("0123456789abcdef0123456789abcdef".to_owned());
    e.actor = e
        .actor
        .with_address(Some(
            "192.0.2.17"
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ))
        .with_session("session-test-7")
        .unwrap_or_else(|err| panic!("session : {err:?}"));
    e.paths.push(nos_store::audit::TouchPath {
        device: Some(DeviceId::new("edge-7").unwrap_or_else(|err| panic!("id : {err:?}"))),
        path: "/lab:systeme/nom".to_owned(),
        operation: nos_store::audit::OperationPath::Modify,
        value: Some("routeur-test".to_owned()),
    });

    let added = j.record(&e);
    assert!(added.is_ok(), "the full write must succeed");
    let found = j.list_entries(&AuditFilter::page(10));
    assert!(found.is_ok(), "the reread must succeed");
    let lines = found.unwrap_or_default();
    assert_eq!(lines.len(), 1);
    let lu = &lines[0].event;
    assert_eq!(lu.timestamp, e.timestamp);
    assert_eq!(lu.actor.user, "alice");
    assert_eq!(lu.actor.listener, EntryListener::Restconf);
    assert_eq!(lu.actor.source_address, e.actor.source_address);
    assert_eq!(lu.actor.session.as_deref(), Some("session-test-7"));
    assert_eq!(lu.transaction.as_deref(), Some("txn-test-01"));
    assert_eq!(lu.trace.as_deref(), e.trace.as_deref());
    assert_eq!(lu.paths[0].path, "/lab:systeme/nom");
    assert_eq!(lu.outcome, Outcome::Success);
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_events_sessions() {
    let m = store();
    let j = log(&m);
    let mut failure = event("unknown", 3, EventKind::AuthenticationFailure);
    failure.outcome = Outcome::Failure {
        cause: "invalid credentials".to_owned(),
    };
    let batch = [
        event("alice", 1, EventKind::Connection),
        event("alice", 2, EventKind::Disconnection),
        failure,
    ];
    let outcome = j.record_batch(&batch);
    assert!(outcome.is_ok(), "session events must be written");
    let list = j.list_entries(&AuditFilter::page(10)).unwrap_or_default();
    assert_eq!(
        list.iter().map(|x| x.event.kind).collect::<Vec<_>>(),
        vec![
            EventKind::Connection,
            EventKind::Disconnection,
            EventKind::AuthenticationFailure
        ]
    );
    assert!(matches!(list[2].event.outcome, Outcome::Failure { .. }));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_filters_multiple() {
    let m = store();
    let j = log(&m);
    for (u, t, g, p) in [
        ("alice", 10, "/lab:interfaces/if", EntryListener::Restconf),
        ("bob", 20, "/lab:systeme/nom", EntryListener::Cli),
        ("alice", 30, "/lab:interfaces/if", EntryListener::Restconf),
    ] {
        let mut e = event(u, t, EventKind::Commit);
        e.actor.listener = p;
        e.paths.push(nos_store::audit::TouchPath {
            device: Some(DeviceId::new("edge-1").unwrap_or_else(|err| panic!("id : {err:?}"))),
            path: g.to_owned(),
            operation: nos_store::audit::OperationPath::Modify,
            value: None,
        });
        assert!(j.record(&e).is_ok(), "each entry must be added");
    }
    let mut filter = AuditFilter::page(1);
    filter.since = Some(Timestamp(10));
    filter.until = Some(Timestamp(30));
    filter.user = Some("alice".to_owned());
    filter.device = Some(DeviceId::new("edge-1").unwrap_or_else(|err| panic!("id : {err:?}")));
    filter.path_prefix = Some("/lab:interfaces".to_owned());
    filter.listener = Some(EntryListener::Restconf);
    let results = j.list_entries(&filter);
    assert!(results.is_ok(), "the combined filter must be accepted");
    let page = results.unwrap_or_default();
    assert_eq!(page.len(), 1, "the page respects its limit");
    assert_eq!(page[0].event.timestamp, Timestamp(10));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_correlation_history() {
    let m = store();
    let j = log(&m);
    let mut e = event("alice", 77, EventKind::Commit);
    e.transaction = Some("txn-historique-77".to_owned());
    let r = j.validate_commit_audited(commit_empty("alice", 77), &[e]);
    assert!(r.is_ok(), "commit and audit must be atomic");
    let (number_value, _) = r.unwrap_or_else(|err| panic!("audited commit: {err:?}"));
    let lines = j.list_entries(&AuditFilter::page(10)).unwrap_or_default();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].event.commit, Some(number_value));
    assert_eq!(
        lines[0].event.transaction.as_deref(),
        Some("txn-historique-77")
    );
}

// exigence: BRIEF-SEC-5
#[test]
fn test_audit_masking_secrets() {
    let m = store();
    let j = log(&m);
    let secret = "cle-privee-test-9081";
    let mut e = event("alice", 1, EventKind::Commit);
    e.paths.push(nos_store::audit::TouchPath {
        device: None,
        path: "/lab:systeme/password".to_owned(),
        operation: nos_store::audit::OperationPath::Modify,
        value: Some(secret.to_owned()),
    });
    e.details.push(format!("token {secret}"));
    assert!(
        j.record(&e).is_ok(),
        "the entry must be recorded after masking"
    );
    let text = format!("{:?}", j.list_entries(&AuditFilter::page(10)));
    assert!(
        !text.contains(secret),
        "no sensitive value in clear text must come out"
    );
    let lu = j.list_entries(&AuditFilter::page(10)).unwrap_or_default();
    assert_eq!(lu[0].event.paths[0].value.as_deref(), Some("***"));
    assert!(lu[0].event.details[0].ends_with("***"));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_chain_integrity_valid() {
    let m = store();
    let j = log(&m);
    for n in 0..1_000 {
        assert!(j.record(&event("robot", n, EventKind::Action)).is_ok());
    }
    let proof = j.verify_chain(None);
    assert!(proof.is_ok(), "the unaltered chain must be valid");
    assert_eq!(proof.map(|p| p.count).unwrap_or_default(), 1_000);
}

// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn test_audit_chain_tampering_detected() {
    let m = store();
    let j = log(&m);
    assert!(j.record(&event("robot", 1, EventKind::Action)).is_ok());
    let key = annex_entry_key(1);
    let mut bytes = m
        .read_annex(&key)
        .unwrap_or_else(|e| panic!("lecture annexe : {e:?}"))
        .unwrap_or_default();
    assert!(!bytes.is_empty(), "the encoded entry must exist");
    bytes[0] ^= 0x01;
    let mut tx = m.writing().unwrap_or_else(|e| panic!("annex write: {e:?}"));
    assert!(
        tx.add(DeviceChange::Annex {
            key,
            bytes: Some(bytes)
        })
        .is_ok()
    );
    assert!(
        tx.validate(
            "auditeur".to_owned(),
            "test alteration".to_owned(),
            Timestamp(2)
        )
        .is_ok()
    );
    let error = j.verify_chain(None);
    assert!(
        matches!(error, Err(AuditError::AlteredChain { index: 1, .. })),
        "the first altered entry must be reported"
    );
}

// exigence: BRIEF-SIG-4
#[test]
fn test_audit_atomicity_with_commit() {
    let m = store();
    let j = log(&m);
    let event_item = [event("alice", 1, EventKind::Commit)];
    let commit_failure = NewCommit {
        author: String::new(),
        ..commit_empty("alice", 1)
    };
    let outcome = j.validate_commit_audited(commit_failure, &event_item);
    assert!(
        matches!(outcome, Err(AuditError::Storage(_))),
        "a refused commit must be propagated"
    );
    assert!(
        j.list_entries(&AuditFilter::page(10))
            .unwrap_or_default()
            .is_empty(),
        "no success audit must survive the refused commit"
    );
    let limit = ConfigAudit {
        quota_bytes: Some(1),
        ..ConfigAudit::default()
    };
    let j_full =
        AuditLog::open(Arc::clone(&m), limit).unwrap_or_else(|e| panic!("quota journal: {e:?}"));
    let outcome = j_full.validate_commit_audited(commit_empty("alice", 2), &event_item);
    assert!(
        matches!(outcome, Err(AuditError::FullDisk { .. })),
        "a refused audit must cancel the commit"
    );
    assert!(
        m.last_commit().unwrap_or(None).is_none(),
        "the refused commit must not be written"
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn test_audit_failure_disk_full() {
    let m = store();
    assert!(
        log(&m)
            .record(&event("alice", 0, EventKind::Action))
            .is_ok(),
        "an initial entry must be present before saturation"
    );
    let config = ConfigAudit {
        quota_bytes: Some(1),
        ..ConfigAudit::default()
    };
    let j =
        AuditLog::open(Arc::clone(&m), config).unwrap_or_else(|e| panic!("quota journal: {e:?}"));
    let outcome = j.record(&event("alice", 1, EventKind::Action));
    assert!(
        matches!(outcome, Err(AuditError::FullDisk { .. })),
        "the quota must refuse the write"
    );
    let lines = j
        .list_entries(&AuditFilter::page(10))
        .unwrap_or_else(|e| panic!("read after quota refusal: {e:?}"));
    assert_eq!(lines.len(), 1, "the initial entry must remain alone");
    assert_eq!(
        lines[0].event,
        event("alice", 0, EventKind::Action),
        "alice's initial entry number 0 must remain intact"
    );
    assert!(
        j.verify_chain(None).is_ok(),
        "the earlier chain remains intact"
    );
    let resumption = log(&m);
    assert!(
        resumption
            .record(&event("alice", 2, EventKind::Action))
            .is_ok(),
        "the store remains usable after simulated quota"
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn test_audit_failure_abrupt_stop() {
    let folder =
        std::env::temp_dir().join(format!("nos-store-audit-reprise-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    assert!(
        std::fs::create_dir_all(&folder).is_ok(),
        "the test folder must be created"
    );
    let path = folder.join("audit.redb");
    let m = Arc::new(
        Store::open(&path, StoreOptions::default()).unwrap_or_else(|e| panic!("ouverture : {e:?}")),
    );
    let j = log(&m);
    assert!(j.record(&event("alice", 1, EventKind::Commit)).is_ok());
    drop(j);
    drop(m);
    let m2 = Arc::new(
        Store::open(&path, StoreOptions::default()).unwrap_or_else(|e| panic!("reopening: {e:?}")),
    );
    let j2 = log(&m2);
    let proof = j2.verify_chain(None);
    assert!(
        proof.is_ok(),
        "after reopening the chain must be complete or without the last entry"
    );
    assert!(matches!(proof.map(|p| p.count), Ok(1) | Ok(0)));
    drop(j2);
    drop(m2);
    assert!(
        std::fs::remove_dir_all(&folder).is_ok(),
        "cleanup of the test folder"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_policy_retention() {
    let m = store();
    let j = log(&m);
    for n in 0..5 {
        assert!(
            j.record(&event("alice", n * 100, EventKind::Action))
                .is_ok()
        );
    }
    let purges = j.purge_before(Timestamp(250), &actor("admin"));
    assert_eq!(
        purges.unwrap_or_default(),
        3,
        "entries before the instant are purged"
    );
    let remaining_items = j.list_entries(&AuditFilter::page(10)).unwrap_or_default();
    assert!(
        remaining_items
            .iter()
            .all(|e| e.event.timestamp.0 >= 250 || e.event.kind == EventKind::Purge)
    );
    assert!(
        j.verify_chain(None).is_ok(),
        "the chain remains verifiable from its anchor"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_performance_volume() {
    let m = store();
    let j = log(&m);
    for batch in 0..10 {
        let events = (0..10_000)
            .map(|i| event("robot", batch * 10_000 + i, EventKind::Action))
            .collect::<Vec<_>>();
        assert!(
            j.record_batch(&events).is_ok(),
            "each batch of 10,000 entries must succeed"
        );
    }
    let mut filter = AuditFilter::page(100);
    filter.user = Some("robot".to_owned());
    let start = Instant::now();
    let page = j.list_entries(&filter);
    let duration = start.elapsed();
    assert!(page.is_ok(), "the filtered page must be obtained");
    assert_eq!(page.map(|p| p.len()).unwrap_or_default(), 100);
    assert!(
        duration < Duration::from_millis(200),
        "a page of 100 out of 100,000 must stay under 200 ms; duration={duration:?}"
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_concurrency_writes() {
    let m = store();
    let j = Arc::new(log(&m));
    let son = (0..16)
        .map(|n| {
            let j = Arc::clone(&j);
            std::thread::spawn(move || {
                (0..8)
                    .map(|i| j.record(&event("robot", n * 8 + i, EventKind::Action)))
                    .collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    let results = son.into_iter().map(|f| f.join()).collect::<Vec<_>>();
    assert_eq!(results.len(), 16);
    assert!(
        results
            .iter()
            .all(|r| r.as_ref().is_ok_and(|x| x.iter().all(Result::is_ok))),
        "all concurrent writes must succeed"
    );
    let chain = j.verify_chain(None);
    assert!(chain.is_ok(), "concurrent writes must form a single chain");
    assert_eq!(chain.map(|p| p.count).unwrap_or_default(), 128);
    let list = j.list_entries(&AuditFilter::page(128)).unwrap_or_default();
    assert_eq!(list.len(), 128);
    assert!(
        list.windows(2).all(|w| w[0].index < w[1].index),
        "the index order must be total and increasing"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_pages_and_users_bounded() {
    let m = store();
    let j = log(&m);
    for (name, time) in [("zoe", 10), ("alice", 20), ("zoe", 30)] {
        assert!(
            j.record(&event(name, time, EventKind::Action)).is_ok(),
            "each entry must be written"
        );
    }

    let zero_error = j.list_entries(&AuditFilter::page(0));
    assert!(
        matches!(zero_error, Err(AuditError::InvalidFilter { .. })),
        "a zero-size page must typically be refused"
    );

    let first_one = j
        .list_entries(&AuditFilter::page(1))
        .unwrap_or_else(|error| panic!("first page: {error:?}"));
    assert_eq!(first_one.len(), 1);
    assert_eq!(first_one[0].event.actor.user, "zoe");

    let mut following = AuditFilter::page(1);
    following.after_index = Some(first_one[0].index);
    let second = j
        .list_entries(&following)
        .unwrap_or_else(|error| panic!("page after cursor: {error:?}"));
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].event.actor.user, "alice");
    assert!(second[0].index > first_one[0].index);

    let page_max = j
        .list_entries(&AuditFilter::page(1_000))
        .unwrap_or_else(|error| panic!("page maximale : {error:?}"));
    assert_eq!(page_max.len(), 3);
    assert!(page_max.windows(2).all(|w| w[0].index < w[1].index));

    let too_large_error = j.list_entries(&AuditFilter::page(1_001));
    assert!(
        matches!(too_large_error, Err(AuditError::InvalidFilter { .. })),
        "a page above 1,000 must typically be refused"
    );

    // Orchestrator correction (2026-11-15): signature of contract WP701 (3rd pass), paginated by cursor.
    let users = j
        .users(None, 1_000)
        .unwrap_or_else(|error| panic!("utilisateurs : {error:?}"));
    assert_eq!(
        users.into_iter().collect::<Vec<_>>(),
        vec!["alice".to_owned(), "zoe".to_owned()],
        "users must be distinct and deterministically ordered"
    );
    let sequence = j
        .users(Some("alice"), 1_000)
        .unwrap_or_else(|error| panic!("users after alice: {error:?}"));
    assert_eq!(
        sequence,
        vec!["zoe".to_owned()],
        "the cursor resumes strictly after the given user"
    );
}
