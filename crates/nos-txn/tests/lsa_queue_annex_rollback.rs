//! The rollback of a completed element of the top queue also puts back the annexes of the top store
//! that the element wrote (the memory and the data of the service instances of a service commit).
//!
//! Before, `rollback_completed` asked the lower nodes to undo their items and left the service memory
//! of the top node as the element had written it: the memory then described device data that was gone,
//! and a later delete or re-deploy of the service worked from a wrong record.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nos_devices::lsa::LowerNodeId;
use nos_store::engine::{DeviceChange, NewCommit, Store, Timestamp};
use nos_txn::commit_queue::{AlarmQueue, AlarmQueueSignal, Dispatch, ErrorOption, IdElement, Mode};
use nos_txn::lsa_queue::{
    LowerClientError, LowerCommitRequest, LowerItemId, LowerItemState, LowerItemStatus,
    LowerNodePayload, LowerNodePlan, LowerQueueClient, LsaDepositResult, LsaError, LsaOptions,
    LsaQueue, LsaSettings, LsaWaitResult,
};
use nos_txn::plan::PlanFingerprint;
use nos_txn::tracked::IdTransaction;

/// Unwraps a result without `expect` (clippy denies it outside `#[test]` functions).
fn must<T, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error:?}"),
    }
}

struct NoAlarm;

impl AlarmQueueSignal for NoAlarm {
    fn raise(&self, _: AlarmQueue, _: IdElement, _: Option<&nos_store::engine::DeviceId>, _: &str) {
    }
    fn erase(&self, _: AlarmQueue, _: IdElement, _: Option<&nos_store::engine::DeviceId>) {}
}

/// Lower nodes that accept every item; the rollback of the nodes in `refuse_rollback` is refused.
struct Lower {
    next: AtomicU64,
    refuse_rollback: Mutex<BTreeSet<LowerNodeId>>,
}

type ClientFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, LowerClientError>> + Send + 'a>>;

impl LowerQueueClient for Lower {
    fn submit_commit_queued<'a>(
        &'a self,
        _: &'a LowerNodeId,
        _: &'a LowerCommitRequest,
    ) -> ClientFuture<'a, LowerItemId> {
        let id = LowerItemId(self.next.fetch_add(1, Ordering::SeqCst));
        Box::pin(async move { Ok(id) })
    }

    fn queue_item_status<'a>(
        &'a self,
        _: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> ClientFuture<'a, LowerItemStatus> {
        Box::pin(async move {
            Ok(LowerItemStatus {
                item_id,
                state: LowerItemState::Completed,
                waiting_for: Vec::new(),
                failed_devices: Vec::new(),
            })
        })
    }

    fn queue_item_rollback<'a>(
        &'a self,
        node: &'a LowerNodeId,
        _: LowerItemId,
    ) -> ClientFuture<'a, LowerItemId> {
        let refused = self
            .refuse_rollback
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(node);
        let id = LowerItemId(self.next.fetch_add(1, Ordering::SeqCst));
        Box::pin(async move {
            if refused {
                Err(LowerClientError::Rejected {
                    reason: "refused".to_owned(),
                })
            } else {
                Ok(id)
            }
        })
    }
}

const MEMORY: &str = "svc/memory/a";
const DATA: &str = "svc/data/a";

struct Rig {
    store: Arc<Store>,
    queue: Arc<LsaQueue>,
    lower: Arc<Lower>,
    _handle: nos_txn::lsa_queue::LsaQueueHandle,
}

fn rig() -> Rig {
    let store = Arc::new(must(Store::in_memory(), "store"));
    let alarms: Arc<dyn AlarmQueueSignal> = Arc::new(NoAlarm);
    let settings = LsaSettings {
        poll_interval: Duration::from_millis(1),
        ..LsaSettings::default()
    };
    let queue = Arc::new(must(
        LsaQueue::open(Arc::clone(&store), settings, alarms),
        "open",
    ));
    let lower = Arc::new(Lower {
        next: AtomicU64::new(1),
        refuse_rollback: Mutex::new(BTreeSet::new()),
    });
    let client: Arc<dyn LowerQueueClient> = Arc::clone(&lower) as Arc<dyn LowerQueueClient>;
    let handle = must(queue.start(client), "start");
    Rig {
        store,
        queue,
        lower,
        _handle: handle,
    }
}

fn node(name: &str) -> LowerNodeId {
    must(LowerNodeId::new(name), "node name")
}

fn plan(names: &[&str]) -> LowerNodePlan {
    let mut nodes = BTreeMap::new();
    for (index, name) in names.iter().enumerate() {
        nodes.insert(
            node(name),
            LowerNodePayload {
                base: None,
                encoded_diff: vec![1, index as u8],
                payload_xml: "<config><v>1</v></config>".to_owned(),
                plan_fingerprint: PlanFingerprint::from_bytes([index as u8 + 1; 32]),
            },
        );
    }
    LowerNodePlan {
        transaction: IdTransaction::new(),
        nodes,
    }
}

fn options() -> LsaOptions {
    LsaOptions {
        send: Dispatch::Asynchronous,
        mode: Some(Mode::Atomic),
        error_option: Some(ErrorOption::Continue),
        sync_timeout: None,
        author: "alice".to_owned(),
        message: "service commit".to_owned(),
        comment: String::new(),
        services: Vec::new(),
    }
}

fn seed(store: &Store, key: &str, bytes: &[u8]) {
    must(
        store.validate_commit_with(
            NewCommit {
                author: "test".to_owned(),
                message: "seed".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![DeviceChange::Annex {
                    key: key.to_owned(),
                    bytes: Some(bytes.to_vec()),
                }],
            },
            Vec::new(),
        ),
        "seed",
    );
}

fn annex(store: &Store, key: &str) -> Option<Vec<u8>> {
    must(store.read_annex(key), "read annex")
}

/// Deposits an element that writes the service annexes and waits until it is completed.
async fn deposit_and_wait(rig: &Rig, names: &[&str]) -> IdElement {
    let annexes = vec![
        (MEMORY.to_owned(), Some(b"memory-v2".to_vec())),
        (DATA.to_owned(), Some(b"data-v2".to_vec())),
    ];
    let id = match must(
        rig.queue
            .deposit_with_annexes(&*rig.lower, plan(names), options(), annexes)
            .await,
        "deposit",
    ) {
        LsaDepositResult::AsyncSubmitted { id, .. } => id,
        LsaDepositResult::Completed(element) => element.id,
    };
    match tokio::time::timeout(Duration::from_secs(20), rig.queue.wait(id, None)).await {
        Ok(Ok(LsaWaitResult::Completed(_))) => {}
        other => panic!("the element does not complete: {other:?}"),
    }
    id
}

// exigence: NSO-TXN-COMMITQUEUE-24
#[tokio::test]
async fn lsa_rollback_of_an_element_puts_back_the_service_annexes_it_wrote() {
    let rig = rig();
    // The memory existed before the element (a service modified by it); the data did not (created).
    seed(&rig.store, MEMORY, b"memory-v1");
    let id = deposit_and_wait(&rig, &["lower-a", "lower-b"]).await;
    assert_eq!(
        annex(&rig.store, MEMORY).as_deref(),
        Some(&b"memory-v2"[..])
    );
    assert_eq!(annex(&rig.store, DATA).as_deref(), Some(&b"data-v2"[..]));

    rig.queue
        .rollback_completed(&*rig.lower, id)
        .await
        .expect("rollback");

    assert_eq!(
        annex(&rig.store, MEMORY).as_deref(),
        Some(&b"memory-v1"[..]),
        "the memory is what it was before the element"
    );
    assert_eq!(
        annex(&rig.store, DATA),
        None,
        "the instance data of a created service is gone with it"
    );
    // A second rollback has nothing left to undo and must not write the annexes again.
    seed(&rig.store, MEMORY, b"memory-v3");
    rig.queue
        .rollback_completed(&*rig.lower, id)
        .await
        .expect("second rollback");
    assert_eq!(
        annex(&rig.store, MEMORY).as_deref(),
        Some(&b"memory-v3"[..])
    );
}

// exigence: NSO-TXN-COMMITQUEUE-24
#[tokio::test]
async fn lsa_rollback_that_a_lower_node_refuses_keeps_the_annexes_until_every_node_is_back() {
    let rig = rig();
    seed(&rig.store, MEMORY, b"memory-v1");
    let id = deposit_and_wait(&rig, &["lower-a", "lower-b"]).await;
    rig.lower
        .refuse_rollback
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(node("lower-b"));

    let first = rig.queue.rollback_completed(&*rig.lower, id).await;
    assert!(matches!(first, Err(LsaError::RollbackFailed { .. })));
    assert_eq!(
        annex(&rig.store, MEMORY).as_deref(),
        Some(&b"memory-v2"[..]),
        "lower-b still carries the service: the memory keeps describing it"
    );

    rig.lower
        .refuse_rollback
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    rig.queue
        .rollback_completed(&*rig.lower, id)
        .await
        .expect("rollback of the remaining node");
    assert_eq!(
        annex(&rig.store, MEMORY).as_deref(),
        Some(&b"memory-v1"[..])
    );
    assert_eq!(annex(&rig.store, DATA), None);
}
