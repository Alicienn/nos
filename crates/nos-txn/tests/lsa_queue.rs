//! Locked acceptance tests for the two-stage (LSA) commit queue of the top node, according to the
//! J10 contract WP1001 (section 6). Requirement identifiers remain traceability references; the
//! vendor sheets are not present in this clone.
//!
//! The lower nodes are scripted doubles of `LowerQueueClient`: answers (including outages and
//! slowness) are fixed by each test. Nothing here measures real time: tests run on tokio's paused
//! clock, a test clock derived from it, and wait on events recorded by the doubles (a watch
//! channel), never on a sleep chosen by the test. The only waits on durations are the safety
//! fences of `until` and the short virtual settling of `settle`, used for "nothing happens"
//! checks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nos_devices::lsa::LowerNodeId;
use nos_store::engine::{DeviceId, Store, Timestamp};
use nos_store::history_log::LogFilter;
use nos_txn::commit_queue::{AlarmQueue, AlarmQueueSignal, Dispatch, ErrorOption, IdElement, Mode};
use nos_txn::lsa_queue::{
    LowerClientError, LowerCommitRequest, LowerFailedDevice, LowerItemId, LowerItemState,
    LowerItemStatus, LowerNodePayload, LowerNodePlan, LowerQueueClient, LsaCompletedElement,
    LsaDepositResult, LsaError, LsaFilter, LsaOptions, LsaQueue, LsaQueueHandle, LsaSettings,
    LsaState, LsaWaitResult,
};
use nos_txn::plan::PlanFingerprint;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::Clock;
use tokio::sync::watch;
use tokio::time::Instant;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Safety fence on every event wait, in virtual seconds. A test that reaches it is stuck.
const FENCE: Duration = Duration::from_secs(1_000_000);

/// Unwraps a result without `unwrap`/`expect` (clippy denies them outside `#[test]` functions).
fn must<T, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error:?}"),
    }
}

/// Unwraps an option without `unwrap`/`expect`.
fn some<T>(value: Option<T>, what: &str) -> T {
    match value {
        Some(value) => value,
        None => panic!("{what}: absent"),
    }
}

/// Random 64-bit value (fresh hasher keys on every call).
fn rnd() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.finish()
}

/// Random text token.
fn token(prefix: &str) -> String {
    format!("{prefix}-{:08x}", rnd() & 0xffff_ffff)
}

/// Random valid lower node identifier.
fn node(prefix: &str) -> LowerNodeId {
    must(LowerNodeId::new(&token(prefix)), "lower node id")
}

/// Inventory device identifier of a lower node, as seen by the top store.
fn device_of(node: &LowerNodeId) -> DeviceId {
    must(node.to_device_id(), "device id of lower node")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Plan touching every given lower node, with random payloads.
fn plan(nodes: &[&LowerNodeId]) -> LowerNodePlan {
    let mut map = BTreeMap::new();
    for n in nodes {
        let mut fingerprint = [0u8; 32];
        for chunk in fingerprint.chunks_mut(8) {
            chunk.copy_from_slice(&rnd().to_le_bytes());
        }
        map.insert(
            (*n).clone(),
            LowerNodePayload {
                base: None,
                encoded_diff: rnd().to_le_bytes().to_vec(),
                payload_xml: format!("<config><v>{}</v></config>", token("payload")),
                plan_fingerprint: PlanFingerprint::from_bytes(fingerprint),
            },
        );
    }
    LowerNodePlan {
        transaction: IdTransaction::new(),
        nodes: map,
    }
}

/// Deposit options with a random author.
fn opts(send: Dispatch, error_option: ErrorOption) -> LsaOptions {
    LsaOptions {
        send,
        mode: None,
        error_option: Some(error_option),
        sync_timeout: None,
        author: token("author"),
        message: token("message"),
        comment: token("comment"),
        services: Vec::new(),
    }
}

/// Test settings: fast polling, a short retry delay, everything else default.
fn settings() -> LsaSettings {
    LsaSettings {
        poll_interval: Duration::from_millis(1),
        retry_delay: Duration::from_secs(5),
        ..LsaSettings::default()
    }
}

/// Lets the scheduler run for a short virtual moment (used for "nothing happens" checks only).
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// Test clock driven by tokio's paused time.
struct TestClock {
    start: Instant,
    base: u64,
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(0);
        Timestamp(self.base.saturating_add(elapsed))
    }
}

/// Alarm recorder, observable by event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AlarmEvent {
    raised: bool,
    kind: AlarmQueue,
    element: IdElement,
    device: Option<String>,
    text: String,
}

struct Alarms {
    log: Mutex<Vec<AlarmEvent>>,
    tx: watch::Sender<u64>,
}

impl Alarms {
    fn new() -> Arc<Self> {
        let (tx, _rx) = watch::channel(0);
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            tx,
        })
    }

    fn push(&self, event: AlarmEvent) {
        lock(&self.log).push(event);
        self.tx.send_modify(|v| *v += 1);
    }

    fn events(&self) -> Vec<AlarmEvent> {
        lock(&self.log).clone()
    }

    /// Alarms still active for `element` (raised and not erased since).
    fn active(&self, element: IdElement) -> BTreeSet<(String, Option<String>)> {
        let mut active = BTreeSet::new();
        for e in self.events().into_iter().filter(|e| e.element == element) {
            let key = (format!("{:?}", e.kind), e.device);
            if e.raised {
                active.insert(key);
            } else {
                active.remove(&key);
            }
        }
        active
    }

    async fn until(&self, cond: impl Fn(&[AlarmEvent]) -> bool) {
        let mut rx = self.tx.subscribe();
        let wait = async {
            loop {
                if cond(&lock(&self.log)) {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        assert!(
            tokio::time::timeout(FENCE, wait).await.is_ok(),
            "alarm event never happened"
        );
    }
}

impl AlarmQueueSignal for Alarms {
    fn raise(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>, text: &str) {
        self.push(AlarmEvent {
            raised: true,
            kind: alarm,
            element,
            device: device.map(|d| d.as_str().to_owned()),
            text: text.to_owned(),
        });
    }

    fn erase(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>) {
        self.push(AlarmEvent {
            raised: false,
            kind: alarm,
            element,
            device: device.map(|d| d.as_str().to_owned()),
            text: String::new(),
        });
    }
}

/// What a scripted lower node did, in order.
#[derive(Debug, Clone)]
enum Ev {
    Submit {
        node: LowerNodeId,
        label: String,
        at: Instant,
        delivered: bool,
        author: String,
        option: ErrorOption,
    },
    Status {
        node: LowerNodeId,
        state: Option<LowerItemState>,
    },
    Rollback {
        node: LowerNodeId,
        item: u64,
    },
    Finished {
        node: LowerNodeId,
    },
}

/// Scripted step consumed by a `commit-queued` call.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// The node does not answer.
    Unreachable,
    /// The node creates the item but the answer is lost.
    LostAnswer,
}

/// Behaviour of one scripted lower node.
struct Behaviour {
    create_state: LowerItemState,
    create_waiting_for: Vec<LowerItemId>,
    create_failed: Vec<LowerFailedDevice>,
    script: VecDeque<Step>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            create_state: LowerItemState::Executing,
            create_waiting_for: Vec::new(),
            create_failed: Vec::new(),
            script: VecDeque::new(),
        }
    }
}

struct Item {
    label: String,
    state: LowerItemState,
    waiting_for: Vec<LowerItemId>,
    failed: Vec<LowerFailedDevice>,
}

#[derive(Default)]
struct Sim {
    behaviours: BTreeMap<LowerNodeId, Behaviour>,
    items: BTreeMap<(LowerNodeId, u64), Item>,
    events: Vec<Ev>,
    next: u64,
}

impl Sim {
    fn submits(&self, node: &LowerNodeId) -> usize {
        self.events
            .iter()
            .filter(|e| matches!(e, Ev::Submit { node: n, .. } if n == node))
            .count()
    }

    fn polls(&self, node: &LowerNodeId) -> usize {
        self.events
            .iter()
            .filter(|e| matches!(e, Ev::Status { node: n, .. } if n == node))
            .count()
    }

    fn completed_seen(&self, node: &LowerNodeId) -> bool {
        self.events.iter().any(|e| {
            matches!(e, Ev::Status { node: n, state: Some(LowerItemState::Completed) } if n == node)
        })
    }

    fn rollbacks(&self) -> Vec<(LowerNodeId, u64)> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Ev::Rollback { node, item } => Some((node.clone(), *item)),
                _ => None,
            })
            .collect()
    }

    fn items_of(&self, node: &LowerNodeId) -> Vec<u64> {
        self.items
            .keys()
            .filter(|(n, _)| n == node)
            .map(|(_, id)| *id)
            .collect()
    }

    fn position(&self, wanted: impl Fn(&Ev) -> bool) -> Vec<usize> {
        self.events
            .iter()
            .enumerate()
            .filter(|(_, e)| wanted(e))
            .map(|(i, _)| i)
            .collect()
    }

    fn submit_positions(&self, node: &LowerNodeId) -> Vec<usize> {
        self.position(|e| matches!(e, Ev::Submit { node: n, .. } if n == node))
    }

    fn create(&mut self, node: &LowerNodeId, label: &str) -> u64 {
        self.next += 1;
        let id = self.next;
        let b = self.behaviours.entry(node.clone()).or_default();
        let item = Item {
            label: label.to_owned(),
            state: b.create_state,
            waiting_for: b.create_waiting_for.clone(),
            failed: b.create_failed.clone(),
        };
        self.items.insert((node.clone(), id), item);
        id
    }
}

/// Scripted `LowerQueueClient`.
struct Lower {
    sim: Mutex<Sim>,
    tx: watch::Sender<u64>,
}

impl Lower {
    fn new() -> Arc<Self> {
        let (tx, _rx) = watch::channel(0);
        let sim = Sim {
            next: 1_000 + rnd() % 1_000_000,
            ..Sim::default()
        };
        Arc::new(Self {
            sim: Mutex::new(sim),
            tx,
        })
    }

    fn changed(&self) {
        self.tx.send_modify(|v| *v += 1);
    }

    /// Reads the simulation state.
    fn view<R>(&self, read: impl FnOnce(&Sim) -> R) -> R {
        read(&lock(&self.sim))
    }

    /// New items of `node` are created in `state`.
    fn auto(&self, node: &LowerNodeId, state: LowerItemState) {
        lock(&self.sim)
            .behaviours
            .entry(node.clone())
            .or_default()
            .create_state = state;
    }

    /// New items of `node` are created `Failed` on the given device.
    fn auto_fail(&self, node: &LowerNodeId, device: &str, reason: &str) {
        let mut sim = lock(&self.sim);
        let b = sim.behaviours.entry(node.clone()).or_default();
        b.create_state = LowerItemState::Failed;
        b.create_failed = vec![LowerFailedDevice {
            name: device.to_owned(),
            reason: reason.to_owned(),
        }];
    }

    /// New items of `node` are created `Waiting` behind the given lower items.
    fn auto_waiting(&self, node: &LowerNodeId, waiting_for: Vec<LowerItemId>) {
        let mut sim = lock(&self.sim);
        let b = sim.behaviours.entry(node.clone()).or_default();
        b.create_state = LowerItemState::Waiting;
        b.create_waiting_for = waiting_for;
    }

    fn script(&self, node: &LowerNodeId, steps: &[Step]) {
        lock(&self.sim)
            .behaviours
            .entry(node.clone())
            .or_default()
            .script
            .extend(steps.iter().copied());
    }

    /// Completes every unfinished item of `node`.
    fn complete(&self, node: &LowerNodeId) {
        {
            let mut sim = lock(&self.sim);
            for ((n, _), item) in &mut sim.items {
                if n == node
                    && matches!(
                        item.state,
                        LowerItemState::Executing | LowerItemState::Waiting
                    )
                {
                    item.state = LowerItemState::Completed;
                    item.waiting_for.clear();
                }
            }
            sim.events.push(Ev::Finished { node: node.clone() });
        }
        self.changed();
    }

    /// Fails every unfinished item of `node` on the given device.
    fn fail(&self, node: &LowerNodeId, device: &str, reason: &str) {
        {
            let mut sim = lock(&self.sim);
            for ((n, _), item) in &mut sim.items {
                if n == node
                    && matches!(
                        item.state,
                        LowerItemState::Executing | LowerItemState::Waiting
                    )
                {
                    item.state = LowerItemState::Failed;
                    item.failed = vec![LowerFailedDevice {
                        name: device.to_owned(),
                        reason: reason.to_owned(),
                    }];
                }
            }
            sim.events.push(Ev::Finished { node: node.clone() });
        }
        self.changed();
    }

    /// Waits (by event) until `cond` holds on the simulation state.
    async fn until(&self, cond: impl Fn(&Sim) -> bool) {
        let mut rx = self.tx.subscribe();
        let wait = async {
            loop {
                if cond(&lock(&self.sim)) {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        assert!(
            tokio::time::timeout(FENCE, wait).await.is_ok(),
            "lower node event never happened"
        );
    }
}

impl LowerQueueClient for Lower {
    fn submit_commit_queued<'a>(
        &'a self,
        node: &'a LowerNodeId,
        request: &'a LowerCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        let result = {
            let mut sim = lock(&self.sim);
            let step = sim
                .behaviours
                .entry(node.clone())
                .or_default()
                .script
                .pop_front();
            let existing = sim
                .items
                .iter()
                .find(|((n, _), item)| {
                    n == node && item.label == request.label && item.state != LowerItemState::Failed
                })
                .map(|((_, id), _)| *id);
            let outcome = match step {
                Some(Step::Unreachable) => Err(LowerClientError::Unreachable {
                    reason: token("no-answer"),
                }),
                Some(Step::LostAnswer) => {
                    if existing.is_none() {
                        sim.create(node, &request.label);
                    }
                    Err(LowerClientError::Unreachable {
                        reason: token("answer-lost"),
                    })
                }
                None => {
                    let id = match existing {
                        Some(id) => id,
                        None => sim.create(node, &request.label),
                    };
                    Ok(LowerItemId(id))
                }
            };
            sim.events.push(Ev::Submit {
                node: node.clone(),
                label: request.label.clone(),
                at: Instant::now(),
                delivered: outcome.is_ok(),
                author: request.author.clone(),
                option: request.error_option,
            });
            outcome
        };
        self.changed();
        Box::pin(async move { result })
    }

    fn queue_item_status<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>> {
        let result = {
            let mut sim = lock(&self.sim);
            let found = sim
                .items
                .get(&(node.clone(), item_id.0))
                .map(|item| (item.state, item.waiting_for.clone(), item.failed.clone()));
            sim.events.push(Ev::Status {
                node: node.clone(),
                state: found.as_ref().map(|(state, _, _)| *state),
            });
            match found {
                Some((state, waiting_for, failed)) => Ok(LowerItemStatus {
                    item_id,
                    state,
                    waiting_for,
                    failed_devices: failed,
                }),
                None => Err(LowerClientError::UnknownItem { item_id }),
            }
        };
        self.changed();
        Box::pin(async move { result })
    }

    fn queue_item_rollback<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        let result = {
            let mut sim = lock(&self.sim);
            sim.events.push(Ev::Rollback {
                node: node.clone(),
                item: item_id.0,
            });
            sim.next += 1;
            let id = sim.next;
            sim.items.insert(
                (node.clone(), id),
                Item {
                    label: token("rollback"),
                    state: LowerItemState::Completed,
                    waiting_for: Vec::new(),
                    failed: Vec::new(),
                },
            );
            Ok(LowerItemId(id))
        };
        self.changed();
        Box::pin(async move { result })
    }
}

/// A queue, its scripted lower nodes, its alarm recorder and its scheduler.
struct Rig {
    store: Arc<Store>,
    queue: Arc<LsaQueue>,
    lower: Arc<Lower>,
    alarms: Arc<Alarms>,
    handle: Option<LsaQueueHandle>,
}

fn open_queue(store: &Arc<Store>, settings: LsaSettings, alarms: &Arc<Alarms>) -> Arc<LsaQueue> {
    let alarm_signal: Arc<dyn AlarmQueueSignal> = Arc::clone(alarms) as Arc<dyn AlarmQueueSignal>;
    let queue = must(
        LsaQueue::open(Arc::clone(store), settings, alarm_signal),
        "open queue",
    );
    let clock: Arc<dyn Clock> = Arc::new(TestClock {
        start: Instant::now(),
        base: 1_700_000_000_000,
    });
    Arc::new(queue.with_clock(clock))
}

impl Rig {
    fn new(settings: LsaSettings) -> Self {
        let store = Arc::new(must(Store::in_memory(), "store"));
        let alarms = Alarms::new();
        let queue = open_queue(&store, settings, &alarms);
        let lower = Lower::new();
        let client: Arc<dyn LowerQueueClient> = Arc::clone(&lower) as Arc<dyn LowerQueueClient>;
        let handle = must(queue.start(client), "start scheduler");
        Self {
            store,
            queue,
            lower,
            alarms,
            handle: Some(handle),
        }
    }

    async fn deposit(
        &self,
        plan: LowerNodePlan,
        options: LsaOptions,
    ) -> Result<LsaDepositResult, LsaError> {
        self.queue.deposit(&*self.lower, plan, options).await
    }

    /// Asynchronous deposit that must hand back its identifier and lower items.
    async fn deposit_async(
        &self,
        plan: LowerNodePlan,
        options: LsaOptions,
    ) -> (IdElement, BTreeMap<LowerNodeId, LowerItemId>) {
        match self.deposit(plan, options).await {
            Ok(LsaDepositResult::AsyncSubmitted { id, lower_items }) => (id, lower_items),
            other => panic!("asynchronous deposit expected, got {other:?}"),
        }
    }

    async fn wait_done(&self, id: IdElement) -> LsaCompletedElement {
        match must(self.queue.wait(id, None).await, "wait") {
            LsaWaitResult::Completed(done) => done,
            LsaWaitResult::TimedOut => panic!("wait without timeout cannot time out"),
        }
    }

    async fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop().await;
        }
    }

    /// Numbers of the top-store commits that touch the device of `node`.
    fn commits_touching(&self, node: &LowerNodeId) -> Vec<u64> {
        let filter = LogFilter {
            device: Some(device_of(node)),
            ..LogFilter::default()
        };
        must(self.store.log(&filter), "store log")
            .into_iter()
            .map(|c| c.number_value.0)
            .collect()
    }
}

fn keys(map: &BTreeMap<LowerNodeId, impl Sized>) -> BTreeSet<LowerNodeId> {
    map.keys().cloned().collect()
}

fn set(nodes: &[&LowerNodeId]) -> BTreeSet<LowerNodeId> {
    nodes.iter().map(|n| (*n).clone()).collect()
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn lsq_top_element_sends_to_every_touched_lower_node() {
    // exigence: NSO-HA-LSA-03
    let rig = Rig::new(settings());
    let (a, b) = (node("send-a"), node("send-b"));
    let untouched = node("send-untouched");
    let options = opts(Dispatch::Asynchronous, ErrorOption::Rollback);
    let (id, items) = rig.deposit_async(plan(&[&a, &b]), options.clone()).await;

    assert_eq!(keys(&items), set(&[&a, &b]), "one item id per touched node");
    rig.lower.view(|s| {
        assert_eq!(s.submits(&a), 1, "exactly one commit-queued to a");
        assert_eq!(s.submits(&b), 1, "exactly one commit-queued to b");
        assert_eq!(s.submits(&untouched), 0, "no call to an untouched node");
    });
    let detail = some(must(rig.queue.detail(id), "detail"), "element detail");
    for n in [&a, &b] {
        let change = some(detail.nodes.get(n), "node change");
        assert!(!change.label.is_empty(), "the node change carries a label");
        let sent = rig.lower.view(|s| {
            s.events
                .iter()
                .filter_map(|e| match e {
                    Ev::Submit {
                        node,
                        label,
                        author,
                        option,
                        ..
                    } if node == n => Some((label.clone(), author.clone(), *option)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(
            sent,
            vec![(
                change.label.clone(),
                options.author.clone(),
                ErrorOption::Rollback
            )],
            "the request uses the label of the node change, the caller and the error option"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn lsq_async_returns_when_every_lower_node_gave_an_item_id() {
    // exigence: NSO-TXN-COMMITQUEUE-06
    let rig = Rig::new(settings());
    let (a, b) = (node("async-a"), node("async-b"));
    let (id, items) = rig
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;

    let known: BTreeSet<u64> = rig
        .lower
        .view(|s| s.items_of(&a).into_iter().chain(s.items_of(&b)).collect());
    let returned: BTreeSet<u64> = items.values().map(|i| i.0).collect();
    assert_eq!(
        returned, known,
        "the returned item ids are those the lower nodes gave"
    );
    assert_eq!(
        items.len(),
        2,
        "every lower node answered before the return"
    );
    assert!(
        matches!(rig.queue.state(id), Some(LsaState::WaitingLower { .. })),
        "the element is still running on the lower nodes"
    );
    assert!(
        rig.lower
            .view(|s| !s.completed_seen(&a) && !s.completed_seen(&b)),
        "the deposit did not wait for the lower items to finish"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_sync_waits_until_every_lower_item_is_completed() {
    // exigence: NSO-TXN-COMMITQUEUE-06
    let rig = Rig::new(settings());
    let (a, b) = (node("sync-a"), node("sync-b"));
    let queue = Arc::clone(&rig.queue);
    let lower = Arc::clone(&rig.lower);
    let deposit_plan = plan(&[&a, &b]);
    let task = tokio::spawn(async move {
        queue
            .deposit(
                &*lower,
                deposit_plan,
                opts(Dispatch::Synchronous, ErrorOption::Continue),
            )
            .await
    });

    rig.lower
        .until(|s| s.submits(&a) == 1 && s.submits(&b) == 1 && s.polls(&a) >= 2 && s.polls(&b) >= 2)
        .await;
    assert!(!task.is_finished(), "nothing is completed yet");

    rig.lower.complete(&a);
    let polls_b = rig.lower.view(|s| s.polls(&b));
    rig.lower.until(|s| s.polls(&b) >= polls_b + 2).await;
    assert!(
        !task.is_finished(),
        "b is still running, the deposit keeps waiting"
    );

    rig.lower.complete(&b);
    let result = must(must(task.await, "deposit task"), "deposit");
    match result {
        LsaDepositResult::Completed(done) => {
            assert_eq!(
                keys(&done.succeeded),
                set(&[&a, &b]),
                "both nodes succeeded"
            );
            assert!(done.failed.is_empty(), "no failure");
        }
        other => panic!("completed deposit expected, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn lsq_sync_delay_expires_and_keeps_the_element() {
    // exigence: NSO-TXN-COMMITQUEUE-18
    let rig = Rig::new(settings());
    let (a, b) = (node("delay-a"), node("delay-b"));
    let mut options = opts(Dispatch::Synchronous, ErrorOption::Continue);
    options.sync_timeout = Some(Duration::from_secs(5));
    let result = rig.deposit(plan(&[&a, &b]), options).await;

    let id = match result {
        Err(LsaError::Timeout { id }) => id,
        other => panic!("timeout expected, got {other:?}"),
    };
    assert!(
        matches!(rig.queue.state(id), Some(LsaState::WaitingLower { .. })),
        "the element stays in the queue and keeps running"
    );
    let listed = must(rig.queue.list(LsaFilter::default()), "list");
    assert!(
        listed.iter().any(|s| s.id == id),
        "the element is still listed"
    );

    rig.lower.complete(&a);
    rig.lower.complete(&b);
    let done = rig.wait_done(id).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&a, &b]),
        "the element went on to completion"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_element_waits_for_an_older_element_on_the_same_lower_node() {
    // exigence: NSO-TXN-COMMITQUEUE-10
    let rig = Rig::new(settings());
    let (a, b, c) = (node("order-a"), node("order-b"), node("order-c"));
    let (id1, _) = rig
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    let (id2, _) = rig
        .deposit_async(
            plan(&[&b, &c]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;

    assert!(id2 > id1, "later deposits get later identifiers");
    match rig.queue.state(id2) {
        Some(LsaState::Waiting { waiting_for }) => {
            assert!(
                waiting_for.contains(&id1),
                "the newer element waits for the older one"
            );
        }
        other => panic!("waiting state expected, got {other:?}"),
    }
    settle().await;
    rig.lower.view(|s| {
        assert_eq!(s.submits(&b), 1, "nothing more was sent to the shared node");
        assert_eq!(s.submits(&c), 0, "the waiting element sends nothing yet");
    });

    rig.lower.auto(&b, LowerItemState::Completed);
    rig.lower.auto(&c, LowerItemState::Completed);
    rig.lower.complete(&a);
    rig.lower.complete(&b);
    let done = rig.wait_done(id2).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&b, &c]),
        "the newer element ran after the older one"
    );
    rig.lower.view(|s| {
        let finished_b = s.position(|e| matches!(e, Ev::Finished { node } if *node == b));
        let submits_b = s.submit_positions(&b);
        assert_eq!(
            submits_b.len(),
            2,
            "one send per element on the shared node"
        );
        assert!(
            finished_b.iter().any(|f| *f < submits_b[1]),
            "the second send came after the first element finished on that node"
        );
    });
}

#[tokio::test(start_paused = true)]
async fn lsq_elements_on_different_lower_nodes_run_in_parallel() {
    // exigence: NSO-TXN-COMMITQUEUE-10
    let rig = Rig::new(settings());
    let (a, b) = (node("par-a"), node("par-b"));
    let (id1, items1) = rig
        .deposit_async(
            plan(&[&a]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    let (id2, items2) = rig
        .deposit_async(
            plan(&[&b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;

    assert_eq!(keys(&items1), set(&[&a]), "first element sent to its node");
    assert_eq!(
        keys(&items2),
        set(&[&b]),
        "second element sent to its own node while the first runs"
    );
    assert!(matches!(
        rig.queue.state(id1),
        Some(LsaState::WaitingLower { .. })
    ));
    assert!(matches!(
        rig.queue.state(id2),
        Some(LsaState::WaitingLower { .. })
    ));
    let listed = must(rig.queue.list(LsaFilter::default()), "list");
    for summary in &listed {
        assert!(
            summary.waiting_for_top.is_empty(),
            "disjoint elements never wait for each other"
        );
    }
    assert_eq!(listed.len(), 2, "both elements are active together");
}

#[tokio::test(start_paused = true)]
async fn lsq_rollback_on_error_reverts_the_lower_nodes_already_completed() {
    // exigence: NSO-TXN-COMMITQUEUE-19
    let rig = Rig::new(settings());
    let (a, b, c) = (node("rb-a"), node("rb-b"), node("rb-c"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto(&b, LowerItemState::Completed);
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Rollback);
    options.mode = Some(Mode::Atomic);
    let (id, items) = rig.deposit_async(plan(&[&a, &b, &c]), options).await;

    rig.lower
        .until(|s| s.completed_seen(&a) && s.completed_seen(&b))
        .await;
    rig.lower.fail(&c, &token("device"), &token("reason"));
    let done = rig.wait_done(id).await;

    assert!(done.failed.contains_key(&c), "the failure of c is reported");
    let mut rolled_back = done.rolled_back.clone();
    rolled_back.sort();
    assert_eq!(
        rolled_back,
        vec![a.clone(), b.clone()],
        "a and b are reverted, c is not"
    );
    let expected: BTreeSet<(LowerNodeId, u64)> = [
        (a.clone(), some(items.get(&a), "item a").0),
        (b.clone(), some(items.get(&b), "item b").0),
    ]
    .into_iter()
    .collect();
    let sent: BTreeSet<(LowerNodeId, u64)> = rig.lower.view(Sim::rollbacks).into_iter().collect();
    assert_eq!(
        sent, expected,
        "queue-item-rollback goes to the finished nodes only, with their item ids"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_continue_on_error_keeps_the_nodes_that_succeeded() {
    // exigence: NSO-TXN-COMMITQUEUE-19
    let rig = Rig::new(settings());
    let (a, b) = (node("cont-a"), node("cont-b"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto_fail(&b, &token("device"), &token("reason"));
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::NotAtomic);
    let (id, _) = rig.deposit_async(plan(&[&a, &b]), options).await;
    let done = rig.wait_done(id).await;

    assert_eq!(keys(&done.succeeded), set(&[&a]), "a is kept");
    assert_eq!(
        keys(&done.failed),
        set(&[&b]),
        "the failure of b is reported"
    );
    assert!(
        done.rolled_back.is_empty(),
        "nothing is reverted under continue"
    );
    assert!(
        rig.lower.view(|s| s.rollbacks().is_empty()),
        "no queue-item-rollback was sent"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_stop_on_error_locks_the_element_and_blocks_its_lower_nodes() {
    // exigence: NSO-TXN-COMMITQUEUE-19
    let rig = Rig::new(settings());
    let (a, b, c) = (node("stop-a"), node("stop-b"), node("stop-c"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto_fail(&b, &token("device"), &token("reason"));
    let (id1, _) = rig
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Stop),
        )
        .await;
    rig.alarms
        .until(|log| {
            log.iter()
                .any(|e| e.raised && e.kind == AlarmQueue::Stuck && e.element == id1)
        })
        .await;

    assert!(
        matches!(rig.queue.state(id1), Some(LsaState::Locked { .. })),
        "the element is locked after the failure"
    );
    let stuck = rig
        .alarms
        .events()
        .into_iter()
        .find(|e| e.raised && e.kind == AlarmQueue::Stuck && e.element == id1);
    let stuck = some(stuck, "stuck alarm");
    assert_eq!(
        stuck.device,
        Some(device_of(&b).as_str().to_owned()),
        "the alarm names the failing node"
    );

    rig.lower.auto(&b, LowerItemState::Completed);
    rig.lower.auto(&c, LowerItemState::Completed);
    let (id2, _) = rig
        .deposit_async(
            plan(&[&b, &c]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    match rig.queue.state(id2) {
        Some(LsaState::Waiting { waiting_for }) => {
            assert!(
                waiting_for.contains(&id1),
                "the next element waits for the locked one"
            );
        }
        other => panic!("waiting state expected, got {other:?}"),
    }
    settle().await;
    rig.lower.view(|s| {
        assert_eq!(s.submits(&b), 1, "nothing new reached the blocked node");
        assert_eq!(s.submits(&c), 0, "the blocked element sent nothing");
    });

    must(rig.queue.delete(id1), "delete the locked element");
    let done = rig.wait_done(id2).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&b, &c]),
        "deleting the locked element released its successor"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_unreachable_lower_node_is_retried_after_the_delay() {
    // exigence: NSO-TXN-COMMITQUEUE-12
    let delay = Duration::from_secs(5);
    let rig = Rig::new(LsaSettings {
        retry_delay: delay,
        ..settings()
    });
    let (a, b) = (node("retry-a"), node("retry-b"));
    rig.lower.script(&a, &[Step::Unreachable]);
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto(&b, LowerItemState::Completed);
    let queue = Arc::clone(&rig.queue);
    let lower = Arc::clone(&rig.lower);
    let deposit_plan = plan(&[&a, &b]);
    let task = tokio::spawn(async move {
        queue
            .deposit(
                &*lower,
                deposit_plan,
                opts(Dispatch::Asynchronous, ErrorOption::Continue),
            )
            .await
    });

    rig.lower.until(|s| s.submits(&a) >= 2).await;
    let id = match must(must(task.await, "deposit task"), "deposit") {
        LsaDepositResult::AsyncSubmitted { id, .. } => id,
        other => panic!("asynchronous deposit expected, got {other:?}"),
    };
    rig.lower.view(|s| {
        let times: Vec<Instant> = s
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Submit { node, at, .. } if *node == a => Some(*at),
                _ => None,
            })
            .collect();
        assert!(
            times[1].duration_since(times[0]) >= delay,
            "the second attempt waited for the delay"
        );
        let first_failed = s.submit_positions(&a)[0];
        let b_polled = s.position(|e| matches!(e, Ev::Status { node, .. } if *node == b));
        assert!(
            b_polled
                .iter()
                .any(|p| *p > first_failed && *p < s.submit_positions(&a)[1]),
            "the other node advanced while a waited"
        );
    });
    assert!(
        rig.alarms.events().iter().any(|e| e.raised
            && e.kind == AlarmQueue::TransientlyFailed
            && e.element == id
            && e.device == Some(device_of(&a).as_str().to_owned())),
        "a transient alarm names the unreachable node"
    );
    let done = rig.wait_done(id).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&a, &b]),
        "the element completed after the retry"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_error_names_the_lower_node_the_device_and_the_reason() {
    // exigence: NSO-TXN-COMMITQUEUE-22
    let rig = Rig::new(settings());
    let (a, b) = (node("err-a"), node("err-b"));
    let (device, reason) = (token("device"), token("reason"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto_fail(&b, &device, &reason);
    let result = rig
        .deposit(
            plan(&[&a, &b]),
            opts(Dispatch::Synchronous, ErrorOption::Continue),
        )
        .await;

    let failures: Vec<(LowerNodeId, Option<String>, String)> = match result {
        Ok(LsaDepositResult::Completed(done)) => done
            .failed
            .into_values()
            .map(|f| (f.lower_node, f.device, f.reason))
            .collect(),
        Err(error @ LsaError::LowerFailed { .. }) => {
            let text = error.to_string();
            assert!(
                text.contains(b.as_str()),
                "the message names the lower node"
            );
            assert!(
                text.contains(&device),
                "the message names the failing device"
            );
            match error {
                LsaError::LowerFailed {
                    lower_node,
                    device,
                    reason,
                    ..
                } => vec![(lower_node, device, reason)],
                _ => Vec::new(),
            }
        }
        other => panic!("a reported failure was expected, got {other:?}"),
    };
    assert_eq!(failures.len(), 1, "only b failed");
    assert_eq!(failures[0].0, b, "the failure names the lower node");
    assert_eq!(
        failures[0].1,
        Some(device),
        "the failure names the lower-node device"
    );
    assert!(
        failures[0].2.contains(&reason),
        "the failure keeps the reason"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_restart_polls_known_items_and_never_resubmits_them() {
    // exigence: BRIEF-TEST-6
    let mut first = Rig::new(settings());
    let (a, b) = (node("boot-a"), node("boot-b"));
    let (id, items) = first
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    first.stop().await;
    let (store, lower, alarms) = (
        Arc::clone(&first.store),
        Arc::clone(&first.lower),
        Arc::clone(&first.alarms),
    );
    drop(first);

    let second = open_queue(&store, settings(), &alarms);
    let (submits_before, polls_before) =
        lower.view(|s| (s.submits(&a) + s.submits(&b), s.polls(&a) + s.polls(&b)));
    let report = must(second.recover(&*lower).await, "recover");
    assert_eq!(report.polled, 2, "both known items are polled");
    assert_eq!(report.resubmitted, 0, "nothing is sent again");
    lower.view(|s| {
        assert_eq!(
            s.submits(&a) + s.submits(&b),
            submits_before,
            "no new commit-queued"
        );
        assert!(
            s.polls(&a) + s.polls(&b) >= polls_before + 2,
            "the known items were interrogated"
        );
        assert_eq!(
            s.items_of(&a).len() + s.items_of(&b).len(),
            2,
            "the lower nodes still hold one item each"
        );
    });

    lower.complete(&a);
    lower.complete(&b);
    let client: Arc<dyn LowerQueueClient> = Arc::clone(&lower) as Arc<dyn LowerQueueClient>;
    let handle = must(second.start(client), "start second scheduler");
    let done = match must(second.wait(id, None).await, "wait") {
        LsaWaitResult::Completed(done) => done,
        LsaWaitResult::TimedOut => panic!("wait without timeout cannot time out"),
    };
    let expected: BTreeMap<LowerNodeId, LowerItemId> = items;
    assert_eq!(
        done.succeeded, expected,
        "the element finished with the original item ids"
    );
    handle.stop().await;
}

#[tokio::test(start_paused = true)]
async fn lsq_restart_resubmits_with_the_same_label_when_no_item_id_was_stored() {
    // exigence: BRIEF-TEST-6
    let mut first = Rig::new(LsaSettings {
        retry_delay: Duration::from_secs(3_600),
        ..settings()
    });
    let (a, b) = (node("lab-a"), node("lab-b"));
    first.lower.script(&a, &[Step::LostAnswer]);
    first.lower.auto(&a, LowerItemState::Completed);
    first.lower.auto(&b, LowerItemState::Completed);
    let queue = Arc::clone(&first.queue);
    let lower_for_task = Arc::clone(&first.lower);
    let deposit_plan = plan(&[&a, &b]);
    let task = tokio::spawn(async move {
        queue
            .deposit(
                &*lower_for_task,
                deposit_plan,
                opts(Dispatch::Asynchronous, ErrorOption::Continue),
            )
            .await
    });
    first
        .lower
        .until(|s| s.submits(&a) == 1 && s.submits(&b) == 1)
        .await;
    first.stop().await;
    task.abort();
    let (store, lower, alarms) = (
        Arc::clone(&first.store),
        Arc::clone(&first.lower),
        Arc::clone(&first.alarms),
    );
    drop(first);

    let second = open_queue(&store, settings(), &alarms);
    let report = must(second.recover(&*lower).await, "recover");
    assert_eq!(
        report.resubmitted, 1,
        "the node without a stored item id is sent again"
    );
    assert_eq!(
        report.polled, 1,
        "the node with a stored item id is only polled"
    );
    lower.view(|s| {
        let labels: Vec<String> = s
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Submit { node, label, .. } if *node == a => Some(label.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(labels.len(), 2, "a was sent twice in total");
        assert_eq!(
            labels[0], labels[1],
            "the resubmission reuses the same label"
        );
        let delivered: Vec<bool> = s
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Submit {
                    node, delivered, ..
                } if *node == a => Some(*delivered),
                _ => None,
            })
            .collect();
        assert_eq!(
            delivered,
            vec![false, true],
            "the first answer was lost, the second arrived"
        );
        assert_eq!(
            s.items_of(&a).len(),
            1,
            "the lower node returned the same item, not a second one"
        );
        assert_eq!(s.submits(&b), 1, "b was never sent again");
    });
}

#[tokio::test(start_paused = true)]
async fn lsq_rollback_of_a_completed_element_rolls_back_every_lower_node() {
    // exigence: NSO-TXN-COMMITQUEUE-24
    let rig = Rig::new(settings());
    let (a, b, c) = (node("undo-a"), node("undo-b"), node("undo-c"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto(&b, LowerItemState::Completed);
    rig.lower.auto_fail(&c, &token("device"), &token("reason"));
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::NotAtomic);
    let (id, items) = rig.deposit_async(plan(&[&a, &b, &c]), options).await;
    let done = rig.wait_done(id).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&a, &b]),
        "a and b succeeded, c failed"
    );
    assert!(
        rig.lower.view(|s| s.rollbacks().is_empty()),
        "nothing reverted yet"
    );

    let new_id = must(
        rig.queue.rollback_completed(&*rig.lower, id).await,
        "rollback_completed",
    );
    assert!(new_id > id, "the reversal is tracked by a new element");
    let sent: BTreeSet<(LowerNodeId, u64)> = rig.lower.view(Sim::rollbacks).into_iter().collect();
    let expected: BTreeSet<(LowerNodeId, u64)> = [
        (a.clone(), some(items.get(&a), "item a").0),
        (b.clone(), some(items.get(&b), "item b").0),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        sent, expected,
        "the inverse is asked of every successful node and of no failed node"
    );

    let unknown = IdElement(id.0 + 1_000_000 + rnd() % 1_000);
    assert!(
        matches!(
            rig.queue.rollback_completed(&*rig.lower, unknown).await,
            Err(LsaError::UnknownElement { .. })
        ),
        "an unknown element cannot be reversed"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_alarm_is_raised_for_a_failed_lower_node() {
    // exigence: NSO-OPS-ALARME-17
    let rig = Rig::new(settings());
    let (a, b) = (node("alarm-a"), node("alarm-b"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto_fail(&b, &token("device"), &token("reason"));
    let (id1, _) = rig
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    rig.alarms
        .until(|log| {
            log.iter()
                .any(|e| e.raised && e.kind == AlarmQueue::Unsuccessful && e.element == id1)
        })
        .await;
    let raised = some(
        rig.alarms
            .events()
            .into_iter()
            .find(|e| e.raised && e.kind == AlarmQueue::Unsuccessful && e.element == id1),
        "failure alarm",
    );
    assert_eq!(
        raised.device,
        Some(device_of(&b).as_str().to_owned()),
        "the alarm names the failed node"
    );
    assert!(
        raised.text.contains(b.as_str()),
        "the alarm text names the failed node"
    );

    // Retried with success: the alarms of the element are cleared.
    let (c, d) = (node("alarm-c"), node("alarm-d"));
    rig.lower.auto(&c, LowerItemState::Completed);
    rig.lower.auto_fail(&d, &token("device"), &token("reason"));
    let (id2, _) = rig
        .deposit_async(
            plan(&[&c, &d]),
            opts(Dispatch::Asynchronous, ErrorOption::Stop),
        )
        .await;
    rig.alarms
        .until(|log| log.iter().any(|e| e.raised && e.element == id2))
        .await;
    assert!(
        !rig.alarms.active(id2).is_empty(),
        "the failure is signalled while the element is stuck"
    );

    rig.lower.auto(&d, LowerItemState::Completed);
    must(rig.queue.retry(id2), "retry");
    let done = rig.wait_done(id2).await;
    assert!(done.failed.is_empty(), "the retry succeeded");
    assert!(
        rig.alarms.active(id2).is_empty(),
        "the alarms of the element are erased after a successful retry"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_view_shows_the_lower_node_and_item_each_element_waits_for() {
    // exigence: NSO-TXN-COMMITQUEUE-13
    let rig = Rig::new(settings());
    let (a, b) = (node("view-a"), node("view-b"));
    let older = LowerItemId(rnd() % 1_000_000);
    rig.lower.auto_waiting(&a, vec![older]);
    let (id1, items) = rig
        .deposit_async(
            plan(&[&a, &b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    let (id2, _) = rig
        .deposit_async(
            plan(&[&b]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    rig.lower
        .until(|s| s.polls(&a) >= 1 && s.polls(&b) >= 1)
        .await;

    let listed = must(rig.queue.list(LsaFilter::default()), "list");
    assert_eq!(
        listed.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![id1, id2],
        "ascending order"
    );
    let first = &listed[0];
    assert!(
        first.waiting_for_top.is_empty(),
        "the oldest element waits for nobody"
    );
    let view_a = some(first.lower_nodes.get(&a), "view of a");
    assert_eq!(
        view_a.item_id,
        items.get(&a).copied(),
        "the lower item of a is shown"
    );
    assert_eq!(
        view_a.state,
        Some(LowerItemState::Waiting),
        "its state is shown"
    );
    assert_eq!(
        view_a.waiting_for,
        vec![older],
        "the lower item it waits for is shown"
    );
    let view_b = some(first.lower_nodes.get(&b), "view of b");
    assert_eq!(
        view_b.item_id,
        items.get(&b).copied(),
        "the lower item of b is shown"
    );
    assert_eq!(view_b.state, Some(LowerItemState::Executing));
    let second = &listed[1];
    assert_eq!(
        second.waiting_for_top,
        vec![id1],
        "the newer element shows the element it waits for"
    );
    assert!(
        second
            .lower_nodes
            .get(&b)
            .is_none_or(|v| v.item_id.is_none()),
        "nothing was sent for the waiting element"
    );

    let only_a = must(
        rig.queue.list(LsaFilter {
            lower_node: Some(a.clone()),
            limit: None,
        }),
        "list filtered",
    );
    assert_eq!(
        only_a.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![id1],
        "filter on a lower node"
    );
    let none = must(
        rig.queue.list(LsaFilter {
            lower_node: None,
            limit: Some(0),
        }),
        "list limited",
    );
    assert!(none.is_empty(), "a limit of zero returns nothing");
}

#[tokio::test(start_paused = true)]
async fn lsq_top_store_is_written_only_with_what_the_lower_nodes_accepted() {
    // exigence: BRIEF-SIG-1
    let rig = Rig::new(settings());

    // Atomic, every node succeeds: one commit for all of them.
    let (a, b) = (node("store-a"), node("store-b"));
    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.auto(&b, LowerItemState::Completed);
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::Atomic);
    let (id, _) = rig.deposit_async(plan(&[&a, &b]), options).await;
    rig.wait_done(id).await;
    let (ca, cb) = (rig.commits_touching(&a), rig.commits_touching(&b));
    assert_eq!(ca.len(), 1, "atomic: a is written once");
    assert_eq!(
        ca, cb,
        "atomic: a and b are written by the same single commit"
    );

    // Not atomic, every node succeeds: one commit per node.
    let (c, d) = (node("store-c"), node("store-d"));
    rig.lower.auto(&c, LowerItemState::Completed);
    rig.lower.auto(&d, LowerItemState::Completed);
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::NotAtomic);
    let (id, _) = rig.deposit_async(plan(&[&c, &d]), options).await;
    rig.wait_done(id).await;
    let (cc, cd) = (rig.commits_touching(&c), rig.commits_touching(&d));
    assert_eq!(
        (cc.len(), cd.len()),
        (1, 1),
        "not atomic: each node is written once"
    );
    assert_ne!(cc, cd, "not atomic: one commit per node");

    // Not atomic, one node fails: the failed node is never written.
    let (e, f) = (node("store-e"), node("store-f"));
    rig.lower.auto(&e, LowerItemState::Completed);
    rig.lower.auto_fail(&f, &token("device"), &token("reason"));
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::NotAtomic);
    let (id, _) = rig.deposit_async(plan(&[&e, &f]), options).await;
    rig.wait_done(id).await;
    assert_eq!(
        rig.commits_touching(&e).len(),
        1,
        "the accepted node is written"
    );
    assert!(
        rig.commits_touching(&f).is_empty(),
        "the failed node is never written"
    );

    // Atomic, one node fails: nothing is written.
    let (g, h) = (node("store-g"), node("store-h"));
    rig.lower.auto(&g, LowerItemState::Completed);
    rig.lower.auto_fail(&h, &token("device"), &token("reason"));
    let mut options = opts(Dispatch::Asynchronous, ErrorOption::Continue);
    options.mode = Some(Mode::Atomic);
    let (id, _) = rig.deposit_async(plan(&[&g, &h]), options).await;
    rig.wait_done(id).await;
    assert!(
        rig.commits_touching(&g).is_empty(),
        "atomic with a failure: the accepted node is not written"
    );
    assert!(
        rig.commits_touching(&h).is_empty(),
        "atomic with a failure: the failed node is not written"
    );
}

#[tokio::test(start_paused = true)]
async fn lsq_lock_and_unlock_work_on_a_two_stage_element() {
    // exigence: NSO-TXN-COMMITQUEUE-15
    let rig = Rig::new(settings());
    let a = node("lock-a");
    let (id1, _) = rig
        .deposit_async(
            plan(&[&a]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    assert!(
        matches!(rig.queue.lock(id1), Err(LsaError::ElementInProgress { id }) if id == id1),
        "an element running on its lower nodes refuses the lock"
    );
    let (id2, _) = rig
        .deposit_async(
            plan(&[&a]),
            opts(Dispatch::Asynchronous, ErrorOption::Continue),
        )
        .await;
    assert!(
        matches!(rig.queue.state(id2), Some(LsaState::Waiting { .. })),
        "second element waits"
    );

    must(rig.queue.lock(id2), "lock the waiting element");
    assert!(
        matches!(rig.queue.state(id2), Some(LsaState::Locked { .. })),
        "the element is locked"
    );
    let unknown = IdElement(id2.0 + 1_000_000 + rnd() % 1_000);
    assert!(matches!(
        rig.queue.lock(unknown),
        Err(LsaError::UnknownElement { .. })
    ));
    assert!(matches!(
        rig.queue.unlock(unknown),
        Err(LsaError::UnknownElement { .. })
    ));

    rig.lower.auto(&a, LowerItemState::Completed);
    rig.lower.complete(&a);
    rig.wait_done(id1).await;
    settle().await;
    assert_eq!(
        rig.lower.view(|s| s.submits(&a)),
        1,
        "a locked element is not sent even when its predecessor is done"
    );
    assert!(
        matches!(rig.queue.state(id2), Some(LsaState::Locked { .. })),
        "still locked"
    );

    must(rig.queue.unlock(id2), "unlock");
    assert!(
        matches!(rig.queue.unlock(id2), Err(LsaError::ElementNotLocked { id }) if id == id2),
        "unlocking an element that is not locked is refused"
    );
    let done = rig.wait_done(id2).await;
    assert_eq!(
        keys(&done.succeeded),
        set(&[&a]),
        "the unlocked element went through"
    );
    assert_eq!(
        rig.lower.view(|s| s.submits(&a)),
        2,
        "it was sent after the unlock"
    );
}
