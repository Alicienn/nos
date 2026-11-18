//! Acceptance tests (WP214T) of the per-device fine-grained locks (WP203 contract, `locks.rs`).
//!
//! Written against the public API of the skeleton (`LockManager`, `LockGuard`, `LocksState`,
//! `LockWaiting`, `TxnError::{LockNotObtained, LockAlreadyHeld}`), without reading any implementation.
//! The timeouts are in **paused** `tokio` time (`start_paused`, `advance`): no real waiting. The
//! concurrent tasks are `tokio` tasks on a single-thread runtime; `leave_run` gives them the
//! floor so they advance up to their next wait point.
//!
//! Contract choices taken up here: FIFO queue per key (a more recent request does not
//! overtake an older request waiting for one of its keys, even if that key does not yet hold
//! anything); re-entrance refused immediately (`LockAlreadyHeld`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::locks::{LockGuard, LockManager, LockWaiting};
use nos_txn::tracked::IdTransaction;
use tokio::task::JoinHandle;
use tokio::time::Instant;

type Outcome = Result<LockGuard, TxnError>;

// ---------------------------------------------------------------------------------------
// Helpers (no behavior assertion here)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn eq(name: &str) -> DeviceId {
    ok(DeviceId::new(name), "device identifier")
}

fn keys(names: &[&str]) -> BTreeSet<DeviceId> {
    names.iter().map(|n| eq(n)).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::from_value(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Yields to the other tasks until they are blocked.
async fn leave_run() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Launches an acquisition request in a separate task.
fn request(
    v: &LockManager,
    names: &[&str],
    n: u64,
    timeout: Option<Duration>,
) -> JoinHandle<Outcome> {
    let v = v.clone();
    let c = keys(names);
    tokio::spawn(async move { v.acquire(&c, t(n), timeout).await })
}

/// Acquisition that must succeed right away; a failure or a blocking makes the test fail.
async fn acquire_fast(v: &LockManager, names: &[&str], n: u64) -> LockGuard {
    let c = keys(names);
    let prior = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquire(&c, t(n), Some(Duration::ZERO)),
    )
    .await;
    let fast = prior.elapsed() < ms(1);
    let guard = ok(ok(r, "acquisition blocked"), "acquisition refused");
    assert!(fast, "the acquisition should have been immediate");
    guard
}

/// Retrieves the guard of a finished acquisition task.
async fn guard_of(h: JoinHandle<Outcome>) -> LockGuard {
    ok(ok(h.await, "task"), "acquisition")
}

fn holder(v: &LockManager, name: &str) -> Option<IdTransaction> {
    v.state().holders.get(&eq(name)).copied()
}

fn waited_names(v: &LockManager) -> Vec<u64> {
    v.state().waits.iter().map(|a| a.owner.value()).collect()
}

// ---------------------------------------------------------------------------------------
// Acceptance cases
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_acquire_then_release() {
    let v = LockManager::new();
    let g = acquire_fast(&v, &["A"], 1).await;
    assert_eq!(g.keys(), &keys(&["A"]));
    assert_eq!(g.owner(), t(1));
    assert_eq!(holder(&v, "A"), Some(t(1)));
    drop(g);
    let g2 = acquire_fast(&v, &["A"], 2).await;
    assert_eq!(holder(&v, "A"), Some(t(2)));
    drop(g2);
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn lock_timeout_exceeded_names_device_and_holder() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["A"], 1).await;
    let h = request(&v, &["A"], 2, Some(ms(100)));
    leave_run().await;
    tokio::time::advance(ms(99)).await;
    leave_run().await;
    assert!(!h.is_finished(), "no abandonment before the timeout ends");
    assert_eq!(waited_names(&v), vec![2]);
    tokio::time::advance(ms(2)).await;
    leave_run().await;
    assert!(h.is_finished());
    let r = ok(h.await, "task");
    let Err(TxnError::LockNotObtained {
        device,
        holder: holds,
        ahead,
        timeout,
    }) = r
    else {
        panic!("LockNotObtained expected, got {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(holds, Some(t(1)));
    assert_eq!(ahead, None);
    assert_eq!(timeout, ms(100));
    assert!(v.state().waits.is_empty(), "T2 is no longer in the queue");
    assert_eq!(holder(&v, "A"), Some(t(1)));
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_wait_then_acquisition() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h = request(&v, &["A"], 2, None);
    leave_run().await;
    assert!(!h.is_finished(), "T2 must wait while T1 holds A");
    drop(g1);
    leave_run().await;
    assert!(h.is_finished(), "T2 must be woken by the release");
    let g2 = guard_of(h).await;
    assert_eq!(g2.keys(), &keys(&["A"]));
    assert_eq!(g2.owner(), t(2));
    assert_eq!(holder(&v, "A"), Some(t(2)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn lock_atomic_acquisition_does_not_hold_part() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["B"], 1).await;
    let h2 = request(&v, &["A", "B"], 2, None);
    leave_run().await;
    assert!(!h2.is_finished());
    let state = v.state();
    assert_eq!(
        state.holders.get(&eq("A")),
        None,
        "A must not be held by T2 while waiting"
    );
    assert_eq!(state.holders.get(&eq("B")), Some(&t(1)));
    // a request on another key passes right away
    let g3 = acquire_fast(&v, &["C"], 3).await;
    drop(g3);
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished());
    let g2 = guard_of(h2).await;
    assert_eq!(g2.keys(), &keys(&["A", "B"]));
    let expected: BTreeMap<DeviceId, IdTransaction> = [(eq("A"), t(2)), (eq("B"), t(2))].into();
    assert_eq!(v.state().holders, expected);
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_fairness_fifo_by_key() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    let h3 = request(&v, &["A"], 3, None);
    leave_run().await;
    assert_eq!(waited_names(&v), vec![2, 3]);
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished(), "T2, arrived first, goes first");
    assert!(!h3.is_finished(), "T3 waits for T2");
    assert_eq!(holder(&v, "A"), Some(t(2)));
    let g2 = guard_of(h2).await;
    drop(g2);
    leave_run().await;
    assert!(h3.is_finished());
    assert_eq!(holder(&v, "A"), Some(t(3)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn lock_no_excess_multi_key_request() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["B"], 1).await;
    let h2 = request(&v, &["A", "B"], 2, None);
    leave_run().await;
    let h3 = request(&v, &["A"], 3, None);
    leave_run().await;
    assert!(
        !h3.is_finished(),
        "T3 must not overtake T2 on A, even if A is free"
    );
    assert_eq!(holder(&v, "A"), None);
    assert_eq!(waited_names(&v), vec![2, 3]);
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished());
    assert!(!h3.is_finished(), "T3 goes after T2");
    let g2 = guard_of(h2).await;
    drop(g2);
    leave_run().await;
    assert!(h3.is_finished());
    assert_eq!(holder(&v, "A"), Some(t(3)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn lock_abandoned_request_releases_queue() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["B"], 1).await;
    let h2 = request(&v, &["A", "B"], 2, Some(ms(100)));
    leave_run().await;
    let h3 = request(&v, &["A"], 3, None);
    leave_run().await;
    assert!(!h3.is_finished());
    tokio::time::advance(ms(101)).await;
    leave_run().await;
    assert!(h2.is_finished());
    assert!(matches!(
        ok(h2.await, "task"),
        Err(TxnError::LockNotObtained { .. })
    ));
    assert!(h3.is_finished(), "T3 gets A as soon as T2 gave up");
    let g3 = guard_of(h3).await;
    assert_eq!(g3.keys(), &keys(&["A"]));
    assert!(v.state().waits.is_empty());
    assert_eq!(holder(&v, "B"), Some(t(1)));
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_guard_destroyed_released() {
    let v = LockManager::new();
    {
        let g = acquire_fast(&v, &["A", "B"], 1).await;
        assert_eq!(v.state().holders.len(), 2);
        assert_eq!(g.keys().len(), 2);
    }
    assert!(v.state().is_empty());
    let g = acquire_fast(&v, &["A", "B"], 2).await;
    assert_eq!(g.owner(), t(2));
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn lock_task_cancelled_while_holding_released() {
    let v = LockManager::new();
    let v2 = v.clone();
    let task = tokio::spawn(async move {
        let _g = v2.acquire(&keys(&["A", "B"]), t(1), None).await;
        std::future::pending::<()>().await;
    });
    leave_run().await;
    assert_eq!(v.state().holders.len(), 2, "the task holds A and B");
    task.abort();
    let end = task.await;
    assert!(end.is_err_and(|e| e.is_cancelled()));
    leave_run().await;
    assert!(v.state().is_empty(), "cancellation releases everything");
    let _g = acquire_fast(&v, &["A", "B"], 2).await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn lock_task_cancelled_waiting_leaves_queue() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    let h3 = request(&v, &["A"], 3, None);
    leave_run().await;
    assert_eq!(waited_names(&v), vec![2, 3]);
    h2.abort();
    let end = h2.await;
    assert!(end.is_err_and(|e| e.is_cancelled()));
    leave_run().await;
    assert_eq!(waited_names(&v), vec![3], "T2 has left the queue");
    drop(g1);
    leave_run().await;
    assert!(h3.is_finished(), "T3 goes, T2 no longer blocks anyone");
    assert_eq!(holder(&v, "A"), Some(t(3)));
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn lock_panic_released() {
    let v = LockManager::new();
    let v2 = v.clone();
    let task = tokio::spawn(async move {
        let _g = v2.acquire(&keys(&["A", "B"]), t(1), None).await;
        panic!("voluntary test panic, guard held");
    });
    let end = task.await;
    assert!(end.is_err_and(|e| e.is_panic()));
    assert!(v.state().is_empty(), "the panic releases everything");
    let g = acquire_fast(&v, &["A", "B"], 2).await;
    assert_eq!(g.keys().len(), 2, "the manager remains usable");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_empty_set() {
    let v = LockManager::new();
    let g = acquire_fast(&v, &[], 1).await;
    assert!(g.keys().is_empty());
    assert_eq!(g.owner(), t(1));
    assert!(v.state().is_empty());
    // even when a key is held by another
    let _other = acquire_fast(&v, &["A"], 2).await;
    let g2 = acquire_fast(&v, &[], 3).await;
    assert!(g2.keys().is_empty());
    assert_eq!(v.state().holders.len(), 1);
    drop(g);
    drop(g2);
    assert_eq!(
        v.state().holders.len(),
        1,
        "releasing an empty guard changes nothing"
    );
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_duplicate_keys() {
    let v = LockManager::new();
    let list = vec![eq("A"), eq("A"), eq("B"), eq("A")];
    let set: BTreeSet<DeviceId> = list.into_iter().collect();
    assert_eq!(set.len(), 2);
    let g = ok(
        v.acquire(&set, t(1), Some(Duration::ZERO)).await,
        "acquisition",
    );
    assert_eq!(g.keys().len(), 2);
    assert_eq!(v.state().holders.len(), 2);
    let duplicate: BTreeSet<DeviceId> = vec![eq("A"), eq("A")].into_iter().collect();
    assert_eq!(duplicate.len(), 1);
    let r = v.acquire(&duplicate, t(2), Some(Duration::ZERO)).await;
    assert!(
        matches!(r, Err(TxnError::LockNotObtained { .. })),
        "A is held by T1 : {r:?}"
    );
    drop(g);
    let g2 = ok(
        v.acquire(&duplicate, t(2), Some(Duration::ZERO)).await,
        "acquisition of A",
    );
    assert_eq!(g2.keys().len(), 1);
    assert_eq!(v.state().holders.len(), 1);
    drop(g2);
    assert!(v.state().is_empty(), "a single release frees the key");
    let _g3 = acquire_fast(&v, &["A"], 3).await;
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_state_holders_and_waits() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["A"], 1).await;
    let _h2 = request(&v, &["A", "B"], 2, None);
    leave_run().await;
    let _h3 = request(&v, &["A"], 3, None);
    leave_run().await;
    let state = v.state();
    let holders: BTreeMap<DeviceId, IdTransaction> = [(eq("A"), t(1))].into();
    assert_eq!(state.holders, holders);
    assert_eq!(
        state.waits,
        vec![
            LockWaiting {
                owner: t(2),
                keys: keys(&["A", "B"])
            },
            LockWaiting {
                owner: t(3),
                keys: keys(&["A"])
            },
        ]
    );
    assert!(!state.is_empty());
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_timeout_zero_fails_immediately() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["A"], 1).await;
    let prior = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquire(&keys(&["A"]), t(2), Some(Duration::ZERO)),
    )
    .await;
    assert!(prior.elapsed() < ms(1), "no wait with a zero timeout");
    let r = ok(r, "a zero timeout is not 'no timeout'");
    let Err(TxnError::LockNotObtained {
        device,
        holder: holds,
        timeout,
        ..
    }) = r
    else {
        panic!("LockNotObtained expected, got {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(holds, Some(t(1)));
    assert_eq!(timeout, Duration::ZERO);
    assert!(v.state().waits.is_empty());
    // free key: success
    let g = ok(
        v.acquire(&keys(&["B"]), t(2), Some(Duration::ZERO)).await,
        "free key with a zero timeout",
    );
    assert_eq!(g.keys(), &keys(&["B"]));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn lock_release_wakes_correct_next() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A", "B"], 1).await;
    let h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    let h3 = request(&v, &["B"], 3, None);
    leave_run().await;
    let h4 = request(&v, &["A", "B"], 4, None);
    leave_run().await;
    assert_eq!(waited_names(&v), vec![2, 3, 4]);
    drop(g1);
    leave_run().await;
    assert!(
        h2.is_finished() && h3.is_finished(),
        "T2 and T3 go together"
    );
    assert!(!h4.is_finished(), "T4 waits for both");
    assert_eq!(holder(&v, "A"), Some(t(2)));
    assert_eq!(holder(&v, "B"), Some(t(3)));
    let g2 = guard_of(h2).await;
    let g3 = guard_of(h3).await;
    drop(g2);
    leave_run().await;
    assert!(!h4.is_finished(), "B is still held by T3");
    drop(g3);
    leave_run().await;
    assert!(h4.is_finished());
    let g4 = guard_of(h4).await;
    assert_eq!(g4.keys(), &keys(&["A", "B"]));
}

// exigence: BRIEF-PERF-3
#[tokio::test]
async fn lock_many_keys() {
    let v = LockManager::new();
    let all_of_them: BTreeSet<DeviceId> = (0..1000)
        .map(|i| eq(&format!("equipement-{i:04}")))
        .collect();
    assert_eq!(all_of_them.len(), 1000);
    let start = std::time::Instant::now();
    let g = ok(
        v.acquire(&all_of_them, t(1), Some(Duration::ZERO)).await,
        "acquisition of 1000 keys",
    );
    drop(g);
    let duration = start.elapsed();
    assert!(
        duration < ms(100),
        "acquisition and release of 1000 keys : {duration:?}"
    );
    assert!(v.state().is_empty(), "no key remains held");
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_poisoned_mutex_no_effect() {
    let v = LockManager::new();
    // a system thread that panics while holding a guard
    let v2 = v.clone();
    let thread = std::thread::spawn(move || {
        let rt = ok(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build(),
            "thread runtime",
        );
        rt.block_on(async {
            let _g = v2.acquire(&keys(&["A"]), t(1), None).await;
            panic!("voluntary thread panic, guard held");
        });
    });
    assert!(thread.join().is_err());
    // a task that panics while others acquire
    let v3 = v.clone();
    let panic = tokio::spawn(async move {
        let _g = v3.acquire(&keys(&["B"]), t(2), None).await;
        panic!("voluntary task panic, guard held");
    });
    let v4 = v.clone();
    let other = tokio::spawn(async move {
        let g = v4.acquire(&keys(&["C"]), t(3), None).await;
        g.map(|g| g.keys().len())
    });
    assert!(panic.await.is_err_and(|e| e.is_panic()));
    assert_eq!(ok(ok(other.await, "task"), "acquisition of C"), 1);
    assert!(v.state().is_empty(), "no key remains held after the panics");
    let g = ok(
        v.acquire(&keys(&["A", "B", "C"]), t(4), Some(Duration::ZERO))
            .await,
        "the manager remains usable",
    );
    assert_eq!(g.keys().len(), 3);
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_reentrance_denied_immediately() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["A", "B"], 1).await;
    for timeout in [None, Some(ms(100))] {
        let prior = Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(1),
            v.acquire(&keys(&["B", "C"]), t(1), timeout),
        )
        .await;
        assert!(prior.elapsed() < ms(1), "the refusal is immediate");
        let r = ok(r, "re-entrance : waiting instead of refusal");
        let Err(TxnError::LockAlreadyHeld { device, owner }) = r else {
            panic!("LockAlreadyHeld expected, got {r:?}");
        };
        assert_eq!(device, eq("B"));
        assert_eq!(owner, t(1));
    }
    let state = v.state();
    assert!(
        state.waits.is_empty(),
        "the refused request does not enter the queue"
    );
    assert_eq!(state.holders.len(), 2, "C is not taken");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_same_transaction_pending_ask_again() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    assert_eq!(waited_names(&v), vec![2]);
    // transaction 2 requests again while its first request waits
    let prior = Instant::now();
    let r =
        tokio::time::timeout(Duration::from_secs(1), v.acquire(&keys(&["A"]), t(2), None)).await;
    assert!(prior.elapsed() < ms(1), "the refusal is immediate");
    let r = ok(r, "second request : waiting instead of refusal");
    let Err(TxnError::LockAlreadyHeld { device, owner }) = r else {
        panic!("LockAlreadyHeld expected, got {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(owner, t(2));
    assert_eq!(
        waited_names(&v),
        vec![2],
        "the first request stays alone in the queue"
    );
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished(), "the first request completes normally");
    let g2 = guard_of(h2).await;
    assert_eq!(g2.owner(), t(2));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn lock_exit_by_timeout_wakes_multi_key_request() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["B"], 1).await;
    let h2 = request(&v, &["A", "B"], 2, Some(ms(100)));
    leave_run().await;
    // T3 wants A and C (C free): blocked only by T2 on A
    let h3 = request(&v, &["A", "C"], 3, None);
    leave_run().await;
    assert!(!h3.is_finished());
    assert_eq!(holder(&v, "C"), None);
    tokio::time::advance(ms(101)).await;
    leave_run().await;
    assert!(matches!(
        ok(h2.await, "task"),
        Err(TxnError::LockNotObtained { .. })
    ));
    assert!(h3.is_finished(), "T2 leaving on timeout wakes T3");
    let g3 = guard_of(h3).await;
    assert_eq!(g3.keys(), &keys(&["A", "C"]));
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn lock_timeout_names_the_one_ahead() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["A"], 1).await;
    let _h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    let h3 = request(&v, &["A"], 3, Some(ms(100)));
    leave_run().await;
    tokio::time::advance(ms(101)).await;
    leave_run().await;
    assert!(h3.is_finished());
    let r = ok(h3.await, "task");
    let Err(TxnError::LockNotObtained {
        device,
        holder: holds,
        ahead,
        timeout,
    }) = r
    else {
        panic!("LockNotObtained expected, got {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(holds, Some(t(1)));
    assert_eq!(ahead, Some(t(2)));
    assert_eq!(timeout, ms(100));
    assert_eq!(
        waited_names(&v),
        vec![2],
        "T3 has left the queue, T2 remains"
    );
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn lock_timeout_names_first_blocking_key() {
    let v = LockManager::new();
    let _g1 = acquire_fast(&v, &["B"], 1).await;
    let _g2 = acquire_fast(&v, &["C"], 2).await;
    let h = request(&v, &["A", "B", "C"], 3, Some(ms(100)));
    leave_run().await;
    tokio::time::advance(ms(101)).await;
    leave_run().await;
    let r = ok(h.await, "task");
    let Err(TxnError::LockNotObtained {
        device,
        holder: holds,
        ahead,
        ..
    }) = r
    else {
        panic!("LockNotObtained expected, got {r:?}");
    };
    assert_eq!(device, eq("B"), "A is free : the first blocking key is B");
    assert_eq!(holds, Some(t(1)));
    assert_eq!(ahead, None);
}
