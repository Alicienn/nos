//! Properties (`proptest`, WP214T) of fine-grained locks: disjoint devices never blocked,
//! mutual exclusion, no deadlock and no starvation, empty state at rest.
//!
//! **Multi-thread** `tokio` runtime (one per case). "Holding for a bounded time" = yielding a few
//! times (`yield_now`): no real clock is read to hold a lock. The time bounds
//! (`timeout`) only serve to turn a deadlock into a test failure.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::tracked::IdTransaction;
use nos_txn::locks::LockManager;
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

const KEY_COUNT: usize = 5;
const BOUND: Duration = Duration::from_secs(10);

fn failure<E: std::fmt::Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

fn runtime() -> Result<tokio::runtime::Runtime, TestCaseError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_time()
        .build()
        .map_err(failure)
}

fn key(i: usize) -> Result<DeviceId, TestCaseError> {
    DeviceId::new(&format!("k{i}")).map_err(failure)
}

/// Indices of the keys described by a bit mask (bit `i`: key `ki`).
fn indices(masked: u8) -> Vec<usize> {
    (0..KEY_COUNT).filter(|i| masked & (1 << i) != 0).collect()
}

/// Set of keys described by a bit mask.
fn set(masked: u8) -> Result<BTreeSet<DeviceId>, TestCaseError> {
    indices(masked).into_iter().map(key).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::from_value(n)
}

async fn hold(yields: usize) {
    for _ in 0..yields {
        tokio::task::yield_now().await;
    }
}

/// A task: acquires `keys` (without delay), checks exclusion on `counters`, holds `yields`
/// turns, releases.
fn task_exclusion(
    v: LockManager,
    keys: BTreeSet<DeviceId>,
    idx: Vec<usize>,
    id: u64,
    yields: usize,
    counters: Arc<Vec<AtomicUsize>>,
    violation: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<Result<(), TxnError>> {
    tokio::spawn(async move {
        let guard = v.acquire(&keys, t(id), None).await?;
        for i in &idx {
            if counters[*i].fetch_add(1, Ordering::SeqCst) != 0 {
                violation.store(true, Ordering::SeqCst);
            }
        }
        hold(yields).await;
        for i in &idx {
            counters[*i].fetch_sub(1, Ordering::SeqCst);
        }
        drop(guard);
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 16, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TXN-CONCURRENCE-06
    #[test]
    fn prop_equipements_differents_ne_se_bloquent_jamais(
        assignment in proptest::collection::vec(0u8..3, 1..=KEY_COUNT),
    ) {
        // key i: 0 = none, 1 = E1, 2 = E2 (disjoint by construction)
        let mut m1 = 0u8;
        let mut m2 = 0u8;
        for (i, a) in assignment.iter().enumerate() {
            if *a == 1 { m1 |= 1 << i; }
            if *a == 2 { m2 |= 1 << i; }
        }
        let e1 = set(m1)?;
        let e2 = set(m2)?;
        let rt = runtime()?;
        let v = LockManager::new();
        let outcome = rt.block_on(async {
            let g1 = v.acquire(&e1, t(1), Some(Duration::ZERO)).await.map_err(failure)?;
            // T1 holds E1 until the end of the test: T2 must obtain E2 without waiting an instant
            let g2 = tokio::time::timeout(BOUND, v.acquire(&e2, t(2), Some(Duration::ZERO)))
                .await
                .map_err(failure)?
                .map_err(failure)?;
            Ok::<_, TestCaseError>((g1, g2))
        });
        let (g1, g2) = outcome?;
        prop_assert_eq!(g1.keys(), &e1);
        prop_assert_eq!(g2.keys(), &e2);
        prop_assert_eq!(v.state().holders.len(), e1.len() + e2.len());
    }

    // exigence: RFC6241-7.5-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_exclusion_mutuelle(
        tasks in proptest::collection::vec((0u8..32, 0usize..4), 2..=12),
    ) {
        let rt = runtime()?;
        let v = LockManager::new();
        let counters: Arc<Vec<AtomicUsize>> =
            Arc::new((0..KEY_COUNT).map(|_| AtomicUsize::new(0)).collect());
        let violation = Arc::new(AtomicBool::new(false));
        let outputs = rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (masked, yields)) in tasks.iter().enumerate() {
                hs.push(task_exclusion(
                    v.clone(),
                    set(*masked)?,
                    indices(*masked),
                    n as u64 + 1,
                    *yields,
                    counters.clone(),
                    violation.clone(),
                ));
            }
            let mut outputs = Vec::new();
            for h in hs {
                outputs.push(tokio::time::timeout(BOUND, h).await);
            }
            Ok::<_, TestCaseError>(outputs)
        })?;
        for s in outputs {
            s.map_err(failure)?.map_err(failure)?.map_err(failure)?;
        }
        prop_assert!(!violation.load(Ordering::SeqCst), "une clé a eu deux détenteurs");
        for c in counters.iter() {
            prop_assert_eq!(c.load(Ordering::SeqCst), 0);
        }
    }

    // exigence: BRIEF-TEST-2, BRIEF-TEST-6
    #[test]
    fn prop_pas_d_interblocage(
        tasks in proptest::collection::vec((0u8..32, 0usize..4, 0u8..32), 2..=12),
    ) {
        // each task takes a first set then, after releasing it, a second
        let rt = runtime()?;
        let v = LockManager::new();
        let outputs = rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (m1, yields, m2)) in tasks.iter().enumerate() {
                let v = v.clone();
                let c1 = set(*m1)?;
                let c2 = set(*m2)?;
                let (y, id) = (*yields, n as u64 + 1);
                hs.push(tokio::spawn(async move {
                    let g = v.acquire(&c1, t(id), None).await?;
                    hold(y).await;
                    drop(g);
                    let g = v.acquire(&c2, t(id + 100), None).await?;
                    hold(y).await;
                    drop(g);
                    Ok::<(), TxnError>(())
                }));
            }
            let mut outputs = Vec::new();
            for h in hs {
                outputs.push(tokio::time::timeout(BOUND, h).await);
            }
            Ok::<_, TestCaseError>(outputs)
        })?;
        for s in outputs {
            s.map_err(|_| TestCaseError::fail("interblocage : borne de temps dépassée"))?
                .map_err(failure)?
                .map_err(failure)?;
        }
        prop_assert!(v.state().is_empty());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TEST-6
    #[test]
    fn prop_pas_de_famine(
        expected_value in 1u8..32,
        flow in proptest::collection::vec((0u8..32, 0usize..4, 1usize..4), 0..=10),
        held in 0usize..6,
    ) {
        let rt = runtime()?;
        let v = LockManager::new();
        let (rw, outputs) = rt.block_on(async {
            let s = set(expected_value)?;
            // a holder holds all of S; the expected task W gets queued behind it
            let h0 = v.acquire(&s, t(1), Some(Duration::ZERO)).await.map_err(failure)?;
            let vw = v.clone();
            let w = tokio::spawn(async move {
                let g = vw.acquire(&s, t(2), None).await?;
                hold(1).await;
                drop(g);
                Ok::<(), TxnError>(())
            });
            // wait until W is in the queue before the flow (it is "older")
            let start = tokio::time::timeout(BOUND, async {
                while v.state().waits.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            start.map_err(|_| TestCaseError::fail("W n'est jamais entrée dans la file"))?;
            // flow of more recent requests, which repeat
            let mut hs = Vec::new();
            for (n, (masked, yields, turns)) in flow.iter().enumerate() {
                let v = v.clone();
                let c = set(*masked)?;
                let (y, tr, id) = (*yields, *turns, 10 + 10 * n as u64);
                hs.push(tokio::spawn(async move {
                    for k in 0..tr {
                        let g = v.acquire(&c, t(id + k as u64), None).await?;
                        hold(y).await;
                        drop(g);
                    }
                    Ok::<(), TxnError>(())
                }));
            }
            hold(held).await;
            drop(h0);
            let rw = tokio::time::timeout(BOUND, w).await;
            let mut outputs = Vec::new();
            for h in hs {
                outputs.push(tokio::time::timeout(BOUND, h).await);
            }
            Ok::<_, TestCaseError>((rw, outputs))
        })?;
        rw.map_err(|_| TestCaseError::fail("famine : W n'a jamais obtenu ses clés"))?
            .map_err(failure)?
            .map_err(failure)?;
        for s in outputs {
            s.map_err(|_| TestCaseError::fail("flux bloqué"))?
                .map_err(failure)?
                .map_err(failure)?;
        }
        prop_assert!(v.state().is_empty());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_etat_vide_au_repos(
        tasks in proptest::collection::vec(
            (0u8..32, 0usize..4, proptest::option::of(0usize..6)),
            1..=12,
        ),
    ) {
        // some tasks are cancelled after any number of turns
        let rt = runtime()?;
        let v = LockManager::new();
        rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (masked, yields, cancellation)) in tasks.iter().enumerate() {
                let v = v.clone();
                let c = set(*masked)?;
                let (y, id) = (*yields, n as u64 + 1);
                let h = tokio::spawn(async move {
                    let g = v.acquire(&c, t(id), None).await?;
                    hold(y).await;
                    drop(g);
                    Ok::<(), TxnError>(())
                });
                hs.push((h, *cancellation));
            }
            for (h, cancellation) in hs {
                if let Some(turns) = cancellation {
                    hold(turns).await;
                    h.abort();
                    // cancelled or already finished: both are allowed
                    let _ = tokio::time::timeout(BOUND, h)
                        .await
                        .map_err(|_| TestCaseError::fail("tâche bloquée"))?;
                } else {
                    let r = tokio::time::timeout(BOUND, h)
                        .await
                        .map_err(|_| TestCaseError::fail("tâche bloquée"))?;
                    r.map_err(failure)?.map_err(failure)?;
                }
            }
            Ok::<_, TestCaseError>(())
        })?;
        prop_assert!(v.state().is_empty(), "{:?}", v.state());
    }
}
