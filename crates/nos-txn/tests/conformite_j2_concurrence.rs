//! Conformance J2: concurrency without a global lock and locking limited to the devices of the plan.
//!
//! Covers `NSO-TXN-CONCURRENCE-01` (the transaction code runs in parallel, without a
//! global lock) and `NSO-TXN-LOCK-11` (no broad locking: only the devices of
//! the plan are locked). The tests target the lock manager of
//! `nos_txn::locks`, through the public API, with `tokio` delays in paused time.

use std::collections::BTreeSet;
use std::time::Duration;

use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::tracked::IdTransaction;
use nos_txn::locks::LockManager;

fn eq(name: &str) -> DeviceId {
    DeviceId::new(name).unwrap_or_else(|e| panic!("identifiant {name} : {e:?}"))
}

fn keys(names: &[&str]) -> BTreeSet<DeviceId> {
    names.iter().map(|n| eq(n)).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::from_value(n)
}

// exigence: NSO-TXN-CONCURRENCE-01
#[tokio::test(start_paused = true)]
async fn conc_disjoint_transactions_hold_their_locks_at_same_time() {
    let v = LockManager::new();
    // Zero delay: any wait would make acquisition fail. Three transactions on
    // pairwise disjoint devices must therefore pass together, without a global lock.
    let g1 = v
        .acquire(&keys(&["r1"]), t(1), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T1 : {e:?}"));
    let g2 = v
        .acquire(&keys(&["r2", "r3"]), t(2), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T2 : {e:?}"));
    let g3 = v
        .acquire(&keys(&["r4"]), t(3), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T3 : {e:?}"));

    let state = v.state();
    assert!(state.waits.is_empty(), "personne n'attend : {state:?}");
    assert_eq!(state.holders.len(), 4, "quatre équipements tenus");
    assert_eq!(state.holders.get(&eq("r1")), Some(&t(1)));
    assert_eq!(state.holders.get(&eq("r2")), Some(&t(2)));
    assert_eq!(state.holders.get(&eq("r3")), Some(&t(2)));
    assert_eq!(state.holders.get(&eq("r4")), Some(&t(3)));
    drop((g1, g2, g3));
    assert!(v.state().is_empty(), "tout est rendu");
}

// exigence: NSO-TXN-CONCURRENCE-01
#[tokio::test(start_paused = true)]
async fn conc_only_overlap_waits() {
    let v = LockManager::new();
    let g1 = v
        .acquire(&keys(&["r1", "r2"]), t(1), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T1 : {e:?}"));
    // T2 overlaps r2: refused immediately, naming the conflicting device.
    let r = v
        .acquire(&keys(&["r2", "r3"]), t(2), Some(Duration::ZERO))
        .await;
    match r {
        Err(TxnError::LockNotObtained {
            device,
            holder,
            ..
        }) => {
            assert_eq!(device, eq("r2"));
            assert_eq!(holder, Some(t(1)));
        }
        other => panic!("VerrouNonObtenu attendu, obtenu {other:?}"),
    }
    // r3, which T2 did not obtain, was not held by anyone.
    assert_eq!(v.state().holders.get(&eq("r3")), None);
    // T3, disjoint from T1, passes while T1 holds its locks.
    let g3 = v
        .acquire(&keys(&["r3"]), t(3), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T3 : {e:?}"));
    assert_eq!(v.state().holders.len(), 3);
    drop((g1, g3));
}

// exigence: NSO-TXN-VERROU-11
#[tokio::test(start_paused = true)]
async fn lock_limited_to_plan_devices() {
    let v = LockManager::new();
    let plan = keys(&["r2", "r5"]);
    let g = v
        .acquire(&plan, t(7), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("acquisition : {e:?}"));
    // Neither more nor less than the devices of the plan.
    assert_eq!(g.keys(), &plan);
    let held_locks: BTreeSet<DeviceId> = v.state().holders.keys().cloned().collect();
    assert_eq!(
        held_locks, plan,
        "seuls les équipements du plan sont verrouillés"
    );
    // A device outside the plan remains available for another transaction.
    let other = v
        .acquire(&keys(&["r1", "r3", "r4"]), t(8), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("hors plan : {e:?}"));
    assert_eq!(v.state().holders.len(), 5);
    drop(other);
    drop(g);
    assert!(v.state().is_empty());
}
