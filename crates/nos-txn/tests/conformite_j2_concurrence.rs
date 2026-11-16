//! Conformité J2 : concurrence sans verrou global et verrouillage limité aux équipements du plan.
//!
//! Couvre `NSO-TXN-CONCURRENCE-01` (le code des transactions s'exécute en parallèle, sans verrou
//! global) et `NSO-TXN-LOCK-11` (pas de verrouillage large : seuls les équipements du plan sont
//! verrouillés). Les tests visent le gestionnaire de verrous de `nos_txn::locks`, par l'API
//! publique, avec des délais `tokio` en temps mis en pause.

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
    // Délai nul : toute attente ferait échouer l'acquisition. Trois transactions sur des
    // équipements deux à deux disjoints doivent donc passer ensemble, sans verrou global.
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
    // T2 recouvre r2 : refusée tout de suite, en nommant l'équipement en conflit.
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
    // r3, que T2 n'a pas obtenu, n'est resté tenu par personne.
    assert_eq!(v.state().holders.get(&eq("r3")), None);
    // T3, disjointe de T1, passe pendant que T1 tient ses verrous.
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
    // Ni plus ni moins que les équipements du plan.
    assert_eq!(g.keys(), &plan);
    let held_locks: BTreeSet<DeviceId> = v.state().holders.keys().cloned().collect();
    assert_eq!(
        held_locks, plan,
        "seuls les équipements du plan sont verrouillés"
    );
    // Un équipement hors du plan reste disponible pour une autre transaction.
    let other = v
        .acquire(&keys(&["r1", "r3", "r4"]), t(8), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("hors plan : {e:?}"));
    assert_eq!(v.state().holders.len(), 5);
    drop(other);
    drop(g);
    assert!(v.state().is_empty());
}
