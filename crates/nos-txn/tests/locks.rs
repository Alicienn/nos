//! Tests d'acceptation (WP214T) des verrous fins par équipement (contrat WP203, `locks.rs`).
//!
//! Écrits contre l'API publique du squelette (`LockManager`, `LockGuard`, `LocksState`,
//! `LockWaiting`, `TxnError::{LockNotObtained, LockAlreadyHeld}`), sans lire d'implémentation.
//! Les délais sont en temps `tokio` **en pause** (`start_paused`, `advance`) : aucune attente réelle. Les
//! tâches concurrentes sont des tâches `tokio` sur un runtime à un fil ; `leave_run` leur donne
//! la main pour qu'elles avancent jusqu'à leur prochain point d'attente.
//!
//! Choix du contrat repris ici : file FIFO par clé (une demande plus récente ne dépasse pas une
//! demande plus ancienne qui attend une de ses clés, même si celle-ci ne tient encore rien) ;
//! ré-entrance refusée tout de suite (`LockAlreadyHeld`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::tracked::IdTransaction;
use nos_txn::locks::{LockWaiting, LockGuard, LockManager};
use tokio::task::JoinHandle;
use tokio::time::Instant;

type Outcome = Result<LockGuard, TxnError>;

// ---------------------------------------------------------------------------------------
// Aides (aucune assertion de comportement ici)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn eq(name: &str) -> DeviceId {
    ok(DeviceId::new(name), "identifiant d'équipement")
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

/// Donne la main aux autres tâches jusqu'à ce qu'elles soient bloquées.
async fn leave_run() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Lance une demande d'acquisition dans une tâche séparée.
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

/// Acquisition qui doit réussir tout de suite ; l'échec ou un blocage fait échouer le test.
async fn acquire_fast(v: &LockManager, names: &[&str], n: u64) -> LockGuard {
    let c = keys(names);
    let prior = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquire(&c, t(n), Some(Duration::ZERO)),
    )
    .await;
    let fast = prior.elapsed() < ms(1);
    let guard = ok(ok(r, "acquisition bloquée"), "acquisition refusée");
    assert!(fast, "l'acquisition aurait dû être immédiate");
    guard
}

/// Récupère la garde d'une tâche d'acquisition terminée.
async fn guard_of(h: JoinHandle<Outcome>) -> LockGuard {
    ok(ok(h.await, "tâche"), "acquisition")
}

fn holder(v: &LockManager, name: &str) -> Option<IdTransaction> {
    v.state().holders.get(&eq(name)).copied()
}

fn waited_names(v: &LockManager) -> Vec<u64> {
    v.state()
        .waits
        .iter()
        .map(|a| a.owner.value())
        .collect()
}

// ---------------------------------------------------------------------------------------
// Cas d'acceptation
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
    assert!(!h.is_finished(), "pas d'abandon avant la fin du délai");
    assert_eq!(waited_names(&v), vec![2]);
    tokio::time::advance(ms(2)).await;
    leave_run().await;
    assert!(h.is_finished());
    let r = ok(h.await, "tâche");
    let Err(TxnError::LockNotObtained {
        device,
        holder: tient,
        ahead,
        timeout,
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(ahead, None);
    assert_eq!(timeout, ms(100));
    assert!(v.state().waits.is_empty(), "T2 n'est plus dans la file");
    assert_eq!(holder(&v, "A"), Some(t(1)));
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_wait_then_acquisition() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h = request(&v, &["A"], 2, None);
    leave_run().await;
    assert!(!h.is_finished(), "T2 doit wait tant que T1 tient A");
    drop(g1);
    leave_run().await;
    assert!(h.is_finished(), "T2 doit être réveillée par la libération");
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
        "A ne doit pas être tenue par T2 pendant l'attente"
    );
    assert_eq!(state.holders.get(&eq("B")), Some(&t(1)));
    // une demande sur une autre clé passe tout de suite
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
    assert!(
        h2.is_finished(),
        "T2, arrivée la première, passe la première"
    );
    assert!(!h3.is_finished(), "T3 attend T2");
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
        "T3 ne doit pas dépasser T2 sur A, même si A est libre"
    );
    assert_eq!(holder(&v, "A"), None);
    assert_eq!(waited_names(&v), vec![2, 3]);
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished());
    assert!(!h3.is_finished(), "T3 passe après T2");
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
        ok(h2.await, "tâche"),
        Err(TxnError::LockNotObtained { .. })
    ));
    assert!(h3.is_finished(), "T3 obtient A dès que T2 a abandonné");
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
    assert_eq!(v.state().holders.len(), 2, "la tâche tient A et B");
    task.abort();
    let end = task.await;
    assert!(end.is_err_and(|e| e.is_cancelled()));
    leave_run().await;
    assert!(v.state().is_empty(), "l'annulation libère tout");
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
    assert_eq!(waited_names(&v), vec![3], "T2 est sortie de la file");
    drop(g1);
    leave_run().await;
    assert!(h3.is_finished(), "T3 passe, T2 ne bloque plus personne");
    assert_eq!(holder(&v, "A"), Some(t(3)));
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn lock_panic_released() {
    let v = LockManager::new();
    let v2 = v.clone();
    let task = tokio::spawn(async move {
        let _g = v2.acquire(&keys(&["A", "B"]), t(1), None).await;
        panic!("panique volontaire du test, garde tenue");
    });
    let end = task.await;
    assert!(end.is_err_and(|e| e.is_panic()));
    assert!(v.state().is_empty(), "la panique libère tout");
    let g = acquire_fast(&v, &["A", "B"], 2).await;
    assert_eq!(g.keys().len(), 2, "le gestionnaire reste utilisable");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_empty_set() {
    let v = LockManager::new();
    let g = acquire_fast(&v, &[], 1).await;
    assert!(g.keys().is_empty());
    assert_eq!(g.owner(), t(1));
    assert!(v.state().is_empty());
    // même quand une clé est tenue par un autre
    let _other = acquire_fast(&v, &["A"], 2).await;
    let g2 = acquire_fast(&v, &[], 3).await;
    assert!(g2.keys().is_empty());
    assert_eq!(v.state().holders.len(), 1);
    drop(g);
    drop(g2);
    assert_eq!(
        v.state().holders.len(),
        1,
        "libérer une garde vide ne touche à rien"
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
        "A est tenue par T1 : {r:?}"
    );
    drop(g);
    let g2 = ok(
        v.acquire(&duplicate, t(2), Some(Duration::ZERO)).await,
        "acquisition de A",
    );
    assert_eq!(g2.keys().len(), 1);
    assert_eq!(v.state().holders.len(), 1);
    drop(g2);
    assert!(v.state().is_empty(), "une seule libération rend la clé");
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
    assert!(
        prior.elapsed() < ms(1),
        "aucune attente avec un délai de zéro"
    );
    let r = ok(r, "un délai de zéro n'est pas « sans délai »");
    let Err(TxnError::LockNotObtained {
        device,
        holder: tient,
        timeout,
        ..
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(timeout, Duration::ZERO);
    assert!(v.state().waits.is_empty());
    // clé libre : succès
    let g = ok(
        v.acquire(&keys(&["B"]), t(2), Some(Duration::ZERO)).await,
        "clé libre avec un délai de zéro",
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
        "T2 et T3 passent ensemble"
    );
    assert!(!h4.is_finished(), "T4 attend les deux");
    assert_eq!(holder(&v, "A"), Some(t(2)));
    assert_eq!(holder(&v, "B"), Some(t(3)));
    let g2 = guard_of(h2).await;
    let g3 = guard_of(h3).await;
    drop(g2);
    leave_run().await;
    assert!(!h4.is_finished(), "B est encore tenue par T3");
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
        "acquisition de 1000 clés",
    );
    drop(g);
    let duration = start.elapsed();
    assert!(
        duration < ms(100),
        "acquisition et libération de 1000 clés : {duration:?}"
    );
    assert!(v.state().is_empty(), "aucune clé ne reste tenue");
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_poisoned_mutex_no_effect() {
    let v = LockManager::new();
    // un fil système qui panique en tenant une garde
    let v2 = v.clone();
    let thread = std::thread::spawn(move || {
        let rt = ok(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build(),
            "runtime du fil",
        );
        rt.block_on(async {
            let _g = v2.acquire(&keys(&["A"]), t(1), None).await;
            panic!("panique volontaire du fil, garde tenue");
        });
    });
    assert!(thread.join().is_err());
    // une tâche qui panique pendant que d'autres acquièrent
    let v3 = v.clone();
    let panic = tokio::spawn(async move {
        let _g = v3.acquire(&keys(&["B"]), t(2), None).await;
        panic!("panique volontaire de la tâche, garde tenue");
    });
    let v4 = v.clone();
    let other = tokio::spawn(async move {
        let g = v4.acquire(&keys(&["C"]), t(3), None).await;
        g.map(|g| g.keys().len())
    });
    assert!(panic.await.is_err_and(|e| e.is_panic()));
    assert_eq!(ok(ok(other.await, "tâche"), "acquisition de C"), 1);
    assert!(
        v.state().is_empty(),
        "aucune clé ne reste tenue après les paniques"
    );
    let g = ok(
        v.acquire(&keys(&["A", "B", "C"]), t(4), Some(Duration::ZERO))
            .await,
        "le gestionnaire reste utilisable",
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
        assert!(prior.elapsed() < ms(1), "le refus est immédiat");
        let r = ok(r, "ré-entrance : attente au lieu d'un refus");
        let Err(TxnError::LockAlreadyHeld {
            device,
            owner,
        }) = r
        else {
            panic!("VerrouDejaTenu attendu, obtenu {r:?}");
        };
        assert_eq!(device, eq("B"));
        assert_eq!(owner, t(1));
    }
    let state = v.state();
    assert!(
        state.waits.is_empty(),
        "la demande refusée n'entre pas dans la file"
    );
    assert_eq!(state.holders.len(), 2, "C n'est pas prise");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn lock_same_transaction_pending_ask_again() {
    let v = LockManager::new();
    let g1 = acquire_fast(&v, &["A"], 1).await;
    let h2 = request(&v, &["A"], 2, None);
    leave_run().await;
    assert_eq!(waited_names(&v), vec![2]);
    // la transaction 2 redemande pendant que sa première demande attend
    let prior = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquire(&keys(&["A"]), t(2), None),
    )
    .await;
    assert!(prior.elapsed() < ms(1), "le refus est immédiat");
    let r = ok(r, "double demande : attente au lieu d'un refus");
    let Err(TxnError::LockAlreadyHeld {
        device,
        owner,
    }) = r
    else {
        panic!("VerrouDejaTenu attendu, obtenu {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(owner, t(2));
    assert_eq!(
        waited_names(&v),
        vec![2],
        "la première demande reste seule dans la file"
    );
    drop(g1);
    leave_run().await;
    assert!(h2.is_finished(), "la première demande aboutit normalement");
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
    // T3 veut A et C (C libre) : bloquée seulement par T2 sur A
    let h3 = request(&v, &["A", "C"], 3, None);
    leave_run().await;
    assert!(!h3.is_finished());
    assert_eq!(holder(&v, "C"), None);
    tokio::time::advance(ms(101)).await;
    leave_run().await;
    assert!(matches!(
        ok(h2.await, "tâche"),
        Err(TxnError::LockNotObtained { .. })
    ));
    assert!(h3.is_finished(), "la sortie de T2 par délai réveille T3");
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
    let r = ok(h3.await, "tâche");
    let Err(TxnError::LockNotObtained {
        device,
        holder: tient,
        ahead,
        timeout,
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(device, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(ahead, Some(t(2)));
    assert_eq!(timeout, ms(100));
    assert_eq!(
        waited_names(&v),
        vec![2],
        "T3 est sortie de la file, T2 reste"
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
    let r = ok(h.await, "tâche");
    let Err(TxnError::LockNotObtained {
        device,
        holder: tient,
        ahead,
        ..
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(
        device,
        eq("B"),
        "A est libre : la première clé qui bloque est B"
    );
    assert_eq!(tient, Some(t(1)));
    assert_eq!(ahead, None);
}
