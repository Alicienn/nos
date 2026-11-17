//! Fine-grained per-device locks (contract J2 of WP203, body of WP214).
//!
//! A transaction touching the devices `{A, B}` takes the lock of `A` and that of
//! `B`, and of **nothing else**. Two transactions on **disjoint** sets
//! therefore never wait for each other (deliberate deviation from NSO, which
//! serializes through a short global lock: `NSO-TXN-LOCK-05`, `NSO-TXN-CONCURRENCE-06`). This lock is internal
//! to the process; it protects the use of the device NETCONF lock (`RFC6241-7.5-MUST-1`) and
//! the window "version check, markers, final commit of the store".
//!
//! # Rules (invariants `V1` to `V9` of the proposal)
//!
//! 1. **Atomic acquisition** of the set: a request gets
//!    **all** of its keys at once, or none. Never a subset
//!    held while waiting (no deadlock by circular wait).
//! 2. **FIFO queue per key** (fairness, no starvation): a request that arrives after a pending request
//!    on the same key goes **after** it, even if that request does not yet hold any
//!    key. A request is served only if, for each of its keys, the key is free **and** no
//!    older request is waiting on that key.
//! 3. **Release on all paths**: [`LockGuard`] releases everything in `Drop`, including when
//!    the task `tokio` holding it is cancelled (`abort`) or panics. A **pending** request whose
//!    future is abandoned leaves the queue and wakes the following ones.
//! 4. **Empty set**: valid guard immediately, with no effect. **Duplicate keys**: the type
//!    `BTreeSet` already merges them (one key).
//! 5. **Timeout**: `None` waits without limit; `Some(d)` gives up after `d` (clock of `tokio`,
//!    so controllable by `start_paused`) with [`TxnError::LockNotObtained`] naming
//!    the device, the holder and the transaction ahead in the queue. `Some(0)`: a single attempt,
//!    no wait.
//! 6. **No re-entrance**: an owner that requests a key it already holds receives
//!    [`TxnError::LockAlreadyHeld`] immediately.
//! 7. **Poisoning ignored**: the internal state is protected by a `std::sync::Mutex` never held
//!    during a `.await`; a poisoning (panic of another thread) is ignored
//!    (`PoisonError::into_inner`): the manager remains usable.
//! 8. `Send + Sync`: the manager is shared between tasks (`Clone` = same state).
//!
//! ```no_run
//! use std::collections::BTreeSet;
//! use std::time::Duration;
//! use nos_store::engine::DeviceId;
//! use nos_txn::tracked::IdTransaction;
//! use nos_txn::locks::LockManager;
//!
//! # async fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let locks = LockManager::new();
//! let keys: BTreeSet<DeviceId> = [DeviceId::new("r1")?, DeviceId::new("r2")?].into();
//! let guard = locks.acquire(&keys, IdTransaction::new(), Some(Duration::from_secs(30))).await?;
//! assert_eq!(guard.keys().len(), 2);
//! drop(guard); // everything est rendered
//! assert!(locks.state().is_empty());
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nos_store::engine::DeviceId;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::errors::TxnError;
use crate::tracked::IdTransaction;

/// A pending request, as seen by [`LocksState`].
///
/// ```
/// use std::collections::BTreeSet;
/// use nos_txn::tracked::IdTransaction;
/// use nos_txn::locks::LockWaiting;
///
/// let a = LockWaiting { owner: IdTransaction::from_value(2), keys: BTreeSet::new() };
/// assert_eq!(a.owner.value(), 2);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockWaiting {
    /// Transaction that waits.
    pub owner: IdTransaction,
    /// **All** requested keys (even those that are free: the request is atomic).
    pub keys: BTreeSet<DeviceId>,
}

/// Snapshot of the manager, for tracking and tests: who holds what, who waits.
///
/// - `holders`: one entry per **held** key (never a key that only a pending request
///   would want: a request holds nothing until it is served);
/// - `waits`: the pending requests, **in arrival order**.
///
/// ```
/// use nos_txn::locks::LocksState;
///
/// assert!(LocksState::default().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocksState {
    /// Holder of each held key.
    pub holders: BTreeMap<DeviceId, IdTransaction>,
    /// Pending requests, from oldest to newest.
    pub waits: Vec<LockWaiting>,
}

impl LocksState {
    /// `true` if there is neither a held key nor a pending request (idle state).
    ///
    /// ```
    /// use nos_txn::locks::LocksState;
    ///
    /// assert!(LocksState::default().is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.holders.is_empty() && self.waits.is_empty()
    }
}

/// Shared internal state (reserved for WP214: the form is free).
#[derive(Debug, Default)]
struct InternalState {
    holders: BTreeMap<DeviceId, Holder>,
    waits: Vec<Request>,
}

#[derive(Debug, Clone, Copy)]
struct Holder {
    transaction: IdTransaction,
    request: u64,
}

#[derive(Debug)]
struct Request {
    id: u64,
    owner: IdTransaction,
    keys: BTreeSet<DeviceId>,
    wakeup: Arc<Notify>,
}

fn acquire_lock(internal: &Mutex<InternalState>) -> MutexGuard<'_, InternalState> {
    internal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Grants, under the state lock, all currently eligible requests.
fn schedule(state: &mut InternalState) -> Vec<Arc<Notify>> {
    let mut wakeups = Vec::new();
    let mut blocked_set: BTreeSet<DeviceId> = state.holders.keys().cloned().collect();
    let mut index = 0;
    while index < state.waits.len() {
        let admissible = state.waits[index]
            .keys
            .iter()
            .all(|key| !blocked_set.contains(key));
        if admissible {
            let request = state.waits.remove(index);
            for key in &request.keys {
                state.holders.insert(
                    key.clone(),
                    Holder {
                        transaction: request.owner,
                        request: request.id,
                    },
                );
                blocked_set.insert(key.clone());
            }
            wakeups.push(request.wakeup);
        } else {
            blocked_set.extend(state.waits[index].keys.iter().cloned());
            index += 1;
        }
    }
    wakeups
}

fn wake(wakeups: Vec<Arc<Notify>>) {
    for wakeup in wakeups {
        wakeup.notify_one();
    }
}

/// Removes a request still pending and lets the queue progress.
fn remove_request(internal: &Arc<Mutex<InternalState>>, id: u64) {
    let wakeups = {
        let mut state = acquire_lock(internal);
        state.waits.retain(|request| request.id != id);
        state.holders
            .retain(|_, holder| holder.request != id);
        schedule(&mut state)
    };
    wake(wakeups);
}

struct RegistrationWait {
    internal: Arc<Mutex<InternalState>>,
    id: u64,
    active: bool,
}

impl Drop for RegistrationWait {
    fn drop(&mut self) {
        if self.active {
            remove_request(&self.internal, self.id);
        }
    }
}

/// Fine-grained lock manager. Shared by `Clone` (same
/// state). See the module documentation for the rules.
///
/// ```
/// use nos_txn::locks::LockManager;
///
/// let v = LockManager::new();
/// let _other = v.clone(); // même état
/// ```
#[derive(Debug, Clone, Default)]
pub struct LockManager {
    internal: Arc<Mutex<InternalState>>,
    sequence: Arc<AtomicU64>,
}

impl LockManager {
    /// Empty manager (no lock held, no waiting).
    ///
    /// ```
    /// use nos_txn::locks::LockManager;
    ///
    /// let _v = LockManager::new();
    /// ```
    pub fn new() -> LockManager {
        LockManager::default()
    }

    /// Acquires **atomically** the locks of `keys` for the transaction `owner`.
    ///
    /// Flow: `keys` empty → immediate guard; `owner` already holds one of the keys →
    /// [`TxnError::LockAlreadyHeld`]; otherwise the request enters the queue of **each** of its keys
    /// (arrival order) and waits until it is first everywhere and all keys are
    /// free, then takes everything at once. The future can be cancelled at any
    /// time: the request then leaves the queue (and wakes the following ones).
    ///
    /// # Errors
    ///
    /// - [`TxnError::LockNotObtained`]: `timeout` elapsed (clock `tokio`); names the first key (name order)
    ///   that blocks, its holder and the request ahead in the queue;
    /// - [`TxnError::LockAlreadyHeld`]: re-entrance.
    ///
    /// ```no_run
    /// use std::collections::BTreeSet;
    /// use nos_store::engine::DeviceId;
    /// use nos_txn::tracked::IdTransaction;
    /// use nos_txn::locks::LockManager;
    ///
    /// # async fn exemple(v: &LockManager, a: DeviceId) -> Result<(), nos_txn::errors::TxnError> {
    /// let guard = v.acquire(&BTreeSet::from([a]), IdTransaction::new(), None).await?;
    /// drop(guard);
    /// # Ok(()) }
    /// ```
    pub async fn acquire(
        &self,
        keys: &BTreeSet<DeviceId>,
        owner: IdTransaction,
        timeout: Option<Duration>,
    ) -> Result<LockGuard, TxnError> {
        if keys.is_empty() {
            tracing::debug!(transaction_id = %owner, devices = "", "demande de verrous");
            tracing::debug!(transaction_id = %owner, duree_attente_us = 0u128, devices = "", "verrous obtenus");
            return Ok(LockGuard {
                keys: BTreeSet::new(),
                owner,
                internal: Arc::clone(&self.internal),
            });
        }

        let names = keys
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let start = Instant::now();
        let deadline = timeout.and_then(|duration| start.checked_add(duration));
        let wakeup = Arc::new(Notify::new());
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mut registration = RegistrationWait {
            internal: Arc::clone(&self.internal),
            id,
            active: true,
        };
        let already_held = {
            let mut state = acquire_lock(&self.internal);
            let held = keys
                .iter()
                .find(|key| {
                    state.holders
                        .get(*key)
                        .is_some_and(|d| d.transaction == owner)
                        || state
                            .waits
                            .iter()
                            .any(|d| d.owner == owner && d.keys.contains(*key))
                })
                .cloned();
            if held.is_none() {
                state.waits.push(Request {
                    id,
                    owner,
                    keys: keys.clone(),
                    wakeup: Arc::clone(&wakeup),
                });
            }
            held
        };
        if let Some(device) = already_held {
            tracing::debug!(transaction_id = %owner, devices = %names, %device, "ré-entrance refusée");
            registration.active = false;
            return Err(TxnError::LockAlreadyHeld {
                device,
                owner,
            });
        }
        tracing::debug!(transaction_id = %owner, devices = %names, "demande de verrous");
        let wakeups = {
            let mut state = acquire_lock(&self.internal);
            schedule(&mut state)
        };
        wake(wakeups);

        let mut event_wait = false;
        loop {
            // `enable` before inspection prevents losing a notify_waiters between the check and the wait.
            let notification = wakeup.notified();
            tokio::pin!(notification);
            notification.as_mut().enable();
            let obtained = {
                let state = acquire_lock(&self.internal);
                keys.iter()
                    .all(|key| state.holders.get(key).is_some_and(|d| d.request == id))
            };
            if obtained {
                registration.active = false;
                let duration = start.elapsed();
                tracing::debug!(transaction_id = %owner, devices = %names, duree_attente_us = duration.as_micros(), "verrous obtenus");
                return Ok(LockGuard {
                    keys: keys.clone(),
                    owner,
                    internal: Arc::clone(&self.internal),
                });
            }
            if !event_wait {
                tracing::debug!(transaction_id = %owner, devices = %names, "attente de verrous");
                event_wait = true;
            }
            let outcome = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, &mut notification)
                    .await
                    .map_err(|_| ()),
                None => {
                    notification.await;
                    Ok(())
                }
            };
            if outcome.is_err() {
                let (obtained, blocage) = {
                    let state = acquire_lock(&self.internal);
                    let obtained = keys
                        .iter()
                        .all(|key| state.holders.get(key).is_some_and(|d| d.request == id));
                    if obtained {
                        (true, None)
                    } else {
                        let blocking_item = keys
                            .iter()
                            .find(|key| {
                                state.holders.contains_key(*key)
                                    || state
                                        .waits
                                        .iter()
                                        .take_while(|d| d.id != id)
                                        .any(|d| d.keys.contains(*key))
                            })
                            .cloned();
                        let Some(blocking_item) = blocking_item else {
                            continue;
                        };
                        let holder = state.holders.get(&blocking_item).map(|d| d.transaction);
                        let ahead = state
                            .waits
                            .iter()
                            .take_while(|d| d.id != id)
                            .find(|d| d.keys.contains(&blocking_item))
                            .map(|d| d.owner);
                        (false, Some((blocking_item, holder, ahead)))
                    }
                };
                if obtained {
                    registration.active = false;
                    return Ok(LockGuard {
                        keys: keys.clone(),
                        owner,
                        internal: Arc::clone(&self.internal),
                    });
                }
                let Some((device, holder, ahead)) = blocage else {
                    continue;
                };
                registration.active = false;
                remove_request(&self.internal, id);
                let timeout = timeout.unwrap_or_default();
                tracing::debug!(transaction_id = %owner, device = %device, duree_attente_us = start.elapsed().as_micros(), "délai de verrou dépassé");
                return Err(TxnError::LockNotObtained {
                    device,
                    holder,
                    ahead,
                    timeout,
                });
            }
        }
    }

    /// Snapshot of the state (holders, waits in arrival order). Never blocks.
    ///
    /// ```no_run
    /// # fn exemple(v: &nos_txn::locks::LockManager) {
    /// for (device, transaction) in &v.state().holders {
    ///     println!("{equipement} tenu par {transaction}");
    /// }
    /// # }
    /// ```
    pub fn state(&self) -> LocksState {
        let state = acquire_lock(&self.internal);
        LocksState {
            holders: state
                .holders
                .iter()
                .map(|(key, d)| (key.clone(), d.transaction))
                .collect(),
            waits: state
                .waits
                .iter()
                .map(|d| LockWaiting {
                    owner: d.owner,
                    keys: d.keys.clone(),
                })
                .collect(),
        }
    }
}

/// The locks obtained. **Releases everything in `Drop`**, on
/// all paths (end of scope, task cancellation, panic).
///
/// ```no_run
/// # async fn exemple(v: &nos_txn::locks::LockManager, c: std::collections::BTreeSet<nos_store::engine::DeviceId>)
/// #     -> Result<(), nos_txn::errors::TxnError> {
/// let guard = v.acquire(&c, nos_txn::tracked::IdTransaction::new(), None).await?;
/// println!("{} verrou(s) tenu(s) par {}", guard.keys().len(), guard.owner());
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct LockGuard {
    keys: BTreeSet<DeviceId>,
    owner: IdTransaction,
    internal: Arc<Mutex<InternalState>>,
}

impl LockGuard {
    /// The held keys (empty set for the guard of an empty set).
    ///
    /// ```no_run
    /// # fn exemple(g: &nos_txn::locks::LockGuard) {
    /// assert!(g.keys().len() < 1000);
    /// # }
    /// ```
    pub fn keys(&self) -> &BTreeSet<DeviceId> {
        &self.keys
    }

    /// The owning transaction.
    ///
    /// ```no_run
    /// # fn exemple(g: &nos_txn::locks::LockGuard) {
    /// let _t = g.owner();
    /// # }
    /// ```
    pub fn owner(&self) -> IdTransaction {
        self.owner
    }
}

impl Drop for LockGuard {
    /// Releases all keys and wakes the following requests that can now
    /// be served. Never panics, even if the internal state is poisoned.
    fn drop(&mut self) {
        let released_items = {
            let mut state = acquire_lock(&self.internal);
            let mut released_items = Vec::new();
            for key in &self.keys {
                if state
                    .holders
                    .get(key)
                    .is_some_and(|d| d.transaction == self.owner)
                {
                    state.holders.remove(key);
                    released_items.push(key.clone());
                }
            }
            let wakeups = schedule(&mut state);
            (released_items, wakeups)
        };
        if tracing::enabled!(tracing::Level::DEBUG) {
            let names = released_items
                .0
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            tracing::debug!(transaction_id = %self.owner, devices = %names, "verrous libérés");
        }
        wake(released_items.1);
    }
}

const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<LockManager>();
    sendable::<LockGuard>();
    sendable::<LocksState>();
};

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-TXN-VERROU-05
    #[tokio::test]
    async fn request_empty_remains_without_holder() {
        let manager = LockManager::new();
        let guard = manager
            .acquire(&BTreeSet::new(), IdTransaction::from_value(1), None)
            .await;
        assert!(guard.is_ok());
        assert!(manager.state().is_empty());
    }

    // exigence: BRIEF-TEST-6
    #[tokio::test]
    async fn duration_maximum_wait_without_overflow() {
        let manager = LockManager::new();
        let keys = BTreeSet::from([DeviceId::new("a").unwrap()]);
        let guard_a = manager
            .acquire(&keys, IdTransaction::from_value(1), None)
            .await;
        assert!(guard_a.is_ok());
        let guard_a = guard_a.unwrap();

        let manager_b = manager.clone();
        let keys_b = keys.clone();
        let request_b = tokio::spawn(async move {
            manager_b
                .acquire(
                    &keys_b,
                    IdTransaction::from_value(2),
                    Some(Duration::MAX),
                )
                .await
        });

        while manager.state().waits.is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(manager.state().waits.len(), 1);
        drop(guard_a);
        let obtained = request_b.await;
        assert!(obtained.is_ok());
        let guard_b = obtained.unwrap();
        assert!(guard_b.is_ok());
    }

    // exigence: BRIEF-PERF-3
    #[tokio::test]
    async fn measure_acquisition_without_wait() {
        let manager = LockManager::new();
        let keys = BTreeSet::from([DeviceId::new("mesure").unwrap()]);
        let start = std::time::Instant::now();
        for value in 0..1000 {
            let guard = manager
                .acquire(
                    &keys,
                    IdTransaction::from_value(value),
                    Some(Duration::ZERO),
                )
                .await;
            assert!(guard.is_ok());
            drop(guard);
        }
        let duration = start.elapsed();
        let mean = duration / 1000;
        eprintln!(
            "mesure verrous sans attente : 1000 acquisitions en {duration:?}, moyenne {mean:?}"
        );
        assert!(mean < Duration::from_millis(50));
    }
}
