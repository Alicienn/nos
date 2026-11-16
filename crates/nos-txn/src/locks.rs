//! Verrous fins par équipement (contrat J2 de WP203, corps de WP214).
//!
//! Une transaction qui touche les équipements `{A, B}` prend le verrou de `A` et celui de `B`, et de
//! **rien d'autre**. Deux transactions sur des ensembles **disjoints** ne s'attendent donc jamais
//! (écart voulu avec NSO, qui sérialise par un verrou global court : `NSO-TXN-LOCK-05`,
//! `NSO-TXN-CONCURRENCE-06`). Ce verrou est interne au processus ; il protège l'usage du verrou
//! NETCONF des équipements (`RFC6241-7.5-MUST-1`) et la fenêtre « contrôle de version, marqueurs,
//! commit final du magasin ».
//!
//! # Règles (invariants `V1` à `V9` de la proposition)
//!
//! 1. **Acquisition atomique** de l'ensemble : une demande obtient **toutes** ses clés d'un coup, ou
//!    aucune. Jamais un sous-ensemble tenu pendant l'attente (pas d'interblocage par attente
//!    circulaire).
//! 2. **File FIFO par clé** (équité, pas de famine) : une demande qui arrive après une demande en
//!    attente sur une même clé passe **après** elle, même si cette demande ne tient encore aucune
//!    clé. Une demande n'est servie que si, pour chacune de ses clés, la clé est libre **et** aucune
//!    demande plus ancienne n'attend cette clé.
//! 3. **Libération sur tous les chemins** : [`LockGuard`] libère tout dans `Drop`, y compris quand
//!    la tâche `tokio` qui la tient est annulée (`abort`) ou panique. Une demande **en attente** dont
//!    le futur est abandonné sort de la file et réveille les suivantes.
//! 4. **Ensemble vide** : garde valide immédiatement, sans effet. **Clés en double** : le type
//!    `BTreeSet` les confond déjà (une clé).
//! 5. **Délai** : `None` attend sans limite ; `Some(d)` abandonne au bout de `d` (horloge de `tokio`,
//!    donc contrôlable par `start_paused`) avec [`TxnError::LockNotObtained`] qui nomme
//!    l'équipement, le détenteur et la transaction devant dans la file. `Some(0)` : un seul essai,
//!    sans attente.
//! 6. **Pas de ré-entrance** : un propriétaire qui demande une clé qu'il tient déjà reçoit
//!    [`TxnError::LockAlreadyHeld`] tout de suite.
//! 7. **Empoisonnement ignoré** : l'état interne est protégé par un `std::sync::Mutex` jamais tenu
//!    pendant un `.await` ; un empoisonnement (panique d'un autre fil) est ignoré
//!    (`PoisonError::into_inner`) : le gestionnaire reste utilisable.
//! 8. `Send + Sync` : le gestionnaire se partage entre tâches (`Clone` = même état).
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

/// Une demande en attente, telle que la voit [`LocksState`].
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
    /// Transaction qui attend.
    pub owner: IdTransaction,
    /// **Toutes** les clés demandées (même celles qui sont libres : la demande est atomique).
    pub keys: BTreeSet<DeviceId>,
}

/// Photo du gestionnaire, pour le suivi et les tests : qui tient quoi, qui attend.
///
/// - `holders` : une entrée par clé **tenue** (jamais une clé que seule une demande en attente
///   voudrait : une demande n'est détenteur de rien tant qu'elle n'est pas servie) ;
/// - `waits` : les demandes en attente, **dans l'ordre d'arrivée**.
///
/// ```
/// use nos_txn::locks::LocksState;
///
/// assert!(LocksState::default().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocksState {
    /// Détenteur de chaque clé tenue.
    pub holders: BTreeMap<DeviceId, IdTransaction>,
    /// Demandes en attente, de la plus ancienne à la plus récente.
    pub waits: Vec<LockWaiting>,
}

impl LocksState {
    /// `true` s'il n'y a ni clé tenue ni demande en attente (état au repos).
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

/// État interne partagé (réservé à WP214 : la forme est libre).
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

/// Accorde, sous le verrou d'état, toutes les demandes actuellement admissibles.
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

/// Retire une demande encore en attente et laisse progresser la file.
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

/// Gestionnaire des verrous fins. Se partage par `Clone` (même état). Voir la documentation du
/// module pour les règles.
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
    /// Gestionnaire vide (aucun verrou tenu, aucune attente).
    ///
    /// ```
    /// use nos_txn::locks::LockManager;
    ///
    /// let _v = LockManager::new();
    /// ```
    pub fn new() -> LockManager {
        LockManager::default()
    }

    /// Acquiert **atomiquement** les verrous de `keys` pour la transaction `owner`.
    ///
    /// Déroulé : `keys` vide → garde immédiate ; `owner` tient déjà une des clés →
    /// [`TxnError::LockAlreadyHeld`] ; sinon la demande entre dans la file de **chacune** de ses
    /// clés (ordre d'arrivée) et attend d'être la première partout et que toutes soient libres, puis
    /// prend tout d'un coup. Le futur est annulable à tout moment : la demande sort alors de la file
    /// (et réveille les suivantes).
    ///
    /// # Erreurs
    ///
    /// - [`TxnError::LockNotObtained`] : `timeout` écoulé (horloge `tokio`) ; nomme la première clé (ordre
    ///   des noms) qui bloque, son détenteur et la demande devant dans la file ;
    /// - [`TxnError::LockAlreadyHeld`] : ré-entrance.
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
            // `enable` avant l'inspection empêche de perdre un notify_waiters entre le contrôle et l'attente.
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

    /// Photo de l'état (détenteurs, attentes dans l'ordre d'arrivée). Ne bloque jamais.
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

/// Les verrous obtenus. **Libère tout dans `Drop`**, sur tous les chemins (fin de portée, annulation
/// de la tâche, panique).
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
    /// Les clés tenues (ensemble vide pour la garde d'un ensemble vide).
    ///
    /// ```no_run
    /// # fn exemple(g: &nos_txn::locks::LockGuard) {
    /// assert!(g.keys().len() < 1000);
    /// # }
    /// ```
    pub fn keys(&self) -> &BTreeSet<DeviceId> {
        &self.keys
    }

    /// La transaction propriétaire.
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
    /// Rend toutes les clés et réveille les demandes suivantes qui peuvent maintenant être servies.
    /// Ne panique jamais, même si l'état interne est empoisonné.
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
