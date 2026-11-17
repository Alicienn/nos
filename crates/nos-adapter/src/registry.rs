//! Runtime registry mapping adapter package names to supervised [`AdapterBackend`] instances
//! and building [`ExternalParticipant`]s for `nos-txn`.
//!
//! The registry owns the supervisor (the adapter processes live and die with it), connects each
//! device once per adapter process (credentials are read from the environment at that moment only)
//! and keeps one transaction participant per device, so that the server can hand a synchronous
//! [`ParticipantRegistry`] to a transaction.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use nos_data::tree::DataTree;
use nos_store::engine::{DeviceId, Store};
use nos_txn::errors::ExternalTxnError;
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, ParticipantFuture, ParticipantRegistry,
    PreparedExternal,
};
use nos_txn::tracked::IdTransaction;
use nos_yang::context::YangContext;

use crate::backend::{AdapterBackend, ConnectionTarget};
use crate::credentials::CredentialRefs;
use crate::errors::AdapterError;
use crate::participant::AdapterParticipant;
use crate::supervisor::{AdapterStatusReport, AdapterSupervisor};
use crate::sync::{CheckSyncStatus, check_sync};

/// Identity of a backend instance (a new process gives a new instance).
fn backend_identity(backend: &Arc<dyn AdapterBackend>) -> usize {
    Arc::as_ptr(backend).cast::<()>() as usize
}

/// What a cached participant was built from; any change builds a new one.
struct CachedParticipant {
    participant: Arc<dyn ExternalParticipant>,
    package: String,
    backend: usize,
    target: ConnectionTarget,
    refs: CredentialRefs,
    schema: Arc<YangContext>,
}

/// Registry linking loaded adapter packages, supervisor lifecycle, and transaction participants.
pub struct AdapterRegistry {
    supervisor: Arc<AdapterSupervisor>,
    store: Arc<Store>,
    participants: Arc<Mutex<BTreeMap<DeviceId, CachedParticipant>>>,
    connected: tokio::sync::Mutex<HashMap<DeviceId, (usize, ConnectionTarget)>>,
}

impl AdapterRegistry {
    /// Creates an [`AdapterRegistry`] backed by `supervisor`; `store` holds the stored copies and
    /// fingerprints used to decide whether a device is still in sync before a transaction.
    pub fn new(supervisor: Arc<AdapterSupervisor>, store: Arc<Store>) -> Self {
        Self {
            supervisor,
            store,
            participants: Arc::new(Mutex::new(BTreeMap::new())),
            connected: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Returns a ready-to-use [`AdapterBackend`] for `package`, starting its process on first use.
    ///
    /// # Errors
    ///
    /// [`AdapterError::UnknownPackage`] and [`AdapterError::StartFailed`].
    pub async fn backend_for(
        &self,
        package: &str,
    ) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
        self.supervisor.ensure_running(package).await
    }

    /// Returns the backend of `package` with `device` connected in it.
    ///
    /// The `Connect` call is made once per adapter process and per target; the credential
    /// variables named by `refs` are read here, and nowhere else.
    ///
    /// # Errors
    ///
    /// Start failures, [`AdapterError::MissingCredentialVar`] (naming the variable) and the
    /// errors of `Connect`.
    pub async fn connected_backend(
        &self,
        package: &str,
        device: &DeviceId,
        target: &ConnectionTarget,
        refs: &CredentialRefs,
    ) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
        let backend = self.backend_for(package).await?;
        let identity = backend_identity(&backend);
        let mut connected = self.connected.lock().await;
        let current = connected
            .get(device)
            .is_some_and(|(known, known_target)| *known == identity && known_target == target);
        if !current {
            let credentials = refs.resolve(&|name| std::env::var(name).ok())?;
            backend.connect(target, &credentials).await?;
            connected.insert(device.clone(), (identity, target.clone()));
        }
        Ok(backend)
    }

    /// Builds (or reuses) the [`ExternalParticipant`] of an inventory device backed by `package`.
    ///
    /// The participant is also kept in the registry returned by [`Self::txn_registry`].
    ///
    /// # Errors
    ///
    /// Start and connection failures of the adapter.
    pub async fn participant_for_device(
        &self,
        package: &str,
        device: DeviceId,
        target: ConnectionTarget,
        schema: Arc<YangContext>,
        credential_refs: CredentialRefs,
    ) -> Result<Arc<dyn ExternalParticipant>, AdapterError> {
        let backend = self
            .connected_backend(package, &device, &target, &credential_refs)
            .await?;
        let identity = backend_identity(&backend);
        {
            let cache = self
                .participants
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = cache.get(&device)
                && cached.package == package
                && cached.backend == identity
                && cached.target == target
                && cached.refs == credential_refs
                && Arc::ptr_eq(&cached.schema, &schema)
            {
                return Ok(Arc::clone(&cached.participant));
            }
        }
        let capabilities = backend.describe().await?;
        let inner = Arc::new(AdapterParticipant::new(
            Arc::clone(&backend),
            device.clone(),
            target.clone(),
            capabilities,
            Arc::clone(&schema),
            credential_refs.clone(),
            Arc::new(|name: &str| std::env::var(name).ok()),
        ));
        let participant: Arc<dyn ExternalParticipant> = Arc::new(StoredReferenceParticipant {
            inner,
            backend,
            schema: Arc::clone(&schema),
            store: Arc::clone(&self.store),
            device: device.clone(),
        });
        self.participants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                device,
                CachedParticipant {
                    participant: Arc::clone(&participant),
                    package: package.to_owned(),
                    backend: identity,
                    target,
                    refs: credential_refs,
                    schema,
                },
            );
        Ok(participant)
    }

    /// Forgets everything remembered about `device` (removed from the inventory).
    pub async fn forget_device(&self, device: &DeviceId) {
        self.participants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(device);
        self.connected.lock().await.remove(device);
    }

    /// Returns a [`ParticipantRegistry`] view for `nos-txn` transactions.
    ///
    /// It answers for the devices whose participant was built by [`Self::participant_for_device`];
    /// the lookup is synchronous and never starts a process.
    pub fn txn_registry(&self) -> Arc<dyn ParticipantRegistry> {
        Arc::new(CachedRegistry {
            participants: Arc::clone(&self.participants),
        })
    }

    /// Status snapshot of every package known to the supervisor, sorted by name.
    pub fn status(&self) -> Vec<AdapterStatusReport> {
        self.supervisor.status()
    }

    /// Stops every adapter process and waits until they are gone.
    pub async fn stop_all(&self) {
        self.supervisor.stop_all().await;
        self.connected.lock().await.clear();
    }
}

struct CachedRegistry {
    participants: Arc<Mutex<BTreeMap<DeviceId, CachedParticipant>>>,
}

impl ParticipantRegistry for CachedRegistry {
    fn participant_for(&self, device: &DeviceId) -> Option<Arc<dyn ExternalParticipant>> {
        self.participants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .map(|cached| Arc::clone(&cached.participant))
    }
}

/// Participant that decides "still in sync" from the copy and fingerprint kept in the store (what
/// `sync-from` and every committed transaction leave there), then delegates everything else to
/// the [`AdapterParticipant`]. A transaction right after `sync-from` is therefore possible.
struct StoredReferenceParticipant {
    inner: Arc<AdapterParticipant>,
    backend: Arc<dyn AdapterBackend>,
    schema: Arc<YangContext>,
    store: Arc<Store>,
    device: DeviceId,
}

impl StoredReferenceParticipant {
    fn out_of_sync(&self, reason: String) -> ExternalTxnError {
        ExternalTxnError::ExternalOutOfSync {
            device: self.device.clone(),
            reason,
        }
    }

    async fn in_sync(&self) -> Result<bool, ExternalTxnError> {
        let mut report = check_sync(
            &*self.backend,
            &self.device,
            &self.schema,
            &self.store,
            false,
            false,
        )
        .await
        .map_err(|error| self.out_of_sync(error.to_string()))?;
        if report.status == CheckSyncStatus::Unsupported {
            report = check_sync(
                &*self.backend,
                &self.device,
                &self.schema,
                &self.store,
                true,
                false,
            )
            .await
            .map_err(|error| self.out_of_sync(error.to_string()))?;
        }
        match report.status {
            CheckSyncStatus::InSync => Ok(true),
            CheckSyncStatus::OutOfSync => Ok(false),
            CheckSyncStatus::Unknown => {
                Err(self.out_of_sync("never synchronized: run sync-from".to_owned()))
            }
            CheckSyncStatus::Unsupported | CheckSyncStatus::Locked | CheckSyncStatus::Error => {
                Err(self.out_of_sync(
                    report
                        .reason
                        .unwrap_or_else(|| "the sync state cannot be decided".to_owned()),
                ))
            }
        }
    }
}

impl ExternalParticipant for StoredReferenceParticipant {
    fn device(&self) -> &DeviceId {
        &self.device
    }

    fn guarantee(&self) -> Guarantee {
        self.inner.guarantee()
    }

    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
        Box::pin(self.in_sync())
    }

    fn prepare<'a>(
        &'a self,
        tx_id: IdTransaction,
        desired: &'a DataTree,
        diff: &'a nos_data::diff::Difference,
        dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
        self.inner.prepare(tx_id, desired, diff, dry_run)
    }

    fn commit<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
        self.inner.commit(tx_id, prepared)
    }

    fn abort<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        self.inner.abort(tx_id, prepared)
    }

    fn revert<'a>(
        &'a self,
        tx_id: IdTransaction,
        committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        self.inner.revert(tx_id, committed)
    }

    fn read_config<'a>(
        &'a self,
        schema: &'a Arc<YangContext>,
    ) -> ParticipantFuture<'a, Result<Option<DataTree>, ExternalTxnError>> {
        self.inner.read_config(schema)
    }

    fn read_fingerprint(&self) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
        self.inner.read_fingerprint()
    }
}
