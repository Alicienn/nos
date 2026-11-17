//! Implementation of `nos_txn::participant::ExternalParticipant` backed by [`AdapterBackend`].

use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_store::moteur::IdEquipement;
use nos_txn::erreurs::ExternalTxnError;
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, ParticipantFuture, PreparedExternal,
};
use nos_txn::suivi::IdTransaction;
use nos_yang::contexte::ContexteYang;

use crate::backend::{AdapterBackend, Capabilities, ConnectionTarget};
use crate::credentials::CredentialRefs;

/// Derives the transactional [`Guarantee`] from an adapter's declared [`Capabilities`].
///
/// ```
/// use nos_adapter::backend::{Capabilities, FingerprintKind, Guarantee, RollbackStrategy};
/// use nos_adapter::participant::guarantee_of;
///
/// let caps = Capabilities {
///     protocol_version: 1,
///     adapter_name: "ex".to_owned(),
///     adapter_version: "1.0.0".to_owned(),
///     atomic_commit: true,
///     rollback: RollbackStrategy::None,
///     fingerprint: FingerprintKind::None,
///     fingerprint_cheap: false,
///     notifications: false,
///     state_data: false,
///     actions: false,
///     needs_full_config: false,
///     max_changes_per_prepare: 100,
///     native_plan_language: "cli".to_owned(),
///     settings_schema_json: "{}".to_owned(),
/// };
/// let _g: Guarantee = guarantee_of(&caps);
/// ```
pub fn guarantee_of(_caps: &Capabilities) -> Guarantee {
    Guarantee::BestEffort
}

/// Closure type resolving credential environment variables at `Connect` time.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Transaction participant wrapping an [`AdapterBackend`] for one device.
pub struct AdapterParticipant {
    _backend: Arc<dyn AdapterBackend>,
    device: IdEquipement,
    _target: ConnectionTarget,
    _capabilities: Capabilities,
    _schema: Arc<ContexteYang>,
    _credential_refs: CredentialRefs,
    _env: EnvLookup,
}

impl AdapterParticipant {
    /// Creates a new [`AdapterParticipant`] for `device`.
    pub fn new(
        backend: Arc<dyn AdapterBackend>,
        device: IdEquipement,
        target: ConnectionTarget,
        capabilities: Capabilities,
        schema: Arc<ContexteYang>,
        credential_refs: CredentialRefs,
        env: EnvLookup,
    ) -> Self {
        Self {
            _backend: backend,
            device,
            _target: target,
            _capabilities: capabilities,
            _schema: schema,
            _credential_refs: credential_refs,
            _env: env,
        }
    }
}

impl ExternalParticipant for AdapterParticipant {
    fn device(&self) -> &IdEquipement {
        &self.device
    }

    fn guarantee(&self) -> Guarantee {
        guarantee_of(&self._capabilities)
    }

    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
        Box::pin(async {
            Err(ExternalTxnError::ExternalOutOfSync {
                device: self.device.clone(),
                reason: "WP1108: check_in_sync stub".to_owned(),
            })
        })
    }

    fn prepare<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _desired: &'a ArbreDonnees,
        _diff: &'a Difference,
        _dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
        Box::pin(async {
            Err(ExternalTxnError::ExternalPrepareFailed {
                device: self.device.clone(),
                reason: "WP1108: prepare stub".to_owned(),
            })
        })
    }

    fn commit<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
        Box::pin(async {
            Err(ExternalTxnError::ExternalCommitFailed {
                device: self.device.clone(),
                reason: "WP1108: commit stub".to_owned(),
                effect: nos_txn::erreurs::EffetSurEquipement::Inchange,
            })
        })
    }

    fn abort<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async {
            Err(ExternalTxnError::ExternalPrepareFailed {
                device: self.device.clone(),
                reason: "WP1108: abort stub".to_owned(),
            })
        })
    }

    fn revert<'a>(
        &'a self,
        _tx_id: IdTransaction,
        _committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async {
            Err(ExternalTxnError::ExternalRevertFailed {
                device: self.device.clone(),
                reason: "WP1108: revert stub".to_owned(),
                effect: nos_txn::erreurs::EffetSurEquipement::Inchange,
            })
        })
    }
}
