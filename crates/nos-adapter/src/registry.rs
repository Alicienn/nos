//! Runtime registry mapping adapter package names to supervised [`AdapterBackend`] instances
//! and building [`ExternalParticipant`]s for `nos-txn`.

use std::sync::Arc;

use nos_store::engine::DeviceId;
use nos_txn::participant::{ExternalParticipant, ParticipantRegistry};
use nos_yang::context::YangContext;

use crate::backend::{AdapterBackend, ConnectionTarget};
use crate::credentials::CredentialRefs;
use crate::errors::AdapterError;
use crate::supervisor::AdapterSupervisor;

/// Registry linking loaded adapter packages, supervisor lifecycle, and transaction participants.
pub struct AdapterRegistry {
    _supervisor: Arc<AdapterSupervisor>,
}

impl AdapterRegistry {
    /// Creates an [`AdapterRegistry`] backed by `supervisor`.
    pub fn new(supervisor: Arc<AdapterSupervisor>) -> Self {
        Self {
            _supervisor: supervisor,
        }
    }

    /// Returns a ready-to-use [`AdapterBackend`] for `package`, starting its process on first use.
    pub async fn backend_for(
        &self,
        _package: &str,
    ) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1111: AdapterRegistry::backend_for".to_owned(),
        })
    }

    /// Builds an [`ExternalParticipant`] for an inventory device backed by `package`.
    pub async fn participant_for_device(
        &self,
        _package: &str,
        _device: DeviceId,
        _target: ConnectionTarget,
        _schema: Arc<YangContext>,
        _credential_refs: CredentialRefs,
    ) -> Result<Arc<dyn ExternalParticipant>, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1111: AdapterRegistry::participant_for_device".to_owned(),
        })
    }

    /// Returns a [`ParticipantRegistry`] view for `nos-txn` transactions.
    pub fn txn_registry(&self) -> Arc<dyn ParticipantRegistry> {
        Arc::new(nos_txn::participant::InMemoryParticipantRegistry::new())
    }
}
