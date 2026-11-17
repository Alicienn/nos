//! Generation of a first draft declarative profile from the NETCONF capabilities
//! and schemas announced by a device (WP834T skeleton, WP834 implementation).

use crate::errors::ConnectionError;
use crate::netconf_client::{Capabilities, DeviceSession};
use crate::schemas::RemoteSchema;

/// Options provided to propose a device profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsGeneration {
    /// Profile name (`[a-z0-9][a-z0-9-]*`, 63 characters at most).
    pub name: String,
    /// Imposed vendor, or `None` to try to infer it from the capabilities.
    pub brand: Option<String>,
    /// Imposed model, or `None` (`a-complete_now`).
    pub model: Option<String>,
    /// Imposed family, or `None` (`a-complete_now`).
    pub family: Option<String>,
}

/// Generated YAML profile proposal and warnings for the profile's author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilPropose {
    /// YAML content of the proposed profile, ready to be reviewed and completed.
    pub yaml: String,
    /// Warnings flagging fields to verify or complete.
    pub warnings: Vec<String>,
}

/// Proposes a `profile.yaml` from the capabilities `<hello>` and the list of remote schemas.
///
/// # Errors
///
/// Returns [`ConnectionError::DeniedOperation`] as long as WP834 is not implemented.
pub fn proposer_profil(
    _capacites: &Capabilities,
    _schemas: &[RemoteSchema],
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    Err(ConnectionError::DeniedOperation {
        reason: "génération de profil non implémentée".to_owned(),
    })
}

/// Queries an open NETCONF session (`ietf-netconf-monitoring`) and proposes a `profile.yaml`.
///
/// # Errors
///
/// Returns [`ConnectionError::DeniedOperation`] as long as WP834 is not implemented.
pub async fn generer_depuis_session<S: DeviceSession>(
    _session: &mut S,
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    Err(ConnectionError::DeniedOperation {
        reason: "génération de profil depuis une session non implémentée".to_owned(),
    })
}
