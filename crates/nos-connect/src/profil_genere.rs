//! Génération d'une première proposition de profil déclaratif à partir des capacités NETCONF
//! et des schémas annoncés par un équipement (squelette WP834T, implémentation WP834).

use crate::errors::ConnectionError;
use crate::netconf_client::{Capabilities, DeviceSession};
use crate::schemas::RemoteSchema;

/// Options fournies pour proposer un profil d'équipement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsGeneration {
    /// Nom du profil (`[a-z0-9][a-z0-9-]*`, 63 caractères au plus).
    pub name: String,
    /// Marque imposée, ou `None` pour tenter de la déduire des capacités.
    pub brand: Option<String>,
    /// Modèle imposé, ou `None` (`a-complete_now`).
    pub model: Option<String>,
    /// Famille imposée, ou `None` (`a-complete_now`).
    pub family: Option<String>,
}

/// Proposition de profil YAML générée et avertissements destinés à l'auteur du profil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilPropose {
    /// Contenu YAML du profil proposé, prêt à être relu et complété.
    pub yaml: String,
    /// Avertissements signalant les champs à vérifier ou compléter.
    pub warnings: Vec<String>,
}

/// Propose un `profile.yaml` à partir des capacités `<hello>` et de la liste des schémas distants.
///
/// # Erreurs
///
/// Rend [`ConnectionError::DeniedOperation`] tant que WP834 n'est pas implémenté.
pub fn proposer_profil(
    _capacites: &Capabilities,
    _schemas: &[RemoteSchema],
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    Err(ConnectionError::DeniedOperation {
        reason: "génération de profil non implémentée".to_owned(),
    })
}

/// Interroge une session NETCONF ouverte (`ietf-netconf-monitoring`) et propose un `profile.yaml`.
///
/// # Erreurs
///
/// Rend [`ConnectionError::DeniedOperation`] tant que WP834 n'est pas implémenté.
pub async fn generer_depuis_session<S: DeviceSession>(
    _session: &mut S,
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    Err(ConnectionError::DeniedOperation {
        reason: "génération de profil depuis une session non implémentée".to_owned(),
    })
}
