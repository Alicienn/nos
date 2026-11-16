//! Génération d'une première proposition de profil déclaratif à partir des capacités NETCONF
//! et des schémas annoncés par un équipement (squelette WP834T, implémentation WP834).

use crate::erreurs::ErreurConnexion;
use crate::netconf_client::{Capacites, SessionEquipement};
use crate::schemas::SchemaDistant;

/// Options fournies pour proposer un profil d'équipement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsGeneration {
    /// Nom du profil (`[a-z0-9][a-z0-9-]*`, 63 caractères au plus).
    pub nom: String,
    /// Marque imposée, ou `None` pour tenter de la déduire des capacités.
    pub marque: Option<String>,
    /// Modèle imposé, ou `None` (`a-completer`).
    pub modele: Option<String>,
    /// Famille imposée, ou `None` (`a-completer`).
    pub famille: Option<String>,
}

/// Proposition de profil YAML générée et avertissements destinés à l'auteur du profil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilPropose {
    /// Contenu YAML du profil proposé, prêt à être relu et complété.
    pub yaml: String,
    /// Avertissements signalant les champs à vérifier ou compléter.
    pub avertissements: Vec<String>,
}

/// Propose un `profil.yaml` à partir des capacités `<hello>` et de la liste des schémas distants.
///
/// # Erreurs
///
/// Rend [`ErreurConnexion::OperationRefusee`] tant que WP834 n'est pas implémenté.
pub fn proposer_profil(
    _capacites: &Capacites,
    _schemas: &[SchemaDistant],
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ErreurConnexion> {
    Err(ErreurConnexion::OperationRefusee {
        raison: "génération de profil non implémentée".to_owned(),
    })
}

/// Interroge une session NETCONF ouverte (`ietf-netconf-monitoring`) et propose un `profil.yaml`.
///
/// # Erreurs
///
/// Rend [`ErreurConnexion::OperationRefusee`] tant que WP834 n'est pas implémenté.
pub async fn generer_depuis_session<S: SessionEquipement>(
    _session: &mut S,
    _options: &OptionsGeneration,
) -> Result<ProfilPropose, ErreurConnexion> {
    Err(ErreurConnexion::OperationRefusee {
        raison: "génération de profil depuis une session non implémentée".to_owned(),
    })
}
