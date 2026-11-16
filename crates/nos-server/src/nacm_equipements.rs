//! Command access control for equipment management.

use nos_north::erreurs::ErreurNord;
use nos_north::tls::{DemandeEquipement, Identite};

/// NACM policy for equipment commands.
#[derive(Debug)]
pub struct NacmEquipements;

impl NacmEquipements {
    /// Reads the server configuration's `nacm:` section.
    pub fn depuis_yaml(_valeur: &yaml_serde::Value) -> Result<NacmEquipements, ErreurNord> {
        Err(ErreurNord::Usage {
            message: "NACM equipment policy is not implemented".to_owned(),
        })
    }

    /// Returns the four tokens of an equipment command.
    pub fn jetons(_demande: &DemandeEquipement) -> Vec<String> {
        Vec::new()
    }

    /// Allows or denies an equipment command.
    pub fn autoriser(
        &self,
        _identite: &Identite,
        _demande: &DemandeEquipement,
    ) -> Result<(), ErreurNord> {
        Ok(())
    }
}
