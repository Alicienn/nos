//! Orchestration d'une mise à jour nœud par nœud sans interruption de la grappe.

use std::{future::Future, pin::Pin, sync::Arc};

use nos_store::replication::StatutGrappe;

use crate::cluster::{ErreurCluster, NoeudGrappe};

/// Version de protocole cible de l'orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VersionProtocole(pub u16);

/// Nœud et position dans la séquence de redémarrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtapeNoeud {
    /// Identifiant du nœud à redémarrer.
    pub id_noeud: u64,
    /// Position de l'étape, à partir de zéro.
    pub etape: usize,
}

/// Étapes ordonnées de redémarrage d'une grappe complète.
#[derive(Debug, Clone)]
pub struct PlanMiseAJour {
    /// Suiveurs en ordre croissant puis meneur en dernier.
    pub etapes: Vec<EtapeNoeud>,
    /// Version à activer après le retour synchronisé de tous les nœuds.
    pub version_cible: VersionProtocole,
}

impl PlanMiseAJour {
    /// Calcule un ordre déterministe et refuse une grappe incomplète ou sans meneur.
    pub fn calculer(
        statut: &StatutGrappe,
        version_cible: VersionProtocole,
    ) -> Result<Self, ErreurCluster> {
        let _ = (statut, version_cible);
        unimplemented!("WP815")
    }
}

/// Opérations de remplacement de binaire fournies par l'outil d'administration.
pub trait RedemarrageNoeud: Send + Sync {
    /// Installe la version cible sur le nœud puis le redémarre.
    fn mettre_a_jour(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
    /// Restaure la version précédente sur le nœud.
    fn restaurer(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// État observable de l'orchestration de mise à jour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatMiseAJour {
    /// Aucun nœud n'a encore été modifié.
    EnAttente,
    /// Une étape est en cours.
    NoeudEnCours {
        /// Identifiant du membre redémarré.
        id: u64,
        /// Position dans le plan courant.
        etape: usize,
    },
    /// La nouvelle version de protocole est activée dans la grappe.
    ProtocoleActive,
    /// L'orchestration a été annulée et les changements restaurés.
    Annulee,
    /// L'étape a échoué.
    Echec {
        /// Nœud où l'échec a été constaté.
        noeud: u64,
        /// Cause de l'échec, sans secret.
        raison: String,
    },
}

/// Exécute séquentiellement un plan en attendant le rattrapage de chaque nœud.
#[derive(Debug)]
pub struct OrchestrationMiseAJour;

impl OrchestrationMiseAJour {
    /// Crée l'orchestration avec le nœud local et le mécanisme de redémarrage.
    pub fn nouvelle(
        _noeud: Arc<NoeudGrappe>,
        _plan: PlanMiseAJour,
        _redemarrage: Arc<dyn RedemarrageNoeud>,
    ) -> Self {
        Self
    }
    /// Met à jour chaque membre puis active la version compatible commune.
    pub async fn lancer(&self) -> Result<(), ErreurCluster> {
        unimplemented!("WP815")
    }
    /// Rend l'état de l'étape courante.
    pub fn etat(&self) -> EtatMiseAJour {
        unimplemented!("WP815")
    }
    /// Annule avant activation et restaure le nœud déjà modifié.
    pub async fn annuler(&self) -> Result<(), ErreurCluster> {
        unimplemented!("WP815")
    }
}
