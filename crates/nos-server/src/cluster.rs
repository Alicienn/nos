//! Cycle de vie du nœud serveur membre d'une grappe Raft.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use nos_store::{
    erreurs::ErreurStockage,
    moteur::{Magasin, NumeroCommit},
    replication::{ConfigGrappe, StatutGrappe},
};

/// Configuration de la grappe et version maximale de protocole annoncée localement.
#[derive(Debug, Clone)]
pub struct ConfigNoeud {
    /// Paramètres du nœud Raft local.
    pub grappe: ConfigGrappe,
    /// Version maximale annoncée par ce binaire.
    pub protocole_max: u16,
    /// Crée une nouvelle grappe au démarrage si vrai.
    pub creer: bool,
}

/// Résumé de la reprise des intentions de transactions après élection.
#[derive(Debug, Clone, Default)]
pub struct RapportReprise {
    /// Nombre de transactions inachevées ramenées à la copie de référence.
    pub transactions_reprises: u32,
    /// Nombre d'éléments de file vérifiés pendant la reprise.
    pub elements_file_verifies: u32,
}

/// Catégories sûres retournées par les tâches de meneur; aucun texte libre n'est propagé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategorieErreurTache {
    /// La reprise d'une intention a échoué.
    Reprise,
    /// La vérification de file a échoué.
    File,
    /// Le démarrage des tâches a échoué.
    Demarrage,
}

/// Tâches applicatives qui suivent l'état de meneur.
pub trait TachesMeneur: Send + Sync {
    /// Termine les intentions laissées par l'ancien meneur sans renvoi aveugle.
    fn conclure_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<RapportReprise, CategorieErreurTache>> + Send + '_>>;
    /// Démarre les tâches réservées au meneur pour le mandat donné.
    fn demarrer(
        &self,
        terme: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), CategorieErreurTache>> + Send + '_>>;
    /// Arrête les tâches réservées au meneur.
    fn arreter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Interface d'émission et d'effacement des alarmes de grappe.
pub trait SignalAlarmeGrappe: Send + Sync {
    /// Lève une alarme avec son type, le membre optionnel et un texte sans secret.
    fn lever(&self, type_alarme: &'static str, noeud: Option<u64>, texte: &str);
    /// Efface l'alarme de ce type pour le membre optionnel.
    fn effacer(&self, type_alarme: &'static str, noeud: Option<u64>);
}

/// Identité d'alarme lorsque le nœud est perdu.
pub const ALARME_NOEUD_PERDU: &str = "nos-grappe-noeud-perdu";
/// Identité d'alarme lorsque la majorité est perdue.
pub const ALARME_QUORUM_PERDU: &str = "nos-grappe-quorum-perdu";
/// Identité d'alarme lorsque le journal d'un membre est en retard.
pub const ALARME_NOEUD_EN_RETARD: &str = "nos-grappe-noeud-en-retard";
/// Identité d'alarme lorsque l'admission d'un membre est refusée.
pub const ALARME_NOEUD_REFUSE: &str = "nos-grappe-noeud-refuse";

/// Erreur exposée par la gestion de grappe du serveur.
#[derive(Debug)]
pub enum ErreurCluster {
    /// Le nœud local n'est pas meneur; l'adresse connue est donnée si possible.
    PasMeneur {
        /// Adresse du meneur connue localement.
        meneur_connu: Option<String>,
    },
    /// La majorité des membres n'est pas disponible.
    QuorumPerdu,
    /// Un ou plusieurs membres sont injoignables pendant une mise à jour.
    GrappeIncomplete {
        /// Identifiants des membres injoignables.
        injoignables: Vec<u64>,
    },
    /// Le membre redémarré n'est pas revenu synchronisé dans le délai prévu.
    NoeudNonRevenu {
        /// Identifiant du membre qui n'est pas revenu.
        id: u64,
    },
    /// Une orchestration a été annulée avant l'activation du protocole cible.
    Annulee,
    /// L'activation est déjà validée et ne peut plus être annulée.
    DejaActivee,
    /// Une tâche applicative de transition de meneur a échoué.
    Taches(CategorieErreurTache),
    /// Une opération du magasin ou de Raft a échoué.
    Stockage(ErreurStockage),
}

impl fmt::Display for ErreurCluster {
    /// Formate l'erreur avec son contexte utile à l'opérateur.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasMeneur { meneur_connu } => write!(
                f,
                "ce nœud n'est pas meneur (meneur connu : {meneur_connu:?})"
            ),
            Self::QuorumPerdu => f.write_str("quorum de grappe perdu"),
            Self::GrappeIncomplete { injoignables } => write!(
                f,
                "grappe incomplète, membres injoignables : {injoignables:?}"
            ),
            Self::NoeudNonRevenu { id } => write!(f, "le nœud {id} n'est pas revenu synchronisé"),
            Self::Annulee => f.write_str("mise à jour annulée"),
            Self::DejaActivee => f.write_str("la version de protocole est déjà activée"),
            Self::Taches(_) => f.write_str("échec des tâches de meneur (détail expurgé)"),
            Self::Stockage(erreur) => write!(f, "{erreur}"),
        }
    }
}

impl std::error::Error for ErreurCluster {}

impl From<ErreurStockage> for ErreurCluster {
    /// Enveloppe une erreur du magasin sans perdre sa variante typée.
    fn from(erreur: ErreurStockage) -> Self {
        Self::Stockage(erreur)
    }
}

/// Jeton opaque associé au mandat de meneur courant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JetonMeneur {
    /// Mandat Raft au moment de l'émission du jeton.
    pub terme: u64,
}

/// Serveur local qui relie les tâches d'application à la grappe Raft.
#[derive(Debug)]
pub struct NoeudGrappe;

impl NoeudGrappe {
    /// Démarre le nœud, branche les écritures sur Raft et traite les changements de rôle.
    pub async fn demarrer(
        _config: ConfigNoeud,
        _magasin: Arc<Magasin>,
        _taches: Arc<dyn TachesMeneur>,
        _alarmes: Arc<dyn SignalAlarmeGrappe>,
    ) -> Result<Self, ErreurCluster> {
        unimplemented!("WP815")
    }
    /// Rend un jeton seulement si le nœud est meneur et détient le quorum.
    pub fn jeton(&self) -> Result<JetonMeneur, ErreurCluster> {
        unimplemented!("WP815")
    }
    /// Refuse une écriture sur un suiveur avant tout travail applicatif.
    pub fn refuser_si_suiveur(&self) -> Result<(), ErreurCluster> {
        unimplemented!("WP815")
    }
    /// Rend le statut des membres et du journal local.
    pub fn statut(&self) -> StatutGrappe {
        unimplemented!("WP815")
    }
    /// Attend une lecture confirmée par le quorum et rend le numéro de commit courant.
    pub async fn lecture_a_jour(&self) -> Result<NumeroCommit, ErreurCluster> {
        unimplemented!("WP815")
    }
    /// Arrête les tâches de meneur puis le moteur Raft.
    pub async fn arreter(self) -> Result<(), ErreurCluster> {
        unimplemented!("WP815")
    }
}
