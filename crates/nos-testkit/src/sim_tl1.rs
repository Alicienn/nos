//! Simulateur TL1 (GR-831-CORE) sur SSH/TCP en mémoire (oracle pour `WP1127`).
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1127.
//!
//! Ce module ne dépend jamais de `nos-connect` ni de `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

/// Erreur produite par le simulateur TL1.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSimulateur {
    /// Échec d'écoute réseau/SSH ou paramètre invalide.
    #[error("erreur du simulateur TL1 : {raison}")]
    Reseau {
        /// Détail assaini.
        raison: String,
    },

    /// Squelette de contrat non encore implémenté (livré par WP1127).
    #[error("simulateur TL1 non implémenté ({operation}) : livré par WP1127")]
    NotSupported {
        /// Opération invoquée.
        operation: String,
    },
}

/// Panne TL1 injectable à la demande dans le simulateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanneSimulee {
    /// Répond par `DENY` avec le code erreur GR-831 spécifié (`IDNV`, `ICNV`, `SROF`...).
    Deny {
        /// Code d'erreur TL1 sur 4 caractères.
        code: String,
        /// Commentaire optionnel.
        comment: Option<String>,
    },
    /// N'émet pas de terminateur `;` dans le délai donné.
    DelaiTerminateur {
        /// Durée du retard.
        duree: Duration,
    },
    /// Coupe brutalement la session pendant une réponse.
    CoupureSession,
    /// Envoie une trame TL1 malformée (sans ATAG ni terminateur valide).
    TrameInvalide,
}

/// Paramètres de démarrage d'un simulateur TL1.
#[derive(Debug, Clone)]
pub struct ConfigSimTl1 {
    /// Identifiant cible (`TID`) annoncé dans les entêtes TL1.
    pub tid: String,
    /// Utilisateur autorisé pour `ACT-USER`.
    pub username: String,
    /// Mot de passe autorisé pour `ACT-USER`.
    pub password: String,
    /// Réponses initiales associées à des couples `(verbe, aid)`.
    pub initial_inventory: BTreeMap<String, Vec<String>>,
}

impl Default for ConfigSimTl1 {
    fn default() -> Self {
        Self {
            tid: "SIM-TL1-1".to_owned(),
            username: "admin".to_owned(),
            password: "test-password".to_owned(),
            initial_inventory: BTreeMap::new(),
        }
    }
}

/// Poignée d'administration d'un simulateur TL1 en cours d'exécution.
#[derive(Debug)]
pub struct HandleSimTl1 {
    addr: SocketAddr,
    host_key_fingerprint: String,
}

impl HandleSimTl1 {
    /// Adresse TCP locale d'écoute du simulateur TL1.
    pub fn adresse(&self) -> SocketAddr {
        self.addr
    }

    /// Empreinte OpenSSH (`SHA256:...`) de la clé d'hôte exposée par le serveur SSH TL1.
    pub fn empreinte_cle_hote(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Retourne les commandes TL1 reçues (avec mots de passe masqués).
    pub async fn journal(&self) -> Vec<String> {
        Vec::new()
    }

    /// Émet un message autonome (`REPT ALM`, `REPT EVT`...) aux sessions actives.
    pub async fn emettre_autonome(
        &self,
        _verb: &str,
        _payload_lines: &[String],
    ) -> Result<(), ErreurSimulateur> {
        Err(ErreurSimulateur::NotSupported {
            operation: "emettre_autonome".to_owned(),
        })
    }

    /// Injecte une panne TL1 pour la prochaine commande reçue.
    pub async fn injecter(&self, _panne: PanneSimulee) {}

    /// Arrête proprement le simulateur TL1.
    pub async fn arreter(self) {}
}

/// Point d'entrée de démarrage du simulateur TL1 (implémenté par WP1127).
#[derive(Debug, Default)]
pub struct SimTl1;

impl SimTl1 {
    /// Démarre un simulateur TL1 SSH écoutant sur `127.0.0.1:0`.
    pub async fn start(_config: ConfigSimTl1) -> Result<HandleSimTl1, ErreurSimulateur> {
        Err(ErreurSimulateur::NotSupported {
            operation: "SimTl1::start".to_owned(),
        })
    }
}
