//! Simulateur CLI sur SSH/Telnet en mémoire (oracle indépendant pour `WP1125` / `WP1126`).
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1125.
//!
//! Ce module ne dépend jamais de `nos-connect` ni de `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

/// Erreur produite par le simulateur CLI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSimulateur {
    /// Échec d'écoute SSH/TCP ou d'authentification configurée.
    #[error("erreur du simulateur CLI : {raison}")]
    Reseau {
        /// Détail assaini.
        raison: String,
    },

    /// Squelette de contrat non encore implémenté (livré par WP1125).
    #[error("simulateur CLI non implémenté ({operation}) : livré par WP1125")]
    NotSupported {
        /// Opération invoquée.
        operation: String,
    },
}

/// Protocole de transport exposé par le simulateur CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModeTransportSimCli {
    /// Serveur SSH interactif (shell).
    #[default]
    Ssh,
    /// Serveur Telnet brut (RFC 854, négociation IAC).
    Telnet,
}

/// Panne injectable à la demande dans le simulateur CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanneSimulee {
    /// L'équipement ne répond plus à la prochaine commande.
    Silence {
        /// Durée du mutisme avant coupure éventuelle.
        duree: Duration,
    },
    /// Retourne une réponse d'erreur CLI (ex. `% Invalid input`).
    ErreurCommande {
        /// Message d'erreur retourné à l'appelant.
        message: String,
    },
    /// Coupe brutalement la session après `apres_octets` octets.
    CoupureBrutale {
        /// Nombre d'octets émis avant coupure.
        apres_octets: usize,
    },
    /// Émet des séquences binaires ou ANSI parasites.
    BruitAnsi,
}

/// Paramètres de démarrage d'un simulateur CLI.
#[derive(Debug, Clone)]
pub struct ConfigSimCli {
    /// Nom logique de l'équipement simulé.
    pub nom: String,
    /// Transport exposé (SSH par défaut, ou Telnet explicite).
    pub mode: ModeTransportSimCli,
    /// Chaîne d'invite affichée (`router#`).
    pub prompt: String,
    /// Invite de pagination optionnelle (`--More--`).
    pub pagination_prompt: Option<String>,
    /// Nombre maximal de lignes avant pagination si activée.
    pub page_size: Option<usize>,
    /// Jeu de sorties initiales `commande -> texte`.
    pub show_outputs: BTreeMap<String, String>,
    /// Utilisateur autorisé.
    pub username: String,
    /// Mot de passe autorisé (pour SSH/Telnet de test).
    pub password: String,
}

impl Default for ConfigSimCli {
    fn default() -> Self {
        Self {
            nom: "sim-cli-1".to_owned(),
            mode: ModeTransportSimCli::Ssh,
            prompt: "router#".to_owned(),
            pagination_prompt: None,
            page_size: None,
            show_outputs: BTreeMap::new(),
            username: "admin".to_owned(),
            password: "test-password".to_owned(),
        }
    }
}

/// Poignée d'administration d'un simulateur CLI en cours d'exécution.
#[derive(Debug)]
pub struct HandleSimCli {
    addr: SocketAddr,
    host_key_fingerprint: String,
}

impl HandleSimCli {
    /// Adresse TCP locale d'écoute du simulateur CLI.
    pub fn adresse(&self) -> SocketAddr {
        self.addr
    }

    /// Empreinte OpenSSH (`SHA256:...`) de la clé d'hôte en mode SSH, ou chaîne vide en Telnet.
    pub fn empreinte_cle_hote(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Retourne les lignes CLI effectivement reçues sur la session.
    pub async fn journal(&self) -> Vec<String> {
        Vec::new()
    }

    /// Retourne la configuration courante conservée par le simulateur.
    pub async fn config(&self) -> Vec<String> {
        Vec::new()
    }

    /// Injecte une panne pour la prochaine commande reçue.
    pub async fn injecter(&self, _panne: PanneSimulee) {}

    /// Arrête proprement le simulateur CLI.
    pub async fn arreter(self) {}
}

/// Point d'entrée de démarrage du simulateur CLI (implémenté par WP1125).
#[derive(Debug, Default)]
pub struct SimCli;

impl SimCli {
    /// Démarre un simulateur CLI écoutant sur `127.0.0.1:0`.
    pub async fn start(_config: ConfigSimCli) -> Result<HandleSimCli, ErreurSimulateur> {
        Err(ErreurSimulateur::NotSupported {
            operation: "SimCli::start".to_owned(),
        })
    }
}
