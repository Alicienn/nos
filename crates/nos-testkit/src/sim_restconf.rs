//! Simulateur RESTCONF TLS en mémoire (oracle indépendant pour `WP1119` / `WP1120`).
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1119.
//!
//! Ce module ne dépend jamais de `nos-connect` ni de `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

/// Erreur produite par le simulateur RESTCONF.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSimulateur {
    /// Échec d'écoute réseau ou de génération TLS.
    #[error("erreur réseau/TLS du simulateur RESTCONF : {raison}")]
    Reseau {
        /// Détail assaini.
        raison: String,
    },

    /// État ou configuration JSON invalide.
    #[error("donnée simulateur RESTCONF invalide : {raison}")]
    Donnees {
        /// Détail de validation.
        raison: String,
    },

    /// Squelette de contrat non encore implémenté (livré par WP1119).
    #[error("simulateur RESTCONF non implémenté ({operation}) : livré par WP1119")]
    NotSupported {
        /// Opération invoquée.
        operation: String,
    },
}

/// Panne HTTP/TLS ou RESTCONF injectable à la demande dans le simulateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanneSimulee {
    /// Retourne un statut HTTP fixe (`412`, `429`, `500`, `503`...).
    HttpStatus {
        /// Code HTTP à renvoyer.
        status: u16,
        /// Corps JSON éventuel.
        body: Option<String>,
    },
    /// Ajoute une latence avant la réponse.
    Delai {
        /// Durée du délai injecté.
        duree: Duration,
    },
    /// Coupe la connexion TCP sans envoyer de réponse HTTP.
    CoupureConnexion,
    /// Envoie un corps JSON malformé.
    JsonInvalide,
}

/// Entrée du journal des requêtes HTTP reçues par le simulateur RESTCONF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequeteRestconfJournal {
    /// Méthode HTTP (`GET`, `PUT`, `POST`, `PATCH`, `DELETE`).
    pub method: String,
    /// Chemin complet et requête reçus.
    pub path: String,
    /// Corps brut (sans en-tête `Authorization`).
    pub body: String,
}

/// Paramètres de démarrage d'un simulateur RESTCONF.
#[derive(Debug, Clone)]
pub struct ConfigSimRestconf {
    /// Nom logique de l'équipement simulé.
    pub nom: String,
    /// Racine RESTCONF exposée via `/.well-known/host-meta` (`/restconf` par défaut).
    pub root_path: String,
    /// Arbre JSON initial du magasin de configuration.
    pub initial_data: Value,
    /// Identifiants autorisés (`utilisateur -> mot_de_passe`) si Basic Auth activée.
    pub basic_users: BTreeMap<String, String>,
    /// Jetons Bearer acceptés.
    pub bearer_tokens: Vec<String>,
    /// Exige un certificat client mTLS valide.
    pub require_mtls: bool,
}

impl Default for ConfigSimRestconf {
    fn default() -> Self {
        Self {
            nom: "sim-restconf-1".to_owned(),
            root_path: "/restconf".to_owned(),
            initial_data: Value::Object(serde_json::Map::new()),
            basic_users: BTreeMap::new(),
            bearer_tokens: Vec::new(),
            require_mtls: false,
        }
    }
}

/// Poignée d'administration d'un simulateur RESTCONF en cours d'exécution.
#[derive(Debug)]
pub struct HandleSimRestconf {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    fingerprint: String,
}

impl HandleSimRestconf {
    /// Adresse TCP locale d'écoute.
    pub fn adresse(&self) -> SocketAddr {
        self.addr
    }

    /// Certificat CA au format PEM permettant au client testé de valider le serveur.
    pub fn ca_pem(&self) -> &[u8] {
        &self.ca_pem
    }

    /// Empreinte SHA-256 hexadécimale du certificat serveur.
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint
    }

    /// Retourne une copie du journal des requêtes HTTP reçues (secrets expurgés).
    pub async fn journal(&self) -> Vec<RequeteRestconfJournal> {
        Vec::new()
    }

    /// Modifie la configuration serveur hors-bande et fait tourner l'`ETag` courant.
    pub async fn change_out_of_band(&self, _new_data: Value) -> Result<String, ErreurSimulateur> {
        Err(ErreurSimulateur::NotSupported {
            operation: "change_out_of_band".to_owned(),
        })
    }

    /// Injecte une panne qui s'appliquera à la prochaine requête reçue.
    pub async fn injecter(&self, _panne: PanneSimulee) {}

    /// Arrête proprement le serveur RESTCONF simulé.
    pub async fn arreter(self) {}
}

/// Point d'entrée de démarrage du simulateur RESTCONF (implémenté par WP1119).
#[derive(Debug, Default)]
pub struct SimRestconf;

impl SimRestconf {
    /// Démarre un simulateur RESTCONF TLS écoutant sur `127.0.0.1:0`.
    pub async fn start(_config: ConfigSimRestconf) -> Result<HandleSimRestconf, ErreurSimulateur> {
        Err(ErreurSimulateur::NotSupported {
            operation: "SimRestconf::start".to_owned(),
        })
    }
}
