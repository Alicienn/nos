//! Client RESTCONF (RFC 8040 / RFC 8072 YANG-Patch / RFC 8650 SSE) sur HTTPS/TLS.
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1120.
//!
//! Aucune redéfinition silencieuse de TLS n'est permise : toute connexion TLS exige un
//! certificat d'autorité PEM ou une empreinte SHA-256 épinglée ([`RestconfTls`]). La gestion des
//! conflits optimistes (`ETag`, HTTP `412 Precondition Failed` -> [`RestconfError::ConflitEquipement`])
//! protège les écritures concurrentes.

use std::fmt;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::ContexteYang;
use thiserror::Error;
use tokio::sync::mpsc;

use crate::erreurs::ErreurConnexion;
use crate::netconf_transport::Secret;

/// Taille maximale d'un corps HTTP RESTCONF par défaut : 16 Mio.
pub const RESTCONF_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Délai par défaut d'une requête RESTCONF : 30 secondes.
pub const RESTCONF_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Erreur typée du client RESTCONF (convertie vers [`ErreurConnexion`] par [`RestconfError::into_connexion`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RestconfError {
    /// Conflit de version optimiste (HTTP `412 Precondition Failed` sur `If-Match` / `ETag`).
    #[error("conflit d'ETag RESTCONF sur {ressource} : attendu {etag_attendu:?}")]
    ConflitEquipement {
        /// Ressource RESTCONF ciblée.
        ressource: String,
        /// ETag envoyé dans `If-Match`, s'il y en avait un.
        etag_attendu: Option<String>,
    },

    /// Erreurs `ietf-restconf:errors` renvoyées par le serveur.
    #[error("erreur RESTCONF HTTP {statut} ({tag}) : {message}")]
    RestconfErrors {
        /// Code HTTP renvoyé.
        statut: u16,
        /// `error-tag` RFC 8040.
        tag: String,
        /// `error-message` assaini.
        message: String,
        /// `error-path` éventuel.
        chemin: Option<String>,
    },

    /// Code HTTP d'échec sans enveloppe `ietf-restconf:errors`.
    #[error("statut HTTP inattendu {statut} pour {ressource} : {message}")]
    HttpStatus {
        /// Code HTTP reçu.
        statut: u16,
        /// Ressource ciblée.
        ressource: String,
        /// Corps ou raison assaini.
        message: String,
    },

    /// Redirection HTTP 3xx refusée par politique de sécurité.
    #[error("redirection HTTP {statut} refusée vers {cible}")]
    RedirectionRefusee {
        /// Code HTTP 3xx.
        statut: u16,
        /// Emplacement annoncé, assaini.
        cible: String,
    },

    /// Réponse dépassant la limite configurée ([`RESTCONF_MAX_BODY_BYTES`]).
    #[error("réponse RESTCONF trop grande (limite {limite} octets)")]
    MessageTropGrand {
        /// Limite en octets.
        limite: usize,
    },

    /// JSON invalide ou incompatible avec le schéma YANG.
    #[error("réponse JSON RESTCONF invalide : {raison}")]
    JsonInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Dépassement du délai configuré pour l'opération RESTCONF.
    #[error("délai RESTCONF dépassé pour {operation} après {duree:?}")]
    DelaiDepasse {
        /// Nom de l'opération (`discover`, `get`, `put`, `patch`, `yang-patch`, `delete`, `rpc`, `sse`).
        operation: String,
        /// Délai configuré.
        duree: Duration,
    },

    /// Certificat TLS refusé (autorité inconnue, empreinte invalide, date expirée).
    #[error("certificat TLS RESTCONF invalide : {raison}")]
    CertificatInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Authentification HTTP ou mTLS refusée par l'équipement (`401` / `403`).
    #[error("authentification RESTCONF refusée pour {hote}")]
    AuthentificationRefusee {
        /// Hôte et port.
        hote: String,
    },

    /// Erreur réseau ou connexion coupée.
    #[error("erreur réseau RESTCONF avec {hote} : {message}")]
    Reseau {
        /// Hôte et port.
        hote: String,
        /// Détail assaini.
        message: String,
    },

    /// Opération non encore réalisée par ce squelette de contrat.
    #[error("client RESTCONF non implémenté ({operation}) : livré par WP1120")]
    NotSupported {
        /// Nom de l'opération.
        operation: String,
    },
}

impl RestconfError {
    /// Convertit l'erreur RESTCONF en [`ErreurConnexion`] générique.
    pub fn into_connexion(self, equipement: &str) -> ErreurConnexion {
        match self {
            RestconfError::DelaiDepasse { operation, duree } => ErreurConnexion::Operation {
                equipement: equipement.to_owned(),
                operation,
                source: Box::new(ErreurConnexion::DelaiDepasse {
                    operation: "restconf".to_owned(),
                    duree,
                }),
            },
            RestconfError::CertificatInvalide { raison } => {
                ErreurConnexion::CertificatInvalide { raison }
            }
            RestconfError::AuthentificationRefusee { hote } => {
                ErreurConnexion::AuthentificationRefusee {
                    hote,
                    utilisateur: String::new(),
                }
            }
            RestconfError::MessageTropGrand { limite } => {
                ErreurConnexion::MessageTropGrand { limite }
            }
            RestconfError::Reseau { hote, message } => ErreurConnexion::Reseau { hote, message },
            autre => ErreurConnexion::TransportNonSupporte {
                transport: format!("restconf: {autre}"),
            },
        }
    }
}

/// Méthode d'authentification RESTCONF.
#[derive(Clone, Default)]
pub enum RestconfAuth {
    /// Aucune authentification applicative (uniquement TLS serveur ou mTLS transport).
    #[default]
    None,
    /// HTTP Basic (RFC 7617) sur TLS obligatoire.
    Basic {
        /// Nom d'utilisateur.
        utilisateur: String,
        /// Mot de passe masqué.
        mot_de_passe: Secret,
    },
    /// Jeton Bearer (RFC 6750) sur TLS obligatoire.
    Bearer {
        /// Jeton masqué.
        jeton: Secret,
    },
    /// Authentification mutuelle par certificat client TLS.
    MutualTls,
}

impl fmt::Debug for RestconfAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestconfAuth::None => f.write_str("RestconfAuth::None"),
            RestconfAuth::Basic { utilisateur, .. } => f
                .debug_struct("RestconfAuth::Basic")
                .field("utilisateur", utilisateur)
                .field("mot_de_passe", &"[REDACTED]")
                .finish(),
            RestconfAuth::Bearer { .. } => f
                .debug_struct("RestconfAuth::Bearer")
                .field("jeton", &"[REDACTED]")
                .finish(),
            RestconfAuth::MutualTls => f.write_str("RestconfAuth::MutualTls"),
        }
    }
}

/// Configuration TLS stricte d'un client RESTCONF (pas d'acceptation aveugle de certificat).
#[derive(Clone)]
pub enum RestconfTls {
    /// Autorité de certification PEM attendue, avec identité client optionnelle (mTLS).
    CaPem {
        /// Certificat CA au format PEM.
        ca_pem: Vec<u8>,
        /// Certificat client PEM pour mTLS.
        client_cert_pem: Option<Vec<u8>>,
        /// Clé privée client PEM pour mTLS (masquée en `Debug`).
        client_key_pem: Option<Secret>,
    },
    /// Épinglage d'empreinte SHA-256 hexadécimale du certificat serveur.
    PinnedSha256 {
        /// Empreinte SHA-256 hexadécimale attendue (64 caractères hexadécimaux ou format `SHA256:...`).
        empreinte_sha256: String,
    },
}

impl fmt::Debug for RestconfTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestconfTls::CaPem {
                ca_pem,
                client_cert_pem,
                client_key_pem,
            } => f
                .debug_struct("RestconfTls::CaPem")
                .field("ca_pem_len", &ca_pem.len())
                .field("has_client_cert", &client_cert_pem.is_some())
                .field("has_client_key", &client_key_pem.is_some())
                .finish(),
            RestconfTls::PinnedSha256 { empreinte_sha256 } => f
                .debug_struct("RestconfTls::PinnedSha256")
                .field("empreinte_sha256", empreinte_sha256)
                .finish(),
        }
    }
}

/// Paramètres de connexion d'un [`RestconfClient`].
#[derive(Debug, Clone)]
pub struct RestconfConfig {
    /// Nom logique de l'équipement (pour les erreurs et journaux).
    pub equipement: String,
    /// URL de base HTTPS (`https://hote:port`, sans identifiants ni suivi automatique de redirection).
    pub base_url: String,
    /// Politique TLS stricte.
    pub tls: RestconfTls,
    /// Identifiants applicatifs.
    pub auth: RestconfAuth,
    /// Délai par requête HTTP.
    pub timeout: Duration,
    /// Taille maximale d'un corps de réponse en octets.
    pub max_body_bytes: usize,
}

/// Mode du paramètre `content` RFC 8040 §4.8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestconfContentQuery {
    /// Configuration et état (`content=all`).
    All,
    /// Données de configuration uniquement (`content=config`).
    Config,
    /// Données d'état uniquement (`content=nonconfig`).
    NonConfig,
}

/// Options de requête GET RESTCONF (RFC 8040 §4.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestconfQuery {
    /// Paramètre `content`.
    pub content: Option<RestconfContentQuery>,
    /// Paramètre `depth` (`unbounded` si `None`).
    pub depth: Option<u32>,
    /// Paramètre `fields`.
    pub fields: Option<String>,
}

/// Résultat d'une lecture RESTCONF accompagné de son `ETag` éventuel.
#[derive(Debug, Clone, PartialEq)]
pub struct RestconfReadResult {
    /// Arbre de données décodé selon le contexte YANG.
    pub tree: ArbreDonnees,
    /// Valeur de l'en-tête `ETag`, si présent.
    pub etag: Option<String>,
}

/// Description d'un module YANG issu de `ietf-yang-library`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YangModuleInfo {
    /// Nom du module YANG.
    pub name: String,
    /// Révision éventuelle (`YYYY-MM-DD`).
    pub revision: Option<String>,
    /// URI de l'espace de noms XML/JSON.
    pub namespace: Option<String>,
    /// Emplacements annoncés pour le téléchargement.
    pub location: Vec<String>,
    /// Fonctionnalités activées.
    pub features: Vec<String>,
}

/// Événement SSE RESTCONF (RFC 8040 §6 / RFC 8650).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfEvent {
    /// Identifiant SSE (`id:`).
    pub id: Option<String>,
    /// Type d'événement SSE (`event:`).
    pub event: Option<String>,
    /// Charge utile JSON brute de la notification.
    pub data: String,
}

/// Client RESTCONF asynchrone (squelette de contrat WP1101, implémenté par WP1120).
#[derive(Debug, Clone)]
pub struct RestconfClient {
    config: RestconfConfig,
    root_path: Option<String>,
}

impl RestconfClient {
    /// Établit la configuration d'un client RESTCONF et vérifie les invariants d'URL et TLS.
    pub async fn connect(config: RestconfConfig) -> Result<Self, RestconfError> {
        let _ = config.equipement.len();
        Err(RestconfError::NotSupported {
            operation: "connect".to_owned(),
        })
    }

    /// Retourne la configuration du client (sans exposer les secrets).
    pub fn config(&self) -> &RestconfConfig {
        &self.config
    }

    /// Retourne la racine découverte via `/.well-known/host-meta`, si déjà résolue.
    pub fn root_path(&self) -> Option<&str> {
        self.root_path.as_deref()
    }

    /// Découvre la racine RESTCONF via `GET /.well-known/host-meta` (RFC 8040 §3.1).
    pub async fn discover_root(&mut self) -> Result<String, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "discover_root".to_owned(),
        })
    }

    /// Lit des données de configuration (`content=config`) sur `path` et décode avec `ctx`.
    pub async fn get_config(
        &self,
        _ctx: &ContexteYang,
        _path: &str,
        _query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "get_config".to_owned(),
        })
    }

    /// Lit des données d'état (`content=nonconfig`) sur `path` et décode avec `ctx`.
    pub async fn get_state(
        &self,
        _ctx: &ContexteYang,
        _path: &str,
        _query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "get_state".to_owned(),
        })
    }

    /// Remplace une ressource (`PUT`), avec garde optimiste optionnelle `If-Match`.
    pub async fn put(
        &self,
        _path: &str,
        _json_body: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "put".to_owned(),
        })
    }

    /// Crée une ressource ou liste enfant (`POST`).
    pub async fn post(
        &self,
        _path: &str,
        _json_body: &str,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "post".to_owned(),
        })
    }

    /// Applique un patch de fusion (`PATCH`, RFC 7396).
    pub async fn patch(
        &self,
        _path: &str,
        _json_body: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "patch".to_owned(),
        })
    }

    /// Applique un YANG Patch atomique (`PATCH`, media-type `application/yang-patch+json`, RFC 8072).
    pub async fn yang_patch(
        &self,
        _path: &str,
        _patch_json: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "yang_patch".to_owned(),
        })
    }

    /// Supprime une ressource (`DELETE`), avec garde `If-Match` optionnelle.
    pub async fn delete(&self, _path: &str, _if_match: Option<&str>) -> Result<(), RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "delete".to_owned(),
        })
    }

    /// Traduit une [`Difference`] en YANG Patch (RFC 8072) ou suite de requêtes atomiques.
    pub async fn apply_diff(
        &self,
        _ctx: &ContexteYang,
        _diff: &Difference,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "apply_diff".to_owned(),
        })
    }

    /// Invoque une opération RPC RESTCONF (`POST {+restconf}/operations/<mod>:<op>`).
    pub async fn invoke_rpc(
        &self,
        _operation_path: &str,
        _input_json: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "invoke_rpc".to_owned(),
        })
    }

    /// Récupère la liste des modules exposés via `ietf-yang-library`.
    pub async fn yang_library(&self) -> Result<Vec<YangModuleInfo>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "yang_library".to_owned(),
        })
    }

    /// S'abonne à un flux de notifications SSE (`GET ...` avec `Accept: text/event-stream`).
    pub async fn subscribe_events(
        &self,
        _stream_path: &str,
    ) -> Result<mpsc::Receiver<Result<RestconfEvent, RestconfError>>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "subscribe_events".to_owned(),
        })
    }
}
