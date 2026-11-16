//! Erreurs typées de nos-north : erreurs de commande des jalons J1 à J6.
//!
//! [`NorthError`] est l'erreur d'une commande de l'interface en ligne de commande simple. Chaque
//! variante range, **sans conversion implicite** (aucun `From`), l'erreur d'un module (M1 à M6) ou une
//! erreur propre à la commande, et sait dire son code de sortie ([`NorthError::exit_code`]).
//!
//! Ce fichier est **complet** : la table « erreur → code de sortie » est
//! une décision de contrat, pas un calcul à écrire plus tard. Les deux fonctions de table
//! [`exit_code_transaction`] et [`exit_code_device`] sont des `match` **exhaustifs** (sans
//! branche joker) : si un module ajoute une variante, la compilation casse ici et la table doit être
//! décidée explicitement.
//!
//! # Table des codes de sortie
//!
//! | Erreur | Code |
//! |---|---|
//! | `Usage`, `Io`, `ConfigServer` | 2 |
//! | `Storage` | 6 |
//! | `Data` | 7 |
//! | `Models` | 8 |
//! | `Device(..)` | [`exit_code_device`] |
//! | `Transaction(..)` | [`exit_code_transaction`] |
//! | **J3** `Service(..)` | [`exit_code_service`] |
//! | **J4** `Tls`, `Authentication`, `Protocol`, `Limit`, `InvalidUserName` | 2 |
//! | **J4** `UnknownUser`, `ExistingUser` | 9 |
//! | **J6** `Packages` | 11 (`ExitCode::Packages`, premier code libre) |
//!
//! **Code de sortie partagé (J4).** Les variantes J4 n'ajoutent aucun `ExitCode` : les valeurs 0 à 10
//! sont publiées et des scripts les testent. `Tls`, `Authentication`, `Protocol`, `Limit` et
//! `InvalidUserName` sont des refus de la demande (réglage, identifiants, protocole) et
//! partagent le code 2 des erreurs d'utilisation ; `UnknownUser` et `ExistingUser`
//! partagent le code 9 de `Duplicate` / `UnknownDevice` (« l'objet nommé n'existe pas / existe
//! déjà »). Les portes, elles, ne rendent pas de code de sortie : elles utilisent
//! [`status_http`] ou l'`error-tag`.
//!
//! **J4 (WP402)** : les erreurs des portes d'entrée. [`ErrorLabel`] (les 19 `error-tag` de la
//! RFC 6241 annexe A), [`ErrorType`] et [`SituationHttp`] portent la **table unique** `error-tag` →
//! statut HTTP de la RFC 8040 §7, [`status_http`], partagée par RESTCONF et JSON-RPC (le serveur
//! NETCONF renvoie l'`error-tag` tel quel).
//!
//! `DeviceError` (14 variantes de J1, WP105 §6, plus 4 de J2) : `UnknownDevice`, `Duplicate`, `UnknownProfile`,
//! `UnknownCapabilities` → 3 (comme `TxnError::Device`, code unique) ; `InventoryInvalid`, `InvalidName` → 2 ; `AbsentCredentials`,
//! `Connection`, `IncompatibleProfile`, `Data` → 3 ; `Models` → 8 ; `Storage`,
//! `InventoryStorage`, `CorruptRecord` → 6.
//!
//! `TxnError` (17 variantes de J1, WP106 §6, plus 14 de J2, WP203 §9) : voir [`exit_code_transaction`].
//!
//! # Aucun secret
//!
//! Les textes (`Display`) ne contiennent jamais de mot de passe ni de jeton : les erreurs des modules
//! n'en contiennent pas (seulement des **noms** de variables d'environnement), et `NorthError` n'ajoute
//! que des messages d'utilisation, des chemins de fichiers et des raisons. Les seuls noms
//! d'utilisateur écrits sont ceux que l'administrateur donne à `user ...`
//! (`UnknownUser`, `ExistingUser`) ; un refus de connexion (`Authentication`) ne dit
//! jamais si le nom ou le mot de passe était faux.
//!
//! # `Connection` : variante non écrite
//!
//! Le brief de WP107 prévoit une variante `Connection(ConnectionError)`. `ConnectionError` vient de
//! `nos-connect`, que `Cargo.toml` de `nos-north` ne déclare pas (fichier de WP004). En J1, toute
//! erreur de connexion arrive déjà rangée par `nos-devices` ([`DeviceError::Connection`], code 3)
//! ou par `nos-txn` ([`TxnError::DeviceFailure`], codes 3 ou 10). La variante sera ajoutée avec la
//! dépendance, si l'humain le décide (voir la proposition WP107, points ouverts).

use std::path::PathBuf;

use nos_data::errors::DataError;
use nos_devices::errors::DeviceError;
use nos_services::errors::ServiceError;
use nos_store::errors::StorageError;
use nos_txn::errors::CommitQueueError;
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_yang::errors::YangError;
use thiserror::Error;

use crate::commands::ExitCode;

/// Erreur d'une commande de `nos-north` (portée J1).
///
/// Les erreurs des modules sont dans une `Box` (lint `result_large_err` : `parse_arguments` rend un
/// `Result<_, NorthError>`) ; on les construit avec `Box::new`.
///
/// Aucun `From` : le choix de la variante est toujours explicite, pour qu'une erreur rangée ne change
/// pas de code de sortie par un `?` distrait (même principe que `TxnError`). Les variantes
/// `Device`, `Transaction` et `Storage` gardent l'erreur du module telle quelle ; son texte est
/// repris sans préfixe pour `Device` et `Transaction` (ils nomment déjà l'équipement).
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::NorthError;
///
/// let e = NorthError::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert_eq!(e.exit_code(), ExitCode::Usage);
/// assert!(e.to_string().contains("bidule"));
/// ```
#[derive(Debug, Error)]
pub enum NorthError {
    /// Erreur d'utilisation : commande ou option inconnue, valeur manquante ou mal écrite, chemin mal
    /// écrit, `plan` ou `apply` sans modification, commit inconnu. Le message nomme ce qui est
    /// fautif (la commande, l'option ou l'argument). Code 2.
    #[error("{message}")]
    Usage {
        /// Ce qui est fautif, en une phrase.
        message: String,
    },

    /// Erreur de `nos-devices` (inventaire, lecture, synchronisation, écarts). Code selon
    /// [`exit_code_device`].
    #[error("{0}")]
    Device(Box<DeviceError>),

    /// Erreur de `nos-txn` (plan, application, clôture). Code selon [`exit_code_transaction`].
    #[error("{0}")]
    Transaction(Box<TxnError>),

    /// Erreur propre à la file des commits J8.
    #[error("{0}")]
    CommitQueue(Box<CommitQueueError>),

    /// Erreur du magasin hors transaction (lecture du journal, d'une version, de la copie). Code 6.
    #[error("stockage : {0}")]
    Storage(Box<StorageError>),

    /// Erreur de `nos-data` : valeur refusée pour son type, chemin hors modèle, édition inapplicable
    /// ou en conflit, XML d'édition invalide (construction des modifications d'un `plan` ou d'un
    /// `apply`). Rien n'est envoyé. Code 7.
    #[error("données : {0}")]
    Data(Box<DataError>),

    /// Erreur de `nos-yang` : modèles YANG illisibles ou incohérents. Code 8.
    #[error("modèles YANG : {0}")]
    Models(Box<YangError>),

    /// Fichier illisible (par exemple le fichier d'édition de `--file`). Le message donne le
    /// chemin et la cause, jamais le contenu. Code 2.
    #[error("fichier « {} » : {message}", .path.display())]
    Io {
        /// Chemin du fichier.
        path: PathBuf,
        /// Cause (texte de l'erreur du système).
        message: String,
    },

    /// Configuration du serveur invalide (option globale ou fichier `--config` : lecture par WP127).
    /// Code 2.
    #[error("configuration du serveur : {reason}")]
    ConfigServer {
        /// Ce qui est invalide, sans secret.
        reason: String,
    },

    /// **J3** (WP302) : erreur de `nos-services` (template, mémoire de service, cycle, registre).
    /// Code selon [`exit_code_service`]. Ajoutée en fin d'énumération.
    #[error("{0}")]
    Service(Box<ServiceError>),

    /// **J4** (WP402) : configuration TLS ou SSH invalide (certificat, clé, autorité illisibles,
    /// algorithme refusé). Le message nomme le fichier ou le réglage, jamais son contenu. Code 2.
    #[error("TLS : {reason}")]
    Tls {
        /// Ce qui est invalide, sans secret.
        reason: String,
    },

    /// **J4** : connexion ou requête non authentifiée (mot de passe, clé publique ou certificat
    /// refusés, ou absents). `reason` ne distingue **jamais** un nom inconnu d'un mot de passe faux
    /// (`401` en HTTP, refus SSH). Code 2.
    #[error("authentification refusée : {reason}")]
    Authentication {
        /// Raison générale, sans secret ni indice sur le compte.
        reason: String,
    },

    /// **J4** : erreur de protocole d'une porte, avec tous les champs d'un `rpc-error` (RFC 6241
    /// §4.3) : `error-type`, `error-tag`, `error-app-tag`, `error-path`, `error-message` et
    /// `error-info`. La sévérité est toujours `error`. Code 2.
    #[error("{message}")]
    Protocol {
        /// `error-type`.
        error_type: ErrorType,
        /// `error-tag`.
        label: ErrorLabel,
        /// `error-path` (chemin d'instance XPath ou JSON), si connu.
        path: Option<String>,
        /// `error-message`.
        message: String,
        /// `error-app-tag` (RFC 6241 §4.3, RFC 7950 §15), si connu (par exemple `candidate-expired`).
        app_tag: Option<String>,
        /// `error-info` : paires (nom d'élément, valeur), par exemple `("session-id", "4")` pour un
        /// `lock-denied` ou `("bad-element", "mtu")` pour un `bad-element`. Jamais de secret.
        info: Vec<(String, String)>,
    },

    /// **J4** : une limite des portes est dépassée (taille de message, nombre de sessions, nombre de
    /// requêtes par session). `too-big` / `413`, ou refus de session ; jamais un plantage. Code 2.
    #[error("limite dépassée : {limit} (maximum {maximum})")]
    Limit {
        /// Nom de la limite (`size-message`, `sessions`, `requests-by-session`).
        limit: String,
        /// Valeur maximale réglée.
        maximum: u64,
    },

    /// **J4** : utilisateur inexistant (`user delete` ou `word-de-password`). Code 9.
    #[error("utilisateur inconnu : {name}")]
    UnknownUser {
        /// Nom donné par l'administrateur.
        name: String,
    },

    /// **J4** : utilisateur déjà créé (`user add`). Code 9.
    #[error("utilisateur déjà existant : {name}")]
    ExistingUser {
        /// Nom donné par l'administrateur.
        name: String,
    },

    /// **J4** : nom d'utilisateur refusé (1 à 64 caractères parmi `[A-Za-z0-9._-]`, sans `-` au
    /// début) ou mot de passe refusé (vide, ou plus de 1 024 octets). Code 2.
    #[error("nom d'utilisateur ou mot de passe invalide : {reason}")]
    InvalidUserName {
        /// Pourquoi, sans recopier de mot de passe.
        reason: String,
    },

    /// **J6** (WP601) : erreur de paquets ou de VM Python : chargement, rechargement refusé (schéma
    /// modifié, retrait d'un paquet qui a des instances sans `--force`), VM en échec, serveur non
    /// démarré. `reason` est le texte de l'erreur de `nos-compat`, **sans** type de `nos-compat`
    /// (`nos-north` n'en dépend pas) et sans jeton. Code 11 (`ExitCode::Packages`).
    #[error("paquets : {reason}")]
    Packages {
        /// Ce qui est refusé ou a échoué, en une phrase, sans secret.
        reason: String,
    },

    /// Erreur normalisée d'une commande d'exploitation J7. Code déterminé par la variante J7.
    #[error("{0}")]
    CommandJ7(CommandErrorJ7),
}

impl NorthError {
    /// Code de sortie de l'erreur (table du module). Fonction pure.
    ///
    /// ```
    /// use nos_north::commands::ExitCode;
    /// use nos_north::errors::NorthError;
    ///
    /// let e = NorthError::ConfigServer { reason: "dossier de données absent".to_owned() };
    /// assert_eq!(e.exit_code(), ExitCode::Usage);
    /// assert_eq!(e.exit_code().value(), 2);
    /// ```
    pub fn exit_code(&self) -> ExitCode {
        match self {
            NorthError::Usage { .. }
            | NorthError::Io { .. }
            | NorthError::ConfigServer { .. }
            | NorthError::Tls { .. }
            | NorthError::Authentication { .. }
            | NorthError::Protocol { .. }
            | NorthError::Limit { .. }
            | NorthError::InvalidUserName { .. } => ExitCode::Usage,
            NorthError::UnknownUser { .. } | NorthError::ExistingUser { .. } => {
                ExitCode::UnknownDevice
            }
            NorthError::Device(e) => exit_code_device(e),
            NorthError::Transaction(e) => exit_code_transaction(e),
            NorthError::Storage(e) => match e.as_ref() {
                StorageError::LeaderStep { .. } => ExitCode::LeaderStep,
                StorageError::QuorumLost
                | StorageError::ReadOnly
                | StorageError::JoinRefused { .. }
                | StorageError::UnknownCluster
                | StorageError::ExistingCluster
                | StorageError::NodeUnknown { .. }
                | StorageError::PairRefused { .. }
                | StorageError::ProtocolVersion { .. }
                | StorageError::MigrationIncompatible { .. }
                | StorageError::MigrationInProgress
                | StorageError::MigrationInterrupted
                | StorageError::MigrationUnknown => ExitCode::UnavailableCluster,
                _ => ExitCode::Storage,
            },
            NorthError::CommitQueue(e) => match e.as_ref() {
                CommitQueueError::UnknownItem { .. }
                | CommitQueueError::LockedItem { .. }
                | CommitQueueError::InProgressItem { .. }
                | CommitQueueError::QueueRollbackFailed { .. } => ExitCode::QueueItem,
                CommitQueueError::TimeoutExceeded { .. } => ExitCode::TimeoutExceeded,
                _ => ExitCode::Storage,
            },
            NorthError::Data(_) => ExitCode::ValidationDenied,
            NorthError::Models(_) => ExitCode::Models,
            NorthError::Service(e) => exit_code_service(e),
            NorthError::Packages { .. } => ExitCode::Packages,
            NorthError::CommandJ7(e) => exit_code_command_j7(e),
        }
    }
}

/// Le champ `error-type` d'un `rpc-error` (RFC 6241 §4.3).
///
/// ```
/// use nos_north::errors::ErrorType;
///
/// assert_eq!(ErrorType::Application.text(), "application");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorType {
    /// `transport` : couche de transport (SSH, TLS).
    Transport,
    /// `rpc` : couche des messages `rpc`.
    Rpc,
    /// `protocol` : couche des opérations.
    Protocol,
    /// `application` : couche des données et du contenu.
    Application,
}

impl ErrorType {
    /// Texte de `error-type`. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::errors::ErrorType;
    ///
    /// assert_eq!(ErrorType::Transport.text(), "transport");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            ErrorType::Transport => "transport",
            ErrorType::Rpc => "rpc",
            ErrorType::Protocol => "protocol",
            ErrorType::Application => "application",
        }
    }
}

/// Un `error-tag` de la RFC 6241 annexe A : les 19 valeurs en vigueur (`partial-operation`, obsolète
/// dans la RFC, n'est pas reprise).
///
/// ```
/// use nos_north::errors::ErrorLabel;
///
/// assert_eq!(ErrorLabel::ALL_ITEMS.len(), 19);
/// assert_eq!(ErrorLabel::LockDenied.text(), "lock-denied");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorLabel {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `malformed-message`.
    MalformedMessage,
}

impl ErrorLabel {
    /// Les 19 valeurs, dans l'ordre de la RFC 6241 annexe A.
    pub const ALL_ITEMS: [ErrorLabel; 19] = [
        ErrorLabel::InUse,
        ErrorLabel::InvalidValue,
        ErrorLabel::TooBig,
        ErrorLabel::MissingAttribute,
        ErrorLabel::BadAttribute,
        ErrorLabel::UnknownAttribute,
        ErrorLabel::MissingElement,
        ErrorLabel::BadElement,
        ErrorLabel::UnknownElement,
        ErrorLabel::UnknownNamespace,
        ErrorLabel::AccessDenied,
        ErrorLabel::LockDenied,
        ErrorLabel::ResourceDenied,
        ErrorLabel::RollbackFailed,
        ErrorLabel::DataExists,
        ErrorLabel::DataMissing,
        ErrorLabel::OperationNotSupported,
        ErrorLabel::OperationFailed,
        ErrorLabel::MalformedMessage,
    ];

    /// Texte exact de `error-tag`. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::errors::ErrorLabel;
    ///
    /// assert_eq!(ErrorLabel::DataExists.text(), "data-exists");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            ErrorLabel::InUse => "in-use",
            ErrorLabel::InvalidValue => "invalid-value",
            ErrorLabel::TooBig => "too-big",
            ErrorLabel::MissingAttribute => "missing-attribute",
            ErrorLabel::BadAttribute => "bad-attribute",
            ErrorLabel::UnknownAttribute => "unknown-attribute",
            ErrorLabel::MissingElement => "missing-element",
            ErrorLabel::BadElement => "bad-element",
            ErrorLabel::UnknownElement => "unknown-element",
            ErrorLabel::UnknownNamespace => "unknown-namespace",
            ErrorLabel::AccessDenied => "access-denied",
            ErrorLabel::LockDenied => "lock-denied",
            ErrorLabel::ResourceDenied => "resource-denied",
            ErrorLabel::RollbackFailed => "rollback-failed",
            ErrorLabel::DataExists => "data-exists",
            ErrorLabel::DataMissing => "data-missing",
            ErrorLabel::OperationNotSupported => "operation-not-supported",
            ErrorLabel::OperationFailed => "operation-failed",
            ErrorLabel::MalformedMessage => "malformed-message",
        }
    }

    /// Lit un texte d'`error-tag` (par exemple celui de `DataError::netconf_label`). `None` si
    /// le texte n'est pas l'une des 19 valeurs. `partial-operation` (obsolète) se replie sur
    /// `operation-failed`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::errors::ErrorLabel;
    ///
    /// assert_eq!(ErrorLabel::from_text("too-big"), Some(ErrorLabel::TooBig));
    /// assert_eq!(
    ///     ErrorLabel::from_text("partial-operation"),
    ///     Some(ErrorLabel::OperationFailed)
    /// );
    /// assert_eq!(ErrorLabel::from_text("autre"), None);
    /// ```
    pub fn from_text(text: &str) -> Option<ErrorLabel> {
        if text == "partial-operation" {
            return Some(ErrorLabel::OperationFailed);
        }
        ErrorLabel::ALL_ITEMS
            .into_iter()
            .find(|label| label.text() == text)
    }
}

/// Le cas HTTP où une erreur se produit, quand la RFC 8040 §7 laisse plusieurs statuts possibles pour
/// un même `error-tag`. Entrée de [`status_http`].
///
/// ```
/// use nos_north::errors::SituationHttp;
///
/// assert_eq!(SituationHttp::General, SituationHttp::default());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SituationHttp {
    /// Cas général (statut par défaut du tag).
    #[default]
    General,
    /// `invalid-value` : la ressource cible n'existe pas (`404`).
    AbsentTargetResource,
    /// `invalid-value` : `Accept` que le serveur ne sert pas (`406`).
    RepresentationNotServed,
    /// `access-denied` : le client n'est pas authentifié (`401`).
    NotAuthenticated,
    /// `operation-not-supported` : méthode refusée sur cette ressource (`405`).
    MethodDenied,
    /// `operation-failed` : précondition `If-Match` ou `If-Unmodified-Since` fausse (`412`).
    FalsePrecondition,
    /// `too-big` : c'est la **réponse** qui est trop grosse (`400`).
    ResponseTooBig,
    /// `invalid-value` : type de contenu du corps non pris en charge (`415`).
    UnsupportedMediaType,
}

/// **Table unique** `error-tag` → statut HTTP (RFC 8040 §7, `RFC8040-7.1-MUST-2`), partagée par
/// RESTCONF et JSON-RPC. Fonction écrite, pure, `match` exhaustif sur les 19 `error-tag`.
///
/// | `error-tag` | Cas général | Autres cas |
/// |---|---|---|
/// | `in-use`, `lock-denied`, `resource-denied`, `data-exists`, `data-missing` | 409 | |
/// | `invalid-value` | 400 | 404 (cible absente), 406 (`Accept`), 415 (type de contenu) |
/// | `too-big` | 413 | 400 (réponse trop grosse) |
/// | `missing-attribute`, `bad-attribute`, `unknown-attribute`, `missing-element`, `bad-element`, `unknown-element`, `unknown-namespace`, `malformed-message` | 400 | |
/// | `access-denied` | 403 | 401 (non authentifié) |
/// | `rollback-failed` | 500 | |
/// | `operation-not-supported` | 501 | 405 (méthode refusée) |
/// | `operation-failed` | 500 | 412 (précondition fausse) |
///
/// ```
/// use nos_north::errors::{status_http, ErrorLabel, SituationHttp};
///
/// assert_eq!(status_http(ErrorLabel::DataExists, SituationHttp::General), 409);
/// assert_eq!(status_http(ErrorLabel::InvalidValue, SituationHttp::AbsentTargetResource), 404);
/// assert_eq!(status_http(ErrorLabel::AccessDenied, SituationHttp::NotAuthenticated), 401);
/// assert_eq!(status_http(ErrorLabel::InvalidValue, SituationHttp::UnsupportedMediaType), 415);
/// ```
pub fn status_http(label: ErrorLabel, situation: SituationHttp) -> u16 {
    match label {
        ErrorLabel::InUse
        | ErrorLabel::LockDenied
        | ErrorLabel::ResourceDenied
        | ErrorLabel::DataExists
        | ErrorLabel::DataMissing => 409,
        ErrorLabel::InvalidValue => match situation {
            SituationHttp::AbsentTargetResource => 404,
            SituationHttp::RepresentationNotServed => 406,
            SituationHttp::UnsupportedMediaType => 415,
            _ => 400,
        },
        ErrorLabel::TooBig => match situation {
            SituationHttp::ResponseTooBig => 400,
            _ => 413,
        },
        ErrorLabel::MissingAttribute
        | ErrorLabel::BadAttribute
        | ErrorLabel::UnknownAttribute
        | ErrorLabel::MissingElement
        | ErrorLabel::BadElement
        | ErrorLabel::UnknownElement
        | ErrorLabel::UnknownNamespace
        | ErrorLabel::MalformedMessage => 400,
        ErrorLabel::AccessDenied => match situation {
            SituationHttp::NotAuthenticated => 401,
            _ => 403,
        },
        ErrorLabel::RollbackFailed => 500,
        ErrorLabel::OperationNotSupported => match situation {
            SituationHttp::MethodDenied => 405,
            _ => 501,
        },
        ErrorLabel::OperationFailed => match situation {
            SituationHttp::FalsePrecondition => 412,
            _ => 500,
        },
    }
}

/// `error-type` et `error-tag` d'une [`NorthError`] telle que les portes la présentent. Le corps est
/// écrit par WP411 ; la table est dans la proposition WP402 (§ 8) : `Protocol` garde ses champs ;
/// `Usage` donne `application` / `invalid-value` ; `Data` reprend `DataError::netconf_label` ;
/// `Transaction`, `Device`, `Storage`, `Service`, `Packages` (J6) donnent `application` / `operation-failed`
/// (`lock-denied` pour un verrou refusé, `in-use` pour un conflit de transaction ou une confirmation en
/// cours) ; `Limit` donne `protocol` / `too-big` ; `Authentication` donne `protocol` /
/// `access-denied` ; `Tls` donne `transport` / `operation-failed`.
///
/// ```no_run
/// use nos_north::errors::{label_of, NorthError};
///
/// let e = NorthError::Usage { message: "chemin mal écrit".to_owned() };
/// let (error_type, label) = label_of(&e);
/// println!("{} {}", error_type.text(), label.text());
/// ```
pub fn label_of(error: &NorthError) -> (ErrorType, ErrorLabel) {
    match error {
        NorthError::Usage { .. }
        | NorthError::InvalidUserName { .. }
        | NorthError::ExistingUser { .. } => {
            (ErrorType::Application, ErrorLabel::InvalidValue)
        }
        NorthError::UnknownUser { .. } => {
            (ErrorType::Application, ErrorLabel::DataMissing)
        }
        NorthError::Device(_)
        | NorthError::Transaction(_)
        | NorthError::CommitQueue(_)
        | NorthError::Storage(_)
        | NorthError::Service(_)
        | NorthError::Io { .. }
        | NorthError::ConfigServer { .. }
        | NorthError::Packages { .. }
        | NorthError::Tls { .. } => (ErrorType::Application, ErrorLabel::OperationFailed),
        NorthError::CommandJ7(CommandErrorJ7::AccessDenied) => {
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        }
        NorthError::CommandJ7(CommandErrorJ7::AbsentResource) => {
            (ErrorType::Application, ErrorLabel::DataMissing)
        }
        NorthError::CommandJ7(CommandErrorJ7::UnknownCommand)
        | NorthError::CommandJ7(CommandErrorJ7::InvalidArgument) => {
            (ErrorType::Application, ErrorLabel::InvalidValue)
        }
        NorthError::CommandJ7(CommandErrorJ7::PersistentFailure)
        | NorthError::CommandJ7(CommandErrorJ7::Execution) => {
            (ErrorType::Application, ErrorLabel::OperationFailed)
        }
        NorthError::Data(e) => (
            ErrorType::Application,
            ErrorLabel::from_text(e.netconf_label())
                .unwrap_or(ErrorLabel::OperationFailed),
        ),
        NorthError::Models(_) => (ErrorType::Application, ErrorLabel::OperationFailed),
        NorthError::Authentication { .. } => {
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        }
        NorthError::Protocol {
            error_type,
            label,
            ..
        } => (*error_type, *label),
        NorthError::Limit { .. } => (ErrorType::Protocol, ErrorLabel::TooBig),
    }
}

/// Code de sortie des erreurs J7, sans inclure l'argument fautif ni l'identifiant de ressource.
pub fn exit_code_command_j7(error: &CommandErrorJ7) -> ExitCode {
    match error {
        CommandErrorJ7::UnknownCommand
        | CommandErrorJ7::AccessDenied
        | CommandErrorJ7::InvalidArgument => ExitCode::Usage,
        CommandErrorJ7::AbsentResource => ExitCode::UnknownDevice,
        CommandErrorJ7::PersistentFailure => ExitCode::Storage,
        CommandErrorJ7::Execution => ExitCode::Device,
    }
}

/// Convertit une erreur J7 en erreur de porte sans recopier la valeur fautive.
pub fn northbound_command_j7_error(error: CommandErrorJ7) -> NorthError {
    NorthError::CommandJ7(error)
}

/// Code de sortie d'une [`TxnError`] : la table complète des 30 variantes (17 de J1, §6 de la
/// proposition WP106, et 14 de J2, §9 de WP203). `match` exhaustif.
///
/// | Variante | Code | Sens |
/// |---|---|---|
/// | `ValidationDenied`, `Data`, **J2** `DeviceValidationDenied` | 7 | validation refusée, rien d'envoyé |
/// | `DifferentFingerprint`, `ExpiredPlan`, `UnfinishedTransaction` | 5 | recalculer le plan (après `sync-from` pour la dernière) |
/// | `VerificationFailed`, `UnverifiedApplication` | 4 | l'équipement a été modifié |
/// | `OutOfSync` | 1 | écart détecté, rien envoyé |
/// | `DeviceFailure` d'effet `Unchanged` | 3 | connexion ou équipement, `running` inchangé |
/// | `DeviceFailure` d'effet `Uncertain` | 10 | effet inconnu : lancer `check-sync` |
/// | `DeviceFailure` d'effet `Modified` | 4 | l'équipement a été modifié (`apply_plan` ne le produit pas) |
/// | `Device` | 3 | erreur de `nos-devices` avant tout contact (voir ci-dessous) |
/// | `Storage`, `UnrecordedCopy` | 6 | `UnrecordedCopy` : l'équipement est modifié |
/// | `UnknownDevice`, `DeviceNotSynchronized` | 9 | |
/// | `DifferentDevice`, `InvalidFingerprint`, `InvalidIdentifier` | 2 | erreur d'utilisation |
/// | **J2** `TransactionConflict`, `LockNotObtained`, `ConfirmationExpired` | 5 | recalculer le plan, relancer, ou `transaction resume` |
/// | **J2** `IncompleteAbandon`, `ManualChangeDetected` | 10 | effet inconnu sur au moins un équipement : `transaction resume` (avec `--overwrite` pour le second) |
/// | **J2** `UnknownConfirmation` | 9 | aucune confirmation de cet identifiant |
/// | **J2** `LockAlreadyHeld`, `UnsupportedConfirmation`, `AmbiguousConfirmation`, `InvalidToken`, `DeviceAlreadyModified`, `EmptyTransaction`, `InvalidSettings` | 2 | erreur d'utilisation |
///
/// `Device(e)` rend **3**, quelle que soit `e` : c'est la table du WP106 (« `Device` → 3 »).
/// C'est la variante rangée par `nos-txn` lui-même (identifiants absents, profil incompatible,
/// capacités inconnues, inventaire illisible) ; les erreurs d'inventaire de la commande
/// (`device <id> add`, `remove`) passent par [`NorthError::Device`] et
/// [`exit_code_device`], qui distingue les cas.
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_transaction;
/// use nos_store::engine::DeviceId;
/// use nos_txn::errors::TxnError;
///
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let e = TxnError::UnknownDevice { device: DeviceId::new("r9")? };
/// assert_eq!(exit_code_transaction(&e), ExitCode::UnknownDevice);
/// # Ok(()) }
/// ```
pub fn exit_code_transaction(error: &TxnError) -> ExitCode {
    match error {
        TxnError::ValidationDenied(_)
        | TxnError::BlockedPlan { .. }
        | TxnError::Rules(_)
        | TxnError::DeviceValidationDenied { .. }
        | TxnError::Data(_) => ExitCode::ValidationDenied,
        TxnError::Audit(_) => ExitCode::Storage,
        TxnError::DifferentFingerprint { .. }
        | TxnError::ExpiredPlan { .. }
        | TxnError::UnfinishedTransaction { .. } => ExitCode::ExpiredPlan,
        TxnError::VerificationFailed { .. } | TxnError::UnverifiedApplication { .. } => {
            ExitCode::VerificationFailed
        }
        TxnError::OutOfSync { .. } => ExitCode::Drift,
        TxnError::DeviceFailure { effect, .. } => match effect {
            EffectOnDevice::Unchanged => ExitCode::Device,
            EffectOnDevice::Uncertain => ExitCode::UnknownEffect,
            EffectOnDevice::Modified => ExitCode::VerificationFailed,
        },
        TxnError::Device(_) => ExitCode::Device,
        TxnError::Storage(_) | TxnError::UnrecordedCopy { .. } => ExitCode::Storage,
        TxnError::UnknownDevice { .. } | TxnError::DeviceNotSynchronized { .. } => {
            ExitCode::UnknownDevice
        }
        TxnError::DifferentDevice { .. }
        | TxnError::InvalidFingerprint { .. }
        | TxnError::InvalidIdentifier { .. } => ExitCode::Usage,
        // J2 (WP203) : voir la table du § 9 de la proposition.
        TxnError::TransactionConflict { .. }
        | TxnError::LockNotObtained { .. }
        | TxnError::ConfirmationExpired { .. } => ExitCode::ExpiredPlan,
        TxnError::IncompleteAbandon { .. } | TxnError::ManualChangeDetected { .. } => {
            ExitCode::UnknownEffect
        }
        TxnError::UnknownConfirmation { .. } => ExitCode::UnknownDevice,
        TxnError::LockAlreadyHeld { .. }
        | TxnError::UnsupportedConfirmation { .. }
        | TxnError::AmbiguousConfirmation { .. }
        | TxnError::InvalidToken { .. }
        | TxnError::DeviceAlreadyModified { .. }
        | TxnError::EmptyTransaction
        | TxnError::InvalidSettings { .. } => ExitCode::Usage,
    }
}

/// Code de sortie d'une [`DeviceError`] (14 variantes de J1, WP105 §6, plus 4 de J2). `match`
/// exhaustif.
///
/// | Variante | Code |
/// |---|---|
/// | `UnknownDevice`, `Duplicate`, `UnknownProfile` | 9 |
/// | `UnknownCapabilities` | 3 (même code par `TxnError::Device` et par `NorthError::Device` : code unique) |
/// | `AbsentCredentials`, `Connection`, `IncompatibleProfile` | 3 |
/// | `Data` | 3 (lecture de l'équipement) |
/// | `Models` | 8 |
/// | `Storage`, `InventoryStorage`, `CorruptRecord` | 6 |
/// | `InventoryInvalid`, `InvalidName` | 2 (champ ou nom refusé : erreur d'utilisation) |
/// | **J2** `AbsentMasterKey`, `DecryptionImpossible` | 3 (les identifiants ne sont pas utilisables) |
/// | **J2** `InvalidMasterKey`, `InvalidModification` | 2 (réglage ou valeur refusés) |
///
/// ```
/// use nos_devices::errors::DeviceError;
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_device;
///
/// let e = DeviceError::InvalidName { name: "a b".to_owned(), reason: "caractère interdit".to_owned() };
/// assert_eq!(exit_code_device(&e), ExitCode::Usage);
/// ```
pub fn exit_code_device(error: &DeviceError) -> ExitCode {
    match error {
        DeviceError::UnknownDevice { .. }
        | DeviceError::Duplicate { .. }
        | DeviceError::UnknownProfile { .. } => ExitCode::UnknownDevice,
        DeviceError::UnknownCapabilities { .. }
        | DeviceError::AbsentCredentials { .. }
        | DeviceError::Connection { .. }
        | DeviceError::IncompatibleProfile { .. }
        | DeviceError::Data { .. } => ExitCode::Device,
        DeviceError::Models { .. } => ExitCode::Models,
        DeviceError::Storage { .. }
        | DeviceError::InventoryStorage { .. }
        | DeviceError::CorruptRecord { .. } => ExitCode::Storage,
        DeviceError::InventoryInvalid { .. } | DeviceError::InvalidName { .. } => {
            ExitCode::Usage
        }
        // J2 (WP203).
        DeviceError::AbsentMasterKey { .. }
        | DeviceError::DecryptionImpossible { .. } => ExitCode::Device,
        DeviceError::InvalidMasterKey { .. }
        | DeviceError::InvalidModification { .. } => ExitCode::Usage,
    }
}

/// Code de sortie d'une [`ServiceError`] (J3, WP302 §9). `match` exhaustif, sans branche joker.
///
/// | Variante | Code |
/// |---|---|
/// | `UnknownServicePoint`, `InstanceUnknown`, `InstanceAlreadyExisting` | 9 |
/// | `OperationsConflict`, `ServicePointAlreadyRecorded`, `UnavailableFormat`, `InvalidDevice` | 2 |
/// | `MemoryStorage`, `CorruptedMemory` | 6 |
/// | `Template`, `Data`, `CallbackFailed`, `LimitExceeded` | 7 |
/// | `AbsentDeviceSchema` | 8 |
/// | `ServiceConflict` | 5 (recalculer le plan) |
/// | `Transaction(e)` | [`exit_code_transaction`] |
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_service;
/// use nos_services::errors::ServiceError;
///
/// let e = ServiceError::UnknownServicePoint { point: "vpn".to_owned() };
/// assert_eq!(exit_code_service(&e), ExitCode::UnknownDevice);
/// ```
pub fn exit_code_service(error: &ServiceError) -> ExitCode {
    match error {
        ServiceError::UnknownServicePoint { .. }
        | ServiceError::InstanceUnknown { .. }
        | ServiceError::InstanceAlreadyExisting { .. } => ExitCode::UnknownDevice,
        ServiceError::OperationsConflict { .. }
        | ServiceError::ServicePointAlreadyRecorded { .. }
        | ServiceError::UnavailableFormat { .. }
        | ServiceError::InvalidDevice { .. } => ExitCode::Usage,
        ServiceError::MemoryStorage { .. } | ServiceError::CorruptedMemory { .. } => {
            ExitCode::Storage
        }
        ServiceError::Template(_)
        | ServiceError::Data(_)
        | ServiceError::CallbackFailed { .. }
        | ServiceError::LimitExceeded { .. } => ExitCode::ValidationDenied,
        ServiceError::AbsentDeviceSchema { .. } => ExitCode::Models,
        ServiceError::ServiceConflict { .. } => ExitCode::ExpiredPlan,
        ServiceError::Transaction(e) => exit_code_transaction(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn j6_error_packages_uses_code_11_and_text_without_secret() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let error = NorthError::Packages {
            reason: "rechargement refusé".to_owned(),
        };
        assert_eq!(error.exit_code(), ExitCode::Packages);
        assert_eq!(error.exit_code().value(), 11);
        assert_eq!(error.to_string(), "paquets : rechargement refusé");
    }

    #[test]
    fn code_transaction_j2_remains_stable() {
        let error = TxnError::EmptyTransaction;
        assert_eq!(exit_code_transaction(&error), ExitCode::Usage);
    }

    #[test]
    fn instance_service_missing_keeps_unknown_device_code() {
        let path = nos_data::path::DataPath::root();
        let error = NorthError::Service(Box::new(ServiceError::InstanceUnknown {
            instance: nos_services::memory::IdInstance::from_path(&path),
        }));
        assert_eq!(error.exit_code(), ExitCode::UnknownDevice);
    }

    #[test]
    fn authentication_error_is_access_denied() {
        let error = NorthError::Authentication {
            reason: "refus".to_owned(),
        };
        assert_eq!(
            label_of(&error),
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        );
    }
}

/// Erreurs normalisées du moteur NACM de WP710.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum NacmError {
    /// Le client n'est pas autorisé à lire ou modifier la cible.
    #[error("accès refusé")]
    AccessDenied,
    /// Le modèle `ietf-netconf-acm` demandé est absent ou incompatible.
    #[error("modèle NACM invalide")]
    InvalidModel,
    /// La configuration contient une règle contradictoire ou mal formée.
    #[error("configuration NACM invalide")]
    InvalidConfiguration,
    /// L'utilisateur est absent de l'instantané d'identités.
    #[error("utilisateur NACM inconnu")]
    UnknownUser,
    /// Une règle ne peut pas être évaluée sans ambiguïté.
    #[error("règle NACM invalide")]
    InvalidRule,
    /// La lecture a été refusée sans révéler la cible.
    #[error("accès refusé")]
    ReadDenied,
    /// La configuration NACM n'a pas pu être chargée.
    #[error("configuration NACM indisponible")]
    Configuration,
}

/// Erreurs normalisées du gestionnaire de notifications de WP716.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum NorthFlowError {
    /// Nom de flux absent du catalogue publié.
    #[error("flux d'événements inconnu")]
    UnknownFlow,
    /// Rejeu purgé; RFC 8639 refuse sans watermark avec `reason = replay-unsupported`.
    #[error("rejeu non disponible")]
    ReplayUnavailable,
    /// L'abonnement ciblé n'existe plus.
    #[error("abonnement inconnu")]
    UnknownSubscription,
    /// La file de l'abonné a atteint sa capacité maximale.
    #[error("tampon d'événements plein")]
    FullBuffer,
    /// Échec de sérialisation de l'événement.
    #[error("encodage d'événement impossible")]
    Encoding,
    /// Permission d'accès au flux refusée.
    #[error("accès au flux refusé")]
    AccessDenied,
    /// Capacité absente ou supérieure à la limite configurée.
    #[error("capacité d'abonnement invalide")]
    AbsentCapability,
    /// Fenêtre temporelle ou forme de souscription invalide.
    #[error("demande de souscription invalide")]
    InvalidRequest,
    /// Gestionnaire de souscriptions non raccordé.
    #[error("gestionnaire de souscriptions indisponible")]
    Unavailable,
}

/// Erreurs de l'endpoint d'événements RESTCONF.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RestconfEventError {
    /// Service d'événements indisponible.
    #[error("flux d'événements indisponible")]
    Unavailable,
    /// Permission NACM absente.
    #[error("accès au flux refusé")]
    Nacm,
    /// Charge utile non encodable.
    #[error("encodage d'événement impossible")]
    Encoding,
    /// Taille maximale de la charge utile atteinte.
    #[error("taille d'événement dépassée (maximum {maximum} octets)")]
    SizeExceeded {
        /// Taille maximale acceptée.
        maximum: usize,
    },
    /// Délai d'attente du flux dépassé.
    #[error("délai du flux dépassé")]
    TimeoutExceeded,
}

/// Erreurs normalisées des commandes d'exploitation J7.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CommandErrorJ7 {
    /// Nom de commande non reconnu par le parseur J7.
    #[error("commande J7 inconnue")]
    UnknownCommand,
    /// Refus NACM avant tout appel métier.
    #[error("accès refusé")]
    AccessDenied,
    /// Argument manquant, mal formé ou hors limites.
    #[error("argument J7 invalide")]
    InvalidArgument,
    /// Ressource demandée absente; l'identifiant n'est pas inclus.
    #[error("ressource absente")]
    AbsentResource,
    /// Panne persistante du service métier.
    #[error("service métier indisponible")]
    PersistentFailure,
    /// Autre échec métier sans détail sensible.
    #[error("exécution de commande J7 impossible")]
    Execution,
}

#[cfg(test)]
mod tests_commands_j7 {
    use super::{
        CommandErrorJ7, ErrorLabel, ErrorType, exit_code_command_j7,
        northbound_command_j7_error, label_of,
    };
    use crate::commands::ExitCode;

    #[test]
    fn conversion_j7_keeps_code_and_category_without_user_detail() {
        let error = northbound_command_j7_error(CommandErrorJ7::AccessDenied);
        assert_eq!(error.exit_code(), ExitCode::Usage);
        assert_eq!(
            label_of(&error),
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        );
        assert_eq!(error.to_string(), "accès refusé");
    }

    #[test]
    fn absent_resources_keep_expected_northbound_code() {
        let error = CommandErrorJ7::AbsentResource;
        assert_eq!(
            exit_code_command_j7(&error),
            ExitCode::UnknownDevice
        );
        assert_eq!(
            label_of(&northbound_command_j7_error(error)),
            (ErrorType::Application, ErrorLabel::DataMissing)
        );
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::NorthError;
    use crate::commands::ExitCode;
    use nos_store::errors::StorageError;
    use nos_txn::errors::CommitQueueError;
    use nos_txn::commit_queue::IdElement;

    #[test]
    fn queue_j8_errors_keep_their_codes() {
        let element = NorthError::CommitQueue(Box::new(CommitQueueError::UnknownItem {
            id: IdElement(99),
        }));
        let timeout = NorthError::CommitQueue(Box::new(CommitQueueError::TimeoutExceeded {
            id: IdElement(12),
        }));
        assert_eq!(element.exit_code(), ExitCode::QueueItem);
        assert_eq!(timeout.exit_code(), ExitCode::TimeoutExceeded);
    }

    #[test]
    fn follower_denial_keeps_j8_code() {
        let error = NorthError::Storage(Box::new(StorageError::LeaderStep {
            known_leader: Some("a.example:4570".to_owned()),
        }));
        assert_eq!(error.exit_code(), ExitCode::LeaderStep);
    }
}
