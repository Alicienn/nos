//! Erreurs typées de nos-north : erreurs de commande des jalons J1 à J6.
//!
//! [`ErreurNord`] est l'erreur d'une commande de l'interface en ligne de commande simple. Chaque
//! variante range, **sans conversion implicite** (aucun `From`), l'erreur d'un module (M1 à M6) ou une
//! erreur propre à la commande, et sait dire son code de sortie ([`ErreurNord::code_sortie`]).
//!
//! Ce fichier est **complet** : la table « erreur → code de sortie » est
//! une décision de contrat, pas un calcul à écrire plus tard. Les deux fonctions de table
//! [`code_sortie_transaction`] et [`code_sortie_equipement`] sont des `match` **exhaustifs** (sans
//! branche joker) : si un module ajoute une variante, la compilation casse ici et la table doit être
//! décidée explicitement.
//!
//! # Table des codes de sortie
//!
//! | Erreur | Code |
//! |---|---|
//! | `Usage`, `Io`, `ConfigServeur` | 2 |
//! | `Stockage` | 6 |
//! | `Donnees` | 7 |
//! | `Modeles` | 8 |
//! | `Equipement(..)` | [`code_sortie_equipement`] |
//! | `Transaction(..)` | [`code_sortie_transaction`] |
//! | **J3** `Service(..)` | [`code_sortie_service`] |
//! | **J4** `Tls`, `Authentification`, `Protocole`, `Limite`, `NomUtilisateurInvalide` | 2 |
//! | **J4** `UtilisateurInconnu`, `UtilisateurExistant` | 9 |
//! | **J6** `Paquets` | 11 (`CodeSortie::Paquets`, premier code libre) |
//!
//! **Code de sortie partagé (J4).** Les variantes J4 n'ajoutent aucun `CodeSortie` : les valeurs 0 à 10
//! sont publiées et des scripts les testent. `Tls`, `Authentification`, `Protocole`, `Limite` et
//! `NomUtilisateurInvalide` sont des refus de la demande (réglage, identifiants, protocole) et
//! partagent le code 2 des erreurs d'utilisation ; `UtilisateurInconnu` et `UtilisateurExistant`
//! partagent le code 9 de `Doublon` / `EquipementInconnu` (« l'objet nommé n'existe pas / existe
//! déjà »). Les portes, elles, ne rendent pas de code de sortie : elles utilisent
//! [`statut_http`] ou l'`error-tag`.
//!
//! **J4 (WP402)** : les erreurs des portes d'entrée. [`EtiquetteErreur`] (les 19 `error-tag` de la
//! RFC 6241 annexe A), [`TypeErreur`] et [`SituationHttp`] portent la **table unique** `error-tag` →
//! statut HTTP de la RFC 8040 §7, [`statut_http`], partagée par RESTCONF et JSON-RPC (le serveur
//! NETCONF renvoie l'`error-tag` tel quel).
//!
//! `ErreurEquipement` (14 variantes de J1, WP105 §6, plus 4 de J2) : `EquipementInconnu`, `Doublon`, `ProfilInconnu`,
//! `CapacitesInconnues` → 3 (comme `ErreurTxn::Equipement`, code unique) ; `InventaireInvalide`, `NomInvalide` → 2 ; `IdentifiantsAbsents`,
//! `Connexion`, `ProfilIncompatible`, `Donnees` → 3 ; `Modeles` → 8 ; `Stockage`,
//! `StockageInventaire`, `FicheCorrompue` → 6.
//!
//! `ErreurTxn` (17 variantes de J1, WP106 §6, plus 14 de J2, WP203 §9) : voir [`code_sortie_transaction`].
//!
//! # Aucun secret
//!
//! Les textes (`Display`) ne contiennent jamais de mot de passe ni de jeton : les erreurs des modules
//! n'en contiennent pas (seulement des **noms** de variables d'environnement), et `ErreurNord` n'ajoute
//! que des messages d'utilisation, des chemins de fichiers et des raisons. Les seuls noms
//! d'utilisateur écrits sont ceux que l'administrateur donne à `utilisateur ...`
//! (`UtilisateurInconnu`, `UtilisateurExistant`) ; un refus de connexion (`Authentification`) ne dit
//! jamais si le nom ou le mot de passe était faux.
//!
//! # `Connexion` : variante non écrite
//!
//! Le brief de WP107 prévoit une variante `Connexion(ErreurConnexion)`. `ErreurConnexion` vient de
//! `nos-connect`, que `Cargo.toml` de `nos-north` ne déclare pas (fichier de WP004). En J1, toute
//! erreur de connexion arrive déjà rangée par `nos-devices` ([`ErreurEquipement::Connexion`], code 3)
//! ou par `nos-txn` ([`ErreurTxn::EchecEquipement`], codes 3 ou 10). La variante sera ajoutée avec la
//! dépendance, si l'humain le décide (voir la proposition WP107, points ouverts).

use std::path::PathBuf;

use nos_data::erreurs::ErreurDonnees;
use nos_devices::erreurs::ErreurEquipement;
use nos_services::erreurs::ErreurService;
use nos_store::erreurs::ErreurStockage;
use nos_txn::erreurs::ErreurFileCommits;
use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

use crate::commandes::CodeSortie;

/// Erreur d'une commande de `nos-north` (portée J1).
///
/// Les erreurs des modules sont dans une `Box` (lint `result_large_err` : `analyser_arguments` rend un
/// `Result<_, ErreurNord>`) ; on les construit avec `Box::new`.
///
/// Aucun `From` : le choix de la variante est toujours explicite, pour qu'une erreur rangée ne change
/// pas de code de sortie par un `?` distrait (même principe que `ErreurTxn`). Les variantes
/// `Equipement`, `Transaction` et `Stockage` gardent l'erreur du module telle quelle ; son texte est
/// repris sans préfixe pour `Equipement` et `Transaction` (ils nomment déjà l'équipement).
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::ErreurNord;
///
/// let e = ErreurNord::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert_eq!(e.code_sortie(), CodeSortie::Usage);
/// assert!(e.to_string().contains("bidule"));
/// ```
#[derive(Debug, Error)]
pub enum ErreurNord {
    /// Erreur d'utilisation : commande ou option inconnue, valeur manquante ou mal écrite, chemin mal
    /// écrit, `plan` ou `appliquer` sans modification, commit inconnu. Le message nomme ce qui est
    /// fautif (la commande, l'option ou l'argument). Code 2.
    #[error("{message}")]
    Usage {
        /// Ce qui est fautif, en une phrase.
        message: String,
    },

    /// Erreur de `nos-devices` (inventaire, lecture, synchronisation, écarts). Code selon
    /// [`code_sortie_equipement`].
    #[error("{0}")]
    Equipement(Box<ErreurEquipement>),

    /// Erreur de `nos-txn` (plan, application, clôture). Code selon [`code_sortie_transaction`].
    #[error("{0}")]
    Transaction(Box<ErreurTxn>),

    /// Erreur propre à la file des commits J8.
    #[error("{0}")]
    FileCommits(Box<ErreurFileCommits>),

    /// Erreur du magasin hors transaction (lecture du journal, d'une version, de la copie). Code 6.
    #[error("stockage : {0}")]
    Stockage(Box<ErreurStockage>),

    /// Erreur de `nos-data` : valeur refusée pour son type, chemin hors modèle, édition inapplicable
    /// ou en conflit, XML d'édition invalide (construction des modifications d'un `plan` ou d'un
    /// `appliquer`). Rien n'est envoyé. Code 7.
    #[error("données : {0}")]
    Donnees(Box<ErreurDonnees>),

    /// Erreur de `nos-yang` : modèles YANG illisibles ou incohérents. Code 8.
    #[error("modèles YANG : {0}")]
    Modeles(Box<ErreurYang>),

    /// Fichier illisible (par exemple le fichier d'édition de `--fichier`). Le message donne le
    /// chemin et la cause, jamais le contenu. Code 2.
    #[error("fichier « {} » : {message}", .chemin.display())]
    Io {
        /// Chemin du fichier.
        chemin: PathBuf,
        /// Cause (texte de l'erreur du système).
        message: String,
    },

    /// Configuration du serveur invalide (option globale ou fichier `--config` : lecture par WP127).
    /// Code 2.
    #[error("configuration du serveur : {raison}")]
    ConfigServeur {
        /// Ce qui est invalide, sans secret.
        raison: String,
    },

    /// **J3** (WP302) : erreur de `nos-services` (template, mémoire de service, cycle, registre).
    /// Code selon [`code_sortie_service`]. Ajoutée en fin d'énumération.
    #[error("{0}")]
    Service(Box<ErreurService>),

    /// **J4** (WP402) : configuration TLS ou SSH invalide (certificat, clé, autorité illisibles,
    /// algorithme refusé). Le message nomme le fichier ou le réglage, jamais son contenu. Code 2.
    #[error("TLS : {raison}")]
    Tls {
        /// Ce qui est invalide, sans secret.
        raison: String,
    },

    /// **J4** : connexion ou requête non authentifiée (mot de passe, clé publique ou certificat
    /// refusés, ou absents). `raison` ne distingue **jamais** un nom inconnu d'un mot de passe faux
    /// (`401` en HTTP, refus SSH). Code 2.
    #[error("authentification refusée : {raison}")]
    Authentification {
        /// Raison générale, sans secret ni indice sur le compte.
        raison: String,
    },

    /// **J4** : erreur de protocole d'une porte, avec tous les champs d'un `rpc-error` (RFC 6241
    /// §4.3) : `error-type`, `error-tag`, `error-app-tag`, `error-path`, `error-message` et
    /// `error-info`. La sévérité est toujours `error`. Code 2.
    #[error("{message}")]
    Protocole {
        /// `error-type`.
        type_erreur: TypeErreur,
        /// `error-tag`.
        etiquette: EtiquetteErreur,
        /// `error-path` (chemin d'instance XPath ou JSON), si connu.
        chemin: Option<String>,
        /// `error-message`.
        message: String,
        /// `error-app-tag` (RFC 6241 §4.3, RFC 7950 §15), si connu (par exemple `candidate-perime`).
        app_tag: Option<String>,
        /// `error-info` : paires (nom d'élément, valeur), par exemple `("session-id", "4")` pour un
        /// `lock-denied` ou `("bad-element", "mtu")` pour un `bad-element`. Jamais de secret.
        info: Vec<(String, String)>,
    },

    /// **J4** : une limite des portes est dépassée (taille de message, nombre de sessions, nombre de
    /// requêtes par session). `too-big` / `413`, ou refus de session ; jamais un plantage. Code 2.
    #[error("limite dépassée : {limite} (maximum {maximum})")]
    Limite {
        /// Nom de la limite (`taille-message`, `sessions`, `requetes-par-session`).
        limite: String,
        /// Valeur maximale réglée.
        maximum: u64,
    },

    /// **J4** : utilisateur inexistant (`utilisateur supprimer` ou `mot-de-passe`). Code 9.
    #[error("utilisateur inconnu : {nom}")]
    UtilisateurInconnu {
        /// Nom donné par l'administrateur.
        nom: String,
    },

    /// **J4** : utilisateur déjà créé (`utilisateur ajouter`). Code 9.
    #[error("utilisateur déjà existant : {nom}")]
    UtilisateurExistant {
        /// Nom donné par l'administrateur.
        nom: String,
    },

    /// **J4** : nom d'utilisateur refusé (1 à 64 caractères parmi `[A-Za-z0-9._-]`, sans `-` au
    /// début) ou mot de passe refusé (vide, ou plus de 1 024 octets). Code 2.
    #[error("nom d'utilisateur ou mot de passe invalide : {raison}")]
    NomUtilisateurInvalide {
        /// Pourquoi, sans recopier de mot de passe.
        raison: String,
    },

    /// **J6** (WP601) : erreur de paquets ou de VM Python : chargement, rechargement refusé (schéma
    /// modifié, retrait d'un paquet qui a des instances sans `--forcer`), VM en échec, serveur non
    /// démarré. `raison` est le texte de l'erreur de `nos-compat`, **sans** type de `nos-compat`
    /// (`nos-north` n'en dépend pas) et sans jeton. Code 11 (`CodeSortie::Paquets`).
    #[error("paquets : {raison}")]
    Paquets {
        /// Ce qui est refusé ou a échoué, en une phrase, sans secret.
        raison: String,
    },

    /// Erreur normalisée d'une commande d'exploitation J7. Code déterminé par la variante J7.
    #[error("{0}")]
    CommandeJ7(ErreurCommandeJ7),
}

impl ErreurNord {
    /// Code de sortie de l'erreur (table du module). Fonction pure.
    ///
    /// ```
    /// use nos_north::commandes::CodeSortie;
    /// use nos_north::erreurs::ErreurNord;
    ///
    /// let e = ErreurNord::ConfigServeur { raison: "dossier de données absent".to_owned() };
    /// assert_eq!(e.code_sortie(), CodeSortie::Usage);
    /// assert_eq!(e.code_sortie().valeur(), 2);
    /// ```
    pub fn code_sortie(&self) -> CodeSortie {
        match self {
            ErreurNord::Usage { .. }
            | ErreurNord::Io { .. }
            | ErreurNord::ConfigServeur { .. }
            | ErreurNord::Tls { .. }
            | ErreurNord::Authentification { .. }
            | ErreurNord::Protocole { .. }
            | ErreurNord::Limite { .. }
            | ErreurNord::NomUtilisateurInvalide { .. } => CodeSortie::Usage,
            ErreurNord::UtilisateurInconnu { .. } | ErreurNord::UtilisateurExistant { .. } => {
                CodeSortie::EquipementInconnu
            }
            ErreurNord::Equipement(e) => code_sortie_equipement(e),
            ErreurNord::Transaction(e) => code_sortie_transaction(e),
            ErreurNord::Stockage(e) => match e.as_ref() {
                ErreurStockage::PasMeneur { .. } => CodeSortie::PasMeneur,
                ErreurStockage::QuorumPerdu
                | ErreurStockage::LectureSeule
                | ErreurStockage::AdhesionRefusee { .. }
                | ErreurStockage::GrappeInconnue
                | ErreurStockage::GrappeExistante
                | ErreurStockage::NoeudInconnu { .. }
                | ErreurStockage::PairRefuse { .. }
                | ErreurStockage::VersionProtocole { .. }
                | ErreurStockage::MigrationIncompatible { .. }
                | ErreurStockage::MigrationEnCours
                | ErreurStockage::MigrationInterrompue
                | ErreurStockage::MigrationInconnue => CodeSortie::GrappeIndisponible,
                _ => CodeSortie::Stockage,
            },
            ErreurNord::FileCommits(e) => match e.as_ref() {
                ErreurFileCommits::ElementInconnu { .. }
                | ErreurFileCommits::ElementVerrouille { .. }
                | ErreurFileCommits::ElementEnCours { .. }
                | ErreurFileCommits::RetourFileEchoue { .. } => CodeSortie::ElementDeFile,
                ErreurFileCommits::DelaiDepasse { .. } => CodeSortie::DelaiDepasse,
                _ => CodeSortie::Stockage,
            },
            ErreurNord::Donnees(_) => CodeSortie::ValidationRefusee,
            ErreurNord::Modeles(_) => CodeSortie::Modeles,
            ErreurNord::Service(e) => code_sortie_service(e),
            ErreurNord::Paquets { .. } => CodeSortie::Paquets,
            ErreurNord::CommandeJ7(e) => code_sortie_commande_j7(e),
        }
    }
}

/// Le champ `error-type` d'un `rpc-error` (RFC 6241 §4.3).
///
/// ```
/// use nos_north::erreurs::TypeErreur;
///
/// assert_eq!(TypeErreur::Application.texte(), "application");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeErreur {
    /// `transport` : couche de transport (SSH, TLS).
    Transport,
    /// `rpc` : couche des messages `rpc`.
    Rpc,
    /// `protocol` : couche des opérations.
    Protocol,
    /// `application` : couche des données et du contenu.
    Application,
}

impl TypeErreur {
    /// Texte de `error-type`. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::erreurs::TypeErreur;
    ///
    /// assert_eq!(TypeErreur::Transport.texte(), "transport");
    /// ```
    pub fn texte(self) -> &'static str {
        match self {
            TypeErreur::Transport => "transport",
            TypeErreur::Rpc => "rpc",
            TypeErreur::Protocol => "protocol",
            TypeErreur::Application => "application",
        }
    }
}

/// Un `error-tag` de la RFC 6241 annexe A : les 19 valeurs en vigueur (`partial-operation`, obsolète
/// dans la RFC, n'est pas reprise).
///
/// ```
/// use nos_north::erreurs::EtiquetteErreur;
///
/// assert_eq!(EtiquetteErreur::TOUTES.len(), 19);
/// assert_eq!(EtiquetteErreur::LockDenied.texte(), "lock-denied");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtiquetteErreur {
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

impl EtiquetteErreur {
    /// Les 19 valeurs, dans l'ordre de la RFC 6241 annexe A.
    pub const TOUTES: [EtiquetteErreur; 19] = [
        EtiquetteErreur::InUse,
        EtiquetteErreur::InvalidValue,
        EtiquetteErreur::TooBig,
        EtiquetteErreur::MissingAttribute,
        EtiquetteErreur::BadAttribute,
        EtiquetteErreur::UnknownAttribute,
        EtiquetteErreur::MissingElement,
        EtiquetteErreur::BadElement,
        EtiquetteErreur::UnknownElement,
        EtiquetteErreur::UnknownNamespace,
        EtiquetteErreur::AccessDenied,
        EtiquetteErreur::LockDenied,
        EtiquetteErreur::ResourceDenied,
        EtiquetteErreur::RollbackFailed,
        EtiquetteErreur::DataExists,
        EtiquetteErreur::DataMissing,
        EtiquetteErreur::OperationNotSupported,
        EtiquetteErreur::OperationFailed,
        EtiquetteErreur::MalformedMessage,
    ];

    /// Texte exact de `error-tag`. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::erreurs::EtiquetteErreur;
    ///
    /// assert_eq!(EtiquetteErreur::DataExists.texte(), "data-exists");
    /// ```
    pub fn texte(self) -> &'static str {
        match self {
            EtiquetteErreur::InUse => "in-use",
            EtiquetteErreur::InvalidValue => "invalid-value",
            EtiquetteErreur::TooBig => "too-big",
            EtiquetteErreur::MissingAttribute => "missing-attribute",
            EtiquetteErreur::BadAttribute => "bad-attribute",
            EtiquetteErreur::UnknownAttribute => "unknown-attribute",
            EtiquetteErreur::MissingElement => "missing-element",
            EtiquetteErreur::BadElement => "bad-element",
            EtiquetteErreur::UnknownElement => "unknown-element",
            EtiquetteErreur::UnknownNamespace => "unknown-namespace",
            EtiquetteErreur::AccessDenied => "access-denied",
            EtiquetteErreur::LockDenied => "lock-denied",
            EtiquetteErreur::ResourceDenied => "resource-denied",
            EtiquetteErreur::RollbackFailed => "rollback-failed",
            EtiquetteErreur::DataExists => "data-exists",
            EtiquetteErreur::DataMissing => "data-missing",
            EtiquetteErreur::OperationNotSupported => "operation-not-supported",
            EtiquetteErreur::OperationFailed => "operation-failed",
            EtiquetteErreur::MalformedMessage => "malformed-message",
        }
    }

    /// Lit un texte d'`error-tag` (par exemple celui de `ErreurDonnees::etiquette_netconf`). `None` si
    /// le texte n'est pas l'une des 19 valeurs. `partial-operation` (obsolète) se replie sur
    /// `operation-failed`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::erreurs::EtiquetteErreur;
    ///
    /// assert_eq!(EtiquetteErreur::depuis_texte("too-big"), Some(EtiquetteErreur::TooBig));
    /// assert_eq!(
    ///     EtiquetteErreur::depuis_texte("partial-operation"),
    ///     Some(EtiquetteErreur::OperationFailed)
    /// );
    /// assert_eq!(EtiquetteErreur::depuis_texte("autre"), None);
    /// ```
    pub fn depuis_texte(texte: &str) -> Option<EtiquetteErreur> {
        if texte == "partial-operation" {
            return Some(EtiquetteErreur::OperationFailed);
        }
        EtiquetteErreur::TOUTES
            .into_iter()
            .find(|etiquette| etiquette.texte() == texte)
    }
}

/// Le cas HTTP où une erreur se produit, quand la RFC 8040 §7 laisse plusieurs statuts possibles pour
/// un même `error-tag`. Entrée de [`statut_http`].
///
/// ```
/// use nos_north::erreurs::SituationHttp;
///
/// assert_eq!(SituationHttp::Generale, SituationHttp::default());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SituationHttp {
    /// Cas général (statut par défaut du tag).
    #[default]
    Generale,
    /// `invalid-value` : la ressource cible n'existe pas (`404`).
    RessourceCibleAbsente,
    /// `invalid-value` : `Accept` que le serveur ne sert pas (`406`).
    RepresentationNonServie,
    /// `access-denied` : le client n'est pas authentifié (`401`).
    NonAuthentifie,
    /// `operation-not-supported` : méthode refusée sur cette ressource (`405`).
    MethodeRefusee,
    /// `operation-failed` : précondition `If-Match` ou `If-Unmodified-Since` fausse (`412`).
    PreconditionFausse,
    /// `too-big` : c'est la **réponse** qui est trop grosse (`400`).
    ReponseTropGrosse,
    /// `invalid-value` : type de contenu du corps non pris en charge (`415`).
    TypeMediaNonSupporte,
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
/// use nos_north::erreurs::{statut_http, EtiquetteErreur, SituationHttp};
///
/// assert_eq!(statut_http(EtiquetteErreur::DataExists, SituationHttp::Generale), 409);
/// assert_eq!(statut_http(EtiquetteErreur::InvalidValue, SituationHttp::RessourceCibleAbsente), 404);
/// assert_eq!(statut_http(EtiquetteErreur::AccessDenied, SituationHttp::NonAuthentifie), 401);
/// assert_eq!(statut_http(EtiquetteErreur::InvalidValue, SituationHttp::TypeMediaNonSupporte), 415);
/// ```
pub fn statut_http(etiquette: EtiquetteErreur, situation: SituationHttp) -> u16 {
    match etiquette {
        EtiquetteErreur::InUse
        | EtiquetteErreur::LockDenied
        | EtiquetteErreur::ResourceDenied
        | EtiquetteErreur::DataExists
        | EtiquetteErreur::DataMissing => 409,
        EtiquetteErreur::InvalidValue => match situation {
            SituationHttp::RessourceCibleAbsente => 404,
            SituationHttp::RepresentationNonServie => 406,
            SituationHttp::TypeMediaNonSupporte => 415,
            _ => 400,
        },
        EtiquetteErreur::TooBig => match situation {
            SituationHttp::ReponseTropGrosse => 400,
            _ => 413,
        },
        EtiquetteErreur::MissingAttribute
        | EtiquetteErreur::BadAttribute
        | EtiquetteErreur::UnknownAttribute
        | EtiquetteErreur::MissingElement
        | EtiquetteErreur::BadElement
        | EtiquetteErreur::UnknownElement
        | EtiquetteErreur::UnknownNamespace
        | EtiquetteErreur::MalformedMessage => 400,
        EtiquetteErreur::AccessDenied => match situation {
            SituationHttp::NonAuthentifie => 401,
            _ => 403,
        },
        EtiquetteErreur::RollbackFailed => 500,
        EtiquetteErreur::OperationNotSupported => match situation {
            SituationHttp::MethodeRefusee => 405,
            _ => 501,
        },
        EtiquetteErreur::OperationFailed => match situation {
            SituationHttp::PreconditionFausse => 412,
            _ => 500,
        },
    }
}

/// `error-type` et `error-tag` d'une [`ErreurNord`] telle que les portes la présentent. Le corps est
/// écrit par WP411 ; la table est dans la proposition WP402 (§ 8) : `Protocole` garde ses champs ;
/// `Usage` donne `application` / `invalid-value` ; `Donnees` reprend `ErreurDonnees::etiquette_netconf` ;
/// `Transaction`, `Equipement`, `Stockage`, `Service`, `Paquets` (J6) donnent `application` / `operation-failed`
/// (`lock-denied` pour un verrou refusé, `in-use` pour un conflit de transaction ou une confirmation en
/// cours) ; `Limite` donne `protocol` / `too-big` ; `Authentification` donne `protocol` /
/// `access-denied` ; `Tls` donne `transport` / `operation-failed`.
///
/// ```no_run
/// use nos_north::erreurs::{etiquette_de, ErreurNord};
///
/// let e = ErreurNord::Usage { message: "chemin mal écrit".to_owned() };
/// let (type_erreur, etiquette) = etiquette_de(&e);
/// println!("{} {}", type_erreur.texte(), etiquette.texte());
/// ```
pub fn etiquette_de(erreur: &ErreurNord) -> (TypeErreur, EtiquetteErreur) {
    match erreur {
        ErreurNord::Usage { .. }
        | ErreurNord::NomUtilisateurInvalide { .. }
        | ErreurNord::UtilisateurExistant { .. } => {
            (TypeErreur::Application, EtiquetteErreur::InvalidValue)
        }
        ErreurNord::UtilisateurInconnu { .. } => {
            (TypeErreur::Application, EtiquetteErreur::DataMissing)
        }
        ErreurNord::Equipement(_)
        | ErreurNord::Transaction(_)
        | ErreurNord::FileCommits(_)
        | ErreurNord::Stockage(_)
        | ErreurNord::Service(_)
        | ErreurNord::Io { .. }
        | ErreurNord::ConfigServeur { .. }
        | ErreurNord::Paquets { .. }
        | ErreurNord::Tls { .. } => (TypeErreur::Application, EtiquetteErreur::OperationFailed),
        ErreurNord::CommandeJ7(ErreurCommandeJ7::AccesRefuse) => {
            (TypeErreur::Protocol, EtiquetteErreur::AccessDenied)
        }
        ErreurNord::CommandeJ7(ErreurCommandeJ7::RessourceAbsente) => {
            (TypeErreur::Application, EtiquetteErreur::DataMissing)
        }
        ErreurNord::CommandeJ7(ErreurCommandeJ7::CommandeInconnue)
        | ErreurNord::CommandeJ7(ErreurCommandeJ7::ArgumentInvalide) => {
            (TypeErreur::Application, EtiquetteErreur::InvalidValue)
        }
        ErreurNord::CommandeJ7(ErreurCommandeJ7::PannePersistante)
        | ErreurNord::CommandeJ7(ErreurCommandeJ7::Execution) => {
            (TypeErreur::Application, EtiquetteErreur::OperationFailed)
        }
        ErreurNord::Donnees(e) => (
            TypeErreur::Application,
            EtiquetteErreur::depuis_texte(e.etiquette_netconf())
                .unwrap_or(EtiquetteErreur::OperationFailed),
        ),
        ErreurNord::Modeles(_) => (TypeErreur::Application, EtiquetteErreur::OperationFailed),
        ErreurNord::Authentification { .. } => {
            (TypeErreur::Protocol, EtiquetteErreur::AccessDenied)
        }
        ErreurNord::Protocole {
            type_erreur,
            etiquette,
            ..
        } => (*type_erreur, *etiquette),
        ErreurNord::Limite { .. } => (TypeErreur::Protocol, EtiquetteErreur::TooBig),
    }
}

/// Code de sortie des erreurs J7, sans inclure l'argument fautif ni l'identifiant de ressource.
pub fn code_sortie_commande_j7(erreur: &ErreurCommandeJ7) -> CodeSortie {
    match erreur {
        ErreurCommandeJ7::CommandeInconnue
        | ErreurCommandeJ7::AccesRefuse
        | ErreurCommandeJ7::ArgumentInvalide => CodeSortie::Usage,
        ErreurCommandeJ7::RessourceAbsente => CodeSortie::EquipementInconnu,
        ErreurCommandeJ7::PannePersistante => CodeSortie::Stockage,
        ErreurCommandeJ7::Execution => CodeSortie::Equipement,
    }
}

/// Convertit une erreur J7 en erreur de porte sans recopier la valeur fautive.
pub fn erreur_nord_commande_j7(erreur: ErreurCommandeJ7) -> ErreurNord {
    ErreurNord::CommandeJ7(erreur)
}

/// Code de sortie d'une [`ErreurTxn`] : la table complète des 30 variantes (17 de J1, §6 de la
/// proposition WP106, et 14 de J2, §9 de WP203). `match` exhaustif.
///
/// | Variante | Code | Sens |
/// |---|---|---|
/// | `ValidationRefusee`, `Donnees`, **J2** `ValidationRefuseeEquipement` | 7 | validation refusée, rien d'envoyé |
/// | `EmpreinteDifferente`, `PlanPerime`, `TransactionInachevee` | 5 | recalculer le plan (après `sync-from` pour la dernière) |
/// | `VerificationEchouee`, `ApplicationNonVerifiee` | 4 | l'équipement a été modifié |
/// | `HorsSynchro` | 1 | écart détecté, rien envoyé |
/// | `EchecEquipement` d'effet `Inchange` | 3 | connexion ou équipement, `running` inchangé |
/// | `EchecEquipement` d'effet `Incertain` | 10 | effet inconnu : lancer `check-sync` |
/// | `EchecEquipement` d'effet `Modifie` | 4 | l'équipement a été modifié (`appliquer_plan` ne le produit pas) |
/// | `Equipement` | 3 | erreur de `nos-devices` avant tout contact (voir ci-dessous) |
/// | `Stockage`, `CopieNonEnregistree` | 6 | `CopieNonEnregistree` : l'équipement est modifié |
/// | `EquipementInconnu`, `EquipementNonSynchronise` | 9 | |
/// | `EquipementDifferent`, `EmpreinteInvalide`, `IdentifiantInvalide` | 2 | erreur d'utilisation |
/// | **J2** `ConflitTransaction`, `VerrouNonObtenu`, `ConfirmationExpiree` | 5 | recalculer le plan, relancer, ou `transaction reprendre` |
/// | **J2** `AbandonIncomplet`, `ChangementManuelDetecte` | 10 | effet inconnu sur au moins un équipement : `transaction reprendre` (avec `--ecraser` pour le second) |
/// | **J2** `ConfirmationInconnue` | 9 | aucune confirmation de cet identifiant |
/// | **J2** `VerrouDejaTenu`, `ConfirmationNonSupportee`, `ConfirmationAmbigue`, `JetonInvalide`, `EquipementDejaModifie`, `TransactionVide`, `ReglagesInvalides` | 2 | erreur d'utilisation |
///
/// `Equipement(e)` rend **3**, quelle que soit `e` : c'est la table du WP106 (« `Equipement` → 3 »).
/// C'est la variante rangée par `nos-txn` lui-même (identifiants absents, profil incompatible,
/// capacités inconnues, inventaire illisible) ; les erreurs d'inventaire de la commande
/// (`equipement <id> ajouter`, `retirer`) passent par [`ErreurNord::Equipement`] et
/// [`code_sortie_equipement`], qui distingue les cas.
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_transaction;
/// use nos_store::moteur::IdEquipement;
/// use nos_txn::erreurs::ErreurTxn;
///
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let e = ErreurTxn::EquipementInconnu { equipement: IdEquipement::nouveau("r9")? };
/// assert_eq!(code_sortie_transaction(&e), CodeSortie::EquipementInconnu);
/// # Ok(()) }
/// ```
pub fn code_sortie_transaction(erreur: &ErreurTxn) -> CodeSortie {
    match erreur {
        ErreurTxn::ValidationRefusee(_)
        | ErreurTxn::PlanBloque { .. }
        | ErreurTxn::Regles(_)
        | ErreurTxn::ValidationRefuseeEquipement { .. }
        | ErreurTxn::Donnees(_) => CodeSortie::ValidationRefusee,
        ErreurTxn::Audit(_) => CodeSortie::Stockage,
        ErreurTxn::EmpreinteDifferente { .. }
        | ErreurTxn::PlanPerime { .. }
        | ErreurTxn::TransactionInachevee { .. } => CodeSortie::PlanPerime,
        ErreurTxn::VerificationEchouee { .. } | ErreurTxn::ApplicationNonVerifiee { .. } => {
            CodeSortie::VerificationEchouee
        }
        ErreurTxn::HorsSynchro { .. } => CodeSortie::Ecart,
        ErreurTxn::EchecEquipement { effet, .. } => match effet {
            EffetSurEquipement::Inchange => CodeSortie::Equipement,
            EffetSurEquipement::Incertain => CodeSortie::EffetInconnu,
            EffetSurEquipement::Modifie => CodeSortie::VerificationEchouee,
        },
        ErreurTxn::Equipement(_) => CodeSortie::Equipement,
        ErreurTxn::Stockage(_) | ErreurTxn::CopieNonEnregistree { .. } => CodeSortie::Stockage,
        ErreurTxn::EquipementInconnu { .. } | ErreurTxn::EquipementNonSynchronise { .. } => {
            CodeSortie::EquipementInconnu
        }
        ErreurTxn::EquipementDifferent { .. }
        | ErreurTxn::EmpreinteInvalide { .. }
        | ErreurTxn::IdentifiantInvalide { .. } => CodeSortie::Usage,
        // J2 (WP203) : voir la table du § 9 de la proposition.
        ErreurTxn::ConflitTransaction { .. }
        | ErreurTxn::VerrouNonObtenu { .. }
        | ErreurTxn::ConfirmationExpiree { .. } => CodeSortie::PlanPerime,
        ErreurTxn::AbandonIncomplet { .. } | ErreurTxn::ChangementManuelDetecte { .. } => {
            CodeSortie::EffetInconnu
        }
        ErreurTxn::ConfirmationInconnue { .. } => CodeSortie::EquipementInconnu,
        ErreurTxn::VerrouDejaTenu { .. }
        | ErreurTxn::ConfirmationNonSupportee { .. }
        | ErreurTxn::ConfirmationAmbigue { .. }
        | ErreurTxn::JetonInvalide { .. }
        | ErreurTxn::EquipementDejaModifie { .. }
        | ErreurTxn::TransactionVide
        | ErreurTxn::ReglagesInvalides { .. } => CodeSortie::Usage,
    }
}

/// Code de sortie d'une [`ErreurEquipement`] (14 variantes de J1, WP105 §6, plus 4 de J2). `match`
/// exhaustif.
///
/// | Variante | Code |
/// |---|---|
/// | `EquipementInconnu`, `Doublon`, `ProfilInconnu` | 9 |
/// | `CapacitesInconnues` | 3 (même code par `ErreurTxn::Equipement` et par `ErreurNord::Equipement` : code unique) |
/// | `IdentifiantsAbsents`, `Connexion`, `ProfilIncompatible` | 3 |
/// | `Donnees` | 3 (lecture de l'équipement) |
/// | `Modeles` | 8 |
/// | `Stockage`, `StockageInventaire`, `FicheCorrompue` | 6 |
/// | `InventaireInvalide`, `NomInvalide` | 2 (champ ou nom refusé : erreur d'utilisation) |
/// | **J2** `CleMaitresseAbsente`, `DechiffrementImpossible` | 3 (les identifiants ne sont pas utilisables) |
/// | **J2** `CleMaitresseInvalide`, `ModificationInvalide` | 2 (réglage ou valeur refusés) |
///
/// ```
/// use nos_devices::erreurs::ErreurEquipement;
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_equipement;
///
/// let e = ErreurEquipement::NomInvalide { nom: "a b".to_owned(), raison: "caractère interdit".to_owned() };
/// assert_eq!(code_sortie_equipement(&e), CodeSortie::Usage);
/// ```
pub fn code_sortie_equipement(erreur: &ErreurEquipement) -> CodeSortie {
    match erreur {
        ErreurEquipement::EquipementInconnu { .. }
        | ErreurEquipement::Doublon { .. }
        | ErreurEquipement::ProfilInconnu { .. } => CodeSortie::EquipementInconnu,
        ErreurEquipement::CapacitesInconnues { .. }
        | ErreurEquipement::IdentifiantsAbsents { .. }
        | ErreurEquipement::Connexion { .. }
        | ErreurEquipement::ProfilIncompatible { .. }
        | ErreurEquipement::Donnees { .. } => CodeSortie::Equipement,
        ErreurEquipement::Modeles { .. } => CodeSortie::Modeles,
        ErreurEquipement::Stockage { .. }
        | ErreurEquipement::StockageInventaire { .. }
        | ErreurEquipement::FicheCorrompue { .. } => CodeSortie::Stockage,
        ErreurEquipement::InventaireInvalide { .. } | ErreurEquipement::NomInvalide { .. } => {
            CodeSortie::Usage
        }
        // J2 (WP203).
        ErreurEquipement::CleMaitresseAbsente { .. }
        | ErreurEquipement::DechiffrementImpossible { .. } => CodeSortie::Equipement,
        ErreurEquipement::CleMaitresseInvalide { .. }
        | ErreurEquipement::ModificationInvalide { .. } => CodeSortie::Usage,
    }
}

/// Code de sortie d'une [`ErreurService`] (J3, WP302 §9). `match` exhaustif, sans branche joker.
///
/// | Variante | Code |
/// |---|---|
/// | `PointServiceInconnu`, `InstanceInconnue`, `InstanceDejaExistante` | 9 |
/// | `ConflitOperations`, `PointServiceDejaEnregistre`, `FormatIndisponible`, `EquipementInvalide` | 2 |
/// | `StockageMemoire`, `MemoireCorrompue` | 6 |
/// | `Template`, `Donnees`, `RappelEchoue`, `LimiteDepassee` | 7 |
/// | `SchemaEquipementAbsent` | 8 |
/// | `ConflitService` | 5 (recalculer le plan) |
/// | `Transaction(e)` | [`code_sortie_transaction`] |
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_service;
/// use nos_services::erreurs::ErreurService;
///
/// let e = ErreurService::PointServiceInconnu { point: "vpn".to_owned() };
/// assert_eq!(code_sortie_service(&e), CodeSortie::EquipementInconnu);
/// ```
pub fn code_sortie_service(erreur: &ErreurService) -> CodeSortie {
    match erreur {
        ErreurService::PointServiceInconnu { .. }
        | ErreurService::InstanceInconnue { .. }
        | ErreurService::InstanceDejaExistante { .. } => CodeSortie::EquipementInconnu,
        ErreurService::ConflitOperations { .. }
        | ErreurService::PointServiceDejaEnregistre { .. }
        | ErreurService::FormatIndisponible { .. }
        | ErreurService::EquipementInvalide { .. } => CodeSortie::Usage,
        ErreurService::StockageMemoire { .. } | ErreurService::MemoireCorrompue { .. } => {
            CodeSortie::Stockage
        }
        ErreurService::Template(_)
        | ErreurService::Donnees(_)
        | ErreurService::RappelEchoue { .. }
        | ErreurService::LimiteDepassee { .. } => CodeSortie::ValidationRefusee,
        ErreurService::SchemaEquipementAbsent { .. } => CodeSortie::Modeles,
        ErreurService::ConflitService { .. } => CodeSortie::PlanPerime,
        ErreurService::Transaction(e) => code_sortie_transaction(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn j6_erreur_paquets_utilise_le_code_11_et_un_texte_sans_secret() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let erreur = ErreurNord::Paquets {
            raison: "rechargement refusé".to_owned(),
        };
        assert_eq!(erreur.code_sortie(), CodeSortie::Paquets);
        assert_eq!(erreur.code_sortie().valeur(), 11);
        assert_eq!(erreur.to_string(), "paquets : rechargement refusé");
    }

    #[test]
    fn code_transaction_j2_reste_stable() {
        let erreur = ErreurTxn::TransactionVide;
        assert_eq!(code_sortie_transaction(&erreur), CodeSortie::Usage);
    }

    #[test]
    fn instance_service_introuvable_garde_le_code_equipement_inconnu() {
        let chemin = nos_data::chemin::CheminDonnees::racine();
        let erreur = ErreurNord::Service(Box::new(ErreurService::InstanceInconnue {
            instance: nos_services::memoire::IdInstance::depuis_chemin(&chemin),
        }));
        assert_eq!(erreur.code_sortie(), CodeSortie::EquipementInconnu);
    }

    #[test]
    fn erreur_authentification_est_access_denied() {
        let erreur = ErreurNord::Authentification {
            raison: "refus".to_owned(),
        };
        assert_eq!(
            etiquette_de(&erreur),
            (TypeErreur::Protocol, EtiquetteErreur::AccessDenied)
        );
    }
}

/// Erreurs normalisées du moteur NACM de WP710.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ErreurNacm {
    /// Le client n'est pas autorisé à lire ou modifier la cible.
    #[error("accès refusé")]
    AccesRefuse,
    /// Le modèle `ietf-netconf-acm` demandé est absent ou incompatible.
    #[error("modèle NACM invalide")]
    ModeleInvalide,
    /// La configuration contient une règle contradictoire ou mal formée.
    #[error("configuration NACM invalide")]
    ConfigurationInvalide,
    /// L'utilisateur est absent de l'instantané d'identités.
    #[error("utilisateur NACM inconnu")]
    UtilisateurInconnu,
    /// Une règle ne peut pas être évaluée sans ambiguïté.
    #[error("règle NACM invalide")]
    RegleInvalide,
    /// La lecture a été refusée sans révéler la cible.
    #[error("accès refusé")]
    LectureRefusee,
    /// La configuration NACM n'a pas pu être chargée.
    #[error("configuration NACM indisponible")]
    Configuration,
}

/// Erreurs normalisées du gestionnaire de notifications de WP716.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ErreurFluxNord {
    /// Nom de flux absent du catalogue publié.
    #[error("flux d'événements inconnu")]
    FluxInconnu,
    /// Rejeu purgé; RFC 8639 refuse sans watermark avec `reason = replay-unsupported`.
    #[error("rejeu non disponible")]
    RejeuNonDisponible,
    /// L'abonnement ciblé n'existe plus.
    #[error("abonnement inconnu")]
    AbonnementInconnu,
    /// La file de l'abonné a atteint sa capacité maximale.
    #[error("tampon d'événements plein")]
    TamponPlein,
    /// Échec de sérialisation de l'événement.
    #[error("encodage d'événement impossible")]
    Encodage,
    /// Permission d'accès au flux refusée.
    #[error("accès au flux refusé")]
    AccesRefuse,
    /// Capacité absente ou supérieure à la limite configurée.
    #[error("capacité d'abonnement invalide")]
    CapaciteAbsente,
    /// Fenêtre temporelle ou forme de souscription invalide.
    #[error("demande de souscription invalide")]
    DemandeInvalide,
    /// Gestionnaire de souscriptions non raccordé.
    #[error("gestionnaire de souscriptions indisponible")]
    Indisponible,
}

/// Erreurs de l'endpoint d'événements RESTCONF.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ErreurEvenementRestconf {
    /// Service d'événements indisponible.
    #[error("flux d'événements indisponible")]
    Indisponible,
    /// Permission NACM absente.
    #[error("accès au flux refusé")]
    Nacm,
    /// Charge utile non encodable.
    #[error("encodage d'événement impossible")]
    Encodage,
    /// Taille maximale de la charge utile atteinte.
    #[error("taille d'événement dépassée (maximum {maximum} octets)")]
    TailleDepassee {
        /// Taille maximale acceptée.
        maximum: usize,
    },
    /// Délai d'attente du flux dépassé.
    #[error("délai du flux dépassé")]
    DelaiDepasse,
}

/// Erreurs normalisées des commandes d'exploitation J7.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ErreurCommandeJ7 {
    /// Nom de commande non reconnu par le parseur J7.
    #[error("commande J7 inconnue")]
    CommandeInconnue,
    /// Refus NACM avant tout appel métier.
    #[error("accès refusé")]
    AccesRefuse,
    /// Argument manquant, mal formé ou hors limites.
    #[error("argument J7 invalide")]
    ArgumentInvalide,
    /// Ressource demandée absente; l'identifiant n'est pas inclus.
    #[error("ressource absente")]
    RessourceAbsente,
    /// Panne persistante du service métier.
    #[error("service métier indisponible")]
    PannePersistante,
    /// Autre échec métier sans détail sensible.
    #[error("exécution de commande J7 impossible")]
    Execution,
}

#[cfg(test)]
mod tests_commandes_j7 {
    use super::{
        ErreurCommandeJ7, EtiquetteErreur, TypeErreur, code_sortie_commande_j7,
        erreur_nord_commande_j7, etiquette_de,
    };
    use crate::commandes::CodeSortie;

    #[test]
    fn conversion_j7_garde_le_code_et_la_categorie_sans_detail_utilisateur() {
        let erreur = erreur_nord_commande_j7(ErreurCommandeJ7::AccesRefuse);
        assert_eq!(erreur.code_sortie(), CodeSortie::Usage);
        assert_eq!(
            etiquette_de(&erreur),
            (TypeErreur::Protocol, EtiquetteErreur::AccessDenied)
        );
        assert_eq!(erreur.to_string(), "accès refusé");
    }

    #[test]
    fn ressources_absentes_gardent_le_code_nord_attendu() {
        let erreur = ErreurCommandeJ7::RessourceAbsente;
        assert_eq!(
            code_sortie_commande_j7(&erreur),
            CodeSortie::EquipementInconnu
        );
        assert_eq!(
            etiquette_de(&erreur_nord_commande_j7(erreur)),
            (TypeErreur::Application, EtiquetteErreur::DataMissing)
        );
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::ErreurNord;
    use crate::commandes::CodeSortie;
    use nos_store::erreurs::ErreurStockage;
    use nos_txn::erreurs::ErreurFileCommits;
    use nos_txn::file_commits::IdElement;

    #[test]
    fn erreurs_de_file_j8_gardent_leurs_codes() {
        let element = ErreurNord::FileCommits(Box::new(ErreurFileCommits::ElementInconnu {
            id: IdElement(99),
        }));
        let delai = ErreurNord::FileCommits(Box::new(ErreurFileCommits::DelaiDepasse {
            id: IdElement(12),
        }));
        assert_eq!(element.code_sortie(), CodeSortie::ElementDeFile);
        assert_eq!(delai.code_sortie(), CodeSortie::DelaiDepasse);
    }

    #[test]
    fn refus_suiveur_garde_le_code_j8() {
        let erreur = ErreurNord::Stockage(Box::new(ErreurStockage::PasMeneur {
            meneur_connu: Some("a.example:4570".to_owned()),
        }));
        assert_eq!(erreur.code_sortie(), CodeSortie::PasMeneur);
    }
}
