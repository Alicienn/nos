//! Erreurs typées de `nos-devices` (contrat WP105, J1).
//!
//! Toutes les fonctions faillibles de M5 rendent une [`DeviceError`]. Chaque variante dit **quel
//! équipement** est concerné (quand il y en a un) et **pourquoi**. Les erreurs des autres modules
//! (`nos-connect`, `nos-yang`, `nos-data`, `nos-store`) sont enveloppées avec le nom de l'équipement,
//! jamais avalées. Aucun secret n'apparaît dans une erreur : seuls les **noms** des variables
//! d'environnement sont cités ([`DeviceError::AbsentCredentials`]).
//!
//! L'énumération n'est volontairement pas `#[non_exhaustive]` : toute variante ajoutée plus tard
//! (WP215, WP714) est une modification de contrat relue par un humain. Les erreurs d'ordonnancement
//! de flotte J8 sont dans [`FleetError`] pour préserver les consommateurs existants. Elle ne dérive que
//! `Debug` : `ConnectionError` (WP104) ne dérive pas `Eq` partout et `StorageError` (WP103) ne
//! dérive que `Debug`. Les appelants reconnaissent les variantes avec `matches!`.
//!
//! ```
//! use nos_devices::errors::DeviceError;
//!
//! let e = DeviceError::UnknownProfile {
//!     profile: "inexistant".to_owned(),
//!     known_items: vec!["nokia-sros".to_owned(), "autre".to_owned()],
//! };
//! assert_eq!(
//!     e.to_string(),
//!     "profil « inexistant » inconnu (profils connus : nokia-sros, autre)"
//! );
//! ```

use nos_connect::errors::ConnectionError;
use nos_data::errors::DataError;
use nos_store::errors::StorageError;
use nos_store::engine::DeviceId;
use nos_yang::errors::YangError;
use thiserror::Error;

/// Erreur du module M5 (`nos-devices`).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `UnknownDevice` | l'équipement n'est pas dans l'inventaire (retrait, lecture, synchronisation, vérification) |
/// | `Duplicate` | un équipement du même nom existe déjà |
/// | `InventoryInvalid` | un champ de l'équipement est refusé (hôte, port, nom de variable…) |
/// | `AbsentCredentials` | une variable d'environnement d'identifiants est absente ou vide |
/// | `Connection` | `nos-connect` échoue (réseau, SSH, clé d'hôte, délai, trame cassée, `<rpc-error>`, échec de `get-schema`) |
/// | `Models` | la compilation des modèles YANG échoue (import non résolu…) |
/// | `Data` | le décodage de la config lue échoue (XML invalide pour le schéma, élément hors schéma) |
/// | `Storage` | `nos-store` échoue pour cet équipement (commit, base obsolète, schéma incompatible) |
/// | `InventoryStorage` | `nos-store` échoue pour une opération sur tout l'inventaire (liste) |
/// | `IncompatibleProfile` | le profil ne convient pas à l'équipement (capacités, nom du profil) |
/// | `UnknownProfile` | le profil demandé n'est pas dans la liste des profils connus |
/// | `InvalidName` | le nom ne respecte pas les règles de `DeviceId` |
/// | `CorruptRecord` | la fiche d'inventaire lue dans le magasin n'a pas le format attendu |
/// | `UnknownCapabilities` | un calcul sans connexion exige les capacités du dernier `<hello>` et il n'y en a pas |
///
/// ```
/// use nos_devices::errors::DeviceError;
///
/// let e = DeviceError::InvalidName {
///     name: "a b".to_owned(),
///     reason: "caractère interdit".to_owned(),
/// };
/// assert_eq!(e.to_string(), "nom d'équipement « a b » invalide : caractère interdit");
/// ```
#[derive(Debug, Error)]
pub enum DeviceError {
    /// L'équipement n'est pas dans l'inventaire.
    #[error("équipement {id} : inconnu de l'inventaire")]
    UnknownDevice {
        /// Équipement demandé.
        id: DeviceId,
    },

    /// Un équipement de ce nom existe déjà (le nom est unique, `NSO-DEVICE-ARBRE-02`).
    #[error("équipement {id} : existe déjà dans l'inventaire")]
    Duplicate {
        /// Nom en double.
        id: DeviceId,
    },

    /// Un champ de la fiche d'équipement est refusé. `reason` commence par le nom de l'équipement
    /// puis dit quel champ et pourquoi (exemple : « équipement r1 : port 0 interdit »).
    #[error("inventaire invalide : {reason}")]
    InventoryInvalid {
        /// Explication précise, qui nomme l'équipement et le champ.
        reason: String,
    },

    /// Une variable d'environnement d'identifiants est absente ou vide au moment de la connexion.
    /// Nomme la variable, **jamais** une valeur.
    #[error("équipement {device} : variable d'environnement absente ou vide : {variable}")]
    AbsentCredentials {
        /// Équipement concerné.
        device: DeviceId,
        /// Nom de la variable (utilisateur ou mot de passe).
        variable: String,
    },

    /// Erreur de `nos-connect` (connexion, session, trame cassée, lecture, échec de `get-schema`).
    /// Une `ConnectionError::IncompatibleProfile` (au besoin sous l'enveloppe `Operation`) devient
    /// [`DeviceError::IncompatibleProfile`], pas cette variante.
    #[error("équipement {device} : {source}")]
    Connection {
        /// Équipement concerné.
        device: DeviceId,
        /// Erreur de fond.
        source: ConnectionError,
    },

    /// Erreur de `nos-yang` pendant la compilation du contexte de modèles.
    #[error("équipement {device} : modèles YANG : {source}")]
    Models {
        /// Équipement concerné.
        device: DeviceId,
        /// Erreur de fond.
        source: YangError,
    },

    /// Erreur de `nos-data` : décodage de la config lue (XML mal formé, élément hors schéma…),
    /// ou schémas différents entre deux arbres comparés. `DataError::path()` donne le chemin
    /// de l'élément fautif quand il existe.
    #[error("équipement {device} : données : {source}")]
    Data {
        /// Équipement concerné.
        device: DeviceId,
        /// Erreur de fond.
        source: DataError,
    },

    /// Erreur de `nos-store` pour cet équipement (`BaseObsolete`, `SchemaIncompatible`, `Corrupted`…).
    #[error("équipement {device} : stockage : {source}")]
    Storage {
        /// Équipement concerné.
        device: DeviceId,
        /// Erreur de fond.
        source: StorageError,
    },

    /// Erreur de `nos-store` pour une opération qui ne vise pas un équipement précis
    /// (lecture de toute la liste de l'inventaire).
    #[error("inventaire : stockage : {source}")]
    InventoryStorage {
        /// Erreur de fond.
        source: StorageError,
    },

    /// Le profil ne convient pas à l'équipement : capacités insuffisantes (cible `candidate` sans
    /// `:candidate`…), ou profil passé qui n'est pas celui de la fiche de l'équipement.
    #[error("équipement {device} : profil incompatible : {reason}")]
    IncompatibleProfile {
        /// Équipement concerné.
        device: DeviceId,
        /// Explication précise.
        reason: String,
    },

    /// Le profil demandé n'est pas dans la liste `known_profiles` donnée à `Inventory::add`
    /// (`NSO-DEVICE-ARBRE-05`).
    #[error("profil « {profile} » inconnu (profils connus : {})", .known_items.join(", "))]
    UnknownProfile {
        /// Profil demandé.
        profile: String,
        /// Profils connus, dans l'ordre reçu.
        known_items: Vec<String>,
    },

    /// Le nom d'équipement ne respecte pas les règles de `DeviceId` (1 à 64 caractères parmi
    /// `[A-Za-z0-9._-]`).
    #[error("nom d'équipement « {name} » invalide : {reason}")]
    InvalidName {
        /// Nom refusé, tel que reçu.
        name: String,
        /// Règle non respectée.
        reason: String,
    },

    /// La fiche d'inventaire lue dans le magasin n'a pas le format de `decode_record` (magie,
    /// version, longueur, UTF-8, octets en trop, nom différent de la clé).
    #[error("équipement {device} : fiche d'inventaire corrompue : {reason}")]
    CorruptRecord {
        /// Équipement dont la fiche est fautive (la clé du magasin).
        device: DeviceId,
        /// Ce qui ne va pas.
        reason: String,
    },

    /// Un calcul sans connexion (`Device::offline_settings`) exige les capacités du dernier
    /// `<hello>`, et l'équipement n'en a pas encore (aucune connexion réussie mémorisée par
    /// `Inventory::memorize_capabilities`).
    #[error(
        "équipement {device} : capacités du dernier <hello> inconnues (aucune connexion mémorisée)"
    )]
    UnknownCapabilities {
        /// Équipement concerné.
        device: DeviceId,
    },

    // ------------------------------------------------------------------------------------------
    // Variantes ajoutées par le contrat J2 (WP203, corps de WP215) : à la fin, J1 intact.
    // ------------------------------------------------------------------------------------------
    /// J2 : la clé maîtresse des identifiants chiffrés est absente (aucune des deux variables
    /// d'environnement). Nomme l'équipement quand l'usage en vise un, et la variable ; jamais une valeur.
    #[error(
        "clé maîtresse absente : définir {variable} (ou NOS_CLE_MAITRESSE_FICHIER){}",
        device_option_text(.device)
    )]
    AbsentMasterKey {
        /// Équipement dont on voulait lire les identifiants, s'il y en a un.
        device: Option<DeviceId>,
        /// Variable d'environnement attendue.
        variable: String,
    },

    /// J2 : la clé maîtresse est refusée (base 64 invalide, longueur ≠ 32 octets, deux sources,
    /// fichier illisible ou lisible par tous). `reason` ne recopie jamais la valeur.
    #[error("clé maîtresse invalide : {reason}")]
    InvalidMasterKey {
        /// Règle non respectée.
        reason: String,
    },

    /// J2 : les identifiants chiffrés d'un équipement ne se déchiffrent pas (mauvaise clé, chiffré
    /// d'un autre équipement, modifié ou tronqué). Ne contient ni secret, ni clé, ni octet du chiffré.
    #[error(
        "équipement {device} : identifiants chiffrés illisibles (mauvaise clé, ou chiffré modifié ou copié d'un autre équipement)"
    )]
    DecryptionImpossible {
        /// Équipement concerné.
        device: DeviceId,
    },

    /// J2 : une modification d'inventaire est refusée (`Inventory::modify`, `encrypt`). Nomme
    /// l'équipement et le champ ; ne recopie jamais un secret. Rien n'est écrit.
    #[error("équipement {device} : modification refusée : champ {field} : {reason}")]
    InvalidModification {
        /// Équipement concerné.
        device: DeviceId,
        /// Champ fautif (`host`, `port`, `profile`, `fingerprint_host`, `identifiers`).
        field: String,
        /// Règle non respectée.
        reason: String,
    },
}

/// Erreurs d'ordonnancement propres à la flotte J8. Elles restent distinctes de
/// [`DeviceError`] pour préserver les `match` exhaustifs des consommateurs de M5.
#[derive(Error)]
pub enum FleetError {
    /// Erreur d'inventaire ou d'équipement existante, conservée sous son type M5.
    #[error("équipement : erreur M5 expurgée")]
    Device(#[source] Box<DeviceError>),
    /// Un équipement demande plus de mémoire que le budget total.
    #[error("équipement {device} : besoin mémoire {need} octets, budget {budget} octets")]
    BudgetExceeded {
        /// Équipement qui ne peut pas être traité.
        device: DeviceId,
        /// Besoin estimé avant lecture.
        need: u64,
        /// Budget maximal configuré.
        budget: u64,
    },
    /// Aucun budget de ressource ne permet d'admettre une tâche.
    #[error("flotte occupée : aucun budget de ressource disponible")]
    FleetOccupied,
    /// Le suivi demandé ne correspond à aucune tâche connue.
    #[error("flotte : tâche inconnue")]
    UnknownTask,
    /// La sélection est vide ou contient une valeur refusée.
    #[error("sélection d'équipements invalide")]
    InvalidSelection {
        /// Cause précise du refus.
        reason: String,
    },
    /// L'inventaire dépasse la borne avant allocation.
    #[error("inventaire trop grand : {count} équipements, maximum {maximum}")]
    InventoryTooBig {
        /// Nombre observé ou estimé.
        count: usize,
        /// Nombre maximal accepté.
        maximum: usize,
    },
    /// Une opération de tâche personnalisée n'a pas terminé dans son délai configuré.
    #[error("équipement {device} : délai de tâche dépassé")]
    TaskTimeout {
        /// Équipement concerné.
        device: DeviceId,
        /// Durée maximale appliquée.
        timeout: std::time::Duration,
    },
    /// Budget, délai ou calcul d'échéance invalide ou non représentable.
    #[error("réglages de la flotte invalides")]
    InvalidSettings,
}

impl std::fmt::Debug for FleetError {
    /// N'expose pas les causes de connecteurs ni le texte fourni par une tâche personnalisée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device(_) => f.write_str("Equipement([détails expurgés])"),
            Self::BudgetExceeded {
                device,
                need,
                budget,
            } => f
                .debug_struct("BudgetDepasse")
                .field("equipement", device)
                .field("besoin", need)
                .field("budget", budget)
                .finish(),
            Self::FleetOccupied => f.write_str("FlotteOccupee"),
            Self::UnknownTask => f.write_str("TacheInconnue"),
            Self::InvalidSelection { .. } => f.write_str("SelectionInvalide([détails expurgés])"),
            Self::InventoryTooBig { count, maximum } => f
                .debug_struct("InventaireTropGrand")
                .field("nombre", count)
                .field("maximum", maximum)
                .finish(),
            Self::TaskTimeout { device, timeout } => f
                .debug_struct("DelaiTache")
                .field("equipement", device)
                .field("delai", timeout)
                .finish(),
            Self::InvalidSettings => f.write_str("ReglagesInvalides"),
        }
    }
}

fn device_option_text(e: &Option<DeviceId>) -> String {
    match e {
        Some(id) => format!(" (équipement {id})"),
        None => String::new(),
    }
}

impl DeviceError {
    /// Enveloppe une erreur de `nos-connect` pour l'équipement `device`.
    ///
    /// Règle (la même partout dans M5) : si la cause (`ConnectionError::cause()`, sous l'enveloppe
    /// `Operation` éventuelle) est `IncompatibleProfile`, le résultat est
    /// [`DeviceError::IncompatibleProfile`] avec la même `reason` ; sinon c'est
    /// [`DeviceError::Connection`] avec l'erreur entière.
    ///
    /// ```no_run
    /// use nos_connect::errors::ConnectionError;
    /// use nos_devices::errors::DeviceError;
    /// use nos_store::engine::DeviceId;
    ///
    /// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
    /// let e = DeviceError::from_connection(
    ///     DeviceId::new("r1")?,
    ///     ConnectionError::ClosedSession,
    /// );
    /// assert!(matches!(e, DeviceError::Connection { .. }));
    /// # Ok(()) }
    /// ```
    pub fn from_connection(device: DeviceId, source: ConnectionError) -> DeviceError {
        if let ConnectionError::IncompatibleProfile { reason, .. } = source.cause() {
            return DeviceError::IncompatibleProfile {
                device,
                reason: reason.clone(),
            };
        }
        DeviceError::Connection { device, source }
    }
}

// ------------------------------------------------------------------------------------------------
// Ajouts de J7 (contrat WP702) : écarts en direct et alarmes. `DeviceError` est inchangée.
// ------------------------------------------------------------------------------------------------

/// Erreur du détecteur d'écarts en direct (`direct_drifts`, contrat WP702 § 5).
///
/// Ne dérive que `Debug` (comme [`DeviceError`]). Aucun secret, aucune valeur de
/// configuration dans les messages : chemins et raisons courtes seulement.
///
/// ```no_run
/// use nos_devices::errors::DriftError;
/// use nos_store::engine::DeviceId;
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let e = DriftError::UnknownDevice { device: DeviceId::new("r1")? };
/// assert!(e.to_string().contains("r1"));
/// # Ok(()) }
/// ```
#[derive(Debug, Error)]
pub enum DriftError {
    /// Réglage de durée nul, excessif ou dont le calcul d'échéance déborde.
    #[error("réglages du détecteur invalides : {reason}")]
    InvalidSettings {
        /// Raison courte, sans donnée sensible.
        reason: String,
    },

    /// L'équipement n'est pas suivi par le détecteur (jamais démarré, ou arrêté).
    #[error("équipement {device} : non suivi par le détecteur d'écarts")]
    UnknownDevice {
        /// Équipement.
        device: DeviceId,
    },

    /// L'équipement est déjà suivi (`start` deux fois).
    #[error("équipement {device} : déjà suivi par le détecteur d'écarts")]
    AlreadyTracked {
        /// Équipement.
        device: DeviceId,
    },

    /// La source demandée n'est pas offerte par l'équipement ; l'appelant choisit une autre
    /// source ou le sondage ([`crate::direct_drifts::choose_source`]).
    #[error("équipement {device} : source de changements indisponible : {capability}")]
    AbsentCapability {
        /// Équipement.
        device: DeviceId,
        /// Capacité manquante.
        capability: String,
    },

    /// Erreur de `nos-connect` pendant la mise en place de la source.
    #[error("équipement {device} : {source}")]
    Connection {
        /// Équipement.
        device: DeviceId,
        /// Erreur de fond.
        source: ConnectionError,
    },

    /// Notification de changement inutilisable (équipement différent de celui annoncé, chemin
    /// hors schéma, arbre complet d'un autre schéma). Rien n'est modifié dans le détecteur.
    #[error("équipement {device} : changement inutilisable : {reason}")]
    InvalidData {
        /// Équipement.
        device: DeviceId,
        /// Raison courte.
        reason: String,
    },

    /// La configuration attendue (copie gardée par M3) n'a pas pu être lue.
    #[error("équipement {device} : lecture de la configuration attendue impossible : {reason}")]
    ReadConfiguration {
        /// Équipement.
        device: DeviceId,
        /// Raison courte.
        reason: String,
    },

    /// La demande de resynchronisation n'a pas pu être programmée (file pleine, programmeur
    /// arrêté).
    #[error("équipement {device} : resynchronisation impossible à programmer : {reason}")]
    Application {
        /// Équipement.
        device: DeviceId,
        /// Raison courte.
        reason: String,
    },

    /// Une borne du détecteur est atteinte (équipements suivis).
    #[error("détecteur d'écarts : limite atteinte : {what} (au plus {limit})")]
    LimitReached {
        /// Ce qui est compté.
        what: String,
        /// Borne.
        limit: usize,
    },
}

/// Erreur de la table d'alarmes (`alarms`, contrat WP702 § 6).
///
/// Ne dérive que `Debug` (`StorageError` ne dérive que `Debug`).
///
/// ```
/// use nos_devices::errors::AlarmError;
/// let e = AlarmError::InvalidKey { reason: "objet géré vide".to_owned() };
/// assert!(e.to_string().contains("objet géré"));
/// ```
#[derive(Debug, Error)]
pub enum AlarmError {
    /// Limites de capacité nulles, incohérentes ou supérieures aux plafonds J7.
    #[error("limites de la table d'alarmes invalides")]
    InvalidLimits,

    /// Clé refusée (objet géré vide ou trop long, type vide, caractère de contrôle).
    #[error("clé d'alarme invalide : {reason}")]
    InvalidKey {
        /// Règle non respectée.
        reason: String,
    },

    /// Aucune alarme de cette clé.
    #[error("alarme absente")]
    Absent,

    /// L'acteur n'a pas le droit de traiter les alarmes (décision prise en amont par NACM).
    #[error("droit insuffisant pour traiter les alarmes")]
    InsufficientPermission,

    /// Filtre refusé (XPath invalide ou sans schéma, bornes incohérentes).
    #[error("filtre d'alarmes invalide : {reason}")]
    InvalidFilter {
        /// Raison courte.
        reason: String,
    },

    /// Lecture de la table impossible (verrou empoisonné, évaluation XPath échouée).
    #[error("lecture des alarmes impossible : {reason}")]
    Read {
        /// Raison courte.
        reason: String,
    },

    /// La table est pleine d'alarmes **actives** : aucune alarme effacée à évincer.
    #[error("table d'alarmes pleine (au plus {limit} alarmes)")]
    FullTable {
        /// Borne.
        limit: usize,
    },

    /// Une alarme relue du magasin n'a pas le format attendu ; elle est ignorée au chargement et
    /// signalée.
    #[error("alarme persistée corrompue : {reason}")]
    Damaged {
        /// Raison.
        reason: String,
    },

    /// Erreur de `nos-store` (lecture ou écriture des annexes `alarms/`).
    #[error("alarmes : stockage : {source}")]
    Storage {
        /// Erreur de fond.
        source: StorageError,
    },
}
