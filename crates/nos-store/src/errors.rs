//! Erreurs typées de `nos-store` (J1, cinq variantes de J2 ajoutées par WP202, et en J7 `AuditError` et `GitError` ajoutées par WP701).
//!
//! Toutes les fonctions faillibles du module M3 rendent une [`StorageError`]. Les messages disent
//! quel équipement, quel commit et pourquoi (brief, « Rust »). Une erreur de `redb` n'est jamais
//! convertie en `panic!` et aucun type de `redb` n'apparaît ici : elle devient
//! [`StorageError::Engine`], [`StorageError::Io`] ou [`StorageError::InsufficientSpace`]. Un
//! octet lu sur disque qui n'a pas le format attendu devient [`StorageError::Corrupted`], jamais
//! un `panic!`.
//!
//! Les variantes portent des champs publics pour que les appelants (et les tests) puissent les
//! reconnaître avec `matches!`. L'énumération n'est volontairement pas `#[non_exhaustive]` : toute
//! variante ajoutée plus tard (WP202, WP801) est une modification de contrat relue par un humain.
//! Elle ne dérive que `Debug` : `DataError` (WP102) n'est pas forcément comparable.
//!
//! ```
//! use nos_store::errors::StorageError;
//!
//! let e = StorageError::UnknownFormat { found_entry: 7, expected_value: 1 };
//! assert_eq!(
//!     e.to_string(),
//!     "format de stockage inconnu : version 7 trouvée, version 1 attendue"
//! );
//! ```

use std::path::PathBuf;

use nos_data::path::DataPath;
use nos_data::errors::DataError;
use nos_yang::context::SchemaFingerprint;
use thiserror::Error;

use crate::migration::MigrationProblem;
use crate::engine::{Timestamp, DeviceId, CommitNumber};

/// Écrit `none_one` quand il n'y a pas de version, le numéro sinon (aide de formatage des messages).
fn version_text(version: &Option<CommitNumber>) -> String {
    match version {
        Some(n) => format!("{n}"),
        None => "aucune".to_owned(),
    }
}

/// Écrit les chemins séparés par une virgule (aide de formatage des messages de conflit).
fn paths_text(paths: &[DataPath]) -> String {
    paths
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Erreur du module M3 (`nos-store`).
///
/// Chaque variante dit **quel équipement ou quel commit**, et **pourquoi**. Le tableau donne, pour
/// chaque variante, quand elle est rendue (la proposition de contrat WP103 le détaille fonction par
/// fonction).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `Io` | le fichier ne s'ouvre pas, ne se crée pas, ne se lit pas |
/// | `Engine` | `redb` refuse une opération (verrou pris par un autre processus, transaction rompue…) |
/// | `Corrupted` | des octets lus ne respectent pas le format (somme de contrôle, longueur, index) |
/// | `UnknownFormat` | la version de format du fichier n'est pas `VERSION_FORMAT` |
/// | `BaseObsolete` | la config a changé depuis la version sur laquelle le commit s'appuie |
/// | `UnknownDevice` | un changement de config vise un équipement sans fiche |
/// | `UnknownCommit` | un numéro de commit n'existe pas dans le journal |
/// | `SchemaIncompatible` | la config enregistrée l'a été avec un autre jeu de modèles YANG |
/// | `SchemaAbsent` | un schéma nécessaire pour relire le journal n'est pas fourni |
/// | `InvalidIdentifier` | un identifiant d'équipement, un auteur… ne respecte pas les règles |
/// | `InsufficientSpace` | le disque est plein, ou une entrée dépasse la taille permise par le format |
/// | `Data` | une opération de `nos-data` (application d'une différence, décodage) échoue |
/// | `VersionConflict` | (J2) un retour préparé n'est plus applicable : une branche qu'il touche a changé depuis |
/// | `RollbackImpossible` | (J2) un équipement demandé explicitement ne peut pas être ramené à la version visée |
/// | `InstantInvalid` | (J2) un intervalle de temps est à l'envers (`since` après `until`) |
/// | `InvalidPath` | (J2) un chemin de données ne respecte pas le schéma, ou n'est pas normalisé |
/// | `UnknownFingerprintFormat` | (J2) un texte n'est pas une empreinte de branche (64 chiffres hexadécimaux) |
///
/// ```
/// use nos_store::errors::StorageError;
/// use nos_store::engine::CommitNumber;
///
/// let e = StorageError::UnknownCommit { number_value: CommitNumber(42) };
/// assert_eq!(e.to_string(), "le commit 42 n'existe pas dans le journal");
/// ```
#[derive(Debug, Error)]
pub enum StorageError {
    /// Erreur du système de fichiers (ouverture, création, lecture). `path` est le chemin tel
    /// que l'appelant l'a donné.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// Fichier concerné.
        path: PathBuf,
        /// Message du système, en clair.
        message: String,
    },

    /// Erreur du moteur `redb`, traduite en texte (aucun type de `redb` ne sort du contrat).
    #[error("erreur du moteur de stockage : {message}")]
    Engine {
        /// Message du moteur, en clair.
        message: String,
    },

    /// Des octets lus sur disque ne respectent pas le format de stockage.
    #[error("stockage corrompu (table {table}, clé {key}) : {reason}")]
    Corrupted {
        /// Nom de la table (`log`, `configs`, `records`, `meta`, `versions`).
        table: String,
        /// Clé de l'enregistrement, en clair (index du journal, identifiant d'équipement…).
        key: String,
        /// Ce qui ne va pas (somme de contrôle fausse, longueur annoncée trop grande, index non
        /// consécutif…).
        reason: String,
    },

    /// La version de format du fichier n'est pas celle que ce code sait lire.
    #[error("format de stockage inconnu : version {found_entry} trouvée, version {expected_value} attendue")]
    UnknownFormat {
        /// Version écrite dans le fichier.
        found_entry: u16,
        /// Version que ce code sait lire (`VERSION_FORMAT`).
        expected_value: u16,
    },

    /// Concurrence optimiste : la config de l'équipement n'est plus à la version sur laquelle le
    /// commit s'appuyait.
    #[error(
        "équipement {device} : base obsolète (le commit s'appuie sur la version {}, la config est à la version {})",
        version_text(.expected_value),
        version_text(.present)
    )]
    BaseObsolete {
        /// Équipement concerné.
        device: DeviceId,
        /// Version donnée par l'appelant (`None` : il croyait qu'il n'y avait pas de config).
        expected_value: Option<CommitNumber>,
        /// Version réellement courante (`None` : pas de config).
        present: Option<CommitNumber>,
    },

    /// Un changement de config vise un équipement qui n'a pas de fiche d'inventaire.
    #[error("équipement {device} : inconnu du stockage (aucune fiche d'inventaire)")]
    UnknownDevice {
        /// Équipement concerné.
        device: DeviceId,
    },

    /// Le numéro de commit demandé n'existe pas dans le journal.
    #[error("le commit {number_value} n'existe pas dans le journal")]
    UnknownCommit {
        /// Numéro demandé.
        number_value: CommitNumber,
    },

    /// La config enregistrée l'a été avec un autre jeu de modèles YANG que celui demandé.
    /// L'appelant convertit avec `nos_data::validation::revalidate_in`.
    #[error(
        "équipement {device} : schéma incompatible (config enregistrée avec l'empreinte {stored}, schéma demandé {requested})"
    )]
    SchemaIncompatible {
        /// Équipement concerné.
        device: DeviceId,
        /// Empreinte du schéma avec lequel la config a été écrite.
        stored: SchemaFingerprint,
        /// Empreinte du schéma que l'appelant a fourni.
        requested: SchemaFingerprint,
    },

    /// Un schéma nécessaire pour décoder une entrée du journal n'a pas été fourni par le
    /// `SchemasProvider`.
    #[error("schéma absent : aucun contexte YANG disponible pour l'empreinte {fingerprint}")]
    SchemaAbsent {
        /// Empreinte demandée.
        fingerprint: SchemaFingerprint,
    },

    /// Un identifiant (équipement, auteur d'un commit…) ne respecte pas les règles du contrat.
    #[error("identifiant invalide {value:?} : {reason}")]
    InvalidIdentifier {
        /// Valeur refusée, telle que reçue.
        value: String,
        /// Règle non respectée.
        reason: String,
    },

    /// Le disque est plein, ou une valeur à écrire dépasse la taille maximale du format (`u32::MAX` octets pour un corps d'enregistrement, un champ ou une fiche).
    #[error("espace insuffisant : {message}")]
    InsufficientSpace {
        /// Explication en clair.
        message: String,
    },

    /// Une opération de `nos-data` (application d'une différence, décodage d'un arbre) a échoué.
    #[error("erreur sur les données : {0}")]
    Data(#[from] DataError),
    /// (J2) Un retour préparé n'est plus applicable : depuis la préparation, une branche que la
    /// différence du retour touche a changé dans la config de l'équipement. Les écritures sur
    /// d'autres branches ne provoquent **pas** ce conflit.
    #[error(
        "équipement {device} : conflit de version (le retour a été préparé sur la version {expected_value}, la config est à la version {found_entry}) ; branches modifiées entre-temps : {}",
        paths_text(.branches)
    )]
    VersionConflict {
        /// Équipement concerné.
        device: DeviceId,
        /// Version de la config au moment de la préparation du retour.
        expected_value: CommitNumber,
        /// Version courante de la config.
        found_entry: CommitNumber,
        /// Branches touchées par le retour dont le contenu a changé, triées (ordre de
        /// `DataPath`), sans doublon, jamais vide.
        branches: Vec<DataPath>,
    },

    /// (J2) Un équipement nommé explicitement ne peut pas être ramené à la version visée (pas de
    /// config à cette version, retiré depuis, ou plus de config aujourd'hui). Un équipement
    /// choisi par la portée `All` n'est jamais une erreur : il est listé dans les ignorés.
    #[error("équipement {device} : retour impossible ({reason})")]
    RollbackImpossible {
        /// Équipement concerné.
        device: DeviceId,
        /// Pourquoi, en clair.
        reason: String,
    },

    /// (J2) Intervalle de temps à l'envers : `since` est strictement après `until`.
    #[error("intervalle de temps invalide : depuis {since} est après jusqu'à {until}")]
    InstantInvalid {
        /// Borne basse demandée.
        since: Timestamp,
        /// Borne haute demandée.
        until: Timestamp,
    },

    /// (J2) Un chemin de données ne se résout pas dans le schéma (nom inconnu, clés manquantes,
    /// liste sans prédicat…), ou, pour l'historique d'un chemin, n'est pas normalisé (un pas sans
    /// module).
    #[error("chemin invalide {path} : {reason}")]
    InvalidPath {
        /// Chemin refusé, tel que reçu.
        path: DataPath,
        /// Règle non respectée.
        reason: String,
    },

    /// (J2) Le texte donné n'est pas une empreinte de branche : il faut exactement 64 chiffres
    /// hexadécimaux.
    #[error("empreinte de branche {text:?} invalide : {reason}")]
    UnknownFingerprintFormat {
        /// Texte refusé, tel que reçu.
        text: String,
        /// Ce qui ne va pas (longueur, caractère interdit).
        reason: String,
    },

    /// Le nœud local n'est pas meneur; l'adresse connue est fournie si elle est disponible.
    #[error("écriture refusée : ce nœud n'est pas meneur (meneur connu : {known_leader:?})")]
    LeaderStep {
        /// Adresse du meneur connue localement, si elle est disponible.
        known_leader: Option<String>,
    },
    /// La majorité nécessaire à une décision Raft n'est pas joignable avant l'échéance.
    #[error("quorum Raft perdu : la majorité n'a pas répondu dans le délai prévu")]
    QuorumLost,
    /// Le mandat local est plus ancien que celui annoncé par le pair.
    #[error("mandat Raft obsolète : mandat local {local_term}, mandat du pair {paired_term}")]
    ObsoleteTerm {
        /// Mandat conservé localement.
        local_term: u64,
        /// Mandat annoncé par le pair.
        paired_term: u64,
    },
    /// Un instantané reçu ne correspond pas au flux journalier attendu.
    #[error("instantané Raft invalide : {reason}")]
    SnapshotInvalid {
        /// Vérification qui a échoué.
        reason: String,
    },
    /// Un pair a été refusé avant son admission à la grappe.
    #[error("pair {pair} refusé : {reason}")]
    PairRefused {
        /// Adresse ou nom du pair refusé.
        pair: String,
        /// Raison du refus, sans données secrètes.
        reason: String,
    },
    /// Les pairs ne partagent aucune version de protocole prise en charge.
    #[error("versions de protocole incompatibles : locale {local}, distante {remote}")]
    ProtocolVersion {
        /// Version maximale locale annoncée.
        local: u16,
        /// Version maximale annoncée par le pair.
        remote: u16,
    },
    /// Une création de grappe a été demandée alors qu'un journal existe déjà.
    #[error("une grappe existe déjà dans le journal Raft local")]
    ExistingCluster,
    /// Un démarrage a été demandé sans journal ni invitation d'un meneur.
    #[error("aucune grappe Raft connue pour ce nœud")]
    UnknownCluster,
    /// L'identifiant de nœud demandé ne figure pas parmi les membres connus.
    #[error("nœud Raft inconnu : {id}")]
    NodeUnknown {
        /// Identifiant qui ne figure pas parmi les membres connus.
        id: u64,
    },
    /// L'opération d'adhésion ne respecte pas les règles de quorum ou d'état.
    #[error("adhésion à la grappe refusée : {reason}")]
    JoinRefused {
        /// Règle d'admission qui n'est pas satisfaite.
        reason: String,
    },
    /// Une écriture a été refusée pendant la lecture seule administrée.
    #[error("écriture refusée : le magasin est en lecture seule")]
    ReadOnly,
    /// La version auxiliaire courante ne correspond pas à la version attendue.
    #[error(
        "conflit auxiliaire dans {space}/{key} : version attendue {expected_value:?}, trouvée {found_entry:?}"
    )]
    WithConflict {
        /// Espace de clés concerné.
        space: String,
        /// Clé dont la version diffère.
        key: String,
        /// Version demandée par l'appelant.
        expected_value: Option<u64>,
        /// Version présente au moment de la comparaison.
        found_entry: Option<u64>,
    },
    /// Le nouveau schéma ne permet pas la migration de toutes les configurations visées.
    #[error("migration de schéma incompatible : {problems:?}")]
    MigrationIncompatible {
        /// Problèmes de conversion qui bloquent le lancement.
        problems: Vec<MigrationProblem>,
    },
    /// Une migration en cours a été interrompue par un échec de stockage.
    #[error("migration interrompue pendant l'application d'un lot")]
    MigrationInterrupted,
    /// Une seconde migration a été lancée alors qu'une autre est active.
    #[error("une migration est déjà en cours")]
    MigrationInProgress,
    /// Aucun état persistant de migration n'a été trouvé.
    #[error("aucune migration persistante n'est connue")]
    MigrationUnknown,
}

/// Erreur du journal d'audit (J7, contrat WP701 §2.7 ; corps : WP711).
///
/// Aucun message ne contient une valeur auditée non masquée. Ne dérive que `Debug` (elle peut
/// porter une [`StorageError`]).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `Opening` | le magasin refuse la lecture de la tête à l'ouverture |
/// | `InvalidFormat` | tête illisible, identité ou événement mal formé, événement trop grand, lot trop grand |
/// | `LimitExceeded` | taille totale encodée du lot supérieure au plafond, vérifiée avant écriture |
/// | `EmptyBatch` | `validate_commit_audited` reçoit zéro événement |
/// | `Write` | l'écriture du commit d'audit échoue (autre cause que la place) |
/// | `FullDisk` | disque plein, ou quota d'audit dépassé (rien n'est écrit) |
/// | `Locked` | une écriture du magasin est déjà ouverte dans ce fil |
/// | `Read` | une lecture du magasin échoue |
/// | `InvalidFilter` | filtre incohérent (`since` après `until`, limite 0 ou trop grande) |
/// | `AlteredChain` | une empreinte, un index ou la tête ne correspond pas |
/// | `AbsentEntry` | l'entrée demandée n'existe pas |
/// | `Encoding` | une entrée ne peut pas être encodée (taille hors borne) |
/// | `Storage` | le commit audité est refusé par le magasin (`BaseObsolete`…) |
///
/// ```
/// use nos_store::errors::AuditError;
///
/// let e = AuditError::AlteredChain { index: 7, reason: "empreinte différente".to_owned() };
/// assert_eq!(e.to_string(), "chaîne d'audit altérée à l'entrée 7");
/// ```
#[derive(Error)]
pub enum AuditError {
    /// Le journal ne peut pas être ouvert.
    #[error("ouverture du journal d'audit impossible")]
    Opening {
        /// Explication en clair.
        message: String,
    },
    /// Donnée mal formée (tête, identité, événement, lot).
    #[error("audit : format invalide")]
    InvalidFormat {
        /// Règle non respectée.
        reason: String,
    },
    /// Écriture refusée par le magasin (hors manque de place).
    #[error("écriture de l'audit impossible")]
    Write {
        /// Explication en clair.
        message: String,
    },
    /// Disque plein ou quota d'audit dépassé ; rien n'est écrit.
    #[error("audit : place insuffisante")]
    FullDisk {
        /// Explication en clair.
        message: String,
    },
    /// Une écriture du magasin est déjà ouverte dans ce fil.
    #[error("audit : écriture déjà ouverte dans ce fil")]
    Locked,
    /// Lecture refusée par le magasin.
    #[error("lecture de l'audit impossible")]
    Read {
        /// Explication en clair.
        message: String,
    },
    /// Filtre incohérent.
    #[error("filtre d'audit invalide")]
    InvalidFilter {
        /// Règle non respectée.
        reason: String,
    },
    /// La chaîne est rompue ; `index` est la première entrée compromise.
    #[error("chaîne d'audit altérée à l'entrée {index}")]
    AlteredChain {
        /// Première entrée compromise.
        index: u64,
        /// Ce qui ne correspond pas.
        reason: String,
    },
    /// L'entrée n'existe pas (ou a été purgée).
    #[error("entrée d'audit {index} absente")]
    AbsentEntry {
        /// Index demandé.
        index: u64,
    },
    /// Encodage impossible.
    #[error("encodage de l'entrée d'audit impossible")]
    Encoding {
        /// Explication en clair.
        reason: String,
    },
    /// Une limite de taille encodée est dépassée ; la taille est vérifiée avant allocation/écriture.
    #[error("limite d'audit dépassée pour {field} (maximum {maximum} octets)")]
    LimitExceeded {
        /// Donnée concernée, sans inclure son contenu.
        field: String,
        /// Limite contractuelle en octets.
        maximum: usize,
    },
    /// Un commit atomique doit contenir au moins un événement d'audit.
    #[error("commit audité refusé : aucun événement d'audit")]
    EmptyBatch,
    /// Le commit audité est refusé par le magasin ; rien n'est écrit.
    #[error("commit audité refusé")]
    Storage(StorageError),
}

impl std::fmt::Debug for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::Opening { .. } => f.write_str("Ouverture { details: [EXPURGES] }"),
            AuditError::InvalidFormat { .. } => {
                f.write_str("FormatInvalide { details: [EXPURGES] }")
            }
            AuditError::Write { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            AuditError::FullDisk { .. } => f.write_str("DisquePlein { details: [EXPURGES] }"),
            AuditError::Locked => f.write_str("Verrouille"),
            AuditError::Read { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            AuditError::InvalidFilter { .. } => {
                f.write_str("FiltreInvalide { details: [EXPURGES] }")
            }
            AuditError::AlteredChain { index, .. } => f
                .debug_struct("ChaineAlteree")
                .field("index", index)
                .finish(),
            AuditError::AbsentEntry { index } => f
                .debug_struct("EntreeAbsente")
                .field("index", index)
                .finish(),
            AuditError::Encoding { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            AuditError::LimitExceeded { field, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", field)
                .field("maximum_octets", maximum)
                .finish(),
            AuditError::EmptyBatch => f.write_str("LotVide"),
            AuditError::Storage(_) => f.write_str("Stockage { details: [EXPURGES] }"),
        }
    }
}

/// Erreur de l'export Git (J7, contrat WP701 §3.4 ; corps : WP719).
///
/// Aucun message ne contient une valeur de configuration.
///
/// ```
/// use std::path::PathBuf;
/// use nos_store::errors::GitError;
///
/// let e = GitError::Locked { path: PathBuf::from("depot/.git/index.lock") };
/// assert_eq!(e.to_string(), "dépôt Git verrouillé");
/// ```
#[derive(Clone, PartialEq, Eq, Error)]
pub enum GitError {
    /// Le dossier n'est pas un dépôt Git utilisable.
    #[error("dépôt Git invalide")]
    InvalidRepository {
        /// Dossier du dépôt.
        path: PathBuf,
        /// Explication en clair.
        reason: String,
    },
    /// La branche d'export n'existe pas dans un dépôt non vide.
    #[error("branche Git absente")]
    AbsentBranch {
        /// Nom de la branche.
        branch: String,
    },
    /// Erreur du dépôt (objets, références).
    #[error("opération du dépôt Git impossible")]
    Repository {
        /// Explication en clair.
        message: String,
    },
    /// La tête de la branche n'est pas le dernier commit écrit par l'export.
    #[error("conflit sur la branche d'export")]
    Conflict {
        /// Nom de la branche.
        branch: String,
    },
    /// Écriture d'un objet ou d'une référence impossible.
    #[error("écriture Git impossible")]
    Write {
        /// Explication en clair.
        message: String,
    },
    /// Une valeur sensible n'est pas masquée après masquage ; rien n'est écrit.
    #[error("secret détecté : export refusé")]
    SecretDetected {
        /// Fichier relatif concerné (jamais la valeur).
        file: String,
    },
    /// Lecture du dépôt impossible.
    #[error("lecture Git impossible")]
    Read {
        /// Explication en clair.
        message: String,
    },
    /// Nom de fichier impossible (composant vide, `.`, `..`, trop long, hors arborescence).
    #[error("chemin invalide")]
    InvalidPath {
        /// Chemin refusé.
        path: String,
        /// Règle non respectée.
        reason: String,
    },
    /// Encodage XML impossible.
    #[error("encodage Git impossible")]
    Encoding {
        /// Fichier relatif concerné.
        file: String,
        /// Explication en clair.
        reason: String,
    },
    /// Un verrou Git (`index.lock`, verrou de référence) est présent ; rien n'est écrit.
    #[error("dépôt Git verrouillé")]
    Locked {
        /// Fichier de verrou trouvé.
        path: PathBuf,
    },
    /// La file d'export est arrêtée.
    #[error("file d'export Git arrêtée")]
    QueueStopped,
    /// La source des instantanés (magasin) a échoué.
    #[error("source des instantanés : {message}")]
    Source {
        /// Explication en clair.
        message: String,
    },
    /// Une limite de taille ou de nombre a été dépassée avant allocation ou décodage.
    #[error("limite Git dépassée pour {field} (maximum {maximum})")]
    LimitExceeded {
        /// Donnée concernée, sans inclure son contenu.
        field: String,
        /// Limite contractuelle.
        maximum: usize,
    },
}

impl std::fmt::Debug for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitError::InvalidRepository { .. } => f.write_str("DepotInvalide { details: [EXPURGES] }"),
            GitError::AbsentBranch { .. } => {
                f.write_str("BrancheAbsente { details: [EXPURGES] }")
            }
            GitError::Repository { .. } => f.write_str("Depot { details: [EXPURGES] }"),
            GitError::Conflict { .. } => f.write_str("Conflit { details: [EXPURGES] }"),
            GitError::Write { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            GitError::SecretDetected { .. } => f.write_str("SecretDetecte { details: [EXPURGES] }"),
            GitError::Read { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            GitError::InvalidPath { .. } => {
                f.write_str("CheminInvalide { details: [EXPURGES] }")
            }
            GitError::Encoding { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            GitError::Locked { .. } => f.write_str("Verrouille { details: [EXPURGES] }"),
            GitError::QueueStopped => f.write_str("FileArretee"),
            GitError::Source { .. } => f.write_str("Source { details: [EXPURGES] }"),
            GitError::LimitExceeded { field, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", field)
                .field("maximum", maximum)
                .finish(),
        }
    }
}
