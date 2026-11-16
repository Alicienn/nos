//! Erreurs typées de `nos-compat` (contrat de WP301).
//!
//! Toutes les fonctions faillibles de M9 rendent une [`CompatError`]. Le tableau « fonction →
//! erreurs possibles » est au §5 de la proposition de contrat WP301. Les messages disent quel
//! fichier, quel paquet ou quel équipement, et pourquoi.
//!
//! **J6 (WP601)** : les variantes de la seconde moitié de l'énumération (lecture des métadonnées,
//! chargement complet, pont Python) sont ajoutées **en fin** ; celles de J3 ne changent pas et sont
//! **réutilisées** (`InvalidPackageName`, `MissingDependency`, `DependencyCycle`, `Io`,
//! `MissingPackage`). Le tableau « fonction → erreurs possibles » de J6 est au § 7 de la proposition
//! `agentwork/proposals/contrats/WP601-contrat-j6-compat.md`.
//!
//! ```
//! use nos_compat::errors::CompatError;
//!
//! let e = CompatError::MissingDependency {
//!     package: "l3vpn".to_owned(),
//!     required: "outils".to_owned(),
//! };
//! assert!(e.to_string().contains("l3vpn"));
//! assert!(e.to_string().contains("outils"));
//! ```

use std::path::PathBuf;

use nos_data::errors::DataError;
use nos_yang::errors::YangError;
use thiserror::Error;

/// Écrit `, …` quand la liste d'instances d'un retrait est tronquée (`total` plus grand que la liste),
/// rien sinon.
fn instances_suffix(total: &usize, instances: &[String]) -> &'static str {
    if *total > instances.len() {
        ", …"
    } else {
        ""
    }
}

/// Écrit ` (élément « E »)` quand l'élément est connu, rien sinon.
fn element_suffix(element: &Option<String>) -> String {
    match element {
        Some(e) => format!(" (élément « {e} »)"),
        None => String::new(),
    }
}

/// Écrit ` (line L, column C)` quand la position est connue, rien sinon.
fn position_suffix(line: &Option<u32>, column: &Option<u32>) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!(" (ligne {l}, colonne {c})"),
        (Some(l), None) => format!(" (ligne {l})"),
        _ => String::new(),
    }
}

/// Erreur du module M9 (`nos-compat`).
///
/// `Clone`, `PartialEq` et `Eq` permettent aux tests de comparer des valeurs exactes.
///
/// ```
/// use nos_compat::errors::CompatError;
///
/// let e = CompatError::DependencyCycle { packages: vec!["a".to_owned(), "b".to_owned()] };
/// assert_eq!(e.to_string(), "cycle de dépendances entre paquets : a -> b -> a");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompatError {
    /// Le contexte YANG ne contient pas les modèles `ncs` (module `tailf-ncs` absent).
    #[error("modèles ncs absents du contexte YANG (module tailf-ncs ; voir NOS_MODELES_NCS)")]
    ModelsAbsent,

    /// Le dossier des modèles `ncs`, ou l'un de ses fichiers `tailf-common.yang` /
    /// `tailf-ncs.yang`, manque ou est vide.
    #[error("modèle ncs introuvable : {}", .file.display())]
    ModelMissing {
        /// Dossier ou fichier manquant, tel que construit à partir du chemin donné.
        file: PathBuf,
    },

    /// La première ligne d'un modèle `ncs` n'est pas l'en-tête de provenance exigé.
    #[error("en-tête de provenance absent dans {}", .file.display())]
    AbsentProvenanceHeader {
        /// Le fichier fautif.
        file: PathBuf,
    },

    /// Erreur de M1 (lecture ou compilation d'un modèle).
    #[error("erreur YANG : {0}")]
    Yang(Box<YangError>),

    /// Erreur de M2 (construction de l'arbre d'inventaire).
    #[error("erreur de données : {0}")]
    Data(Box<DataError>),

    /// Une ligne d'inventaire est refusée.
    #[error("inventaire invalide pour l'équipement « {device} » : {reason}")]
    InventoryInvalid {
        /// Nom de l'équipement de la ligne fautive (peut être vide).
        device: String,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Un chemin de données sous `ncs:devices` est inutilisable.
    #[error("chemin invalide « {path} » : {reason}")]
    InvalidPath {
        /// Le chemin, en texte.
        path: String,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Le dossier d'un paquet (ou de paquets) n'existe pas ou n'est pas un dossier.
    #[error("dossier de paquet introuvable : {}", .folder.display())]
    MissingPackage {
        /// Le dossier tel que donné.
        folder: PathBuf,
    },

    /// Le nom du dossier n'est pas un nom de paquet valide (`NSO-PKG-STRUCTURE-05`).
    #[error("nom de paquet invalide : « {name} »")]
    InvalidPackageName {
        /// Le nom refusé.
        name: String,
    },

    /// `package-meta-data.xml` est absent, mal formé ou incomplet.
    #[error("descripteur de paquet invalide {}{} : {reason}", .file.display(), position_suffix(.line, .column))]
    InvalidDescriptor {
        /// Le fichier descripteur.
        file: PathBuf,
        /// Ligne (à partir de 1), quand elle est connue.
        line: Option<u32>,
        /// Colonne (à partir de 1), quand elle est connue.
        column: Option<u32>,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Un paquet requiert un paquet qui n'est pas dans l'ensemble chargé.
    #[error("le paquet {package} requiert {required}, qui est absent")]
    MissingDependency {
        /// Le paquet qui requiert.
        package: String,
        /// Le paquet requis et absent.
        required: String,
    },

    /// Les dépendances forment un cycle (une auto-dépendance est un cycle d'un paquet).
    #[error("cycle de dépendances entre paquets : {} -> {}", .packages.join(" -> "), .packages.first().map(String::as_str).unwrap_or(""))]
    DependencyCycle {
        /// Les paquets du cycle dans l'ordre des dépendances, en commençant par le plus petit
        /// nom ; le premier n'est pas répété à la fin.
        packages: Vec<String>,
    },

    /// Deux paquets de l'ensemble portent le même nom.
    #[error("paquet en double : {name}")]
    DuplicatePackage {
        /// Le nom en double.
        name: String,
    },

    /// Un lien symbolique du paquet mène hors du dossier du paquet.
    #[error("lien symbolique hors du paquet : {}", .path.display())]
    LinkOutOfPackage {
        /// Le lien fautif.
        path: PathBuf,
    },

    /// Lecture impossible d'un fichier ou d'un dossier.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// Le chemin tel que construit à partir du chemin donné par l'appelant.
        path: PathBuf,
        /// Message de l'erreur système.
        message: String,
    },

    // ---------------------------------------------------------------------------------------
    // J6 (WP601) : métadonnées, chargement complet, pont Python.
    // ---------------------------------------------------------------------------------------
    /// **J6** : `package-meta-data.xml` est mal formé, incomplet ou contient une valeur refusée.
    /// `element` nomme l'élément en cause quand on le connaît (`name`, `callpoint-model`,
    /// `supported-ned-id-match`...). Différence avec `InvalidDescriptor` (J3, gardée pour le chargeur
    /// minimal) : le champ `element`, que les tests comparent.
    #[error("métadonnées de paquet invalides {}{}{} : {reason}", .file.display(), position_suffix(.line, .column), element_suffix(.element))]
    MetaInvalid {
        /// Le fichier lu (ou l'origine donnée à `read_meta`).
        file: PathBuf,
        /// Ligne (à partir de 1), quand elle est connue.
        line: Option<u32>,
        /// Colonne (à partir de 1), quand elle est connue.
        column: Option<u32>,
        /// Élément fautif, quand il est connu.
        element: Option<String>,
        /// Explication, jamais vide.
        reason: String,
    },

    /// **J6** : les éléments de `package-meta-data.xml` ne suivent pas l'ordre du modèle
    /// étiquette `interop`) peut le changer.
    #[error("élément « {element} » hors de l'ordre du modèle dans {} : il doit venir après « {expected_after} »", .file.display())]
    OutOfOrderItem {
        /// Le fichier lu.
        file: PathBuf,
        /// L'élément trouvé trop tôt.
        element: String,
        /// L'élément qui devait le précéder (le dernier du modèle placé avant lui).
        expected_after: String,
    },

    /// **J6** : le nom du répertoire du paquet n'est pas le `name` du descripteur
    /// (`NSO-PKG-STRUCTURE-02`).
    #[error(
        "le répertoire « {directory} » ne porte pas le nom du paquet « {name} » (lu dans package-meta-data.xml)"
    )]
    DifferentDirectoryName {
        /// Dernier élément du chemin du répertoire, tel que donné.
        directory: String,
        /// `name` lu dans le descripteur.
        name: String,
    },

    /// **J6** : une limite de taille, de profondeur ou de nombre est dépassée (métadonnées, archive).
    /// Rien n'est alloué à la taille annoncée avant le contrôle.
    #[error("limite dépassée sur {} : {limit} (maximum {maximum})", .file.display())]
    LimitExceeded {
        /// Le fichier ou l'archive.
        file: PathBuf,
        /// Nom de la limite (`size-meta`, `depth-meta`, `size-archive`, `files-archive`,
        /// `report-compression`).
        limit: String,
        /// Valeur maximale réglée.
        maximum: u64,
    },

    /// **J6** : un numéro de version est mal écrit (chiffres et points seulement, au moins un
    /// nombre, pas de champ vide : `NSO-PKG-STRUCTURE-05`).
    #[error("version invalide : « {version} »")]
    InvalidVersion {
        /// Le texte refusé (tronqué à 64 caractères par l'appelant).
        version: String,
    },

    /// **J6** : deux paquets (ou plus) portent le même nom ; aucun n'est chargé
    /// (`NSO-PKG-META-02`, `-03`). Différence avec `DuplicatePackage` (J3) : les chemins sont donnés.
    #[error("paquet en double : {name} ({})", .paths.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", "))]
    DuplicatedPackage {
        /// Le nom en double.
        name: String,
        /// Les chemins des paquets de ce nom, triés.
        paths: Vec<PathBuf>,
    },

    /// **J6** : un paquet requiert un paquet présent mais d'une version hors des bornes
    /// (`NSO-PKG-VERSION-02`).
    #[error(
        "le paquet {package} requiert {required} ({constraint}), mais la version {found_entry} est chargée"
    )]
    RequiredVersionIncompatible {
        /// Le paquet qui requiert.
        package: String,
        /// Le paquet requis.
        required: String,
        /// La version trouvée.
        found_entry: String,
        /// La borne violée, en texte (`min-version 2.0`, `max-version 1.0`).
        constraint: String,
    },

    /// **J6** : les bornes `ncs-min-version` / `ncs-max-version` du paquet excluent la version de NSO
    /// émulée (`NSO-PKG-VERSION-01`, `BRIEF-PROD-8`).
    #[error("le paquet {package} ne convient pas à la version émulée {emulated} (ncs-min-version : [{}], ncs-max-version : [{}])", .min.join(", "), .max.join(", "))]
    VersionNcsIncompatible {
        /// Le paquet.
        package: String,
        /// Ses `ncs-min-version`, dans l'ordre du fichier.
        min: Vec<String>,
        /// Ses `ncs-max-version`, dans l'ordre du fichier.
        max: Vec<String>,
        /// La version émulée (`ConfigLoader`).
        emulated: String,
    },

    /// **J6** : un composant n'est pas pris en charge par le projet (Java, `ned` CLI, générique ou
    /// SNMP : `NSO-PKG-COMPOSANT-02`, `-03`).
    #[error("composant « {component} » du paquet {package} non pris en charge : {kind}")]
    UnsupportedComponent {
        /// Le paquet.
        package: String,
        /// Le composant.
        component: String,
        /// Le genre refusé (`application-java`, `callback-java`, `ned-cli`, `ned-generic`,
        /// `ned-snmp`).
        kind: String,
    },

    /// **J6** : un composant `ned` NETCONF cite un `ned-id` qu'aucun profil de `nos-connect` ne
    /// couvre (`associate_ned_id`, `NSO-DEVICE-NEDID-04`). Le composant est en erreur ; les services du
    /// paquet qui n'utilisent pas ce NED restent actifs.
    #[error("le NED « {ned_id} » du paquet {package} n'a aucun profil associé")]
    NedWithoutProfile {
        /// Le paquet.
        package: String,
        /// L'identité du NED, au format `space-de-names:name`.
        ned_id: String,
    },

    /// **J6** : le paquet n'a pas de `src/yang/` (les fichiers compilés ne sont jamais lus :
    /// `BRIEF-JUR-1`).
    #[error(
        "le paquet {package} n'a pas de modèles YANG sources (src/yang) ; les fichiers compilés ne sont pas lus"
    )]
    YangSourceAbsent {
        /// Le paquet.
        package: String,
    },

    /// **J6** : archive refusée (format, nom, chemin dangereux, lien, fichier spécial, bombe de
    /// décompression, extraction impossible).
    #[error("archive de paquet invalide {} : {reason}", .file.display())]
    InvalidArchive {
        /// L'archive (ou le nom d'archive pour `parse_archive_name`).
        file: PathBuf,
        /// Explication, jamais vide.
        reason: String,
    },

    /// **J6** : `reload` est refusé ; l'ancien ensemble reste en service.
    #[error("rechargement refusé : {reason}")]
    ReloadRefused {
        /// Pourquoi.
        reason: ReloadReason,
    },

    /// **J6** : le processus Python d'une VM n'a pas pu être lancé ou n'a pas dit `Bonjour` à temps.
    #[error("démarrage de la VM Python « {vm} » impossible : {reason}")]
    VmStartup {
        /// Nom de la VM.
        vm: String,
        /// Explication (nomme le répertoire, la commande ou le délai en cause), sans jeton.
        reason: String,
    },

    /// **J6** : la VM est morte pendant une demande (sortie, signal).
    #[error("la VM Python « {vm} » est morte{}{}", .code.map(|c| format!(" (code {c})")).unwrap_or_default(), .signal.map(|s| format!(" (signal {s})")).unwrap_or_default())]
    VmDead {
        /// Nom de la VM.
        vm: String,
        /// Code de sortie, si le processus est sorti.
        code: Option<i32>,
        /// Numéro du signal, si le processus a été tué.
        signal: Option<i32>,
    },

    /// **J6** : un appel n'a pas reçu de réponse avant son délai (`NSO-PYAPI-TIMEOUT-01`).
    #[error("la VM Python « {vm} » n'a pas répondu à « {call} » en {timeout_ms} ms")]
    TimeoutExceeded {
        /// Nom de la VM.
        vm: String,
        /// Nom exact de l'appel (`connection`, `opening-flow`, `new_value-session`, `request`, `action`,
        /// `stopping`, `file-callbacks`) ; la table complète « RPC -> délai » est au § 6.4 de la proposition.
        call: String,
        /// Le délai réglé, en millisecondes.
        timeout_ms: u64,
    },

    /// **J6** : une exception Python a interrompu un rappel. La trace est celle de Python ; elle ne
    /// contient jamais de jeton.
    #[error("exception Python {class_name} dans le point « {point} » (VM {vm}) : {message}")]
    ExceptionPython {
        /// Nom de la VM.
        vm: String,
        /// Point de service du rappel.
        point: String,
        /// Classe de l'exception (`KeyError`, `MemoryError`...).
        class_name: String,
        /// Message de l'exception.
        message: String,
        /// Trace (peut être vide).
        trace: String,
    },

    /// **J6** : aucune VM n'a enregistré ce point de service.
    #[error("aucun rappel Python enregistré pour le point de service « {servicepoint} »")]
    MissingCallback {
        /// Le point de service.
        servicepoint: String,
    },

    /// **J6** : message du pont mal formé ou hors protocole (réponse à une demande inconnue ou
    /// déjà close, taille annoncée trop grande, champ manquant). La VM est arrêtée puis relancée.
    #[error("erreur de protocole avec la VM Python « {vm} » : {reason}")]
    BridgeProtocol {
        /// Nom de la VM.
        vm: String,
        /// Explication, jamais le contenu du message.
        reason: String,
    },

    /// **J6** : `Bonjour` annonce une autre version du protocole que celle du serveur.
    #[error("version du protocole du pont refusée : attendue {expected_value}, reçue {received_entry}")]
    ProtocolVersion {
        /// Version du serveur (`VERSION_PROTOCOL`).
        expected_value: u32,
        /// Version annoncée par la VM.
        received_entry: u32,
    },

    /// **J6** : jeton absent ou faux sur un appel gRPC. L'événement est journalisé **sans** le jeton.
    #[error("jeton refusé pour la VM Python « {vm} »")]
    RefusedToken {
        /// Nom de la VM (ou `?` si l'appelant ne s'est pas annoncé).
        vm: String,
    },

    /// **J6** (ajout du contrat) : aucune VM de ce nom n'est connue du pont.
    #[error("VM Python inconnue : {vm}")]
    VmUnknown {
        /// Nom de la VM demandée.
        vm: String,
    },

    /// **J6** (ajout du contrat) : une VM de ce nom est déjà lancée.
    #[error("la VM Python « {vm} » est déjà lancée")]
    VmAlreadyLaunched {
        /// Nom de la VM.
        vm: String,
    },

    /// **J6** (ajout du contrat) : le pont est arrêté ; il n'accepte plus de demande.
    #[error("le pont Python est arrêté")]
    BridgeStopped,

    /// **J6** (2e passe) : un fichier de paquet (métadonnées, YANG, template) n'est pas un fichier
    /// **ordinaire** (lien symbolique, tube nommé, périphérique, dossier). Rien n'est ouvert.
    #[error("le fichier {} du paquet n'est pas un fichier ordinaire", .file.display())]
    NonOrdinaryFile {
        /// Le fichier refusé.
        file: PathBuf,
    },

    /// **J6** (2e passe) : le dossier du pont existe avec de mauvais droits, un autre propriétaire ou
    /// comme lien symbolique ; ou ce n'est pas un dossier. Rien n'est corrigé en silence.
    #[error("dossier du pont Python {} refusé : {reason}", .directory.display())]
    InvalidBridgeDirectory {
        /// Le dossier (`<répertoire d'état>/bridge`).
        directory: PathBuf,
        /// `permissions` (autres que `0700`), `owner`, `link-symbolique` ou `step-one-folder`.
        reason: String,
    },
}

/// Pourquoi un rechargement est refusé (`NSO-PKG-CHARGEMENT-05`, `-06`).
///
/// ```
/// use nos_compat::errors::ReloadReason;
///
/// let r = ReloadReason::ModifiedSchema {
///     package: "l3vpn".to_owned(),
///     module: "l3vpn".to_owned(),
/// };
/// assert!(r.to_string().contains("l3vpn"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReloadReason {
    /// Le texte d'un module YANG déjà chargé a changé : la mise à jour de schéma des données est le
    /// travail de J8 (WP812).
    #[error(
        "le module YANG « {module} » du paquet {package} a changé : la mise à jour de schéma n'existe pas encore"
    )]
    ModifiedSchema {
        /// Le paquet qui porte le module.
        package: String,
        /// Le module dont le texte a changé.
        module: String,
    },

    /// Un paquet à retirer a encore des instances de service (`instances_by_package`) et `force`
    /// n'est pas demandé.
    ///
    /// **Bornes des textes** : `instances` ne contient que les **10 premières** instances (triées),
    /// chacune assainie (caractères de contrôle remplacés) et tronquée à 128 octets ; `total` donne le
    /// nombre réel. Le message écrit `<total> instance(s)` puis la liste, suivie de `…` quand
    /// `total > instances.len()` : il ne dépasse donc jamais quelques Kio, quel que soit le nombre
    /// d'instances (`instances_by_package` est une donnée du serveur, mais l'identifiant d'une instance
    /// vient de la configuration des utilisateurs).
    #[error("le paquet {package} a encore {total} instance(s) de service : {}{}", .instances.join(", "), instances_suffix(.total, .instances))]
    RemovalWithInstances {
        /// Le paquet à retirer.
        package: String,
        /// Nombre réel d'instances.
        total: usize,
        /// Ses 10 premières instances (identifiants texte), triées, assainies et tronquées.
        instances: Vec<String>,
    },
}

impl From<YangError> for CompatError {
    fn from(e: YangError) -> CompatError {
        CompatError::Yang(Box::new(e))
    }
}

impl From<DataError> for CompatError {
    fn from(e: DataError) -> CompatError {
        CompatError::Data(Box::new(e))
    }
}
