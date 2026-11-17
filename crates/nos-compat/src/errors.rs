//! Typed errors of `nos-compat` (WP301 contract).
//!
//! All fallible functions of M9 return a [`CompatError`]. The "function →
//! possible errors" table is in §5 of the WP301 contract proposal.
//! Messages say which file, which package or which device, and why.
//!
//! **J6 (WP601)**: the variants of the second half of the
//! enumeration (metadata reading, full loading, Python bridge)
//! are added **at the end**; those of J3 do not change and are
//! **reused** (`InvalidPackageName`, `MissingDependency`, `DependencyCycle`, `Io`, `MissingPackage`). The J6 "function →
//! possible errors" table is in §7 of the proposal `agentwork/proposals/contrats/WP601-contrat-j6-compat.md`.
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

/// Written `, …` when the instance list of a removal is
/// truncated (`total` larger than the list), nothing otherwise.
fn instances_suffix(total: &usize, instances: &[String]) -> &'static str {
    if *total > instances.len() {
        ", …"
    } else {
        ""
    }
}

/// Written ` (élément « E »)` when the item is known, nothing otherwise.
fn element_suffix(element: &Option<String>) -> String {
    match element {
        Some(e) => format!(" (élément « {e} »)"),
        None => String::new(),
    }
}

/// Written ` (line L, column C)` when the position is known, nothing otherwise.
fn position_suffix(line: &Option<u32>, column: &Option<u32>) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!(" (ligne {l}, colonne {c})"),
        (Some(l), None) => format!(" (ligne {l})"),
        _ => String::new(),
    }
}

/// Error of the M9 module (`nos-compat`).
///
/// `Clone`, `PartialEq` and `Eq` let tests compare exact values.
///
/// ```
/// use nos_compat::errors::CompatError;
///
/// let e = CompatError::DependencyCycle { packages: vec!["a".to_owned(), "b".to_owned()] };
/// assert_eq!(e.to_string(), "cycle de dépendances entre paquets : a -> b -> a");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompatError {
    /// The YANG context does not contain the `ncs` models (module `tailf-ncs` absent).
    #[error("modèles ncs absents du contexte YANG (module tailf-ncs ; voir NOS_MODELES_NCS)")]
    ModelsAbsent,

    /// The `ncs` models directory, or one of its
    /// `tailf-common.yang` / `tailf-ncs.yang` files, is missing or empty.
    #[error("modèle ncs introuvable : {}", .file.display())]
    ModelMissing {
        /// Directory or file missing, as built from the given path.
        file: PathBuf,
    },

    /// The first line of a `ncs` model is not the required provenance header.
    #[error("en-tête de provenance absent dans {}", .file.display())]
    AbsentProvenanceHeader {
        /// The offending file.
        file: PathBuf,
    },

    /// Error of M1 (reading or compiling a model).
    #[error("erreur YANG : {0}")]
    Yang(Box<YangError>),

    /// Error of M2 (building the inventory tree).
    #[error("erreur de données : {0}")]
    Data(Box<DataError>),

    /// An inventory line is refused.
    #[error("inventaire invalide pour l'équipement « {device} » : {reason}")]
    InventoryInvalid {
        /// Name of the device on the faulty line (may be empty).
        device: String,
        /// Explanation, never empty.
        reason: String,
    },

    /// A data path under `ncs:devices` is unusable.
    #[error("chemin invalide « {path} » : {reason}")]
    InvalidPath {
        /// The path, as text.
        path: String,
        /// Explanation, never empty.
        reason: String,
    },

    /// The folder of a package (or of packages) does not exist or is not a folder.
    #[error("dossier de paquet introuvable : {}", .folder.display())]
    MissingPackage {
        /// The folder as given.
        folder: PathBuf,
    },

    /// The folder name is not a valid package name (`NSO-PKG-STRUCTURE-05`).
    #[error("nom de paquet invalide : « {name} »")]
    InvalidPackageName {
        /// The refused name.
        name: String,
    },

    /// `package-meta-data.xml` is missing, malformed or incomplete.
    #[error("descripteur de paquet invalide {}{} : {reason}", .file.display(), position_suffix(.line, .column))]
    InvalidDescriptor {
        /// The descriptor file.
        file: PathBuf,
        /// Line (from 1), when known.
        line: Option<u32>,
        /// Column (from 1), when known.
        column: Option<u32>,
        /// Explanation, never empty.
        reason: String,
    },

    /// A package requires a package that is not in the loaded set.
    #[error("le paquet {package} requiert {required}, qui est absent")]
    MissingDependency {
        /// The requiring package.
        package: String,
        /// The required package, which is missing.
        required: String,
    },

    /// The dependencies form a cycle (a self-dependency is a cycle of one package).
    #[error("cycle de dépendances entre paquets : {} -> {}", .packages.join(" -> "), .packages.first().map(String::as_str).unwrap_or(""))]
    DependencyCycle {
        /// The packages of the cycle in dependency order, starting with
        /// the smallest name; the first one is not repeated at the end.
        packages: Vec<String>,
    },

    /// Two packages of the set have the same name.
    #[error("paquet en double : {name}")]
    DuplicatePackage {
        /// The duplicate name.
        name: String,
    },

    /// A symbolic link of the package leads outside the package folder.
    #[error("lien symbolique hors du paquet : {}", .path.display())]
    LinkOutOfPackage {
        /// The offending link.
        path: PathBuf,
    },

    /// Cannot read a file or folder.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// The path as built from the path given by the caller.
        path: PathBuf,
        /// System error message.
        message: String,
    },

    // ---------------------------------------------------------------------------------------
    // J6 (WP601): metadata, full loading, Python bridge.
    // ---------------------------------------------------------------------------------------
    /// **J6**: `package-meta-data.xml` is malformed, incomplete or contains a refused
    /// value. `element` names the element concerned when it is known (`name`,
    /// `callpoint-model`, `supported-ned-id-match`...). Difference from `InvalidDescriptor` (J3, kept for the minimal
    /// loader): the `element` field, which the tests compare.
    #[error("métadonnées de paquet invalides {}{}{} : {reason}", .file.display(), position_suffix(.line, .column), element_suffix(.element))]
    MetaInvalid {
        /// The file read (or the origin given to `read_meta`).
        file: PathBuf,
        /// Line (from 1), when known.
        line: Option<u32>,
        /// Column (from 1), when known.
        column: Option<u32>,
        /// Faulty element, when known.
        element: Option<String>,
        /// Explanation, never empty.
        reason: String,
    },

    /// **J6**: the elements of `package-meta-data.xml` do not follow the model order
    /// 6.1.21 (scenario S15, label `interop`) may change it.
    #[error("élément « {element} » hors de l'ordre du modèle dans {} : il doit venir après « {expected_after} »", .file.display())]
    OutOfOrderItem {
        /// The file read.
        file: PathBuf,
        /// The element found too early.
        element: String,
        /// The element that should have preceded it (the last model element placed before it).
        expected_after: String,
    },

    /// **J6**: the package directory name is
    /// not the `name` of the descriptor (`NSO-PKG-STRUCTURE-02`).
    #[error(
        "le répertoire « {directory} » ne porte pas le nom du paquet « {name} » (lu dans package-meta-data.xml)"
    )]
    DifferentDirectoryName {
        /// Last element of the directory path, as given.
        directory: String,
        /// `name` read from the descriptor.
        name: String,
    },

    /// **J6**: a size, depth or count limit is exceeded (metadata, archive).
    /// Nothing is allocated for the announced size before the check.
    #[error("limite dépassée sur {} : {limit} (maximum {maximum})", .file.display())]
    LimitExceeded {
        /// The file or the archive.
        file: PathBuf,
        /// Name of the limit (`size-meta`,
        /// `depth-meta`, `size-archive`, `files-archive`, `report-compression`).
        limit: String,
        /// Maximum value set.
        maximum: u64,
    },

    /// **J6**: a version number is badly written (digits and
    /// dots only, at least one number, no empty field: `NSO-PKG-STRUCTURE-05`).
    #[error("version invalide : « {version} »")]
    InvalidVersion {
        /// The refused text (truncated to 64 characters by the caller).
        version: String,
    },

    /// **J6**: two (or more) packages have the same name; none is loaded
    /// (`NSO-PKG-META-02`, `-03`). Difference from `DuplicatePackage` (J3): the paths are given.
    #[error("paquet en double : {name} ({})", .paths.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", "))]
    DuplicatedPackage {
        /// The duplicate name.
        name: String,
        /// The paths of the packages with this name, sorted.
        paths: Vec<PathBuf>,
    },

    /// **J6**: a package requires a present package,
    /// but of a version outside the bounds (`NSO-PKG-VERSION-02`).
    #[error(
        "le paquet {package} requiert {required} ({constraint}), mais la version {found_entry} est chargée"
    )]
    RequiredVersionIncompatible {
        /// The requiring package.
        package: String,
        /// The required package.
        required: String,
        /// The version found.
        found_entry: String,
        /// The bound violated, as text (`min-version 2.0`, `max-version 1.0`).
        constraint: String,
    },

    /// **J6**: the `ncs-min-version` / `ncs-max-version` bounds of the package
    /// exclude the emulated NSO version (`NSO-PKG-VERSION-01`, `BRIEF-PROD-8`).
    #[error("le paquet {package} ne convient pas à la version émulée {emulated} (ncs-min-version : [{}], ncs-max-version : [{}])", .min.join(", "), .max.join(", "))]
    VersionNcsIncompatible {
        /// The package.
        package: String,
        /// Its `ncs-min-version`, in file order.
        min: Vec<String>,
        /// Its `ncs-max-version`, in file order.
        max: Vec<String>,
        /// The emulated version (`ConfigLoader`).
        emulated: String,
    },

    /// **J6**: a component is not supported by the project
    /// (Java, `ned` CLI, generic or SNMP: `NSO-PKG-COMPOSANT-02`, `-03`).
    #[error("composant « {component} » du paquet {package} non pris en charge : {kind}")]
    UnsupportedComponent {
        /// The package.
        package: String,
        /// The component.
        component: String,
        /// The refused kind (`application-java`,
        /// `callback-java`, `ned-cli`, `ned-generic`, `ned-snmp`).
        kind: String,
    },

    /// **J6**: a `ned` NETCONF component cites a `ned-id` that no profile of
    /// `nos-connect` covers (`associate_ned_id`, `NSO-DEVICE-NEDID-04`). The component is in error; the
    /// package's services that do not use this NED remain active.
    #[error("le NED « {ned_id} » du paquet {package} n'a aucun profil associé")]
    NedWithoutProfile {
        /// The package.
        package: String,
        /// The NED identity, in the `space-de-names:name` format.
        ned_id: String,
    },

    /// **J6**: the package has no `src/yang/`
    /// (compiled files are never read: `BRIEF-JUR-1`).
    #[error(
        "le paquet {package} n'a pas de modèles YANG sources (src/yang) ; les fichiers compilés ne sont pas lus"
    )]
    YangSourceAbsent {
        /// The package.
        package: String,
    },

    /// **J6**: archive refused (format, name, dangerous path, link,
    /// special file, decompression bomb, extraction impossible).
    #[error("archive de paquet invalide {} : {reason}", .file.display())]
    InvalidArchive {
        /// The archive (or the archive name for `parse_archive_name`).
        file: PathBuf,
        /// Explanation, never empty.
        reason: String,
    },

    /// **J6**: `reload` is refused; the old set remains in service.
    #[error("rechargement refusé : {reason}")]
    ReloadRefused {
        /// Pourquoi.
        reason: ReloadReason,
    },

    /// **J6**: the Python process of a VM could not be started, or did not report `Bonjour` in time.
    #[error("démarrage de la VM Python « {vm} » impossible : {reason}")]
    VmStartup {
        /// Name of the VM.
        vm: String,
        /// Explanation (names the directory, the command or the timeout involved), without token.
        reason: String,
    },

    /// **J6**: the VM died during a request (exit, signal).
    #[error("la VM Python « {vm} » est morte{}{}", .code.map(|c| format!(" (code {c})")).unwrap_or_default(), .signal.map(|s| format!(" (signal {s})")).unwrap_or_default())]
    VmDead {
        /// Name of the VM.
        vm: String,
        /// Exit code, if the process exited.
        code: Option<i32>,
        /// Signal number, if the process was killed.
        signal: Option<i32>,
    },

    /// **J6**: a call got no response before its timeout (`NSO-PYAPI-TIMEOUT-01`).
    #[error("la VM Python « {vm} » n'a pas répondu à « {call} » en {timeout_ms} ms")]
    TimeoutExceeded {
        /// Name of the VM.
        vm: String,
        /// Exact name of the call (`connection`, `opening-flow`, `new_value-session`, `request`, `action`, `stopping`, `file-callbacks`);
        /// the full "RPC -> timeout" table is in §6.4 of the proposal.
        call: String,
        /// The timeout set, in milliseconds.
        timeout_ms: u64,
    },

    /// **J6**: a Python exception interrupted a callback.
    /// The trace is Python's; it never contains a token.
    #[error("exception Python {class_name} dans le point « {point} » (VM {vm}) : {message}")]
    ExceptionPython {
        /// Name of the VM.
        vm: String,
        /// Service point of the callback.
        point: String,
        /// Class of the exception (`KeyError`, `MemoryError`...).
        class_name: String,
        /// Exception message.
        message: String,
        /// Trace (may be empty).
        trace: String,
    },

    /// **J6**: no VM has registered this service point.
    #[error("aucun rappel Python enregistré pour le point de service « {servicepoint} »")]
    MissingCallback {
        /// The service point.
        servicepoint: String,
    },

    /// **J6**: bridge message malformed or out of protocol (reply to an unknown or already closed
    /// request, announced size too large, missing field). The VM is stopped, then restarted.
    #[error("erreur de protocole avec la VM Python « {vm} » : {reason}")]
    BridgeProtocol {
        /// Name of the VM.
        vm: String,
        /// Explanation, never the content of the message.
        reason: String,
    },

    /// **J6**: `Bonjour` announces a different protocol version than the server's.
    #[error(
        "version du protocole du pont refusée : attendue {expected_value}, reçue {received_entry}"
    )]
    ProtocolVersion {
        /// Server version (`VERSION_PROTOCOL`).
        expected_value: u32,
        /// Version announced by the VM.
        received_entry: u32,
    },

    /// **J6**: token missing or wrong on a gRPC call. The event is logged **without** the token.
    #[error("jeton refusé pour la VM Python « {vm} »")]
    RefusedToken {
        /// Name of the VM (or `?` if the caller did not announce itself).
        vm: String,
    },

    /// **J6** (contract addition): no VM of this name is known to the bridge.
    #[error("VM Python inconnue : {vm}")]
    VmUnknown {
        /// Name of the requested VM.
        vm: String,
    },

    /// **J6** (contract addition): a VM of this name is already running.
    #[error("la VM Python « {vm} » est déjà lancée")]
    VmAlreadyLaunched {
        /// Name of the VM.
        vm: String,
    },

    /// **J6** (contract addition): the bridge is stopped; it no longer accepts requests.
    #[error("le pont Python est arrêté")]
    BridgeStopped,

    /// **J6** (2nd pass): a package file (metadata, YANG, template) is not a **regular**
    /// file (symbolic link, named pipe, device, folder). Nothing is opened.
    #[error("le fichier {} du paquet n'est pas un fichier ordinaire", .file.display())]
    NonOrdinaryFile {
        /// The refused file.
        file: PathBuf,
    },

    /// **J6** (2nd pass): the bridge folder exists with wrong permissions, another owner,
    /// or as a symbolic link; or it is not a folder. Nothing is silently corrected.
    #[error("dossier du pont Python {} refusé : {reason}", .directory.display())]
    InvalidBridgeDirectory {
        /// The folder (`<répertoire d'état>/bridge`).
        directory: PathBuf,
        /// `permissions` (other than `0700`), `owner`, `link-symbolique` or `step-one-folder`.
        reason: String,
    },
}

/// Why a reload is refused (`NSO-PKG-CHARGEMENT-05`, `-06`).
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
    /// The text of an already loaded YANG module has changed:
    /// the data schema update is the work of J8 (WP812).
    #[error(
        "le module YANG « {module} » du paquet {package} a changé : la mise à jour de schéma n'existe pas encore"
    )]
    ModifiedSchema {
        /// The package carrying the module.
        package: String,
        /// The module whose text changed.
        module: String,
    },

    /// A package to remove still has service
    /// instances (`instances_by_package`) and `force` is not requested.
    ///
    /// **Text bounds**: `instances` contains only the **first 10** instances
    /// (sorted), each sanitized (control characters replaced) and truncated
    /// to 128 bytes; `total` gives the real count. The message writes `<total> instance(s)`, then
    /// the list, followed by `…` when `total > instances.len()`: it therefore never exceeds a few
    /// KiB, whatever the number of instances (`instances_by_package` is server data, but an
    /// instance identifier comes from the user configuration).
    #[error("le paquet {package} a encore {total} instance(s) de service : {}{}", .instances.join(", "), instances_suffix(.total, .instances))]
    RemovalWithInstances {
        /// The package to remove.
        package: String,
        /// Real number of instances.
        total: usize,
        /// Its first 10 instances (text identifiers), sorted, sanitized and truncated.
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
