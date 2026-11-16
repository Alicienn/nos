//! Export de la configuration dans Git (J7 ; contrat WP701 §3, corps WP719).
//!
//! Chaque commit du magasin donne **au plus un** commit Git sur une branche dédiée d'un dépôt
//! **local** (`BRIEF-SIG-3`). L'export est **asynchrone** : le commit du magasin n'attend jamais Git
//! ([`GitFileExport`]).
//!
//! # Disposition
//!
//! - `devices/<name>.xml` : config de l'équipement, XML canonique (`encoder_xml`, enveloppe
//!   `<config>`, indentation de 2 espaces, `\n` final) ;
//! - `services/<type>/<id>.xml` : données d'une instance de service ; `<type>` et `<id>` passent
//!   par [`encode_component`] ;
//! - `.nos-export` : fichier UTF-8 canonique `version=1\ncommit=<u64>\n`, inclus dans chaque
//!   commit qui modifie l'export. C'est un index vérifiable ; la vérité est la ligne `nos-commit:`
//!   du dernier commit Git.
//!
//! # Garanties
//!
//! - aucun réseau : aucun `remote`, ni `push` ni `fetch`, aucun processus `git` (crate `gix`) ;
//! - historique additif : jamais de réécriture ; un retour arrière est un nouveau commit ;
//! - aucun secret : masquage puis contrôle ([`DisposeFiles::prepare`],
//!   [`GitError::SecretDetected`]) ;
//! - déterminisme : même [`ConfigTree`] → mêmes octets et mêmes objets Git.
//!
//! ```
//! use nos_store::git_export::{device_file_path, encode_component};
//! use nos_store::engine::DeviceId;
//!
//! # fn exemple() -> Result<(), nos_store::errors::StorageError> {
//! assert_eq!(device_file_path(&DeviceId::new("pe1")?), "equipements/pe1.xml");
//! assert_eq!(encode_component("a/b c"), "a%2Fb%20c");
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nos_data::tree::DataTree;

use crate::audit::{ActorIdentity, MaskingRules};
use crate::errors::GitError;
use crate::engine::{Timestamp, DeviceId, CommitNumber};

fn git_error(message: impl std::fmt::Display) -> GitError {
    GitError::Repository {
        message: format!("opération locale impossible: {message}"),
    }
}

fn invalid_path(path: &str, reason: &str) -> GitError {
    GitError::InvalidPath {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

fn limit_error(field: &str, maximum: usize) -> GitError {
    GitError::LimitExceeded {
        field: field.to_owned(),
        maximum,
    }
}

fn sensitive_path(path: &nos_data::path::DataPath, rules: &MaskingRules) -> bool {
    if rules.is_sensitive(&path.to_string()) {
        return true;
    }
    // Les clés d'infrastructure sont souvent nommées en français dans les modèles YANG.
    // Comparer des mots entiers évite de classer par erreur « client » comme une clé.
    path.steps().iter().any(|step| {
        step
            .name
            .split(|character: char| !character.is_alphanumeric())
            .any(|word| matches!(word.to_lowercase().as_str(), "cle" | "clé" | "clef"))
    })
}

fn xml_tree(
    tree: &DataTree,
    masked: &MaskingRules,
    path: &str,
) -> Result<Vec<u8>, GitError> {
    use nos_data::codec_xml::{Envelope, EncodingOptions, encoder_xml};
    let mut copy = tree.clone();
    let sensitive: Vec<_> = copy
        .browse()
        .filter_map(|(p, n)| (n.value().is_some() && sensitive_path(&p, masked)).then_some(p))
        .collect();
    for p in sensitive {
        copy
            .define_text(&p, "***")
            .map_err(|_| GitError::SecretDetected {
                file: path.to_owned(),
            })?;
    }
    let mut xml = encoder_xml(
        &copy,
        &EncodingOptions {
            indentation: Some(2),
            envelope: Some(Envelope::Config),
            mark_defaults: false,
        },
    );
    xml.push('\n');
    let bytes = xml.into_bytes();
    if bytes.len() > EXPORT_FILE_MAX_BYTES {
        return Err(limit_error("fichier", EXPORT_FILE_MAX_BYTES));
    }
    Ok(bytes)
}

fn xml_bound_size(tree: &DataTree) -> Result<usize, GitError> {
    // Estimation conservatrice effectuée avant l'allocation de la chaîne XML.
    let mut size = 64usize;
    for (_, n) in tree.browse() {
        let name = n.name().len();
        let base = name
            .checked_mul(2)
            .and_then(|x| x.checked_add(8))
            .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?;
        size = size
            .checked_add(base)
            .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?;
        if let Some(value) = n.value() {
            use nos_data::value::DataValue;
            let val = match value {
                DataValue::Chain(text) | DataValue::Enumeration(text) => text
                    .bytes()
                    .try_fold(0usize, |accent, b| {
                        accent.checked_add(if matches!(b, b'&' | b'<' | b'>' | b'\r') {
                            5
                        } else {
                            1
                        })
                    })
                    .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?,
                DataValue::Binary(bytes) => bytes
                    .len()
                    .checked_add(2)
                    .and_then(|n| n.checked_div(3))
                    .and_then(|n| n.checked_mul(4))
                    .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?,
                DataValue::Bits(bits) => bits
                    .iter()
                    .try_fold(bits.len().saturating_sub(1), |accent, s| {
                        accent.checked_add(s.len())
                    })
                    .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?,
                _ => 128,
            };
            size = size
                .checked_add(val)
                .ok_or_else(|| limit_error("fichier", EXPORT_FILE_MAX_BYTES))?;
        }
        if size > EXPORT_FILE_MAX_BYTES {
            return Err(limit_error("fichier", EXPORT_FILE_MAX_BYTES));
        }
    }
    Ok(size)
}

/// Dossier des fichiers d'équipements.
pub const DEVICES_FOLDER: &str = "equipements";

/// Dossier des fichiers de services.
pub const SERVICES_FOLDER: &str = "services";

/// Fichier d'indice du dernier export.
pub const METADATA_FILE: &str = ".nos-export";

/// Branche d'export par défaut.
pub const BRANCH_DEFAULT: &str = "nos-config";

/// Préfixe de la ligne du message qui porte le numéro de commit du magasin.
pub const LINE_COMMIT: &str = "nos-commit: ";

/// Préfixe de la ligne qui porte l'identifiant de transaction.
pub const LINE_TRANSACTION: &str = "nos-transaction: ";

/// Préfixe de la ligne qui porte l'identifiant de trace.
pub const LINE_TRACE: &str = "nos-trace: ";

fn extract_number(message: &[u8]) -> Result<Option<CommitNumber>, GitError> {
    let text = std::str::from_utf8(message).map_err(|_| GitError::Read {
        message: "message de commit non UTF-8".to_owned(),
    })?;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix(LINE_COMMIT) {
            return value
                .parse::<u64>()
                .map(CommitNumber)
                .map(Some)
                .map_err(|_| GitError::Read {
                    message: "numéro nos-commit invalide".to_owned(),
                });
        }
    }
    Ok(None)
}

fn read_internal_branch(export: &ExportGit, branch: &str) -> Result<DisposeFiles, GitError> {
    let repo = gix::open(&export._config.repository).map_err(git_error)?;
    let reference = format!("refs/heads/{branch}");
    let Some(mut r) = repo
        .try_find_reference(reference.as_str())
        .map_err(git_error)?
    else {
        return Err(GitError::AbsentBranch {
            branch: branch.to_owned(),
        });
    };
    let commit = r.peel_to_commit().map_err(git_error)?;
    let tree = commit.tree().map_err(git_error)?;
    let mut output = DisposeFiles::default();
    let mut total = 0usize;
    let mut stack = vec![(tree, String::new())];
    while let Some((tree, path_prefix)) = stack.pop() {
        for entry in tree.decode().map_err(git_error)?.entries.iter() {
            let name = std::str::from_utf8(entry.filename).map_err(|_| GitError::Read {
                message: "nom de fichier Git non UTF-8".to_owned(),
            })?;
            let path = if path_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{path_prefix}/{name}")
            };
            if entry.mode.kind() == gix::objs::tree::EntryKind::Tree {
                stack.push((
                    repo.find_object(entry.oid.to_owned())
                        .map_err(git_error)?
                        .try_into_tree()
                        .map_err(git_error)?,
                    path,
                ));
                continue;
            }
            if path == METADATA_FILE {
                let blob = repo
                    .find_object(entry.oid.to_owned())
                    .map_err(git_error)?
                    .try_into_blob()
                    .map_err(git_error)?;
                let content = std::str::from_utf8(blob.data.as_ref())
                    .map_err(|_| invalid_path(&path, "métadonnée non UTF-8"))?;
                let canonical_form = content
                    .strip_prefix("version=1\n")
                    .and_then(|s| s.strip_prefix("commit="))
                    .and_then(|s| s.strip_suffix('\n'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|n| format!("version=1\ncommit={n}\n"));
                if canonical_form.as_deref() != Some(content) {
                    return Err(invalid_path(&path, "format .nos-export invalide"));
                }
                continue;
            }
            let components: Vec<_> = path.split('/').collect();
            let valid_config = (components.len() == 2
                && components[0] == "equipements"
                && components[1].ends_with(".xml")
                && components[1].len() > 4)
                || (components.len() == 3
                    && components[0] == "services"
                    && !components[1].is_empty()
                    && components[2].ends_with(".xml")
                    && components[2].len() > 4);
            if !valid_config {
                return Err(invalid_path(
                    &path,
                    "fichier hors arborescence autorisée",
                ));
            }
            if output.files.len() >= BRANCH_FILES_MAX {
                return Err(limit_error("fichiers", BRANCH_FILES_MAX));
            }
            let blob = repo
                .find_object(entry.oid.to_owned())
                .map_err(git_error)?
                .try_into_blob()
                .map_err(git_error)?;
            if blob.data.len() > BRANCH_FILE_MAX_BYTES {
                return Err(limit_error("fichier", BRANCH_FILE_MAX_BYTES));
            }
            total = total
                .checked_add(blob.data.len())
                .ok_or_else(|| limit_error("total", BRANCH_MAX_BYTES))?;
            if total > BRANCH_MAX_BYTES {
                return Err(limit_error("total", BRANCH_MAX_BYTES));
            }
            output.files.insert(path, blob.data.to_vec());
        }
    }
    Ok(output)
}

/// Longueur maximale d'un composant encodé (octets).
pub const COMPONENT_MAX: usize = 255;

/// Nombre maximal de fichiers suivis par lecture de branche.
pub const BRANCH_FILES_MAX: usize = 20_000;

/// Taille maximale d'un fichier lu dans une branche, contrôlée avant allocation.
pub const BRANCH_FILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Taille totale maximale d'une branche importée, contrôlée avant lecture complète.
pub const BRANCH_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Nombre maximal de fichiers acceptés dans une préparation d'export.
pub const EXPORT_FILES_MAX: usize = 20_000;

/// Taille maximale d'un fichier produit par une préparation d'export.
pub const EXPORT_FILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Taille totale maximale d'une préparation d'export.
pub const EXPORT_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Encode un composant de chemin : octets hors `[A-Za-z0-9._-]` écrits `%XX` (hexadécimal
/// majuscule). Pure. Le refus de `.`, `..`, du vide et des composants trop longs est fait par
/// [`DisposeFiles::prepare`].
///
/// ```
/// assert_eq!(nos_store::git_export::encode_component("l3vpn"), "l3vpn");
/// assert_eq!(nos_store::git_export::encode_component("é"), "%C3%A9");
/// ```
pub fn encode_component(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for o in text.bytes() {
        if o.is_ascii_alphanumeric() || o == b'.' || o == b'_' || o == b'-' {
            output.push(char::from(o));
        } else {
            output.push_str(&format!("%{o:02X}"));
        }
    }
    output
}

/// Chemin relatif du fichier d'un équipement : `devices/<name>.xml`.
///
/// ```
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let id = nos_store::engine::DeviceId::new("r1")?;
/// assert_eq!(nos_store::git_export::device_file_path(&id), "equipements/r1.xml");
/// # Ok(()) }
/// ```
pub fn device_file_path(device: &DeviceId) -> String {
    format!("{DEVICES_FOLDER}/{device}.xml")
}

/// Identifiant d'une instance de service.
///
/// ```
/// use nos_store::git_export::IdService;
/// let s = IdService { type_service: "l3vpn".to_owned(), instance: "v1".to_owned() };
/// assert_eq!(s.file_path(), "services/l3vpn/v1.xml");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdService {
    /// Type (nom du point de service).
    pub type_service: String,
    /// Clé de l'instance, en texte.
    pub instance: String,
}

impl IdService {
    /// Chemin relatif : `services/<type encodé>/<instance encodée>.xml`.
    pub fn file_path(&self) -> String {
        format!(
            "{SERVICES_FOLDER}/{}/{}.xml",
            encode_component(&self.type_service),
            encode_component(&self.instance)
        )
    }
}

/// Contenu à exporter. `None` = retiré (le fichier est supprimé).
#[derive(Clone, Default)]
pub struct ConfigTree {
    /// Configs d'équipements.
    pub devices: BTreeMap<DeviceId, Option<DataTree>>,
    /// Données d'instances de services.
    pub services: BTreeMap<IdService, Option<DataTree>>,
}

impl std::fmt::Debug for ConfigTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArbreConfig")
            .field("equipements", &self.devices.len())
            .field("services", &self.services.len())
            .finish()
    }
}

/// Ce que donne un commit du magasin à exporter.
#[derive(Clone)]
pub struct SnapshotConfig {
    /// Commit du magasin.
    pub commit: CommitNumber,
    /// Heure du commit (date du commit Git).
    pub timestamp: Timestamp,
    /// Identifiant de transaction, si connu.
    pub transaction: Option<String>,
    /// Identifiant de trace, si connu.
    pub trace: Option<String>,
    /// Ce qui a changé (ou tout, pour un premier export).
    pub tree: ConfigTree,
}

impl std::fmt::Debug for SnapshotConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstantaneConfig")
            .field("commit", &self.commit)
            .field("horodatage", &self.timestamp)
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("arbre", &self.tree)
            .finish()
    }
}

/// Fichiers exacts à écrire et à supprimer (chemins relatifs, triés).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DisposeFiles {
    /// Fichiers écrits : chemin relatif → octets.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Fichiers supprimés.
    pub deleted_items: BTreeSet<String>,
}

impl std::fmt::Debug for DisposeFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisposeFichiers")
            .field("fichiers", &self.files.len())
            .field("supprimes", &self.deleted_items.len())
            .finish()
    }
}

impl DisposeFiles {
    /// Calcule les fichiers : vérifie les nombres et tailles prévisibles avant sérialisation ou
    /// allocation, encode XML canonique, masque, puis contrôle qu'aucune feuille sensible n'a gardé
    /// sa valeur. Au plus [`EXPORT_FILES_MAX`] fichiers, [`EXPORT_FILE_MAX_BYTES`] par
    /// fichier et [`EXPORT_MAX_BYTES`] au total. Pure et déterministe.
    ///
    /// # Erreurs
    ///
    /// `InvalidPath` (composant vide, `.`, `..`, plus de [`COMPONENT_MAX`] octets),
    /// `LimitExceeded` (plafond par nombre/fichier/total avant sérialisation ou allocation),
    /// `SecretDetected`, `Encoding`.
    ///
    /// ```no_run
    /// # use nos_store::git_export::*;
    /// # use nos_store::audit::MaskingRules;
    /// # fn exemple(a: &ConfigTree) -> Result<(), nos_store::errors::GitError> {
    /// let d = DisposeFiles::prepare(a, &MaskingRules::by_default())?;
    /// for path in d.files.keys() { println!("{chemin}"); }
    /// # Ok(()) }
    /// ```
    pub fn prepare(
        tree: &ConfigTree,
        masking: &MaskingRules,
    ) -> Result<DisposeFiles, GitError> {
        let paths = tree
            .devices
            .len()
            .checked_add(tree.services.len())
            .ok_or_else(|| limit_error("chemins", EXPORT_FILES_MAX))?;
        if paths > EXPORT_FILES_MAX {
            return Err(limit_error("chemins", EXPORT_FILES_MAX));
        }
        let mut estimated_total = 0usize;
        for (id, config) in &tree.devices {
            let path = device_file_path(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(invalid_path(&path, "nom d'équipement réservé"));
            }
            if let Some(config) = config {
                estimated_total = estimated_total
                    .checked_add(xml_bound_size(config)?)
                    .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
            }
        }
        for (id, config) in &tree.services {
            let path = id.file_path();
            for (piece, name) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                if piece.is_empty()
                    || piece == "."
                    || piece == ".."
                    || encode_component(piece).len() > COMPONENT_MAX
                {
                    return Err(invalid_path(
                        &path,
                        &format!("composant de {name} invalide"),
                    ));
                }
            }
            if let Some(config) = config {
                estimated_total = estimated_total
                    .checked_add(xml_bound_size(config)?)
                    .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
            }
        }
        if estimated_total > EXPORT_MAX_BYTES {
            return Err(limit_error("total", EXPORT_MAX_BYTES));
        }
        let mut outputs = DisposeFiles::default();
        let mut total = 0usize;
        for (id, value) in &tree.devices {
            let path = device_file_path(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(invalid_path(&path, "nom d'équipement réservé"));
            }
            match value {
                None => {
                    outputs.deleted_items.insert(path);
                }
                Some(config) => {
                    let estimation = xml_bound_size(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    let bytes = xml_tree(config, masking, &path)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(bytes.len()))
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    outputs.files.insert(path, bytes);
                }
            }
        }
        for (id, value) in &tree.services {
            let path = id.file_path();
            for (piece, name) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                let code = encode_component(piece);
                if piece.is_empty() || piece == "." || piece == ".." || code.len() > COMPONENT_MAX {
                    return Err(invalid_path(
                        &path,
                        &format!("composant de {name} invalide"),
                    ));
                }
            }
            match value {
                None => {
                    outputs.deleted_items.insert(path);
                }
                Some(config) => {
                    let estimation = xml_bound_size(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    let bytes = xml_tree(config, masking, &path)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(bytes.len()))
                        .ok_or_else(|| limit_error("total", EXPORT_MAX_BYTES))?;
                    if total > EXPORT_MAX_BYTES {
                        return Err(limit_error("total", EXPORT_MAX_BYTES));
                    }
                    outputs.files.insert(path, bytes);
                }
            }
        }
        if outputs.files.len() + outputs.deleted_items.len() > EXPORT_FILES_MAX {
            return Err(limit_error("chemins", EXPORT_FILES_MAX));
        }
        Ok(outputs)
    }
}

/// Réglages de l'export.
///
/// ```
/// use nos_store::git_export::ConfigExportGit;
/// let c = ConfigExportGit::new_value("/var/lib/nos/config-git".into());
/// assert_eq!(c.branch, "nos-config");
/// assert_eq!(c.capability_queue, 1024);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigExportGit {
    /// Dossier du dépôt (créé s'il n'existe pas).
    pub repository: PathBuf,
    /// Branche d'export.
    pub branch: String,
    /// Règles de masquage.
    pub masking: MaskingRules,
    /// Capacité de la file (1 à 65 536).
    pub capability_queue: usize,
    /// Nom du committeur (le serveur).
    pub committer_name: String,
    /// Courriel du committeur.
    pub committer_email: String,
}

impl std::fmt::Debug for ConfigExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .field("masquage", &"[EXPURGE]")
            .field("capacite_file", &self.capability_queue)
            .field("identite_commit_configuree", &true)
            .finish()
    }
}

impl ConfigExportGit {
    /// Réglages par défaut pour ce dépôt.
    pub fn new_value(repository: PathBuf) -> ConfigExportGit {
        ConfigExportGit {
            repository,
            branch: BRANCH_DEFAULT.to_owned(),
            masking: MaskingRules::by_default(),
            capability_queue: 1024,
            committer_name: "nos-server".to_owned(),
            committer_email: "nos-server@localhost".to_owned(),
        }
    }
}

/// Résultat de l'export d'un commit.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Commit du magasin exporté.
    pub commit_nos: CommitNumber,
    /// Identifiant (hexadécimal) du commit Git ; `None` : aucun fichier changé, pas de commit.
    pub commit_git: Option<String>,
    /// Fichiers écrits ou supprimés, triés.
    pub modified_files: Vec<String>,
}

impl std::fmt::Debug for ExportReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportExport")
            .field("commit_nos", &self.commit_nos)
            .field("commit_git_present", &self.commit_git.is_some())
            .field("fichiers_modifies", &self.modified_files.len())
            .finish()
    }
}

/// Source des commits à exporter (fournie par le serveur, au-dessus du magasin et des schémas).
pub trait SnapshotSource: Send + Sync {
    /// Dernier commit du magasin (`None` : magasin vide).
    ///
    /// # Erreurs
    ///
    /// [`GitError::Source`].
    fn last_commit(&self) -> Result<Option<CommitNumber>, GitError>;

    /// Contenu du commit `number_value` (changements de ce commit, avec auteur et message).
    ///
    /// # Erreurs
    ///
    /// [`GitError::Source`].
    fn snapshot(
        &self,
        number_value: CommitNumber,
    ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError>;
}

/// Observateur appelé par l'export (mesures ; les tests y simulent une écriture lente).
pub trait ExportObserver: Send + Sync {
    /// Appelé juste avant d'écrire le commit Git de `commit`.
    fn before_write(&self, commit: CommitNumber);
}

/// L'export synchrone. `Send + Sync`.
///
/// ```no_run
/// use nos_store::git_export::{ConfigExportGit, ExportGit};
/// # fn exemple() -> Result<(), nos_store::errors::GitError> {
/// let export = ExportGit::new(ConfigExportGit::new_value("/tmp/depot".into()))?;
/// println!("{:?}", export.last_exported()?);
/// # Ok(()) }
/// ```
pub struct ExportGit {
    _config: ConfigExportGit,
    observer: Option<Arc<dyn ExportObserver>>,
}

impl std::fmt::Debug for ExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .finish()
    }
}

const _: fn() = || {
    fn requires_send_sync<T: Send + Sync>() {}
    requires_send_sync::<ExportGit>();
};

impl ExportGit {
    /// Ouvre (ou crée, sans `remote`) le dépôt.
    ///
    /// # Erreurs
    ///
    /// `InvalidRepository`, `AbsentBranch` (dépôt non vide sans la branche).
    ///
    /// ```no_run
    /// # fn exemple() -> Result<(), nos_store::errors::GitError> {
    /// let _e = nos_store::git_export::ExportGit::new(nos_store::git_export::ConfigExportGit::new_value("d".into()))?;
    /// # Ok(()) }
    /// ```
    pub fn new(config: ConfigExportGit) -> Result<ExportGit, GitError> {
        if !(1..=65_536).contains(&config.capability_queue) {
            return Err(limit_error("capacite_file", 65_536));
        }
        if !config.repository.join(".git").exists() {
            fs::create_dir_all(&config.repository).map_err(git_error)?;
            gix::init(&config.repository).map_err(git_error)?;
        }
        let repo = gix::open(&config.repository).map_err(|e| GitError::InvalidRepository {
            path: config.repository.clone(),
            reason: format!("dépôt local illisible: {e}"),
        })?;
        let refname = format!("refs/heads/{}", config.branch);
        if repo
            .try_find_reference(refname.as_str())
            .map_err(git_error)?
            .is_none()
        {
            let refs = repo.references().map_err(git_error)?;
            let mut any = false;
            for r in refs.all().map_err(git_error)? {
                if r.is_ok() {
                    any = true;
                    break;
                }
            }
            if any {
                return Err(GitError::AbsentBranch {
                    branch: config.branch,
                });
            }
        }
        Ok(ExportGit {
            _config: config,
            observer: None,
        })
    }

    /// Les réglages.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) { let _ = &e.config().branch; }
    /// ```
    pub fn config(&self) -> &ConfigExportGit {
        &self._config
    }

    /// Ajoute un observateur.
    ///
    /// ```no_run
    /// # fn exemple(e: nos_store::git_export::ExportGit, o: std::sync::Arc<dyn nos_store::git_export::ExportObserver>) {
    /// let _e = e.with_observer(o);
    /// # }
    /// ```
    pub fn with_observer(mut self, observer: Arc<dyn ExportObserver>) -> ExportGit {
        self.observer = Some(observer);
        self
    }

    /// Exporte un commit : un commit Git (auteur = `actor.user`, date = horodatage, message
    /// puis lignes `nos-commit:`, `nos-transaction:`, `nos-trace:`). Aucun fichier changé : aucun
    /// commit Git.
    ///
    /// # Erreurs
    ///
    /// `Repository`, `Conflict`, `Write`, `SecretDetected`, `Locked`, `InvalidPath`, `Encoding`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit, i: &nos_store::git_export::SnapshotConfig, a: &nos_store::audit::ActorIdentity) -> Result<(), nos_store::errors::GitError> {
    /// let r = e.export(i, a, "deploy vpn")?;
    /// println!("{:?}", r.commit_git);
    /// # Ok(()) }
    /// ```
    pub fn export(
        &self,
        snapshot: &SnapshotConfig,
        actor: &ActorIdentity,
        message: &str,
    ) -> Result<ExportReport, GitError> {
        let dispose = DisposeFiles::prepare(&snapshot.tree, &self._config.masking)?;
        let repo = gix::open(&self._config.repository).map_err(git_error)?;
        let lock = repo.git_dir().join("index.lock");
        if lock.exists() {
            return Err(GitError::Locked { path: lock });
        }
        let reference = format!("refs/heads/{}", self._config.branch);
        let head = repo
            .try_find_reference(reference.as_str())
            .map_err(git_error)?;
        let parent = match head {
            Some(mut r) => {
                let commit = r.peel_to_commit().map_err(git_error)?;
                let number_value = extract_number(commit.message_raw().map_err(git_error)?.as_ref())?;
                if number_value.is_none() || self.last_exported()? != number_value {
                    return Err(GitError::Conflict {
                        branch: self._config.branch.clone(),
                    });
                }
                Some(commit)
            }
            None => None,
        };
        if dispose.files.is_empty() && dispose.deleted_items.is_empty() {
            return Ok(ExportReport {
                commit_nos: snapshot.commit,
                commit_git: None,
                modified_files: Vec::new(),
            });
        }
        if let Some(observation) = &self.observer {
            observation.before_write(snapshot.commit);
        }
        let mut editor = match &parent {
            Some(c) => c.tree().map_err(git_error)?.edit().map_err(git_error)?,
            None => repo.empty_tree().edit().map_err(git_error)?,
        };
        let mut modified_files = Vec::new();
        for (path, bytes) in &dispose.files {
            let blob = repo
                .write_object(gix::objs::Blob {
                    data: bytes.clone(),
                })
                .map_err(git_error)?;
            editor
                .to_cursor()
                .upsert(
                    path.as_str(),
                    gix::objs::tree::EntryKind::Blob,
                    blob.detach(),
                )
                .map_err(git_error)?;
            modified_files.push(path.clone());
        }
        for path in &dispose.deleted_items {
            if editor.to_cursor().get(path.as_str()).is_some() {
                editor
                    .to_cursor()
                    .remove(path.as_str())
                    .map_err(git_error)?;
                modified_files.push(path.clone());
            }
        }
        let meta_content = format!("version=1\ncommit={}\n", snapshot.commit.0).into_bytes();
        let blob = repo
            .write_object(gix::objs::Blob { data: meta_content })
            .map_err(git_error)?;
        editor
            .to_cursor()
            .upsert(
                METADATA_FILE,
                gix::objs::tree::EntryKind::Blob,
                blob.detach(),
            )
            .map_err(git_error)?;
        let tree = editor.write().map_err(git_error)?.detach();
        let mut text = message.to_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("{LINE_COMMIT}{}\n", snapshot.commit.0));
        if let Some(txn) = &snapshot.transaction {
            text.push_str(&format!("{LINE_TRANSACTION}{txn}\n"));
        }
        if let Some(trace) = &snapshot.trace {
            text.push_str(&format!("{LINE_TRACE}{trace}\n"));
        }
        let timestamp = i64::try_from(snapshot.timestamp.0 / 1000).unwrap_or(i64::MAX);
        use gix::bstr::ByteSlice;
        let author_time = format!("{timestamp} +0000");
        let committer_time = author_time.clone();
        let author_name = actor.user.as_bytes().as_bstr();
        let author_email = "nos@localhost".as_bytes().as_bstr();
        let committer_name = self._config.committer_name.as_bytes().as_bstr();
        let committer_email = self._config.committer_email.as_bytes().as_bstr();
        let author = gix::actor::SignatureRef {
            name: author_name,
            email: author_email,
            time: &author_time,
        };
        let committer = gix::actor::SignatureRef {
            name: committer_name,
            email: committer_email,
            time: &committer_time,
        };
        let parents: Vec<_> = parent.iter().map(|p| p.id().detach()).collect();
        let commit = repo
            .commit_as(committer, author, reference, text, tree, parents)
            .map_err(|e| {
                if lock.exists() {
                    GitError::Locked {
                        path: lock.clone(),
                    }
                } else {
                    GitError::Write {
                        message: format!("écriture locale du commit impossible: {e}"),
                    }
                }
            })?;
        modified_files.sort();
        Ok(ExportReport {
            commit_nos: snapshot.commit,
            commit_git: Some(commit.detach().to_string()),
            modified_files,
        })
    }

    /// Derniers exports d'une branche (défaut : celle de l'export), du plus récent au plus ancien,
    /// au plus `limit`.
    ///
    /// # Erreurs
    ///
    /// `Repository`, `Read`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let _r = e.list_entries(None, 10)?;
    /// # Ok(()) }
    /// ```
    pub fn list_entries(
        &self,
        branch: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExportReport>, GitError> {
        if limit == 0 {
            return Err(limit_error("limite", BRANCH_FILES_MAX));
        }
        let repo = gix::open(&self._config.repository).map_err(git_error)?;
        let refname = format!("refs/heads/{}", branch.unwrap_or(&self._config.branch));
        let Some(mut commit) = repo
            .try_find_reference(refname.as_str())
            .map_err(git_error)?
        else {
            return Ok(Vec::new());
        };
        let mut output = Vec::new();
        let mut commit = commit.peel_to_commit().map_err(git_error)?;
        loop {
            let msg = commit.message_raw().map_err(git_error)?;
            let Some(number_value) = extract_number(msg.as_ref())? else {
                break;
            };
            output.push(ExportReport {
                commit_nos: number_value,
                commit_git: Some(commit.id().to_string()),
                modified_files: Vec::new(),
            });
            if output.len() >= limit {
                break;
            }
            let Some(parent) = commit.parent_ids().next() else {
                break;
            };
            commit = parent
                .object()
                .map_err(git_error)?
                .try_into_commit()
                .map_err(git_error)?;
        }
        Ok(output)
    }

    /// Dernier commit du magasin exporté (ligne `nos-commit:` de la tête de la branche).
    ///
    /// # Erreurs
    ///
    /// `Repository`, `Read`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let _n = e.last_exported()?;
    /// # Ok(()) }
    /// ```
    pub fn last_exported(&self) -> Result<Option<CommitNumber>, GitError> {
        Ok(self.list_entries(None, 1)?.first().map(|r| r.commit_nos))
    }

    /// Exporte, dans l'ordre, chaque commit après [`ExportGit::last_exported`] jusqu'au dernier
    /// de la source ; s'arrête à la première erreur (ni trou, ni doublon).
    ///
    /// # Erreurs
    ///
    /// Celles d'[`ExportGit::export`], `Source`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit, s: &dyn nos_store::git_export::SnapshotSource) -> Result<(), nos_store::errors::GitError> {
    /// let r = e.catch_up(s)?;
    /// println!("{} commit(s) exporté(s)", r.len());
    /// # Ok(()) }
    /// ```
    pub fn catch_up(
        &self,
        source: &dyn SnapshotSource,
    ) -> Result<Vec<ExportReport>, GitError> {
        let last = source.last_commit()?;
        let Some(last) = last else {
            return Ok(Vec::new());
        };
        let start = self.last_exported()?.map_or(1, |n| n.0.saturating_add(1));
        if start > last.0 {
            return Ok(Vec::new());
        }
        let mut results = Vec::new();
        for n in start..=last.0 {
            let (snapshot, actor, message) = source.snapshot(CommitNumber(n))?;
            results.push(self.export(&snapshot, &actor, &message)?);
        }
        Ok(results)
    }

    /// Fichiers `devices/` et `services/` d'une autre branche locale (propositions, WP720),
    /// ainsi que la métadonnée canonique `.nos-export` qui est validée et ignorée. Tout autre
    /// fichier est refusé. Les bornes s'appliquent aux seuls fichiers de configuration.
    /// Refuse avant allocation si elle contient plus de [`BRANCH_FILES_MAX`] fichiers, si un
    /// fichier dépasse [`BRANCH_FILE_MAX_BYTES`] ou si le total dépasse
    /// [`BRANCH_MAX_BYTES`].
    ///
    /// # Erreurs
    ///
    /// `AbsentBranch`, `Read`, `InvalidPath` (fichier hors des dossiers autorisés ou
    /// métadonnée invalide), `LimitExceeded`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::errors::GitError> {
    /// let d = e.read_branch("proposition-42")?;
    /// println!("{} fichier(s)", d.files.len());
    /// # Ok(()) }
    /// ```
    pub fn read_branch(&self, branch: &str) -> Result<DisposeFiles, GitError> {
        read_internal_branch(self, branch)
    }
}

/// File bornée qui exporte en tâche de fond (`tokio`). `submit` ne bloque jamais.
///
/// ```no_run
/// # async fn exemple(e: std::sync::Arc<nos_store::git_export::ExportGit>, s: std::sync::Arc<dyn nos_store::git_export::SnapshotSource>) -> Result<(), nos_store::errors::GitError> {
/// use nos_store::git_export::GitFileExport;
/// let file = GitFileExport::start(e, s)?;
/// file.submit(nos_store::engine::CommitNumber(7))?;
/// file.stop().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct GitFileExport {
    sender: tokio::sync::mpsc::Sender<Option<CommitNumber>>,
    delay: Arc<std::sync::atomic::AtomicU64>,
    task: tokio::task::JoinHandle<Result<(), GitError>>,
}

impl GitFileExport {
    /// Lance la tâche (dans le runtime `tokio` courant) ; elle commence par `catch_up`.
    ///
    /// # Erreurs
    ///
    /// `QueueStopped` (pas de runtime).
    pub fn start(
        export: Arc<ExportGit>,
        source: Arc<dyn SnapshotSource>,
    ) -> Result<GitFileExport, GitError> {
        tokio::runtime::Handle::try_current().map_err(|_| GitError::QueueStopped)?;
        let (sender, mut receveur) =
            tokio::sync::mpsc::channel::<Option<CommitNumber>>(export._config.capability_queue);
        let delay = Arc::new(AtomicU64::new(0));
        let task_delay = Arc::clone(&delay);
        let bootstrap_export = Arc::clone(&export);
        let bootstrap_source = Arc::clone(&source);
        let bootstrap = tokio::task::spawn_blocking(move || {
            bootstrap_export.catch_up(bootstrap_source.as_ref())
        });
        let task = tokio::spawn(async move {
            bootstrap.await.map_err(|_| GitError::QueueStopped)??;
            while let Some(signal) = receveur.recv().await {
                let stop = signal.is_none();
                let export = Arc::clone(&export);
                let source = Arc::clone(&source);
                let outcome =
                    tokio::task::spawn_blocking(move || export.catch_up(source.as_ref()))
                        .await
                        .map_err(|_| GitError::QueueStopped)??;
                let _ = outcome;
                task_delay.store(0, Ordering::Relaxed);
                if stop {
                    break;
                }
            }
            Ok(())
        });
        Ok(GitFileExport {
            sender,
            delay,
            task,
        })
    }

    /// Signale un commit à exporter, sans attendre. File pleine : le numéro est oublié et la tâche
    /// rattrapera (rien n'est perdu).
    ///
    /// # Erreurs
    ///
    /// `QueueStopped`.
    pub fn submit(&self, commit: CommitNumber) -> Result<(), GitError> {
        match self.sender.try_send(Some(commit)) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.delay.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(GitError::QueueStopped),
        }
    }

    /// Nombre de commits en retard (mesure `nos_git_retard_commits`).
    pub fn delay(&self) -> u64 {
        self.delay.load(Ordering::Relaxed)
    }

    /// Vide la file, rattrape, puis arrête la tâche.
    ///
    /// # Erreurs
    ///
    /// La dernière erreur d'export, ou `QueueStopped`.
    pub async fn stop(self) -> Result<(), GitError> {
        self.sender
            .send(None)
            .await
            .map_err(|_| GitError::QueueStopped)?;
        self.task.await.map_err(|_| GitError::QueueStopped)??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

    const SCHEMA_TEST: &str = r#"module git-export-unit {
      yang-version 1.1; namespace "urn:nos:test:git-export-unit"; prefix geu;
      container systeme { leaf nom-hote { type string; } leaf mot-de-passe { type string; } }
    }"#;

    fn schema_test() -> Arc<YangContext> {
        static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(SCHEMA.get_or_init(|| {
            let builder = ContextBuilder::new()
                .add_module_text(SCHEMA_TEST, FormatSource::Yang)
                .expect("schéma unitaire intégré valide");
            Arc::new(
                builder
                    .compile()
                    .expect("compilation du schéma unitaire"),
            )
        }))
    }

    fn config_test() -> DataTree {
        config_test_with_name("routeur-1")
    }

    fn config_test_with_name(host_name: &str) -> DataTree {
        let mut config = DataTree::new(schema_test());
        let name = DataPath::parse("/git-export-unit:systeme/nom-hote")
            .expect("chemin YANG valide");
        let secret = DataPath::parse("/git-export-unit:systeme/mot-de-passe")
            .expect("chemin YANG valide");
        config
            .define_text(&name, host_name)
            .expect("valeur texte valide");
        config
            .define_text(&secret, "mot-de-passe-secret")
            .expect("valeur secrète valide");
        config
    }

    fn actor_test() -> ActorIdentity {
        ActorIdentity {
            user: "utilisateur-test".to_owned(),
            listener: crate::audit::EntryListener::Internal,
            source_address: None,
            session: None,
        }
    }

    struct TemporaryRepository(PathBuf);

    impl TemporaryRepository {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let number_value = NEXT.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!(
                "nos-wp719-unitaire-{}-{number_value}",
                std::process::id()
            )))
        }
    }

    impl Drop for TemporaryRepository {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn snapshot_test(commit: u64, host_name: &str) -> SnapshotConfig {
        let id = DeviceId::new("routeur-1").expect("identifiant valide");
        SnapshotConfig {
            commit: CommitNumber(commit),
            timestamp: Timestamp(1_700_000_000_000 + commit),
            transaction: Some(format!("txn-{commit}")),
            trace: None,
            tree: ConfigTree {
                devices: [(id, Some(config_test_with_name(host_name)))].into(),
                ..ConfigTree::default()
            },
        }
    }

    struct SourceTest {
        snapshots: BTreeMap<u64, SnapshotConfig>,
    }

    impl SnapshotSource for SourceTest {
        fn last_commit(&self) -> Result<Option<CommitNumber>, GitError> {
            Ok(self
                .snapshots
                .keys()
                .next_back()
                .copied()
                .map(CommitNumber))
        }

        fn snapshot(
            &self,
            number_value: CommitNumber,
        ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError> {
            self.snapshots
                .get(&number_value.0)
                .cloned()
                .map(|snapshot| (snapshot, actor_test(), "mise à jour".to_owned()))
                .ok_or_else(|| GitError::Source {
                    message: "instantané de test absent".to_owned(),
                })
        }
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn extraction_commit_number_valid_and_invalid() {
        assert_eq!(
            extract_number(b"msg\nnos-commit: 42\n"),
            Ok(Some(CommitNumber(42)))
        );
        assert_eq!(extract_number(b"msg sans index\n"), Ok(None));
        assert!(extract_number(b"nos-commit: x\n").is_err());
    }

    #[test]
    fn export_list_and_read_persisted_branch() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("création du dépôt local");
        let report = export
            .export(
                &snapshot_test(1, "routeur-1"),
                &actor_test(),
                "premier export",
            )
            .expect("export local");

        assert!(report.commit_git.is_some());
        assert_eq!(
            export.last_exported().expect("dernier commit"),
            Some(CommitNumber(1))
        );
        assert_eq!(export.list_entries(None, 1).expect("historique").len(), 1);
        let branch = export
            .read_branch(&export.config().branch)
            .expect("lecture branche");
        assert!(branch.files.contains_key("equipements/routeur-1.xml"));
        assert!(!branch.files.contains_key(METADATA_FILE));
    }

    #[test]
    fn catch_up_exported_instants_in_order() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("création du dépôt local");
        let source = SourceTest {
            snapshots: [
                (1, snapshot_test(1, "routeur-1")),
                (2, snapshot_test(2, "routeur-2")),
            ]
            .into(),
        };

        let reports = export.catch_up(&source).expect("rattrapage complet");

        assert_eq!(
            reports.iter().map(|r| r.commit_nos).collect::<Vec<_>>(),
            [CommitNumber(1), CommitNumber(2)]
        );
        assert_eq!(
            export.last_exported().expect("tête rattrapée"),
            Some(CommitNumber(2))
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn service_path_encodes_components_and_rejects_traversals() {
        let service = IdService {
            type_service: "vpn/site a".to_owned(),
            instance: "site-1".to_owned(),
        };
        assert_eq!(
            service.file_path(),
            "services/vpn%2Fsite%20a/site-1.xml"
        );
        let invalid = IdService {
            type_service: "vpn".to_owned(),
            instance: "..".to_owned(),
        };
        let tree = ConfigTree {
            services: [(invalid, None)].into(),
            ..ConfigTree::default()
        };
        assert!(matches!(
            DisposeFiles::prepare(&tree, &MaskingRules::by_default()),
            Err(GitError::InvalidPath { .. })
        ));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn prepare_masks_sensitive_leaves_and_redacts_debug() {
        let id = DeviceId::new("routeur-1").expect("identifiant valide");
        let mut tree = ConfigTree::default();
        tree.devices.insert(id, Some(config_test()));
        let output = DisposeFiles::prepare(&tree, &MaskingRules::by_default())
            .expect("préparation XML");
        let xml =
            std::str::from_utf8(&output.files["equipements/routeur-1.xml"]).expect("XML UTF-8");
        assert!(xml.contains("***"));
        assert!(!xml.contains("mot-de-passe-secret"));
        assert!(!format!("{tree:?}").contains("mot-de-passe-secret"));
    }

    #[test]
    fn prepare_applies_path_patterns() {
        let id = DeviceId::new("routeur-1").expect("identifiant valide");
        let rules = MaskingRules {
            keywords: Vec::new(),
            path_patterns: vec!["**/nom-hote".to_owned()],
        };
        let tree = ConfigTree {
            devices: [(id, Some(config_test()))].into(),
            ..ConfigTree::default()
        };

        let output = DisposeFiles::prepare(&tree, &rules).expect("XML préparé");
        let xml =
            std::str::from_utf8(&output.files["equipements/routeur-1.xml"]).expect("XML UTF-8");

        assert!(xml.contains("***"));
        assert!(!xml.contains("routeur-1</"));
    }

    #[test]
    fn list_refused_null_limit_and_absent_branch_is_empty() {
        let directory = TemporaryRepository::new();
        let export = ExportGit::new(ConfigExportGit::new_value(directory.0.clone()))
            .expect("création du dépôt local");

        assert!(matches!(
            export.list_entries(None, 0),
            Err(GitError::LimitExceeded { .. })
        ));
        assert!(
            export
                .list_entries(Some("branche-inexistante"), 1)
                .expect("branche absente")
                .is_empty()
        );
        assert!(matches!(
            extract_number(&[0xff]),
            Err(GitError::Read { .. })
        ));
    }

    #[test]
    fn new_rejects_invalid_queue_capacity() {
        let directory = TemporaryRepository::new();
        let mut config = ConfigExportGit::new_value(directory.0.clone());
        config.capability_queue = 0;

        assert!(matches!(
            ExportGit::new(config),
            Err(GitError::LimitExceeded { .. })
        ));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn measure_prepare_near_path_and_byte_cap() {
        use std::time::Instant;

        let path =
            DataPath::parse("/git-export-unit:systeme/nom-hote").expect("chemin valide");
        let mut small = DataTree::new(schema_test());
        small.define_text(&path, "x").expect("valeur valide");
        let masked = MaskingRules::by_default();
        let small_prepared = DisposeFiles::prepare(
            &ConfigTree {
                services: [(
                    IdService {
                        type_service: "mesure".to_owned(),
                        instance: "0".to_owned(),
                    },
                    Some(small.clone()),
                )]
                .into(),
                ..ConfigTree::default()
            },
            &masked,
        )
        .expect("préparation de calibrage");
        let overhead = small_prepared
            .files
            .values()
            .next()
            .map_or(0, |b| b.len().saturating_sub(1));
        let target_by_file = EXPORT_MAX_BYTES.saturating_sub(64 * 1024) / EXPORT_FILES_MAX;
        let length = target_by_file.saturating_sub(overhead);
        let content = "x".repeat(length);
        let mut config = DataTree::new(schema_test());
        config
            .define_text(&path, &content)
            .expect("valeur sous la limite de la feuille");
        let mut tree = ConfigTree::default();
        for index in 0..EXPORT_FILES_MAX {
            tree.services.insert(
                IdService {
                    type_service: "mesure".to_owned(),
                    instance: index.to_string(),
                },
                Some(config.clone()),
            );
        }
        let start = Instant::now();
        let files =
            DisposeFiles::prepare(&tree, &masked).expect("préparation proche du plafond");
        let duration = start.elapsed();
        let total: usize = files.files.values().map(Vec::len).sum();
        eprintln!(
            "WP719 DisposeFichiers::preparer: {} chemins, {total} octets, {duration:?}",
            files.files.len()
        );
        assert_eq!(files.files.len(), EXPORT_FILES_MAX);
        assert!(total <= EXPORT_MAX_BYTES);
        assert!(total > EXPORT_MAX_BYTES - 128 * 1024);
    }
}
