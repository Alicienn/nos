//! Récupération des schémas des équipements : liste des modules, `get-schema` (RFC 6022) et
//! cache local.
//!
//! Le brief interdit de copier les modèles d'un constructeur dans le dépôt : ils se téléchargent
//! **depuis l'équipement** (`get-schema`) vers un répertoire de cache choisi par la configuration,
//! hors du dépôt. Ce module fournit :
//!
//! - [`list_schemas`] : la liste `/netconf-state/schemas` de l'équipement (RFC 6022 §2) ;
//! - [`download_schema`] : un module par `get-schema` (RFC 6022 §3.1) ;
//! - [`read_library`] : le jeu de modules de l'équipement (YANG library RFC 8525, sinon
//!   `modules-state` RFC 7895, complété par le `<hello>`) sous la forme d'un
//!   `nos_yang::library::ModuleSet` ;
//! - [`CacheSchemas`] : le cache, qui implémente `nos_yang::library::SourceModules` pour que
//!   `ContextBuilder::from_set` compile les modèles.
//!
//! Risque connu : un `import` sans `revision-date` peut être résolu à une autre révision que celle
//! que l'équipement utilise (point ouvert, voir la proposition).
//!
//! Chaîne d'appels de M5 : `read_library` → `DeviceProfile::apply_selection` →
//! `CacheSchemas::fill` → `ContextBuilder::from_set(set, cache).compile()`.
//!
//! ```no_run
//! use std::path::PathBuf;
//! use nos_connect::netconf_client::DeviceSession;
//! use nos_connect::schemas::{read_library, CacheSchemas};
//! use nos_yang::context::ContextBuilder;
//! # async fn exemple<S: DeviceSession>(session: &mut S) -> Result<(), Box<dyn std::error::Error>> {
//! let set = read_library(session).await?;
//! let mut cache = CacheSchemas::new(PathBuf::from("/var/cache/nos/modeles/pe1"))?;
//! cache.fill(session, &set).await?;
//! let _context = ContextBuilder::from_set(&set, &cache)?.compile()?;
//! # Ok(()) }
//! ```

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use nos_yang::library::{LibraryIdentifier, ModuleSet, SourceModules};
use nos_yang::context::{FormatSource, parse_module};
use nos_yang::errors::YangError;
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::errors::ConnectionError;
use crate::netconf_client::{CAP_MONITORING, Filter, DeviceSession};

/// Un schéma de la liste `/netconf-state/schemas` (RFC 6022 §2.1.3). Chaque version d'un module
/// est une entrée distincte.
///
/// ```
/// use nos_connect::schemas::RemoteSchema;
/// let s = RemoteSchema {
///     identifier: "ex-conf".to_owned(),
///     version: Some("2024-01-10".to_owned()),
///     format: "yang".to_owned(),
///     namespace: "urn:ex:conf".to_owned(),
///     locations: vec!["NETCONF".to_owned()],
/// };
/// assert!(s.is_yang());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSchema {
    /// `identifier` : nom du module.
    pub identifier: String,
    /// `version` : révision ; `None` si l'équipement la laisse vide.
    pub version: Option<String>,
    /// `format` : `yang`, `yin`... (le nom de l'identité, sans préfixe de module).
    pub format: String,
    /// `namespace`.
    pub namespace: String,
    /// `location` : `NETCONF` (get-schema) ou des URL. Les URL ne sont **jamais** suivies.
    pub locations: Vec<String>,
}

impl RemoteSchema {
    /// `true` si `format` vaut `yang`.
    pub fn is_yang(&self) -> bool {
        self.format == "yang"
    }
}

/// Lit `/netconf-state/schemas` par un `<get>` filtré (sous-arbre) : liste de tous les schémas
/// que l'équipement sert par `get-schema`, triée par identifiant puis version.
pub async fn list_schemas<S: DeviceSession>(
    session: &mut S,
) -> Result<Vec<RemoteSchema>, ConnectionError> {
    if !session.capabilities().monitoring {
        return Err(ConnectionError::AbsentCapability {
            capability: "ietf-netconf-monitoring".to_owned(),
        });
    }

    let filter = Filter::Subtree(
        format!("<netconf-state xmlns=\"{CAP_MONITORING}\"><schemas/></netconf-state>")
            .into_bytes(),
    );

    let response = session.read_state(Some(&filter)).await?;
    let mut list = parse_xml_schemas(&response)?;
    list.sort_by(|a, b| {
        a.identifier
            .cmp(&b.identifier)
            .then_with(|| a.version.cmp(&b.version))
    });
    Ok(list)
}

fn parse_xml_schemas(xml: &[u8]) -> Result<Vec<RemoteSchema>, ConnectionError> {
    let text = std::str::from_utf8(xml).map_err(|e| ConnectionError::XmlInvalid {
        reason: format!("UTF-8 invalide : {e}"),
    })?;

    if text.contains("<!DOCTYPE") {
        return Err(ConnectionError::XmlInvalid {
            reason: "déclaration <!DOCTYPE interdite".to_owned(),
        });
    }

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    let mut list = Vec::new();

    let mut in_schema = false;
    let mut field_current: Option<String> = None;
    let mut ongoing_text = String::new();

    let mut id_opt = None;
    let mut version_opt = None;
    let mut format_opt = None;
    let mut ns_opt = None;
    let mut locations = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let name = local.as_ref().to_owned();
                if name == "schema" {
                    in_schema = true;
                    id_opt = None;
                    version_opt = None;
                    format_opt = None;
                    ns_opt = None;
                    locations.clear();
                } else if in_schema {
                    field_current = Some(name);
                    ongoing_text.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_schema {
                    let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if in_schema {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ConnectionError::XmlInvalid {
                            reason: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    ongoing_text.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = e.local_name();
                let name = local.as_ref().to_owned();
                if name == "schema" {
                    in_schema = false;
                    let id = id_opt.take().ok_or_else(|| ConnectionError::XmlInvalid {
                        reason: "élément <identifier> manquant dans <schema>".to_owned(),
                    })?;
                    let format = format_opt
                        .take()
                        .ok_or_else(|| ConnectionError::XmlInvalid {
                            reason: "élément <format> manquant dans <schema>".to_owned(),
                        })?;
                    let space = ns_opt.take().ok_or_else(|| ConnectionError::XmlInvalid {
                        reason: "élément <namespace> manquant dans <schema>".to_owned(),
                    })?;

                    list.push(RemoteSchema {
                        identifier: id,
                        version: version_opt.take(),
                        format,
                        namespace: space,
                        locations: std::mem::take(&mut locations),
                    });
                } else if in_schema {
                    if let Some(field) = field_current.take() {
                        let txt = ongoing_text.trim().to_owned();
                        match field.as_str() {
                            "identifier" => id_opt = Some(txt),
                            "version" if !txt.is_empty() => version_opt = Some(txt),
                            "format" => format_opt = Some(txt),
                            "namespace" => ns_opt = Some(txt),
                            "location" if !txt.is_empty() => locations.push(txt),
                            _ => {}
                        }
                    }
                    ongoing_text.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ConnectionError::XmlInvalid {
                    reason: format!("erreur XML : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(list)
}

/// Télécharge le texte d'un module par `get-schema` (format `yang`).
pub async fn download_schema<S: DeviceSession>(
    session: &mut S,
    identifier: &str,
    version: Option<&str>,
) -> Result<String, ConnectionError> {
    if !session.capabilities().monitoring {
        return Err(ConnectionError::AbsentCapability {
            capability: "ietf-netconf-monitoring".to_owned(),
        });
    }

    session.obtain_schema(identifier, version, "yang").await
}

/// Plafond maximal du nombre de modules traités dans le cache (protection DoS contre les équipements hostiles).
pub const MODULE_CAP: usize = 4_096;

/// Plafond maximal d'octets cumulés de modèles YANG traités dans le cache (64 Mio, protection DoS).
pub const BYTES_CAP: usize = 64 * 1024 * 1024;

/// Lit le jeu de modules de l'équipement.
pub async fn read_library<S: DeviceSession>(
    session: &mut S,
) -> Result<ModuleSet, ConnectionError> {
    let caps = session.capabilities().clone();
    let mut library_read: Option<ModuleSet> = None;

    let attempts: Vec<&str> = match caps.library {
        Some(LibraryIdentifier::Rfc8525 { .. }) | None => {
            vec!["yang-library", "modules-state"]
        }
        Some(LibraryIdentifier::Rfc7895 { .. }) => vec!["modules-state"],
    };

    for attempt in attempts {
        let filter_xml = if attempt == "yang-library" {
            b"<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        } else {
            b"<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        };
        let filter = Filter::Subtree(filter_xml);

        match session.read_state(Some(&filter)).await {
            Ok(bytes) => {
                if !bytes.is_empty() {
                    match ModuleSet::from_library_xml(&bytes, "ietf-datastores:running")
                    {
                        Ok(j) => {
                            library_read = Some(j);
                            break;
                        }
                        Err(e) => {
                            tracing::debug!("échec décodage bibliotheque {attempt}: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                if let ConnectionError::Rpc { .. } = e.cause() {
                    tracing::debug!("erreur RPC lors de la lecture de {attempt}: {e}");
                } else {
                    return Err(e);
                }
            }
        }
    }

    let set_hello = ModuleSet::from_capabilities(&caps.all_of_them).map_err(ConnectionError::Schema);

    match (library_read, set_hello) {
        (Some(mut biblio), Ok(hello)) => {
            biblio
                .complete_with(&hello)
                .map_err(ConnectionError::Schema)?;
            Ok(biblio)
        }
        (Some(biblio), Err(_)) => Ok(biblio),
        (None, Ok(hello)) => Ok(hello),
        (None, Err(e)) => Err(e),
    }
}

/// Cache des modèles téléchargés : un fichier `name@revision.yang` par module (`name.yang` si la
/// révision est inconnue), dans un répertoire **hors du dépôt**.
#[derive(Debug, Clone)]
pub struct CacheSchemas {
    _directory: PathBuf,
}

impl CacheSchemas {
    /// Ouvre (et crée si besoin, avec ses parents) le répertoire du cache.
    pub fn new(directory: PathBuf) -> Result<CacheSchemas, ConnectionError> {
        verify_outside_repository(&directory)?;

        fs::create_dir_all(&directory).map_err(|e| ConnectionError::Io {
            path: directory.clone(),
            message: e.to_string(),
        })?;

        Ok(CacheSchemas {
            _directory: directory,
        })
    }

    /// Répertoire du cache.
    pub fn directory(&self) -> &Path {
        &self._directory
    }

    /// Télécharge dans le cache les modules du jeu qui n'y sont pas, avec leurs dépendances, et
    /// rend le **nombre de fichiers écrits**.
    ///
    /// # Limites (protection DoS)
    ///
    /// Pour éviter qu'un équipement hostile ne serve indéfiniment des modules ou ne sature les ressources,
    /// deux plafonds stricts sont appliqués :
    /// - [`MODULE_CAP`] : au plus 4 096 modules traités ; au-delà, rend
    ///   [`ConnectionError::DeniedOperation`].
    /// - [`BYTES_CAP`] : au plus 64 Mio d'octets de schémas cumulés ; au-delà, rend
    ///   [`ConnectionError::MessageTooBig`].
    pub async fn fill<S: DeviceSession>(
        &mut self,
        session: &mut S,
        set: &ModuleSet,
    ) -> Result<usize, ConnectionError> {
        let mut written_files = 0;
        let mut total_bytes = 0usize;
        let mut queue_to_process: VecDeque<(String, Option<String>)> = VecDeque::new();
        let mut already_seen: HashSet<(String, Option<String>)> = HashSet::new();

        // Ajoute toutes les entrées du jeu et leurs sous-modules
        for e in set.entries() {
            if already_seen.len() >= MODULE_CAP {
                return Err(ConnectionError::DeniedOperation {
                    reason: format!("plafond du nombre de modules ({MODULE_CAP}) dépassé"),
                });
            }
            validate_name_and_revision(&e.name, e.revision.as_deref())?;
            queue_to_process.push_back((e.name.clone(), e.revision.clone()));
            already_seen.insert((e.name.clone(), e.revision.clone()));

            for (sm_nom, sm_rev) in &e.sub_modules {
                if already_seen.len() >= MODULE_CAP {
                    return Err(ConnectionError::DeniedOperation {
                        reason: format!("plafond du nombre de modules ({MODULE_CAP}) dépassé"),
                    });
                }
                validate_name_and_revision(sm_nom, sm_rev.as_deref())?;
                if already_seen.insert((sm_nom.clone(), sm_rev.clone())) {
                    queue_to_process.push_back((sm_nom.clone(), sm_rev.clone()));
                }
            }
        }

        // Cache de la liste des schémas distants (lue au plus une fois)
        let mut schemas_remote: Option<Vec<RemoteSchema>> = None;

        while let Some((name, revision)) = queue_to_process.pop_front() {
            let file_name = match &revision {
                Some(r) => format!("{name}@{r}.yang"),
                None => format!("{name}.yang"),
            };
            let path_target = self._directory.join(&file_name);

            let yang_text = if path_target.exists() {
                // Déjà présent dans le cache
                let content =
                    fs::read_to_string(&path_target).map_err(|e| ConnectionError::Io {
                        path: path_target.clone(),
                        message: e.to_string(),
                    })?;
                if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                    return Err(ConnectionError::MessageTooBig {
                        limit: BYTES_CAP,
                    });
                }
                total_bytes = total_bytes.saturating_add(content.len());
                content
            } else {
                // Téléchargement nécessaire
                if !session.capabilities().monitoring {
                    return Err(ConnectionError::AbsentCapability {
                        capability: "ietf-netconf-monitoring".to_owned(),
                    });
                }

                let content = session
                    .obtain_schema(&name, revision.as_deref(), "yang")
                    .await?;

                if total_bytes.saturating_add(content.len()) > BYTES_CAP {
                    return Err(ConnectionError::MessageTooBig {
                        limit: BYTES_CAP,
                    });
                }
                total_bytes = total_bytes.saturating_add(content.len());

                // Vérifie que le texte s'analyse et correspond au module demandé
                let analysis = parse_module(&content, FormatSource::Yang)
                    .map_err(ConnectionError::Schema)?;
                if analysis.name != name {
                    return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                        reason: format!(
                            "nom de module attendu '{}', trouvé '{}'",
                            name, analysis.name
                        ),
                    }));
                }
                let rev_different = match (&revision, &analysis.revision) {
                    (Some(r), Some(r_ann)) => r != r_ann,
                    _ => false,
                };
                if rev_different {
                    return Err(ConnectionError::Schema(YangError::InvalidLibrary {
                        reason: format!(
                            "révision attendue '{}', trouvée '{}'",
                            revision.as_deref().unwrap_or_default(),
                            analysis.revision.as_deref().unwrap_or_default()
                        ),
                    }));
                }

                // Écriture atomique
                write_file_atomic(&path_target, &content)?;
                written_files += 1;
                content
            };

            // Analyse des dépendances récursives
            let analysis = parse_module(&yang_text, FormatSource::Yang)
                .map_err(ConnectionError::Schema)?;

            for dep_item in analysis.dependencies {
                let dependency_name = dep_item.name;
                let mut dependency_revision = dep_item.revision;

                // Si aucune révision n'est spécifiée dans l'import/include, chercher la plus récente
                if dependency_revision.is_none() {
                    if schemas_remote.is_none() && session.capabilities().monitoring {
                        schemas_remote = Some(list_schemas(session).await?);
                    }
                    if let Some(list) = &schemas_remote {
                        let mut revisions_candidates: Vec<&String> = list
                            .iter()
                            .filter(|s| s.identifier == dependency_name)
                            .filter_map(|s| s.version.as_ref())
                            .collect();
                        revisions_candidates.sort();
                        if let Some(more_recent_entry) = revisions_candidates.last() {
                            dependency_revision = Some((*more_recent_entry).clone());
                        }
                    }
                }

                if already_seen.insert((dependency_name.clone(), dependency_revision.clone())) {
                    if already_seen.len() > MODULE_CAP {
                        return Err(ConnectionError::DeniedOperation {
                            reason: format!(
                                "plafond du nombre de modules ({MODULE_CAP}) dépassé"
                            ),
                        });
                    }
                    validate_name_and_revision(&dependency_name, dependency_revision.as_deref())?;
                    queue_to_process.push_back((dependency_name, dependency_revision));
                }
            }
        }

        Ok(written_files)
    }
}

fn verify_outside_repository(path: &Path) -> Result<(), ConnectionError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(e) => {
                return Err(ConnectionError::Io {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                });
            }
        }
    };

    for ancestor in absolute.ancestors() {
        let git = ancestor.join(".git");
        let crates = ancestor.join("crates");
        if git.exists() && crates.is_dir() {
            return Err(ConnectionError::CacheInRepository {
                path: path.to_path_buf(),
            });
        }
    }

    Ok(())
}

fn validate_name_and_revision(name: &str, revision: Option<&str>) -> Result<(), ConnectionError> {
    if !is_identifier(name) {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!("identifiant de module invalide : '{name}'"),
        }));
    }
    if let Some(r) = revision.filter(|r| !is_revision(r)) {
        return Err(ConnectionError::Schema(YangError::InvalidLibrary {
            reason: format!("révision invalide (attendu AAAA-MM-JJ) : '{r}'"),
        }));
    }
    Ok(())
}

fn is_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let mut chars = s.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_revision(s: &str) -> bool {
    if s.len() != 10 {
        return false;
    }
    let b = s.as_bytes();
    b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn write_file_atomic(path: &Path, content: &str) -> Result<(), ConnectionError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp_file = parent.join(format!(
        ".tmp-{}-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));

    fs::write(&temp_file, content).map_err(|e| ConnectionError::Io {
        path: temp_file.clone(),
        message: e.to_string(),
    })?;

    fs::rename(&temp_file, path).map_err(|e| {
        let _ = fs::remove_file(&temp_file);
        ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        }
    })
}

impl SourceModules for CacheSchemas {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if !is_identifier(name) {
            return Ok(None);
        }
        if revision.is_some_and(|r| !is_revision(r)) {
            return Ok(None);
        }

        if let Some(r) = revision {
            // 2. revision: Some(r) -> nom@r.yang, nom@r.yin, nom.yang, nom.yin
            let candidate_yang_rev = self._directory.join(format!("{name}@{r}.yang"));
            if candidate_yang_rev.is_file() {
                return read_source(&candidate_yang_rev, FormatSource::Yang);
            }
            let candidate_yin_rev = self._directory.join(format!("{name}@{r}.yin"));
            if candidate_yin_rev.is_file() {
                return read_source(&candidate_yin_rev, FormatSource::Yin);
            }

            let test_without_revision =
                |ext: &str,
                 format: FormatSource|
                 -> Result<Option<(String, FormatSource)>, YangError> {
                    let candidate_short = self._directory.join(format!("{name}.{ext}"));
                    if candidate_short.is_file() {
                        let source = read_source(&candidate_short, format)?;
                        let corresponds = source.as_ref().is_some_and(|(txt, fmt)| {
                            parse_module(txt, *fmt)
                                .map(|a| a.revision.as_deref() == Some(r))
                                .unwrap_or(false)
                        });
                        if corresponds {
                            return Ok(source);
                        }
                    }
                    Ok(None)
                };

            if let Some(res) = test_without_revision("yang", FormatSource::Yang)? {
                return Ok(Some(res));
            }
            if let Some(res) = test_without_revision("yin", FormatSource::Yin)? {
                return Ok(Some(res));
            }

            Ok(None)
        } else {
            // 3. revision: None -> plus grande révision parmi nom@*.yang / nom@*.yin, sinon nom.yang, nom.yin
            let mut candidates = Vec::new();
            let entries = match fs::read_dir(&self._directory) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(YangError::Io {
                        path: self._directory.clone(),
                        message: e.to_string(),
                    });
                }
            };

            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                let prefix = format!("{name}@");
                if let Some(remains) = fname.strip_prefix(&prefix) {
                    if let Some(rev) = remains.strip_suffix(".yang").filter(|r| is_revision(r)) {
                        candidates.push((rev.to_owned(), FormatSource::Yang, entry.path()));
                    } else if let Some(rev) = remains.strip_suffix(".yin").filter(|r| is_revision(r))
                    {
                        candidates.push((rev.to_owned(), FormatSource::Yin, entry.path()));
                    }
                }
            }

            if !candidates.is_empty() {
                // Trier par révision décroissante, YANG avant YIN à révision égale
                candidates.sort_by(|a, b| {
                    b.0.cmp(&a.0).then_with(|| match (a.1, b.1) {
                        (FormatSource::Yang, FormatSource::Yin) => std::cmp::Ordering::Less,
                        (FormatSource::Yin, FormatSource::Yang) => std::cmp::Ordering::Greater,
                        _ => std::cmp::Ordering::Equal,
                    })
                });
                let first = &candidates[0];
                return read_source(&first.2, first.1);
            }

            let candidate_yang = self._directory.join(format!("{name}.yang"));
            if candidate_yang.is_file() {
                return read_source(&candidate_yang, FormatSource::Yang);
            }
            let candidate_yin = self._directory.join(format!("{name}.yin"));
            if candidate_yin.is_file() {
                return read_source(&candidate_yin, FormatSource::Yin);
            }

            Ok(None)
        }
    }
}

fn read_source(
    path: &Path,
    format: FormatSource,
) -> Result<Option<(String, FormatSource)>, YangError> {
    let module_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("<inconnu>")
        .to_string();

    let bytes = fs::read(path).map_err(|e| YangError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let text = String::from_utf8(bytes).map_err(|e| YangError::Syntax {
        module: module_name.clone(),
        line: None,
        message: format!("UTF-8 invalide dans {} : {e}", path.display()),
    })?;

    if format == FormatSource::Yin && text.contains("<!DOCTYPE") {
        return Err(YangError::Syntax {
            module: module_name,
            line: None,
            message: "déclaration <!DOCTYPE interdite dans un fichier YIN".to_owned(),
        });
    }

    Ok(Some((text, format)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::{Capabilities, OptionsEdition};
    use crate::profile::EffectiveSettings;
    use nos_data::tree::IdDatastore;
    use std::fs;

    fn create_temp_directory() -> (PathBuf, impl Drop) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        struct Cleaner(PathBuf);
        impl Drop for Cleaner {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("test-cache-{}-{id}", std::process::id()));
        let _ = fs::create_dir_all(&p);
        (p.clone(), Cleaner(p))
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[test]
    fn schema_remote_is_yang() {
        let s_yang = RemoteSchema {
            identifier: "ex".to_owned(),
            version: Some("2024-01-01".to_owned()),
            format: "yang".to_owned(),
            namespace: "urn:ex".to_owned(),
            locations: vec!["NETCONF".to_owned()],
        };
        assert!(s_yang.is_yang());

        let s_yin = RemoteSchema {
            format: "yin".to_owned(),
            ..s_yang.clone()
        };
        assert!(!s_yin.is_yang());

        let s_other = RemoteSchema {
            format: "autre".to_owned(),
            ..s_yang
        };
        assert!(!s_other.is_yang());
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn validation_name_and_revision() {
        assert!(validate_name_and_revision("mon-module", Some("2024-01-01")).is_ok());
        assert!(validate_name_and_revision("mon_mod.v1", None).is_ok());

        assert!(validate_name_and_revision("", None).is_err());
        assert!(validate_name_and_revision("1module", None).is_err());
        assert!(validate_name_and_revision("-module", None).is_err());
        assert!(validate_name_and_revision("mod ule", None).is_err());

        assert!(validate_name_and_revision("module", Some("2024")).is_err());
        assert!(validate_name_and_revision("module", Some("2024-1-1")).is_err());
        assert!(validate_name_and_revision("module", Some("2024-01-01a")).is_err());
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn cached_file_name_without_revision() {
        let name = "ex-simple";
        let rev: Option<&str> = None;
        validate_name_and_revision(name, rev).expect("nom valide");
        let file_name = match rev {
            Some(r) => format!("{name}@{r}.yang"),
            None => format!("{name}.yang"),
        };
        assert_eq!(file_name, "ex-simple.yang");

        let rev_with = Some("2024-01-01");
        validate_name_and_revision(name, rev_with).expect("nom et rev valides");
        let file_name_with = match rev_with {
            Some(r) => format!("{name}@{r}.yang"),
            None => format!("{name}.yang"),
        };
        assert_eq!(file_name_with, "ex-simple@2024-01-01.yang");
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn detection_repository_relative_path() {
        // Le dossier de travail actuel contient un dépôt (.git et crates/)
        let path_in_repository = PathBuf::from("crates/nos-connect/cache_test");
        let res = CacheSchemas::new(path_in_repository.clone());
        assert!(
            matches!(res, Err(ConnectionError::CacheInRepository { path }) if path == path_in_repository),
            "un chemin relatif pointant dans le dépôt doit être rejeté"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-03
    #[test]
    fn cache_text_module_resolution() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let cache = CacheSchemas::new(dir_path.clone()).expect("cache");
        assert_eq!(cache.directory(), &dir_path);

        // 1. Identifiant ou révision invalide
        assert_eq!(cache.module_text("1invalide", None).unwrap(), None);
        assert_eq!(
            cache.module_text("mod", Some("pas-une-date")).unwrap(),
            None
        );

        // 2. Exact match nom@rev.yang
        let mod_a_content = "module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-a@2024-01-01.yang"), mod_a_content).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-a", Some("2024-01-01"))
            .unwrap()
            .expect("trouve");
        assert_eq!(txt, mod_a_content);
        assert_eq!(fmt, FormatSource::Yang);

        // 3. Exact match nom@rev.yin
        let mod_b_yin = "<module name=\"mod-b\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:b\"/><prefix value=\"b\"/><revision date=\"2024-02-01\"/></module>";
        fs::write(dir_path.join("mod-b@2024-02-01.yin"), mod_b_yin).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-b", Some("2024-02-01"))
            .unwrap()
            .expect("trouve yin");
        assert_eq!(txt, mod_b_yin);
        assert_eq!(fmt, FormatSource::Yin);

        // 4. Fallback nom.yang avec analyse de révision
        let mod_c_content = "module mod-c { yang-version 1.1; namespace \"urn:c\"; prefix c; revision 2024-03-01; }";
        fs::write(dir_path.join("mod-c.yang"), mod_c_content).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-c", Some("2024-03-01"))
            .unwrap()
            .expect("trouve fallback");
        assert_eq!(txt, mod_c_content);
        assert_eq!(fmt, FormatSource::Yang);
        // Demande une autre révision sur mod-c -> non trouvé
        assert_eq!(
            cache.module_text("mod-c", Some("2020-01-01")).unwrap(),
            None
        );

        // 5. Sans révision demandée (None) : sélectionne la plus récente
        let mod_old = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2023-01-01; }";
        let mod_new = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-d@2023-01-01.yang"), mod_old).unwrap();
        fs::write(dir_path.join("mod-d@2024-01-01.yang"), mod_new).unwrap();
        let (txt, _) = cache
            .module_text("mod-d", None)
            .unwrap()
            .expect("plus recente");
        assert_eq!(txt, mod_new);

        // 6. Sans révision demandée (None) : préférence YANG sur YIN à révision égale
        let mod_e_yang = "module mod-e { yang-version 1.1; namespace \"urn:e\"; prefix e; revision 2024-05-01; }";
        let mod_e_yin = "<module name=\"mod-e\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:e\"/><prefix value=\"e\"/><revision date=\"2024-05-01\"/></module>";
        fs::write(dir_path.join("mod-e@2024-05-01.yang"), mod_e_yang).unwrap();
        fs::write(dir_path.join("mod-e@2024-05-01.yin"), mod_e_yin).unwrap();
        let (txt, fmt) = cache
            .module_text("mod-e", None)
            .unwrap()
            .expect("prefere yang");
        assert_eq!(txt, mod_e_yang);
        assert_eq!(fmt, FormatSource::Yang);

        // 7. Sans révision : se rabat sur nom.yang si aucun versionné
        let mod_f_content = "module mod-f { yang-version 1.1; namespace \"urn:f\"; prefix f; }";
        fs::write(dir_path.join("mod-f.yang"), mod_f_content).unwrap();
        let (txt, _) = cache
            .module_text("mod-f", None)
            .unwrap()
            .expect("rabat nom.yang");
        assert_eq!(txt, mod_f_content);

        // 8. Fichier avec UTF-8 invalide
        fs::write(dir_path.join("mod-bad@2024-01-01.yang"), [0xFF, 0xFE, 0xFD]).unwrap();
        assert!(matches!(
            cache.module_text("mod-bad", Some("2024-01-01")),
            Err(YangError::Syntax { .. })
        ));

        // 9. Fichier YIN avec <!DOCTYPE interdit
        let mod_doctype =
            "<!DOCTYPE foo><module name=\"mod-doc\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>";
        fs::write(dir_path.join("mod-doc@2024-01-01.yin"), mod_doctype).unwrap();
        assert!(matches!(
            cache.module_text("mod-doc", Some("2024-01-01")),
            Err(YangError::Syntax { .. })
        ));
    }

    struct MockSession {
        caps: Capabilities,
        response_state: Option<Result<Vec<u8>, ConnectionError>>,
        schema_response: Option<Result<String, ConnectionError>>,
    }

    impl DeviceSession for MockSession {
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }
        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(Vec::new())
        }
        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.response_state.take().unwrap_or(Ok(Vec::new()))
        }
        async fn obtain_schema(
            &mut self,
            _id: &str,
            _version: Option<&str>,
            _fmt: &str,
        ) -> Result<String, ConnectionError> {
            self.schema_response
                .take()
                .unwrap_or_else(|| Ok("module m {}".to_owned()))
        }
        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Ok(())
        }
        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn list_and_download_session_schemas() {
        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(concat!(
                "<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">",
                "<schemas>",
                "<schema><identifier>mod-z</identifier><version>2024-02-01</version><format>yang</format><namespace>urn:z</namespace></schema>",
                "<schema><identifier>mod-a</identifier><version>2024-01-01</version><format>yang</format><namespace>urn:a</namespace></schema>",
                "</schemas></netconf-state></data>"
            ).as_bytes().to_vec())),
            schema_response: Some(Ok("module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }".to_owned())),
        };

        let list = list_schemas(&mut session).await.expect("lister_schemas");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].identifier, "mod-a");
        assert_eq!(list[1].identifier, "mod-z");

        let text = download_schema(&mut session, "mod-a", Some("2024-01-01"))
            .await
            .expect("telecharger");
        assert!(text.contains("module mod-a"));

        // Autres méthodes du trait SessionEquipement sur MockSession
        let _ = session.read_config(IdDatastore::Running, None).await;
        let _ = session
            .edit(IdDatastore::Candidate, b"", &OptionsEdition::default())
            .await;
        let _ = session.acquire_lock(IdDatastore::Candidate).await;
        let _ = session.unlock(IdDatastore::Candidate).await;
        let _ = session.validate(IdDatastore::Candidate).await;
        let _ = session.validate_candidate().await;
        let _ = session.abandon().await;
        let _ = session.close().await;

        let mut session_err = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(
                b"<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><schemas><schema><version>2024</version></schema></schemas></netconf-state></data>".to_vec(),
            )),
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_err).await,
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let mut session_doc = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: Some(Ok(b"<!DOCTYPE html><data/>".to_vec())),
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_doc).await,
            Err(ConnectionError::XmlInvalid { .. })
        ));

        let mut session_rpc_err = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: Some(Err(ConnectionError::TimeoutExceeded {
                operation: "get-schema".to_owned(),
                duration: std::time::Duration::from_secs(1),
            })),
        };
        assert!(
            download_schema(&mut session_rpc_err, "mod-a", None)
                .await
                .is_err()
        );

        // Sans monitoring -> CapaciteAbsente
        let mut session_without_my = MockSession {
            caps: Capabilities::default(),
            response_state: None,
            schema_response: None,
        };
        assert!(matches!(
            list_schemas(&mut session_without_my).await,
            Err(ConnectionError::AbsentCapability { .. })
        ));
        assert!(matches!(
            download_schema(&mut session_without_my, "mod-a", None).await,
            Err(ConnectionError::AbsentCapability { .. })
        ));
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn read_library_fallback_modules_state() {
        use nos_yang::library::LibraryIdentifier;
        use std::collections::VecDeque;

        struct MockSessionFallback {
            caps: Capabilities,
            responses: VecDeque<Result<Vec<u8>, ConnectionError>>,
        }

        impl DeviceSession for MockSessionFallback {
            fn capabilities(&self) -> &Capabilities {
                &self.caps
            }
            fn is_usable(&self) -> bool {
                true
            }
            fn settings(&self) -> Option<&EffectiveSettings> {
                None
            }
            async fn read_config(
                &mut self,
                _source: IdDatastore,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, ConnectionError> {
                Ok(Vec::new())
            }
            async fn read_state(
                &mut self,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, ConnectionError> {
                self.responses.pop_front().unwrap_or(Ok(Vec::new()))
            }
            async fn obtain_schema(
                &mut self,
                _id: &str,
                _version: Option<&str>,
                _fmt: &str,
            ) -> Result<String, ConnectionError> {
                Ok("module m {}".to_owned())
            }
            async fn edit(
                &mut self,
                _target: IdDatastore,
                _config: &[u8],
                _options: &OptionsEdition,
            ) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn abandon(&mut self) -> Result<(), ConnectionError> {
                Ok(())
            }
            async fn close(self) -> Result<(), ConnectionError> {
                Ok(())
            }
        }

        let caps = Capabilities {
            library: Some(LibraryIdentifier::Rfc8525 {
                revision: "2019-01-04".to_owned(),
                content_id: "id1".to_owned(),
            }),
            ..Default::default()
        };

        // 1er appel (yang-library): erreur RPC
        // 2ème appel (modules-state): succès RFC 7895
        let xml_modules_state = concat!(
            "<data><modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">",
            "<module-set-id>ms1</module-set-id>",
            "<module>",
            "<name>mod-fallback</name>",
            "<revision>2024-01-01</revision>",
            "<namespace>urn:fb</namespace>",
            "<conformance-type>implement</conformance-type>",
            "</module>",
            "</modules-state></data>"
        );

        let mut session = MockSessionFallback {
            caps,
            responses: VecDeque::from([
                Err(ConnectionError::Rpc {
                    device: "pe1".to_owned(),
                    errors: vec![],
                }),
                Ok(xml_modules_state.as_bytes().to_vec()),
            ]),
        };

        let set = read_library(&mut session)
            .await
            .expect("repli modules-state réussi");
        assert!(set.entries().iter().any(|e| e.name == "mod-fallback"));
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_fill_module_cap() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let mut cache = CacheSchemas::new(dir_path).expect("cache");

        let mut entries = Vec::new();
        for i in 0..=(MODULE_CAP + 1) {
            entries.push(nos_yang::library::ModuleEntry {
                name: format!("mod-{i}"),
                revision: Some("2024-01-01".to_owned()),
                namespace: Some(format!("urn:mod-{i}")),
                conformance: nos_yang::library::Conformance::Implemented,
                features: Vec::new(),
                deviations: Vec::new(),
                sub_modules: Vec::new(),
                locations: Vec::new(),
            });
        }
        let set = ModuleSet::from_entries(entries).expect("jeu valide");

        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: None,
        };

        let res = cache.fill(&mut session, &set).await;
        assert!(
            matches!(res, Err(ConnectionError::DeniedOperation { .. })),
            "doit refuser le dépassement du nombre maximal de modules"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_fill_bytes_cap() {
        let (dir_path, _nettoyeur) = create_temp_directory();
        let mut cache = CacheSchemas::new(dir_path).expect("cache");

        let entry = nos_yang::library::ModuleEntry {
            name: "grand-mod".to_owned(),
            revision: Some("2024-01-01".to_owned()),
            namespace: Some("urn:grand".to_owned()),
            conformance: nos_yang::library::Conformance::Implemented,
            features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
            locations: Vec::new(),
        };
        let set = ModuleSet::from_entries(vec![entry]).expect("jeu valide");

        let mut bulk_yang = "module grand-mod { yang-version 1.1; namespace \"urn:grand\"; prefix g; revision 2024-01-01; /* ".to_string();
        bulk_yang.push_str(&"x".repeat(BYTES_CAP + 1024));
        bulk_yang.push_str(" */ }");

        let mut session = MockSession {
            caps: Capabilities {
                monitoring: true,
                ..Capabilities::default()
            },
            response_state: None,
            schema_response: Some(Ok(bulk_yang)),
        };

        let res = cache.fill(&mut session, &set).await;
        assert!(
            matches!(res, Err(ConnectionError::MessageTooBig { limit }) if limit == BYTES_CAP),
            "doit refuser le dépassement de taille totale de modules"
        );
    }
}
