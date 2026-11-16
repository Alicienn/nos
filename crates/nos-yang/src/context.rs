//! Contexte YANG : construction, compilation et interrogation des modules (contrat de WP101).
//!
//! Le constructeur ne fait que **mémoriser** les demandes ; `compile()` charge tout dans libyang
//! (voir `binding.rs`, seul fichier autorisé à appeler du code C) puis copie le schéma dans une
//! arène de données Rust. Aucun type de `yang3` n'apparaît dans une signature publique.
//!
//! # Vue d'ensemble
//!
//! 1. [`ContextBuilder`] réunit des modules (texte, fichier, chemin de recherche), des
//!    fonctionnalités à activer, puis `compile()` produit un [`YangContext`].
//! 2. [`YangContext`] est **immuable**, `Send + Sync`, et se partage par `Arc<YangContext>`.
//! 3. Les nœuds se lisent par [`YangContext::node`], [`YangContext::roots`] ou
//!    [`YangContext::node_by_id`] (voir [`crate::schema`]).
//!
//! # Règles de construction
//!
//! - Les appels du constructeur n'ont pas besoin d'être dans un ordre particulier : le résultat de
//!   `compile()` ne dépend que de l'**ensemble** des modules, des chemins de recherche et des
//!   fonctionnalités demandés, jamais de l'ordre des appels (sauf pour dire quelle erreur est
//!   rendue en premier : la première dans l'ordre des appels).
//! - Un module ajouté par `add_module_text`, `add_file` ou `load_module` est
//!   **implémenté**. Un module qui n'est que *importé* est `implemented == false`, sauf si la
//!   compilation oblige libyang à l'implémenter (cible d'`augment` ou de `deviation`, référence
//!   de `leafref`, `when`, `must`) : `InfoModule::implemented` dit l'état **final**.
//! - Les `import` et `include` sont résolus d'abord parmi les modules ajoutés par `ajouter_*`,
//!   puis dans les chemins de recherche, dans l'ordre donné. Le répertoire courant du processus
//!   n'est **jamais** cherché, et le répertoire d'un fichier ajouté n'est pas ajouté d'office.
//! - Règle de nommage des fichiers d'un chemin de recherche (RFC 7950 §5.2) : voir
//!   [`crate::library::ModuleDirectory`], qui applique les mêmes règles.
//! - Un `import` avec `revision-date` exige exactement cette révision ; absente, elle est une
//!   erreur [`YangError::ModuleMissing`]. Sans `revision-date`, le contexte prend la
//!   révision **la plus récente** disponible (choix du projet ; la RFC laisse ce point indéfini).
//! - Les modules YANG 1.0 (RFC 6020) et 1.1 (RFC 7950) se chargent dans le même contexte.
//! - Les modules internes de libyang (types IETF embarqués, `ietf-yang-metadata`...) ne sont
//!   listés par [`YangContext::modules`] que s'ils sont importés par un autre module listé.
//!
//! # Doublons, sous-modules et formats
//!
//! - Le même (nom, révision) ajouté deux fois avec un texte **identique** (octet pour octet) est
//!   un seul module (idempotent) ; avec deux textes **différents** : `Compilation { module, chemin:
//!   None, message }` (le message cite `nom@révision`), quelle que soit la façon dont les deux
//!   textes sont arrivés. Un module ajouté à la fois par `ajouter_*` et comme simple import est
//!   implémenté. Un texte de sous-module suit les mêmes règles de doublon.
//! - Un texte de **sous-module** passé seul à `ajouter_*` ou `load_module` n'est pas un module :
//!   `Compilation`. Un module qui `include` un sous-module dont le `belongs-to` désigne un autre
//!   module (RFC 7950 §7.2.2) : `Compilation`.
//! - Un texte YIN contenant une déclaration `<!DOCTYPE` est refusé (`Syntax`) ; aucune entité
//!   n'est jamais développée. Un texte YIN mal formé est une `Syntax`, avec `line: None` si la
//!   position n'est pas connue.
//! - `Syntax.line` vaut `Some(n)` (n >= 1) pour toute erreur d'analyse d'un texte YANG que le
//!   parseur localise (exemple : un `}` en trop à la ligne 3 donne `Some(3)`) ; elle vaut `None`
//!   pour un texte vide ou une erreur non localisée.
//!
//! # Où une erreur est rendue
//!
//! Syntaxe, import absent, compilation, conflit de révisions et fonctionnalité inconnue sont
//! rendus par la méthode qui introduit le module **ou** par `compile()`. Les tests chaînent les
//! deux. La première erreur dans l'ordre des appels gagne. `search_path` ne peut pas échouer
//! (elle rend `Self`) : un répertoire inexistant ou illisible est signalé par
//! [`YangError::Io`] au plus tard par `compile()`, même s'il ne sert à rien.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::library::ModuleSet;
use crate::errors::YangError;
use crate::binding::{self, Link};
use crate::schema::{NodeSchema, Schema, LeafType, CanonicalValue, is_identifier};

/// Taille maximale du texte d'un module : 64 Mio (contrat WP101 §2 amendé le 16/11/2026 : nokia-conf de SR OS 25 dépasse 16 Mio).
pub(crate) const MODULE_SIZE_MAX: usize = 64 * 1024 * 1024;
/// Longueur maximale d'un nom de module, de fonctionnalité ou de déviation.
pub(crate) const NAME_MAX_LENGTH: usize = 255;

/// Format d'écriture d'un module.
///
/// ```
/// use nos_yang::context::FormatSource;
/// assert_ne!(FormatSource::Yang, FormatSource::Yin);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatSource {
    /// Syntaxe YANG (extension `.yang`).
    Yang,
    /// Syntaxe XML YIN (extension `.yin`).
    Yin,
}

/// Version du langage YANG d'un module (énoncé `yang-version`).
///
/// ```
/// use nos_yang::context::VersionYang;
/// assert!(VersionYang::V1_0 < VersionYang::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VersionYang {
    /// YANG 1.0 (RFC 6020). C'est la valeur d'un module sans `yang-version`.
    V1_0,
    /// YANG 1.1 (RFC 7950).
    V1_1,
}

/// Empreinte d'un jeu de modules : 32 octets opaques.
///
/// # Calcul (stable, écrit sur disque par M3)
///
/// `SHA-256` (FIPS 180-4) du texte UTF-8 suivant, dont chaque ligne finit par `\n` :
///
/// ```text
/// nos-yang-empreinte-v1
/// module <nom> <revision ou -> <implemente ou import>
/// feature <fonctionnalité>        (une ligne par fonctionnalité active, triées)
/// deviation <module de déviation> (une ligne par module de déviation, triées)
/// ```
///
/// Les blocks `module` sont triés by name, puis by révision (absent = chaîne empty, prior all_of_them
/// les others), en order d'bytes UTF-8. Les lines `feature` précèdent les lines `deviation`.
/// Ni l'space de names, nor le préfixe, nor les sub-modules, nor l'order de loading n'entrent
/// inside le computation : two contexts (or one context and one [`ModuleSet`]) who décrivent le même
/// set ont current même fingerprint. Toute fonctionnalité, déviation, révision or état
/// « implémenté » différent donne item fingerprint différente.
///
/// ```
/// use nos_yang::contexte::EmpreinteSchema;
/// let e = EmpreinteSchema::depuis_octets([0xAB; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.octets(), [0xAB; 32]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaFingerprint([u8; 32]);

impl SchemaFingerprint {
    /// Reconstruit une empreinte lue sur disque.
    ///
    /// ```
    /// use nos_yang::context::SchemaFingerprint;
    /// let e = SchemaFingerprint::from_bytes([1; 32]);
    /// assert_eq!(e.bytes()[0], 1);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> SchemaFingerprint {
        SchemaFingerprint(bytes)
    }

    /// Les 32 octets de l'empreinte.
    ///
    /// ```
    /// use nos_yang::context::SchemaFingerprint;
    /// assert_eq!(SchemaFingerprint::from_bytes([7; 32]).bytes(), [7; 32]);
    /// ```
    pub fn bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for SchemaFingerprint {
    /// 64 caractères hexadécimaux **minuscules**.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// Identité stockable d'un nœud de schéma : son **rang** dans l'ordre canonique du schéma.
///
/// `Copy`, `Eq`, `Hash`, `Ord`, `'static`. Le rang est la position (à partir de 0) du nœud dans le
/// parcours en profondeur, préfixe, des modules **implémentés** : modules triés par (nom,
/// révision) ; pour chaque module, ses nœuds de premier niveau (données, `Choice` et `Case`
/// compris, puis `rpc`, puis `notification`, chacun dans l'ordre de définition) ; sous chaque
/// nœud, `NodeSchema::children` dans son ordre. Cet ordre ne dépend ni de l'ordre de chargement ni
/// du processus.
///
/// # Validité
///
/// - Deux contextes de **même empreinte** ([`YangContext::fingerprint`]) ont les mêmes rangs : un
///   identifiant produit par l'un désigne le **même nœud** dans l'autre
///   ([`YangContext::node_by_id`] le rend). Cela suppose que les modules de même (nom,
///   révision) ont le même texte, hypothèse de l'empreinte.
/// - Un identifiant dont le rang n'existe pas dans le contexte (contexte d'empreinte différente,
///   plus petit) donne `None`. Pour deux contextes d'empreintes différentes, le résultat
///   n'est pas garanti : M2 compare les empreintes avant d'utiliser un identifiant
///   (`SchemaDifferent`).
/// - Le rang n'est pas un format de stockage : M3 écrit des chemins de schéma, jamais des rangs.
///
/// L'ordre `Ord` est celui des rangs.
///
/// ```no_run
/// use std::collections::BTreeSet;
/// use nos_yang::context::SchemaNodeId;
/// # fn exemple(ctx: &nos_yang::context::YangContext) -> Result<(), nos_yang::errors::YangError> {
/// let mut set: BTreeSet<SchemaNodeId> = BTreeSet::new();
/// set.insert(ctx.node("/ex-reseau:reseau")?.id());
/// assert!(set.iter().next().is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaNodeId {
    rank: u32,
}

impl SchemaNodeId {
    /// Construit un identifiant à partir d'un rang.
    pub(crate) fn new(rank: u32) -> SchemaNodeId {
        SchemaNodeId { rank }
    }

    /// Rang du nœud dans l'ordre canonique du schéma.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let _rang: u32 = n.id().rank();
    /// # }
    /// ```
    pub fn rank(&self) -> u32 {
        self.rank
    }
}

/// Identité YANG (`identity`), désignée par le module qui la définit et son nom.
///
/// L'ordre `Ord` est celui du module puis du nom. `Display` donne `module:name`.
///
/// ```
/// use nos_yang::context::Identity;
/// let i = Identity::new_value("ex-types", "ethernet");
/// assert_eq!(i.to_string(), "ex-types:ethernet");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    /// Nom du module qui définit l'identité (sous-module compris : le module parent).
    pub module: String,
    /// Nom de l'identité.
    pub name: String,
}

impl Identity {
    /// Construit une identité.
    ///
    /// ```
    /// use nos_yang::context::Identity;
    /// let i = Identity::new_value("m", "n");
    /// assert_eq!((i.module.as_str(), i.name.as_str()), ("m", "n"));
    /// ```
    pub fn new_value(module: &str, name: &str) -> Identity {
        Identity {
            module: module.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl fmt::Display for Identity {
    /// `module:name`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.module, self.name)
    }
}

/// Description d'un module du contexte compilé.
///
/// Toutes les listes sont **triées** (ordre d'octets) et sans doublon.
///
/// ```
/// use nos_yang::context::YangContext;
/// # fn exemple(ctx: &YangContext) {
/// for m in ctx.modules() {
///     println!("{} {:?} implémenté={}", m.name, m.revision, m.implemented);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoModule {
    /// Nom du module.
    pub name: String,
    /// Révision la plus récente déclarée par le module (`AAAA-MM-JJ`), `None` sans énoncé `revision`.
    pub revision: Option<String>,
    /// Espace de noms XML.
    pub namespace: String,
    /// Préfixe déclaré par le module.
    pub path_prefix: String,
    /// Version du langage YANG.
    pub version: VersionYang,
    /// `true` si le module est implémenté (ses données existent), `false` s'il est seulement
    /// importé (RFC 7950 §5.6.5).
    pub implemented: bool,
    /// Fonctionnalités actives. Toujours vide pour un module non implémenté.
    pub active_features: Vec<String>,
    /// Noms des modules **de déviation** appliqués à ce module. Vide pour un module non implémenté.
    pub deviations: Vec<String>,
    /// Sous-modules inclus : `(name, révision)`.
    pub sub_modules: Vec<(String, Option<String>)>,
}

/// Construit un [`YangContext`].
///
/// Le constructeur se consomme à chaque appel (style « builder » par valeur). Voir la
/// documentation du module pour les règles de résolution et de rendu des erreurs.
///
/// ```no_run
/// use std::path::Path;
/// use nos_yang::context::ContextBuilder;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let ctx = ContextBuilder::new()
///     .search_path(Path::new("/modeles"))
///     .load_module("ex-reseau", None)?
///     .activate_features("ex-option", &["encryption"])
///     .compile()?;
/// assert!(ctx.module("ex-reseau").is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Default)]
pub struct ContextBuilder {
    /// Répertoires de recherche, dans l'ordre des appels.
    paths: Vec<PathBuf>,
    /// Textes disponibles pour les `import` / `include` (sans doublon).
    texts: Vec<ModuleText>,
    /// Modules à implémenter, dans l'ordre des appels.
    requests: Vec<Request>,
    /// Fonctionnalités demandées, par module.
    functions: Vec<(String, Functions)>,
}

/// Texte d'un module ou d'un sous-module mis à disposition de libyang.
#[derive(Debug, Clone)]
pub(crate) struct ModuleText {
    pub name: String,
    pub revision: Option<String>,
    pub text: String,
    pub format: FormatSource,
}

/// Un module à implémenter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub name: String,
    pub revision: Option<String>,
    /// Vrai pour `load_module(name, None)` : « la révision la plus récente », sans conflit
    /// possible avec une révision précise demandée par ailleurs (libyang tranche).
    pub wildcard: bool,
}

/// Fonctionnalités demandées pour un module.
#[derive(Debug, Clone, Default)]
pub(crate) struct Functions {
    pub all_of_them: bool,
    pub names: Vec<String>,
}

impl ContextBuilder {
    pub(crate) fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    pub(crate) fn texts(&self) -> &[ModuleText] {
        &self.texts
    }

    pub(crate) fn requests(&self) -> &[Request] {
        &self.requests
    }

    pub(crate) fn functions(&self) -> &[(String, Functions)] {
        &self.functions
    }

    fn functions_of(&mut self, module: &str) -> &mut Functions {
        let position = match self.functions.iter().position(|(m, _)| m == module) {
            Some(p) => p,
            None => {
                self.functions
                    .push((module.to_owned(), Functions::default()));
                self.functions.len() - 1
            }
        };
        &mut self.functions[position].1
    }

    /// Ajoute un texte (module ou sous-module) ; `implemented` demande aussi son implémentation.
    fn add_text(
        mut self,
        text: &str,
        format: FormatSource,
        implemented: bool,
    ) -> Result<ContextBuilder, YangError> {
        verify_module_text(text)?;
        let (analysis, sub_module) = parse_internal(text, format)?;
        if sub_module && implemented {
            return Err(YangError::Compilation {
                module: analysis.name,
                path: None,
                message: "ce texte est celui d'un sous-module : il ne peut pas être chargé comme un module (RFC 7950 §7.2)".to_owned(),
            });
        }
        let existing = self
            .texts
            .iter()
            .find(|t| t.name == analysis.name && t.revision == analysis.revision);
        match existing {
            Some(t) if t.text != text => {
                return Err(YangError::Compilation {
                    module: analysis.name.clone(),
                    path: None,
                    message: format!(
                        "deux textes différents pour {}",
                        revision_name(&analysis.name, analysis.revision.as_deref())
                    ),
                });
            }
            Some(_) => {}
            None => self.texts.push(ModuleText {
                name: analysis.name.clone(),
                revision: analysis.revision.clone(),
                text: text.to_owned(),
                format,
            }),
        }
        if implemented {
            let request = Request {
                name: analysis.name,
                revision: analysis.revision,
                wildcard: false,
            };
            if !self.requests.contains(&request) {
                self.requests.push(request);
            }
        }
        Ok(self)
    }

    /// Chaque répertoire de recherche existe et se lit.
    fn verify_paths(&self) -> Result<(), YangError> {
        for path in &self.paths {
            let io = |e: std::io::Error| YangError::Io {
                path: path.clone(),
                message: e.to_string(),
            };
            let meta = std::fs::metadata(path).map_err(io)?;
            if !meta.is_dir() {
                return Err(YangError::Io {
                    path: path.clone(),
                    message: "ce n'est pas un répertoire".to_owned(),
                });
            }
            std::fs::read_dir(path).map_err(io)?;
        }
        Ok(())
    }

    /// Deux révisions différentes à implémenter pour un même module.
    fn verify_revisions(&self) -> Result<(), YangError> {
        for (i, d) in self.requests.iter().enumerate() {
            let first = self.requests.iter().position(|a| a.name == d.name);
            if first != Some(i) {
                continue;
            }
            let mut revisions: Vec<String> = Vec::new();
            for other in self.requests.iter().filter(|a| a.name == d.name && !a.wildcard) {
                let r = other
                    .revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned());
                if !revisions.contains(&r) {
                    revisions.push(r);
                }
            }
            if revisions.len() > 1 {
                revisions.sort();
                return Err(YangError::RevisionConflict {
                    name: d.name.clone(),
                    revisions,
                });
            }
        }
        Ok(())
    }
}

/// `name@révision` ou `name`.
pub(crate) fn revision_name(name: &str, revision: Option<&str>) -> String {
    match revision {
        Some(r) => format!("{name}@{r}"),
        None => name.to_owned(),
    }
}

/// Identifiant de module acceptable : identifiant YANG de 255 octets au plus.
pub(crate) fn identifier_valid(name: &str) -> bool {
    name.len() <= NAME_MAX_LENGTH && is_identifier(name)
}

/// Révision `AAAA-MM-JJ`.
pub(crate) fn revision_valid(revision: &str) -> bool {
    let b = revision.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// Nom de module quand le texte ne permet pas de le lire.
const UNKNOWN: &str = "(inconnu)";

/// Contrôles faits avant tout appel à libyang : taille, caractères interdits en XML 1.0 (dont NUL).
fn verify_module_text(text: &str) -> Result<(), YangError> {
    if text.len() > MODULE_SIZE_MAX {
        return Err(YangError::Syntax {
            module: UNKNOWN.to_owned(),
            line: None,
            message: format!("le texte dépasse la taille maximale de {MODULE_SIZE_MAX} octets"),
        });
    }
    if let Some((i, c)) = text
        .char_indices()
        .find(|&(_, c)| !crate::schema::character_xml_valid(c))
    {
        let line = text[..i].matches('\n').count() as u32 + 1;
        return Err(YangError::Syntax {
            module: UNKNOWN.to_owned(),
            line: Some(line),
            message: format!("caractère interdit en XML 1.0 (U+{:04X})", u32::from(c)),
        });
    }
    Ok(())
}

/// Lit un fichier de module : format d'après l'extension, UTF-8.
fn read_module_file(path: &Path) -> Result<(String, FormatSource), YangError> {
    let io = |e: std::io::Error| YangError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };
    let module = path
        .file_stem()
        .map_or_else(|| UNKNOWN.to_owned(), |s| s.to_string_lossy().into_owned());
    let syntax = |message: String| YangError::Syntax {
        module: module.clone(),
        line: None,
        message,
    };
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    let format = match extension.as_deref() {
        Some("yang") => FormatSource::Yang,
        Some("yin") => FormatSource::Yin,
        _ => {
            return Err(syntax(
                "extension de fichier inconnue (attendu .yang ou .yin)".to_owned(),
            ));
        }
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    if meta.len() > MODULE_SIZE_MAX as u64 {
        return Err(syntax(format!(
            "le fichier dépasse la taille maximale de {MODULE_SIZE_MAX} octets"
        )));
    }
    let bytes = std::fs::read(path).map_err(io)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| syntax("le contenu du fichier n'est pas de l'UTF-8".to_owned()))?;
    Ok((text, format))
}

impl ContextBuilder {
    /// Constructeur vide : aucun module, aucun chemin de recherche.
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new();
    /// ```
    pub fn new() -> ContextBuilder {
        ContextBuilder::default()
    }

    /// Ajoute un répertoire de recherche (après les précédents). Ne lit rien.
    ///
    /// Le chemin est conservé tel quel ; s'il n'existe pas ou n'est pas lisible,
    /// `YangError::Io { path }` (avec ce chemin exact) est rendue au plus tard par `compile()`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().search_path(Path::new("/modeles"));
    /// ```
    pub fn search_path(mut self, path: &Path) -> ContextBuilder {
        self.paths.push(path.to_path_buf());
        self
    }

    /// Ajoute et **implémente** un module donné par son texte.
    ///
    /// Le nom et la révision viennent du texte. Un texte vide ou qui n'est pas du YANG/YIN rend
    /// `Syntax` (jamais de panique), avec `line` selon la règle du module ; un texte YIN avec
    /// `<!DOCTYPE` rend `Syntax`. Taille maximale du texte : 16 Mio (`16 * 1024 * 1024` octets),
    /// au-delà `Syntax`. Le texte est refusé s'il
    /// contient un caractère interdit en XML 1.0 (dont NUL) : `Syntax`.
    ///
    /// ```no_run
    /// use nos_yang::context::{ContextBuilder, FormatSource};
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let text = "module ex-court { namespace \"urn:example:short\"; prefix c; }";
    /// let _c = ContextBuilder::new().add_module_text(text, FormatSource::Yang)?;
    /// # Ok(()) }
    /// ```
    pub fn add_module_text(
        self,
        text: &str,
        format: FormatSource,
    ) -> Result<ContextBuilder, YangError> {
        self.add_text(text, format, true)
    }

    /// Ajoute et **implémente** un module lu dans un fichier.
    ///
    /// Le format vient de l'extension : `.yang` ou `.yin` (casse indifférente). Fichier illisible :
    /// `Io { path }` (le chemin donné). Autre extension : `Syntax` (module = nom du fichier sans
    /// extension). Contenu non UTF-8 : `Syntax`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let _c = ContextBuilder::new()
    ///     .add_file(Path::new("/modeles/ex-types@2024-01-10.yang"))?;
    /// # Ok(()) }
    /// ```
    pub fn add_file(self, path: &Path) -> Result<ContextBuilder, YangError> {
        let (text, format) = read_module_file(path)?;
        self.add_text(&text, format, true)
    }

    /// Charge et **implémente** un module depuis les chemins de recherche.
    ///
    /// `revision: Some(r)` exige exactement `r`. `None` prend la révision la plus récente
    /// disponible. Module absent des chemins : `ModuleMissing { name, revision }` (rendu par cet
    /// appel). Ses `import` sont résolus comme décrit dans la documentation du module.
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let _c = ContextBuilder::new()
    ///     .search_path(std::path::Path::new("/modeles"))
    ///     .load_module("ex-types", Some("2024-01-10"))?;
    /// # Ok(()) }
    /// ```
    pub fn load_module(
        mut self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<ContextBuilder, YangError> {
        let revision = revision.filter(|r| !r.is_empty());
        if !identifier_valid(name) || revision.is_some_and(|r| !revision_valid(r)) {
            return Err(YangError::ModuleMissing {
                name: name.to_owned(),
                revision: revision.map(str::to_owned),
            });
        }
        let request = Request {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            wildcard: revision.is_none(),
        };
        if !self.requests.contains(&request) {
            self.requests.push(request);
        }
        Ok(self)
    }

    /// Demande l'activation de fonctionnalités d'un module (cumulatif, sans doublon).
    ///
    /// Une liste vide ne fait rien. Rien n'est vérifié ici : à `compile()`, un nom absent du module
    /// rend `UnknownFeature { module, name }` ; un module absent du contexte rend
    /// `ModuleMissing { name: module, revision: None }` ; un module non implémenté rend
    /// `Compilation`. Sans appel, **aucune** fonctionnalité n'est active (RFC 7950 §7.20.1).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().activate_features("ex-option", &["encryption"]);
    /// ```
    pub fn activate_features(
        mut self,
        module: &str,
        features: &[&str],
    ) -> ContextBuilder {
        let f = self.functions_of(module);
        for name in features {
            if !f.names.iter().any(|n| n == name) {
                f.names.push((*name).to_owned());
            }
        }
        self
    }

    /// Demande l'activation de **toutes** les fonctionnalités du module (l'emporte sur
    /// `activate_features`).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// let _c = ContextBuilder::new().all_features("ex-option");
    /// ```
    pub fn all_features(mut self, module: &str) -> ContextBuilder {
        self.functions_of(module).all_of_them = true;
        self
    }

    /// Compile l'ensemble et rend le contexte immuable.
    ///
    /// Erreurs possibles : toutes celles de [`YangError`] qui concernent les modules. Les modules
    /// sont traités dans l'ordre d'ajout ; la première erreur est rendue. Deux révisions
    /// implémentées d'un même module : `RevisionConflict` (RFC 7950 §5.6.5). Une déviation dont la
    /// cible n'existe pas, ou qui rendrait le modèle invalide : `Compilation` (RFC 7950 §7.20.3).
    ///
    /// ```no_run
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let ctx = ContextBuilder::new()
    ///     .search_path(std::path::Path::new("/modeles"))
    ///     .load_module("ex-reseau", None)?
    ///     .compile()?;
    /// assert!(ctx.module("ex-reseau").is_some());
    /// # Ok(()) }
    /// ```
    pub fn compile(self) -> Result<YangContext, YangError> {
        self.verify_paths()?;
        self.verify_revisions()?;
        let compile = binding::compile(&self)?;
        Ok(YangContext::assemble(compile))
    }
}

/// Contexte YANG compilé : immuable, `Send + Sync`, partagé par `Arc<YangContext>`.
///
/// Toutes les méthodes sont déterministes : mêmes modules, mêmes résultats, dans le même ordre.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_yang::context::ContextBuilder;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let ctx = Arc::new(ContextBuilder::new().load_module("ex-reseau", None)?.compile()?);
/// let ctx2 = Arc::clone(&ctx);
/// std::thread::spawn(move || ctx2.modules().len());
/// # Ok(()) }
/// ```
pub struct YangContext {
    /// Modules listés, triés par nom puis révision.
    modules: Vec<InfoModule>,
    /// Nom vers le module retenu par `module()`.
    by_name: HashMap<String, usize>,
    /// Espace de noms vers le module retenu.
    by_space: HashMap<String, usize>,
    /// Empreinte, calculée à la compilation.
    fingerprint: SchemaFingerprint,
    /// Schéma copié hors de libyang.
    schema: Schema,
    /// Contexte libyang (gardé pour la vérification des motifs).
    binding: Link,
}

impl fmt::Debug for YangContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteYang")
            .field("modules", &self.modules.len())
            .field("noeuds", &self.schema.nodes.len())
            .field("empreinte", &self.fingerprint)
            .finish()
    }
}

impl YangContext {
    /// Assemble le contexte à partir du résultat de la liaison.
    fn assemble(compile: binding::Compile) -> YangContext {
        let binding::Compile {
            modules,
            schema,
            binding,
        } = compile;
        let lines: Vec<ModuleFingerprint<'_>> = modules
            .iter()
            .map(|m| ModuleFingerprint {
                name: &m.name,
                revision: m.revision.as_deref(),
                implemented: m.implemented,
                features: &m.active_features,
                deviations: &m.deviations,
            })
            .collect();
        let fingerprint = compute_fingerprint(&lines);
        let by_name = choose(&modules, |m| m.name.as_str());
        let by_space = choose(&modules, |m| m.namespace.as_str());
        YangContext {
            modules,
            by_name,
            by_space,
            fingerprint,
            schema,
            binding,
        }
    }

    pub(crate) fn schema(&self) -> &Schema {
        &self.schema
    }

    pub(crate) fn binding(&self) -> &Link {
        &self.binding
    }
}

/// Pour chaque clé, le module implémenté, sinon le plus récent (`modules` est trié).
fn choose<'a>(
    modules: &'a [InfoModule],
    key: impl Fn(&'a InfoModule) -> &'a str,
) -> HashMap<String, usize> {
    let mut choice: HashMap<String, usize> = HashMap::new();
    for (i, m) in modules.iter().enumerate() {
        let k = key(m).to_owned();
        match choice.get(&k) {
            Some(&j) if modules[j].implemented && !m.implemented => {}
            _ => {
                choice.insert(k, i);
            }
        }
    }
    choice
}

impl YangContext {
    /// Tous les modules listés, triés par nom puis révision (absente avant les autres).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let names: Vec<String> = ctx.modules().into_iter().map(|m| m.name).collect();
    /// # let _ = names; }
    /// ```
    pub fn modules(&self) -> Vec<InfoModule> {
        self.modules.clone()
    }

    /// Les mêmes modules que [`YangContext::modules`], **par référence** (aucune copie), pour
    /// l'usage répété par élément. Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let n = ctx.modules_ref().len();
    /// # let _ = n; }
    /// ```
    pub fn modules_ref(&self) -> &[InfoModule] {
        &self.modules
    }

    /// Comme [`YangContext::module`], par référence ; temps constant ou logarithmique.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module_ref("ex-reseau");
    /// # }
    /// ```
    pub fn module_ref(&self, name: &str) -> Option<&InfoModule> {
        self.by_name.get(name).map(|&i| &self.modules[i])
    }

    /// Le module de ce nom : sa révision **implémentée** si elle existe, sinon la plus récente.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module("ex-reseau");
    /// # }
    /// ```
    pub fn module(&self, name: &str) -> Option<InfoModule> {
        self.module_ref(name).cloned()
    }

    /// Le module d'un espace de noms XML (même règle de choix que [`YangContext::module`]).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let _m = ctx.module_by_namespace("urn:ex:reseau");
    /// # }
    /// ```
    pub fn module_by_namespace(&self, namespace: &str) -> Option<InfoModule> {
        self.by_space
            .get(namespace)
            .map(|&i| self.modules[i].clone())
    }

    /// Nœud désigné par un chemin de schéma texte.
    ///
    /// # Format du chemin
    ///
    /// `/module:node/node/other-module:node`.
    ///
    /// - Il commence par `/`. Chaque pas est un identifiant YANG (`[A-Za-z_][A-Za-z0-9_.-]*`),
    ///   éventuellement précédé de `module:` (nom du **module**, jamais le préfixe).
    /// - Le premier pas porte **toujours** le nom du module. Un pas suivant ne le porte que si le
    ///   module change par rapport au pas précédent ; un préfixe redondant (égal au module du pas
    ///   précédent) est toléré en entrée, jamais produit par `schema_path`.
    /// - `choice` et `case` n'apparaissent jamais dans le chemin (on passe de `interface` à `vlan`
    ///   sans nommer le choix). `input` et `output` d'un `rpc` ou d'une `action` sont de vrais pas.
    /// - Sont refusés (`InvalidSchemaPath`, avec une raison) : chaîne vide, `/` seul, chemin
    ///   relatif, pas vide (`//`, `/` final), premier pas sans module, identifiant mal formé,
    ///   espace, prédicat (`[`), `*`, `.`, `..`.
    ///
    /// Un chemin bien formé qui ne désigne rien (module inconnu, nœud absent ou supprimé par une
    /// déviation, nœud d'une fonctionnalité inactive, préfixe manquant après un changement de
    /// module) rend `NodeMissing { path }`.
    ///
    /// Complexité : temps constant ou logarithmique (index construit à la compilation).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// let cost = ctx.node("/ex-reseau:reseau/interface/ex-augment:cout")?;
    /// # let _ = (mtu, cost); Ok(()) }
    /// ```
    pub fn node(&self, schema_path: &str) -> Result<NodeSchema<'_>, YangError> {
        let idx = self.schema.resolve(schema_path)?;
        Ok(NodeSchema::new(self, idx))
    }

    /// Nœud d'un identifiant (voir [`SchemaNodeId`] pour la validité). Un identifiant produit par un
    /// contexte de **même empreinte** rend le même nœud ; un rang inexistant rend `None`. Temps
    /// constant.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let n = ctx.node("/ex-reseau:reseau")?;
    /// assert_eq!(ctx.node_by_id(n.id()), Some(n));
    /// # Ok(()) }
    /// ```
    pub fn node_by_id(&self, id: SchemaNodeId) -> Option<NodeSchema<'_>> {
        if (id.rank() as usize) < self.schema.nodes.len() {
            Some(NodeSchema::new(self, id.rank()))
        } else {
            None
        }
    }

    /// Nœuds de données de premier niveau des modules **implémentés**.
    ///
    /// Ni `rpc` ni `notification`. Un `choice` de premier niveau est traversé : ses nœuds de
    /// données sont des racines, jamais le `choice` ni ses `case`. Tri : nom de module, puis ordre
    /// de définition dans le schéma compilé.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// for r in ctx.roots() { println!("{}", r.schema_path()); }
    /// # }
    /// ```
    pub fn roots(&self) -> Vec<NodeSchema<'_>> {
        self.schema
            .roots
            .iter()
            .map(|&r| NodeSchema::new(self, r))
            .collect()
    }

    /// Les `rpc` de premier niveau des modules **implémentés** (même ordre que
    /// [`YangContext::roots`] : nom de module, puis ordre de définition).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// for r in ctx.rpcs() { println!("{}:{}", r.module(), r.name()); }
    /// # }
    /// ```
    pub fn rpcs(&self) -> Vec<NodeSchema<'_>> {
        self.schema
            .rpcs
            .iter()
            .map(|&r| NodeSchema::new(self, r))
            .collect()
    }

    /// L'identité `module:name` (nom du module qui la définit), ou `None` si elle n'existe pas.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let _i = ctx.identity("ex-types", "ethernet");
    /// # }
    /// ```
    pub fn identity(&self, module: &str, name: &str) -> Option<Identity> {
        let id = Identity::new_value(module, name);
        if self.schema.identity_exists(&id) {
            Some(id)
        } else {
            None
        }
    }

    /// Identités dérivées de `base`, directement ou non : fermeture transitive, triée (ordre de
    /// [`Identity`]), sans doublon, **sans la base elle-même**. Vide pour une identité inconnue.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// use nos_yang::context::Identity;
    /// let derived_all = ctx.identities_derived(&Identity::new_value("ex-types", "type-interface"));
    /// # let _ = derived_all; }
    /// ```
    pub fn identities_derived(&self, base: &Identity) -> Vec<Identity> {
        self.schema.derived_all(base)
    }

    /// Empreinte du jeu de modules (voir [`SchemaFingerprint`] pour le calcul). Calculée à la
    /// compilation ; temps constant.
    ///
    /// Invariant exact : `ctx.library().fingerprint() == ctx.fingerprint()` (toujours). Les modules
    /// internes de libyang qui sont importés sont listés, donc comptés ; leur révision dépend de la
    /// version de libyang embarquée, qui est donc figée avec la version de `yang3`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// println!("{}", ctx.fingerprint());
    /// # }
    /// ```
    pub fn fingerprint(&self) -> SchemaFingerprint {
        self.fingerprint
    }
}

// ---------------------------------------------------------------------------------------------
// Aides partagées avec `library.rs` (WP111), restreintes à `pub(crate)`. `parse_module`
// et ses types sont, eux, des API publiques documentées (consommateurs M6).
// ---------------------------------------------------------------------------------------------

/// Une ligne du calcul d'empreinte.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleFingerprint<'a> {
    /// Nom du module.
    pub name: &'a str,
    /// Révision, si connue.
    pub revision: Option<&'a str>,
    /// `true` si implémenté.
    pub implemented: bool,
    /// Fonctionnalités actives (ordre quelconque).
    pub features: &'a [String],
    /// Modules de déviation (ordre quelconque).
    pub deviations: &'a [String],
}

/// Calcule l'empreinte de modules dans un ordre quelconque. **Précondition** : les noms,
/// révisions, fonctionnalités et déviations sont déjà validés (identifiants YANG, révision
/// `AAAA-MM-JJ`, aucun espace ni saut de ligne) ; `Some("")` est normalisé en `None` **avant** (par
/// les constructeurs de `ModuleSet` et par `YangContext`). La fonction ne valide rien. Calcul : trie une copie, construit le texte
/// décrit sur [`SchemaFingerprint`] puis le hache en SHA-256. Partagé par
/// [`YangContext::fingerprint`] et `ModuleSet::fingerprint` pour garantir l'égalité des deux.
pub(crate) fn compute_fingerprint(modules: &[ModuleFingerprint<'_>]) -> SchemaFingerprint {
    let mut sort: Vec<&ModuleFingerprint<'_>> = modules.iter().collect();
    sort.sort_by(|a, b| {
        (a.name, a.revision.unwrap_or_default()).cmp(&(b.name, b.revision.unwrap_or_default()))
    });
    let mut text = String::from("nos-yang-empreinte-v1\n");
    for m in sort {
        let revision = m.revision.filter(|r| !r.is_empty()).unwrap_or("-");
        let state = if m.implemented { "implemente" } else { "import" };
        text.push_str(&format!("module {} {revision} {state}\n", m.name));
        let mut features: Vec<&String> = m.features.iter().collect();
        features.sort();
        for f in features {
            text.push_str(&format!("feature {f}\n"));
        }
        let mut deviations: Vec<&String> = m.deviations.iter().collect();
        deviations.sort();
        for d in deviations {
            text.push_str(&format!("deviation {d}\n"));
        }
    }
    SchemaFingerprint(Sha256::digest(text.as_bytes()).into())
}

/// Nature d'une dépendance d'un module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    /// Énoncé `import`.
    Import,
    /// Énoncé `include`.
    Inclusion,
}

/// Dépendance (`import` ou `include`) lue dans le texte d'un module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDependency {
    /// Nom du module ou sous-module visé.
    pub name: String,
    /// `revision-date` demandée, si présente.
    pub revision: Option<String>,
    /// Import ou inclusion.
    pub kind: DependencyKind,
}

/// En-tête d'un module lu sans le compiler : API publique pour M6 (téléchargement des dépendances
/// d'un module, WP104 / WP105 / WP120).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleAnalysis {
    /// Nom du module ou du sous-module.
    pub name: String,
    /// Révision la plus récente déclarée.
    pub revision: Option<String>,
    /// `import` et `include`, dans l'ordre du texte.
    pub dependencies: Vec<ModuleDependency>,
}

/// Lit le nom, la révision et les dépendances d'un texte YANG ou YIN **sans** le compiler (sans
/// résoudre aucun import). Sert à `from_set` (fermeture des dépendances), à `ModuleDirectory`
/// (vérification de la révision d'un fichier sans révision dans son nom) et à M6
/// (`CacheSchemas::fill` télécharge, après les entrées d'un jeu, les modules que leurs
/// `import` / `include` désignent hors du jeu : voir [`ContextBuilder::from_set`]).
///
/// Les commentaires et les chaînes sont respectés ; `ModuleAnalysis::dependencies` suit l'ordre du
/// texte, sans doublon exact. Erreurs : `Syntax` (dont YIN avec `<!DOCTYPE`). Un sous-module est
/// analysé comme un module (son nom est celui du sous-module).
///
/// ```no_run
/// use nos_yang::context::{parse_module, FormatSource};
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let a = parse_module("module m { namespace \"urn:m\"; prefix m; }", FormatSource::Yang)?;
/// assert_eq!(a.name, "m");
/// # Ok(()) }
/// ```
pub fn parse_module(text: &str, format: FormatSource) -> Result<ModuleAnalysis, YangError> {
    parse_internal(text, format).map(|(analysis, _)| analysis)
}

impl ContextBuilder {
    /// Met un module à disposition des `import`/`include` **sans l'implémenter** (réservé à
    /// `from_set`). Nom et révision viennent du texte. Même erreurs que `add_module_text`.
    pub(crate) fn add_import_text(
        self,
        text: &str,
        format: FormatSource,
    ) -> Result<ContextBuilder, YangError> {
        self.add_text(text, format, false)
    }
}

/// Ne sert qu'à vérifier à la compilation que le contexte et les nœuds sont partageables entre
/// fils. WP110 conserve cette vérification.
const fn requires_send_sync<T: Send + Sync>() {}
const _: () = requires_send_sync::<YangContext>();
const _: () = requires_send_sync::<NodeSchema<'static>>();
const _: () = requires_send_sync::<ModuleSet>();
const _: () = requires_send_sync::<InfoModule>();
const _: () = requires_send_sync::<LeafType<'static>>();
const _: () = requires_send_sync::<CanonicalValue>();

// ---------------------------------------------------------------------------------------------
// Analyse d'en-tête (sans compilation) : YANG par un petit lexeur, YIN par `quick-xml`.
// ---------------------------------------------------------------------------------------------

/// Profondeur maximale d'imbrication acceptée par l'analyse d'en-tête.
const MAX_DEPTH: usize = 512;

/// Numéro de ligne (à partir de 1) d'un décalage en octets.
fn line_of(text: &str, offset: usize) -> u32 {
    let end = offset.min(text.len());
    let n = text.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    u32::try_from(n + 1).unwrap_or(u32::MAX)
}

/// Un énoncé YANG gardé par l'analyse (les niveaux profonds sont jetés).
struct Statement {
    keyword: String,
    argument: Option<String>,
    children: Vec<Statement>,
}

/// Jeton YANG.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    /// Chaîne (le booléen vaut `true` si elle était entre guillemets).
    Word(String, bool),
    OpeningBrace,
    ClosingBrace,
    Semicolon,
}

/// Lexeur YANG (RFC 7950 §6.1).
struct Lexer<'a> {
    text: &'a str,
    pos: usize,
    /// Dernier décalage dont les fins de ligne ont été comptées, et le numéro de ligne trouvé.
    count_pos: usize,
    count_line: u32,
}

impl<'a> Lexer<'a> {
    fn remains(&self) -> &'a str {
        &self.text[self.pos..]
    }

    /// Numéro de ligne (à partir de 1) de la position courante. Le décalage ne recule jamais :
    /// le comptage est incrémental (temps linéaire sur tout le texte).
    fn line(&mut self) -> u32 {
        let n = self.text.as_bytes()[self.count_pos..self.pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        self.count_pos = self.pos;
        self.count_line = self
            .count_line
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        self.count_line
    }

    /// Saute espaces et commentaires. Rend une erreur si un commentaire n'est pas fermé.
    fn skip_blanks(&mut self) -> Result<(), (u32, String)> {
        loop {
            let remains = self.remains();
            let trimmed = remains.trim_start_matches([' ', '\t', '\r', '\n']);
            self.pos += remains.len() - trimmed.len();
            if trimmed.starts_with("//") {
                match trimmed.find('\n') {
                    Some(end) => self.pos += end + 1,
                    None => self.pos = self.text.len(),
                }
            } else if let Some(after) = trimmed.strip_prefix("/*") {
                match after.find("*/") {
                    Some(end) => self.pos += end + 4,
                    None => {
                        return Err((self.line(), "commentaire non fermé".to_owned()));
                    }
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Jeton suivant avec la ligne où il commence ; `None` à la fin du texte.
    fn next(&mut self) -> Result<Option<(Token, u32)>, (u32, String)> {
        self.skip_blanks()?;
        let line = self.line();
        let remains = self.remains();
        let Some(c) = remains.chars().next() else {
            return Ok(None);
        };
        let token = match c {
            '{' => {
                self.pos += 1;
                Token::OpeningBrace
            }
            '}' => {
                self.pos += 1;
                Token::ClosingBrace
            }
            ';' => {
                self.pos += 1;
                Token::Semicolon
            }
            '\'' => {
                let Some(end) = remains[1..].find('\'') else {
                    return Err((line, "chaîne entre apostrophes non fermée".to_owned()));
                };
                self.pos += end + 2;
                Token::Word(remains[1..=end].to_owned(), true)
            }
            '"' => {
                let mut value = String::new();
                let mut it = remains[1..].char_indices();
                let mut end = None;
                while let Some((i, cur_path)) = it.next() {
                    match cur_path {
                        '"' => {
                            end = Some(i);
                            break;
                        }
                        '\\' => match it.next() {
                            Some((_, 'n')) => value.push('\n'),
                            Some((_, 't')) => value.push('\t'),
                            Some((_, '"')) => value.push('"'),
                            Some((_, '\\')) => value.push('\\'),
                            Some((_, other)) => {
                                value.push('\\');
                                value.push(other);
                            }
                            None => break,
                        },
                        other => value.push(other),
                    }
                }
                let Some(end) = end else {
                    return Err((line, "chaîne entre guillemets non fermée".to_owned()));
                };
                self.pos += end + 2;
                Token::Word(value, true)
            }
            _ => {
                let mut end = 0;
                for (i, cur_path) in remains.char_indices() {
                    let comment_start =
                        remains[i..].starts_with("//") || remains[i..].starts_with("/*");
                    if matches!(cur_path, ' ' | '\t' | '\r' | '\n' | ';' | '{' | '}') || comment_start
                    {
                        break;
                    }
                    end = i + cur_path.len_utf8();
                }
                self.pos += end;
                Token::Word(remains[..end].to_owned(), false)
            }
        };
        Ok(Some((token, line)))
    }
}

/// Analyseur d'énoncés YANG.
struct YangParser<'a> {
    lexer: Lexer<'a>,
    /// Jeton lu d'avance.
    taken: Option<(Token, u32)>,
    /// Nom du module, dès qu'il est lu.
    name: Option<String>,
}

type LineError = (Option<u32>, String);

impl YangParser<'_> {
    fn next(&mut self) -> Result<Option<(Token, u32)>, LineError> {
        match self.taken.take() {
            Some(j) => Ok(Some(j)),
            None => self.lexer.next().map_err(|(l, m)| (Some(l), m)),
        }
    }

    fn look(&mut self) -> Result<Option<&(Token, u32)>, LineError> {
        if self.taken.is_none() {
            self.taken = self.lexer.next().map_err(|(l, m)| (Some(l), m))?;
        }
        Ok(self.taken.as_ref())
    }

    fn statement(&mut self, depth: usize) -> Result<Statement, LineError> {
        if depth > MAX_DEPTH {
            return Err((
                Some(self.lexer.line()),
                "imbrication trop profonde".to_owned(),
            ));
        }
        let (keyword, line) = match self.next()? {
            Some((Token::Word(m, _), l)) => (m, l),
            Some((_, l)) => return Err((Some(l), "mot-clé attendu".to_owned())),
            None => return Err((None, "énoncé attendu en fin de texte".to_owned())),
        };
        // Argument éventuel, avec concaténation par « + ».
        let mut argument: Option<String> = None;
        if let Some((Token::Word(..), _)) = self.look()? {
            if let Some((Token::Word(a, _), _)) = self.next()? {
                argument = Some(a);
            }
            loop {
                let more = matches!(self.look()?, Some((Token::Word(p, false), _)) if p == "+");
                if !more {
                    break;
                }
                self.next()?;
                match self.next()? {
                    Some((Token::Word(sequence, _), _)) => {
                        argument.get_or_insert_with(String::new).push_str(&sequence);
                    }
                    Some((_, l)) => {
                        return Err((Some(l), "chaîne attendue après « + »".to_owned()));
                    }
                    None => return Err((None, "chaîne attendue après « + »".to_owned())),
                }
            }
        }
        if depth == 0 && self.name.is_none() {
            self.name = argument.clone();
        }
        let mut children = Vec::new();
        match self.next()? {
            Some((Token::Semicolon, _)) => {}
            Some((Token::OpeningBrace, _)) => loop {
                match self.look()? {
                    Some((Token::ClosingBrace, _)) => {
                        self.next()?;
                        break;
                    }
                    Some(_) => {
                        let child = self.statement(depth + 1)?;
                        if depth <= 1 {
                            children.push(child);
                        }
                    }
                    None => {
                        return Err((
                            Some(line),
                            format!("accolade non fermée pour l'énoncé « {keyword} »"),
                        ));
                    }
                }
            },
            Some((_, l)) => {
                return Err((
                    Some(l),
                    format!("« ; » ou « {{ » attendu après « {keyword} »"),
                ));
            }
            None => {
                return Err((
                    None,
                    format!("fin de texte inattendue dans l'énoncé « {keyword} »"),
                ));
            }
        }
        Ok(Statement {
            keyword,
            argument,
            children,
        })
    }
}

fn syntax(module: Option<&str>, line: Option<u32>, message: String) -> YangError {
    YangError::Syntax {
        module: module.unwrap_or(UNKNOWN).to_owned(),
        line,
        message,
    }
}

/// Date la plus récente parmi des révisions `AAAA-MM-JJ`.
fn more_recent_entry(revisions: impl Iterator<Item = String>) -> Option<String> {
    revisions.max()
}

fn parse_yang(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
    let mut parser = YangParser {
        lexer: Lexer {
            text,
            pos: 0,
            count_pos: 0,
            count_line: 1,
        },
        taken: None,
        name: None,
    };
    if parser
        .look()
        .map_err(|(l, m)| syntax(None, l, m))?
        .is_none()
    {
        return Err(syntax(None, None, "texte vide".to_owned()));
    }
    let root = parser
        .statement(0)
        .map_err(|(l, m)| syntax(parser.name.as_deref(), l, m))?;
    let known_name = parser.name.clone();
    // Rien ne doit suivre l'énoncé racine.
    if let Some((_, l)) = parser
        .next()
        .map_err(|(l, m)| syntax(known_name.as_deref(), l, m))?
    {
        return Err(syntax(
            known_name.as_deref(),
            Some(l),
            "contenu inattendu après la fin du module".to_owned(),
        ));
    }
    let sub_module = match root.keyword.as_str() {
        "module" => false,
        "submodule" => true,
        other => {
            return Err(syntax(
                known_name.as_deref(),
                Some(1),
                format!("« module » ou « submodule » attendu, « {other} » trouvé"),
            ));
        }
    };
    let Some(name) = root.argument.clone() else {
        return Err(syntax(None, Some(1), "nom du module absent".to_owned()));
    };
    if !identifier_valid(&name) {
        return Err(syntax(
            Some(&name),
            Some(1),
            "nom de module invalide".to_owned(),
        ));
    }
    let revision = more_recent_entry(
        root
            .children
            .iter()
            .filter(|e| e.keyword == "revision")
            .filter_map(|e| e.argument.clone()),
    );
    if let Some(r) = &revision
        && !revision_valid(r)
    {
        return Err(syntax(
            Some(&name),
            None,
            format!("révision invalide « {r} »"),
        ));
    }
    let mut dependencies: Vec<ModuleDependency> = Vec::new();
    for e in &root.children {
        let kind = match e.keyword.as_str() {
            "import" => DependencyKind::Import,
            "include" => DependencyKind::Inclusion,
            _ => continue,
        };
        let Some(target) = e.argument.clone() else {
            return Err(syntax(
                Some(&name),
                None,
                format!("« {} » sans nom de module", e.keyword),
            ));
        };
        let revision = e
            .children
            .iter()
            .find(|x| x.keyword == "revision-date")
            .and_then(|x| x.argument.clone());
        let dep_item = ModuleDependency {
            name: target,
            revision,
            kind,
        };
        if !dependencies.contains(&dep_item) {
            dependencies.push(dep_item);
        }
    }
    Ok((
        ModuleAnalysis {
            name,
            revision,
            dependencies,
        },
        sub_module,
    ))
}

fn value_attribute(
    e: &quick_xml::events::BytesStart<'_>,
    attribute: &str,
) -> Result<Option<String>, String> {
    for a in e.attributes() {
        let a = a.map_err(|x| x.to_string())?;
        if a.key.local_name().as_ref() == attribute {
            return Ok(Some(a.value.to_string()));
        }
    }
    Ok(None)
}

fn parse_yin(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(text);
    let mut stack: Vec<String> = Vec::new();
    let mut name: Option<String> = None;
    let mut sub_module = false;
    let mut revisions: Vec<String> = Vec::new();
    let mut dependencies: Vec<ModuleDependency> = Vec::new();
    let mut dependency_open = false;
    loop {
        let event = reader.read_event();
        let position = usize::try_from(reader.error_position()).unwrap_or(usize::MAX);
        let line = Some(line_of(text, position));
        let (start, empty) = match event {
            Err(e) => return Err(syntax(name.as_deref(), line, e.to_string())),
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(syntax(
                    name.as_deref(),
                    line,
                    "déclaration <!DOCTYPE refusée (aucune entité n'est développée)".to_owned(),
                ));
            }
            Ok(Event::End(_)) => {
                stack.pop();
                if stack.len() <= 1 {
                    dependency_open = false;
                }
                continue;
            }
            Ok(Event::Start(e)) => (e, false),
            Ok(Event::Empty(e)) => (e, true),
            Ok(_) => continue,
        };
        let element = start.local_name().as_ref().to_owned();
        let attribute =
            |a: &str| value_attribute(&start, a).map_err(|m| syntax(name.as_deref(), line, m));
        match stack.len() {
            0 => {
                sub_module = match element.as_str() {
                    "module" => false,
                    "submodule" => true,
                    other => {
                        return Err(syntax(
                            None,
                            line,
                            format!("élément racine « {other} » inattendu"),
                        ));
                    }
                };
                name = attribute("name")?;
            }
            1 => match element.as_str() {
                "revision" => {
                    if let Some(d) = attribute("date")? {
                        revisions.push(d);
                    }
                }
                "import" | "include" => {
                    let kind = if element == "import" {
                        DependencyKind::Import
                    } else {
                        DependencyKind::Inclusion
                    };
                    if let Some(target) = attribute("module")? {
                        let dep_item = ModuleDependency {
                            name: target,
                            revision: None,
                            kind,
                        };
                        if !dependencies.contains(&dep_item) {
                            dependencies.push(dep_item);
                            dependency_open = !empty;
                        }
                    }
                }
                _ => {}
            },
            2 if element == "revision-date" && dependency_open => {
                if let (Some(d), Some(latest)) = (attribute("date")?, dependencies.last_mut()) {
                    latest.revision = Some(d);
                }
            }
            _ => {}
        }
        if !empty {
            stack.push(element);
        }
    }
    if !stack.is_empty() {
        return Err(syntax(
            name.as_deref(),
            Some(line_of(text, text.len())),
            "document XML non terminé".to_owned(),
        ));
    }
    let Some(name) = name else {
        return Err(syntax(
            None,
            None,
            "élément racine module ou submodule absent".to_owned(),
        ));
    };
    if !identifier_valid(&name) {
        return Err(syntax(
            Some(&name),
            None,
            "nom de module invalide".to_owned(),
        ));
    }
    let revision = more_recent_entry(revisions.into_iter());
    Ok((
        ModuleAnalysis {
            name,
            revision,
            dependencies,
        },
        sub_module,
    ))
}

/// Analyse d'en-tête qui dit aussi si le texte est celui d'un sous-module.
pub(crate) fn parse_internal(
    text: &str,
    format: FormatSource,
) -> Result<(ModuleAnalysis, bool), YangError> {
    if text.trim().is_empty() {
        return Err(syntax(None, None, "texte vide".to_owned()));
    }
    match format {
        FormatSource::Yang => parse_yang(text),
        FormatSource::Yin => parse_yin(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yang(text: &str) -> Result<(ModuleAnalysis, bool), YangError> {
        parse_internal(text, FormatSource::Yang)
    }

    #[test]
    fn fingerprint_without_module() {
        assert_eq!(
            compute_fingerprint(&[]).to_string(),
            "5d39eb8d52a500ad5ddf9cd0cb0a0e24d0065a3126743c9e4cea47e21e91e038"
        );
    }

    #[test]
    fn fingerprint_contract_vector() {
        let functions = vec!["option-a".to_owned()];
        let deviations = vec!["ex-biblio-dev".to_owned()];
        let empty: Vec<String> = Vec::new();
        let a = ModuleFingerprint {
            name: "ex-biblio",
            revision: Some("2024-04-01"),
            implemented: true,
            features: &functions,
            deviations: &deviations,
        };
        let b = ModuleFingerprint {
            name: "ex-biblio-types",
            revision: Some("2024-01-01"),
            implemented: false,
            features: &empty,
            deviations: &empty,
        };
        let expected = "d93567a414d89dd6f2e15a6896a58bf3cacae23b750a55633b50f108bdf3be6e";
        assert_eq!(compute_fingerprint(&[a, b]).to_string(), expected);
        // L'ordre des entrées ne compte pas.
        assert_eq!(compute_fingerprint(&[b, a]).to_string(), expected);
    }

    #[test]
    fn fingerprint_sensitive_to_each_field() {
        let empty: Vec<String> = Vec::new();
        let one = vec!["x".to_owned()];
        let base = ModuleFingerprint {
            name: "m",
            revision: Some("2024-01-01"),
            implemented: true,
            features: &empty,
            deviations: &empty,
        };
        let e0 = compute_fingerprint(&[base]);
        let variants = [
            ModuleFingerprint { name: "n", ..base },
            ModuleFingerprint {
                revision: Some("2024-01-02"),
                ..base
            },
            ModuleFingerprint {
                revision: None,
                ..base
            },
            ModuleFingerprint {
                implemented: false,
                ..base
            },
            ModuleFingerprint {
                features: &one,
                ..base
            },
            ModuleFingerprint {
                deviations: &one,
                ..base
            },
        ];
        let mut views = vec![e0];
        for v in variants {
            let e = compute_fingerprint(&[v]);
            assert!(!views.contains(&e));
            views.push(e);
        }
        // `Some("")` vaut `None`.
        let without = ModuleFingerprint {
            revision: None,
            ..base
        };
        let empty_rev = ModuleFingerprint {
            revision: Some(""),
            ..base
        };
        assert_eq!(compute_fingerprint(&[without]), compute_fingerprint(&[empty_rev]));
        // Les fonctionnalités sont triées.
        let ab = vec!["a".to_owned(), "b".to_owned()];
        let ba = vec!["b".to_owned(), "a".to_owned()];
        assert_eq!(
            compute_fingerprint(&[ModuleFingerprint {
                features: &ab,
                ..base
            }]),
            compute_fingerprint(&[ModuleFingerprint {
                features: &ba,
                ..base
            }])
        );
    }

    #[test]
    fn parse_yang_simple() {
        let (a, sub) = yang(
            "module m { // commentaire\n  namespace \"urn:m\"; prefix m;\n  import t { prefix t; revision-date 2024-01-10; }\n  import u { prefix u; }\n  include s;\n  /* bloc */ revision 2023-01-01; revision 2024-02-03 { description \"x\"; }\n  container c { leaf f { type string; } }\n}\n",
        )
        .unwrap();
        assert!(!sub);
        assert_eq!(a.name, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependencies,
            [
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "u".to_owned(),
                    revision: None,
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "s".to_owned(),
                    revision: None,
                    kind: DependencyKind::Inclusion
                },
            ]
        );
    }

    #[test]
    fn parse_yang_strings_and_comments() {
        let (a, _) = yang(
            "module \"m\" + \"x\" { namespace 'urn:m'; prefix m; description \"import fake { prefix f; } // pas un commentaire\"; revision \"2024-\" + \"01-01\"; }",
        )
        .unwrap();
        assert_eq!(a.name, "mx");
        assert_eq!(a.revision.as_deref(), Some("2024-01-01"));
        assert!(a.dependencies.is_empty());
        let (b, sub) = yang("submodule s { belongs-to m { prefix m; } }").unwrap();
        assert!(sub);
        assert_eq!(b.name, "s");
        assert_eq!(b.revision, None);
    }

    #[test]
    fn parse_yang_exact_duplicates() {
        let (a, _) =
            yang("module m { import t { prefix a; } import t { prefix b; } include s; }").unwrap();
        assert_eq!(a.dependencies.len(), 2);
    }

    #[test]
    fn parse_yang_localized_errors() {
        let line = |t: &str| match yang(t) {
            Err(YangError::Syntax { line, .. }) => line,
            other => panic!("Syntaxe attendue : {other:?}"),
        };
        assert_eq!(line(""), None);
        assert_eq!(line("  \n // seulement un commentaire\n"), None);
        assert_eq!(
            line("module m {\n  namespace \"urn:m\";\n  prefix m;\n}\n}\n"),
            Some(5)
        );
        assert_eq!(line("module m {\n  prefix m;\n"), Some(1));
        assert_eq!(line("module m {\n  prefix \"m;\n}\n"), Some(2));
        assert_eq!(line("module m {\n  /* ouvert\n}\n"), Some(2));
        assert_eq!(line("module m {\n  prefix 'm;\n}\n"), Some(2));
        assert_eq!(line("container c { }\n"), Some(1));
        assert_eq!(line("module m { } module n { }"), Some(1));
        assert_eq!(line("module { }"), Some(1));
        assert_eq!(line("module 1m { }"), Some(1));
        assert_eq!(line("module m { revision 2024-1-1; }"), None);
        assert_eq!(line("module m {\n prefix a +;\n}"), Some(2));
        assert_eq!(
            line(&format!(
                "module m {}{}",
                "{ a ".repeat(600),
                "}".repeat(600)
            )),
            Some(1)
        );
        assert_eq!(line("module m { import ; }"), None);
    }

    #[test]
    fn parse_yang_name_in_error() {
        match yang("module ex-cassee {\n  prefix c;\n  bad bad bad }\n") {
            Err(YangError::Syntax { module, .. }) => assert_eq!(module, "ex-cassee"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parse_yin_case() {
        let text = "<?xml version=\"1.0\"?>\n<module name=\"m\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n <namespace uri=\"urn:m\"/>\n <prefix value=\"m\"/>\n <import module=\"t\"><prefix value=\"t\"/><revision-date date=\"2024-01-10\"/></import>\n <include module=\"s\"/>\n <revision date=\"2023-01-01\"/><revision date=\"2024-02-03\"><description><text>x</text></description></revision>\n</module>\n";
        let (a, sub) = parse_internal(text, FormatSource::Yin).unwrap();
        assert!(!sub);
        assert_eq!(a.name, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependencies,
            [
                ModuleDependency {
                    name: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    kind: DependencyKind::Import
                },
                ModuleDependency {
                    name: "s".to_owned(),
                    revision: None,
                    kind: DependencyKind::Inclusion
                },
            ]
        );
        let (b, sub) = parse_internal(
            "<submodule name=\"s\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>",
            FormatSource::Yin,
        )
        .unwrap();
        assert!(sub);
        assert_eq!(b.name, "s");
    }

    #[test]
    fn parse_yin_errors() {
        for bad in [
            "",
            "<module name=\"x\"",
            "<module name=\"x\"><prefix value=\"x\"/>",
            "<!DOCTYPE module [<!ENTITY a \"b\">]><module name=\"x\"/>",
            "<autre name=\"x\"/>",
            "<module/>",
            "<module name=\"1x\"/>",
            "pas du xml",
        ] {
            assert!(
                matches!(
                    parse_internal(bad, FormatSource::Yin),
                    Err(YangError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn line_number() {
        assert_eq!(line_of("a\nb\nc", 0), 1);
        assert_eq!(line_of("a\nb\nc", 2), 2);
        assert_eq!(line_of("a\nb\nc", 4), 3);
        assert_eq!(line_of("a\nb\nc", 100), 3);
    }

    #[test]
    fn builder_validates_texts() {
        let text = "module m { namespace \"urn:m\"; prefix m; revision 2024-01-01; }";
        let c = ContextBuilder::new()
            .add_module_text(text, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.texts().len(), 1);
        assert_eq!(
            c.requests(),
            [Request {
                name: "m".to_owned(),
                revision: Some("2024-01-01".to_owned()),
                wildcard: false
            }]
        );
        // Même texte : idempotent.
        let c = c.add_module_text(text, FormatSource::Yang).unwrap();
        assert_eq!(c.texts().len(), 1);
        assert_eq!(c.requests().len(), 1);
        // Texte différent pour le même nom@révision.
        let other = format!("{text} // variante");
        match c.add_module_text(&other, FormatSource::Yang) {
            Err(YangError::Compilation {
                module, message, ..
            }) => {
                assert_eq!(module, "m");
                assert!(message.contains("m@2024-01-01"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn builder_rejects_null_size_and_sub_module() {
        let r = ContextBuilder::new()
            .add_module_text("module a\0b { }", FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Syntax { .. })));
        let huge = " ".repeat(MODULE_SIZE_MAX + 1);
        let r = ContextBuilder::new().add_module_text(&huge, FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Syntax { line: None, .. })));
        let sub = "submodule s { belongs-to m { prefix m; } }";
        let r = ContextBuilder::new().add_module_text(sub, FormatSource::Yang);
        assert!(matches!(r, Err(YangError::Compilation { .. })));
        // Mais un sous-module peut être mis à disposition d'un `include`.
        let c = ContextBuilder::new()
            .add_import_text(sub, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.texts().len(), 1);
        assert!(c.requests().is_empty());
    }

    #[test]
    fn load_module_validates_arguments() {
        let c = ContextBuilder::new()
            .load_module("m", Some("2024-01-01"))
            .unwrap()
            .load_module("m", Some("2024-01-01"))
            .unwrap()
            .load_module("n", Some(""))
            .unwrap();
        assert_eq!(c.requests().len(), 2);
        assert_eq!(c.requests()[1].revision, None);
        for (name, rev) in [
            ("1m", None),
            ("m n", None),
            ("m", Some("2024-1-1")),
            ("", None),
        ] {
            assert!(
                matches!(
                    ContextBuilder::new().load_module(name, rev),
                    Err(YangError::ModuleMissing { .. })
                ),
                "{name:?} {rev:?}"
            );
        }
        let long = "a".repeat(NAME_MAX_LENGTH + 1);
        assert!(
            ContextBuilder::new()
                .load_module(&long, None)
                .is_err()
        );
        assert!(
            ContextBuilder::new()
                .load_module(&"a".repeat(NAME_MAX_LENGTH), None)
                .is_ok()
        );
    }

    #[test]
    fn cumulative_features() {
        let c = ContextBuilder::new()
            .activate_features("m", &["a", "b"])
            .activate_features("m", &["b", "c"])
            .activate_features("n", &[])
            .all_features("n");
        assert_eq!(c.functions().len(), 2);
        assert_eq!(c.functions()[0].0, "m");
        assert_eq!(c.functions()[0].1.names, ["a", "b", "c"]);
        assert!(!c.functions()[0].1.all_of_them);
        assert!(c.functions()[1].1.all_of_them);
    }

    #[test]
    fn revisions_in_conflict() {
        let m =
            |rev: &str| format!("module m {{ namespace \"urn:m\"; prefix m; revision {rev}; }}");
        let c = ContextBuilder::new()
            .add_module_text(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .add_module_text(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(
            c.verify_revisions(),
            Err(YangError::RevisionConflict {
                name: "m".to_owned(),
                revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
            })
        );
        let c = ContextBuilder::new()
            .add_module_text(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .add_import_text(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(c.verify_revisions(), Ok(()));
    }

    #[test]
    fn search_paths_verified() {
        let c =
            ContextBuilder::new().search_path(Path::new("/chemin/qui/n/existe/pas"));
        match c.verify_paths() {
            Err(YangError::Io { path, message }) => {
                assert_eq!(path, Path::new("/chemin/qui/n/existe/pas"));
                assert!(!message.is_empty());
            }
            other => panic!("{other:?}"),
        }
        let c = ContextBuilder::new().search_path(&std::env::temp_dir());
        assert_eq!(c.verify_paths(), Ok(()));
        let file = ContextBuilder::new().search_path(Path::new(file!()));
        assert!(file.verify_paths().is_err());
    }

    #[test]
    fn module_files() {
        assert!(matches!(
            read_module_file(Path::new("/x/y/absent.yang")),
            Err(YangError::Io { .. })
        ));
        assert!(matches!(
            read_module_file(Path::new("/x/y/autre.txt")),
            Err(YangError::Syntax { .. })
        ));
        assert!(matches!(
            read_module_file(Path::new("/x/y/sans-extension")),
            Err(YangError::Syntax { .. })
        ));
    }

    #[test]
    fn identifiers_and_revisions() {
        assert!(identifier_valid("ex-types"));
        assert!(!identifier_valid("ex types"));
        assert!(!identifier_valid(""));
        assert!(revision_valid("2024-01-10"));
        assert!(!revision_valid("2024-1-10"));
        assert!(!revision_valid("2024/01/10"));
        assert!(!revision_valid("20240110aa"));
        assert!(!revision_valid(""));
        assert_eq!(revision_name("m", Some("2024-01-01")), "m@2024-01-01");
        assert_eq!(revision_name("m", None), "m");
    }

    #[test]
    fn exact_maximum_text_size() {
        let at_most = " ".repeat(MODULE_SIZE_MAX);
        assert_eq!(MODULE_SIZE_MAX, 64 * 1024 * 1024); // contrat WP101 §2 amendé (WP830)
        assert!(verify_module_text(&at_most).is_ok());
        let too_much = " ".repeat(MODULE_SIZE_MAX + 1);
        assert!(matches!(
            verify_module_text(&too_much),
            Err(YangError::Syntax { line: None, .. })
        ));
        match verify_module_text("a\nb\0c") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(2)),
            other => panic!("{other:?}"),
        }
        match verify_module_text("a\nb\nc\0") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(3)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn exact_maximum_file_size() {
        let folder = std::env::temp_dir().join(format!("nos-yang-wp110-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("gros.yang");
        let header = "module gros { namespace \"urn:g\"; prefix g; }";
        let mut exact = header.to_owned();
        exact.push_str(&" ".repeat(MODULE_SIZE_MAX - header.len()));
        std::fs::write(&file, &exact).unwrap();
        assert!(read_module_file(&file).is_ok());
        exact.push(' ');
        std::fs::write(&file, &exact).unwrap();
        assert!(matches!(
            read_module_file(&file),
            Err(YangError::Syntax { .. })
        ));
        std::fs::write(&file, [0xFF, 0xFE]).unwrap();
        assert!(matches!(
            read_module_file(&file),
            Err(YangError::Syntax { .. })
        ));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn comments_glued_to_statements() {
        let (a, _) =
            yang("/*a*/module m {\n/* c */ import t { prefix t; }//fin\ninclude s;\n}").unwrap();
        let names: Vec<&str> = a.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["t", "s"]);
        match yang("module m {\n/* c */ prefix 'x;\n}") {
            Err(YangError::Syntax { line, .. }) => assert_eq!(line, Some(2)),
            other => panic!("{other:?}"),
        }
        match yang("/* a */ /* b */\n// c\n\nbad bad bad }") {
            Err(YangError::Syntax { line, .. }) => assert!(line.is_some()),
            other => panic!("{other:?}"),
        }
    }

    fn info(name: &str, revision: Option<&str>, implemented: bool) -> InfoModule {
        InfoModule {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            namespace: format!("urn:{name}"),
            path_prefix: "p".to_owned(),
            version: VersionYang::V1_0,
            implemented,
            active_features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
        }
    }

    #[test]
    fn module_choice_implemented_else_latest() {
        let modules = vec![
            info("a", Some("2023-01-01"), true),
            info("a", Some("2024-01-01"), false),
            info("b", Some("2023-01-01"), false),
            info("b", Some("2024-01-01"), false),
            info("c", Some("2023-01-01"), false),
            info("c", Some("2024-01-01"), true),
            info("d", None, false),
            info("d", Some("2020-01-01"), false),
        ];
        let choice = choose(&modules, |m| m.name.as_str());
        assert_eq!(choice["a"], 0, "l'implémenté, même plus ancien");
        assert_eq!(choice["b"], 3, "le plus récent");
        assert_eq!(choice["c"], 5);
        assert_eq!(choice["d"], 7);
        assert_eq!(choice.len(), 4);
    }

    #[test]
    fn accessors_of_modules_and_debug() {
        let ctx = ContextBuilder::new()
            .add_module_text(
                "module q { namespace \"urn:q\"; prefix q; revision 2024-01-01; leaf f { type string; } }",
                FormatSource::Yang,
            )
            .unwrap()
            .compile()
            .unwrap();
        assert_eq!(ctx.modules_ref(), ctx.modules().as_slice());
        assert_eq!(ctx.modules_ref().len(), 1);
        assert_eq!(ctx.module_ref("q"), ctx.modules().first());
        assert!(ctx.module_ref("absent").is_none());
        assert_eq!(
            ctx.module_by_namespace("urn:q").map(|m| m.name),
            Some("q".to_owned())
        );
        assert_eq!(ctx.module_by_namespace("urn:autre"), None);
        let text = format!("{ctx:?}");
        assert!(text.contains("ContexteYang"));
        assert!(text.contains("noeuds"));
        assert_eq!(ctx.identity("q", "x"), None);
    }

    #[test]
    fn identity_and_fingerprint_public() {
        let id = SchemaNodeId::new(5);
        assert_eq!(id.rank(), 5);
        assert!(SchemaNodeId::new(1) < SchemaNodeId::new(2));
        let e = SchemaFingerprint::from_bytes([0xAB; 32]);
        assert_eq!(e.to_string(), "ab".repeat(32));
        assert_eq!(e.bytes(), [0xAB; 32]);
        assert_eq!(Identity::new_value("m", "n").to_string(), "m:n");
    }
}
