//! Contexte YANG : construction, compilation et interrogation des modules (contrat de WP101).
//!
//! Le constructeur ne fait que **mémoriser** les demandes ; `compiler()` charge tout dans libyang
//! (voir `liaison.rs`, seul fichier autorisé à appeler du code C) puis copie le schéma dans une
//! arène de données Rust. Aucun type de `yang3` n'apparaît dans une signature publique.
//!
//! # Vue d'ensemble
//!
//! 1. [`ConstructeurContexte`] réunit des modules (texte, fichier, chemin de recherche), des
//!    fonctionnalités à activer, puis `compiler()` produit un [`ContexteYang`].
//! 2. [`ContexteYang`] est **immuable**, `Send + Sync`, et se partage par `Arc<ContexteYang>`.
//! 3. Les nœuds se lisent par [`ContexteYang::noeud`], [`ContexteYang::racines`] ou
//!    [`ContexteYang::noeud_par_id`] (voir [`crate::schema`]).
//!
//! # Règles de construction
//!
//! - Les appels du constructeur n'ont pas besoin d'être dans un ordre particulier : le résultat de
//!   `compiler()` ne dépend que de l'**ensemble** des modules, des chemins de recherche et des
//!   fonctionnalités demandés, jamais de l'ordre des appels (sauf pour dire quelle erreur est
//!   rendue en premier : la première dans l'ordre des appels).
//! - Un module ajouté par `ajouter_module_texte`, `ajouter_fichier` ou `charger_module` est
//!   **implémenté**. Un module qui n'est que *importé* est `implemente == false`, sauf si la
//!   compilation oblige libyang à l'implémenter (cible d'`augment` ou de `deviation`, référence
//!   de `leafref`, `when`, `must`) : `InfoModule::implemente` dit l'état **final**.
//! - Les `import` et `include` sont résolus d'abord parmi les modules ajoutés par `ajouter_*`,
//!   puis dans les chemins de recherche, dans l'ordre donné. Le répertoire courant du processus
//!   n'est **jamais** cherché, et le répertoire d'un fichier ajouté n'est pas ajouté d'office.
//! - Règle de nommage des fichiers d'un chemin de recherche (RFC 7950 §5.2) : voir
//!   [`crate::bibliotheque::RepertoireModules`], qui applique les mêmes règles.
//! - Un `import` avec `revision-date` exige exactement cette révision ; absente, elle est une
//!   erreur [`ErreurYang::ModuleIntrouvable`]. Sans `revision-date`, le contexte prend la
//!   révision **la plus récente** disponible (choix du projet ; la RFC laisse ce point indéfini).
//! - Les modules YANG 1.0 (RFC 6020) et 1.1 (RFC 7950) se chargent dans le même contexte.
//! - Les modules internes de libyang (types IETF embarqués, `ietf-yang-metadata`...) ne sont
//!   listés par [`ContexteYang::modules`] que s'ils sont importés par un autre module listé.
//!
//! # Doublons, sous-modules et formats
//!
//! - Le même (nom, révision) ajouté deux fois avec un texte **identique** (octet pour octet) est
//!   un seul module (idempotent) ; avec deux textes **différents** : `Compilation { module, chemin:
//!   None, message }` (le message cite `nom@révision`), quelle que soit la façon dont les deux
//!   textes sont arrivés. Un module ajouté à la fois par `ajouter_*` et comme simple import est
//!   implémenté. Un texte de sous-module suit les mêmes règles de doublon.
//! - Un texte de **sous-module** passé seul à `ajouter_*` ou `charger_module` n'est pas un module :
//!   `Compilation`. Un module qui `include` un sous-module dont le `belongs-to` désigne un autre
//!   module (RFC 7950 §7.2.2) : `Compilation`.
//! - Un texte YIN contenant une déclaration `<!DOCTYPE` est refusé (`Syntaxe`) ; aucune entité
//!   n'est jamais développée. Un texte YIN mal formé est une `Syntaxe`, avec `ligne: None` si la
//!   position n'est pas connue.
//! - `Syntaxe.ligne` vaut `Some(n)` (n >= 1) pour toute erreur d'analyse d'un texte YANG que le
//!   parseur localise (exemple : un `}` en trop à la ligne 3 donne `Some(3)`) ; elle vaut `None`
//!   pour un texte vide ou une erreur non localisée.
//!
//! # Où une erreur est rendue
//!
//! Syntaxe, import absent, compilation, conflit de révisions et fonctionnalité inconnue sont
//! rendus par la méthode qui introduit le module **ou** par `compiler()`. Les tests chaînent les
//! deux. La première erreur dans l'ordre des appels gagne. `chemin_recherche` ne peut pas échouer
//! (elle rend `Self`) : un répertoire inexistant ou illisible est signalé par
//! [`ErreurYang::Io`] au plus tard par `compiler()`, même s'il ne sert à rien.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::bibliotheque::JeuDeModules;
use crate::erreurs::ErreurYang;
use crate::liaison::{self, Liaison};
use crate::schema::{NoeudSchema, Schema, TypeFeuille, ValeurCanonique, est_identifiant};

/// Taille maximale du texte d'un module : 64 Mio (contrat WP101 §2 amendé le 16/11/2026 : nokia-conf de SR OS 25 dépasse 16 Mio).
pub(crate) const TAILLE_MAX_MODULE: usize = 64 * 1024 * 1024;
/// Longueur maximale d'un nom de module, de fonctionnalité ou de déviation.
pub(crate) const LONGUEUR_MAX_NOM: usize = 255;

/// Format d'écriture d'un module.
///
/// ```
/// use nos_yang::contexte::FormatSource;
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
/// use nos_yang::contexte::VersionYang;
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
/// Les blocs `module` sont triés par nom, puis par révision (absente = chaîne vide, avant toutes
/// les autres), en ordre d'octets UTF-8. Les lignes `feature` précèdent les lignes `deviation`.
/// Ni l'espace de noms, ni le préfixe, ni les sous-modules, ni l'ordre de chargement n'entrent
/// dans le calcul : deux contextes (ou un contexte et un [`JeuDeModules`]) qui décrivent le même
/// ensemble ont la même empreinte. Toute fonctionnalité, déviation, révision ou état
/// « implémenté » différent donne une empreinte différente.
///
/// ```
/// use nos_yang::contexte::EmpreinteSchema;
/// let e = EmpreinteSchema::depuis_octets([0xAB; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.octets(), [0xAB; 32]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmpreinteSchema([u8; 32]);

impl EmpreinteSchema {
    /// Reconstruit une empreinte lue sur disque.
    ///
    /// ```
    /// use nos_yang::contexte::EmpreinteSchema;
    /// let e = EmpreinteSchema::depuis_octets([1; 32]);
    /// assert_eq!(e.octets()[0], 1);
    /// ```
    pub fn depuis_octets(octets: [u8; 32]) -> EmpreinteSchema {
        EmpreinteSchema(octets)
    }

    /// Les 32 octets de l'empreinte.
    ///
    /// ```
    /// use nos_yang::contexte::EmpreinteSchema;
    /// assert_eq!(EmpreinteSchema::depuis_octets([7; 32]).octets(), [7; 32]);
    /// ```
    pub fn octets(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for EmpreinteSchema {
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
/// révision) ; pour chaque module, ses nœuds de premier niveau (données, `Choix` et `Cas`
/// compris, puis `rpc`, puis `notification`, chacun dans l'ordre de définition) ; sous chaque
/// nœud, `NoeudSchema::enfants` dans son ordre. Cet ordre ne dépend ni de l'ordre de chargement ni
/// du processus.
///
/// # Validité
///
/// - Deux contextes de **même empreinte** ([`ContexteYang::empreinte`]) ont les mêmes rangs : un
///   identifiant produit par l'un désigne le **même nœud** dans l'autre
///   ([`ContexteYang::noeud_par_id`] le rend). Cela suppose que les modules de même (nom,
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
/// use nos_yang::contexte::IdNoeudSchema;
/// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let mut ensemble: BTreeSet<IdNoeudSchema> = BTreeSet::new();
/// ensemble.insert(ctx.noeud("/ex-reseau:reseau")?.id());
/// assert!(ensemble.iter().next().is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdNoeudSchema {
    rang: u32,
}

impl IdNoeudSchema {
    /// Construit un identifiant à partir d'un rang.
    pub(crate) fn nouveau(rang: u32) -> IdNoeudSchema {
        IdNoeudSchema { rang }
    }

    /// Rang du nœud dans l'ordre canonique du schéma.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let _rang: u32 = n.id().rang();
    /// # }
    /// ```
    pub fn rang(&self) -> u32 {
        self.rang
    }
}

/// Identité YANG (`identity`), désignée par le module qui la définit et son nom.
///
/// L'ordre `Ord` est celui du module puis du nom. `Display` donne `module:nom`.
///
/// ```
/// use nos_yang::contexte::Identite;
/// let i = Identite::nouvelle("ex-types", "ethernet");
/// assert_eq!(i.to_string(), "ex-types:ethernet");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identite {
    /// Nom du module qui définit l'identité (sous-module compris : le module parent).
    pub module: String,
    /// Nom de l'identité.
    pub nom: String,
}

impl Identite {
    /// Construit une identité.
    ///
    /// ```
    /// use nos_yang::contexte::Identite;
    /// let i = Identite::nouvelle("m", "n");
    /// assert_eq!((i.module.as_str(), i.nom.as_str()), ("m", "n"));
    /// ```
    pub fn nouvelle(module: &str, nom: &str) -> Identite {
        Identite {
            module: module.to_owned(),
            nom: nom.to_owned(),
        }
    }
}

impl fmt::Display for Identite {
    /// `module:nom`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.module, self.nom)
    }
}

/// Description d'un module du contexte compilé.
///
/// Toutes les listes sont **triées** (ordre d'octets) et sans doublon.
///
/// ```
/// use nos_yang::contexte::ContexteYang;
/// # fn exemple(ctx: &ContexteYang) {
/// for m in ctx.modules() {
///     println!("{} {:?} implémenté={}", m.nom, m.revision, m.implemente);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoModule {
    /// Nom du module.
    pub nom: String,
    /// Révision la plus récente déclarée par le module (`AAAA-MM-JJ`), `None` sans énoncé `revision`.
    pub revision: Option<String>,
    /// Espace de noms XML.
    pub espace_de_noms: String,
    /// Préfixe déclaré par le module.
    pub prefixe: String,
    /// Version du langage YANG.
    pub version: VersionYang,
    /// `true` si le module est implémenté (ses données existent), `false` s'il est seulement
    /// importé (RFC 7950 §5.6.5).
    pub implemente: bool,
    /// Fonctionnalités actives. Toujours vide pour un module non implémenté.
    pub fonctionnalites_actives: Vec<String>,
    /// Noms des modules **de déviation** appliqués à ce module. Vide pour un module non implémenté.
    pub deviations: Vec<String>,
    /// Sous-modules inclus : `(nom, révision)`.
    pub sous_modules: Vec<(String, Option<String>)>,
}

/// Construit un [`ContexteYang`].
///
/// Le constructeur se consomme à chaque appel (style « builder » par valeur). Voir la
/// documentation du module pour les règles de résolution et de rendu des erreurs.
///
/// ```no_run
/// use std::path::Path;
/// use nos_yang::contexte::ConstructeurContexte;
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let ctx = ConstructeurContexte::nouveau()
///     .chemin_recherche(Path::new("/modeles"))
///     .charger_module("ex-reseau", None)?
///     .activer_fonctionnalites("ex-option", &["chiffrement"])
///     .compiler()?;
/// assert!(ctx.module("ex-reseau").is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Default)]
pub struct ConstructeurContexte {
    /// Répertoires de recherche, dans l'ordre des appels.
    chemins: Vec<PathBuf>,
    /// Textes disponibles pour les `import` / `include` (sans doublon).
    textes: Vec<TexteModule>,
    /// Modules à implémenter, dans l'ordre des appels.
    demandes: Vec<Demande>,
    /// Fonctionnalités demandées, par module.
    fonctions: Vec<(String, Fonctions)>,
}

/// Texte d'un module ou d'un sous-module mis à disposition de libyang.
#[derive(Debug, Clone)]
pub(crate) struct TexteModule {
    pub nom: String,
    pub revision: Option<String>,
    pub texte: String,
    pub format: FormatSource,
}

/// Un module à implémenter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Demande {
    pub nom: String,
    pub revision: Option<String>,
    /// Vrai pour `charger_module(nom, None)` : « la révision la plus récente », sans conflit
    /// possible avec une révision précise demandée par ailleurs (libyang tranche).
    pub joker: bool,
}

/// Fonctionnalités demandées pour un module.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fonctions {
    pub toutes: bool,
    pub noms: Vec<String>,
}

impl ConstructeurContexte {
    pub(crate) fn chemins(&self) -> &[PathBuf] {
        &self.chemins
    }

    pub(crate) fn textes(&self) -> &[TexteModule] {
        &self.textes
    }

    pub(crate) fn demandes(&self) -> &[Demande] {
        &self.demandes
    }

    pub(crate) fn fonctions(&self) -> &[(String, Fonctions)] {
        &self.fonctions
    }

    fn fonctions_de(&mut self, module: &str) -> &mut Fonctions {
        let position = match self.fonctions.iter().position(|(m, _)| m == module) {
            Some(p) => p,
            None => {
                self.fonctions
                    .push((module.to_owned(), Fonctions::default()));
                self.fonctions.len() - 1
            }
        };
        &mut self.fonctions[position].1
    }

    /// Ajoute un texte (module ou sous-module) ; `implemente` demande aussi son implémentation.
    fn ajouter_texte(
        mut self,
        texte: &str,
        format: FormatSource,
        implemente: bool,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        verifier_texte_module(texte)?;
        let (analyse, sous_module) = analyser_interne(texte, format)?;
        if sous_module && implemente {
            return Err(ErreurYang::Compilation {
                module: analyse.nom,
                chemin: None,
                message: "ce texte est celui d'un sous-module : il ne peut pas être chargé comme un module (RFC 7950 §7.2)".to_owned(),
            });
        }
        let existant = self
            .textes
            .iter()
            .find(|t| t.nom == analyse.nom && t.revision == analyse.revision);
        match existant {
            Some(t) if t.texte != texte => {
                return Err(ErreurYang::Compilation {
                    module: analyse.nom.clone(),
                    chemin: None,
                    message: format!(
                        "deux textes différents pour {}",
                        nom_revision(&analyse.nom, analyse.revision.as_deref())
                    ),
                });
            }
            Some(_) => {}
            None => self.textes.push(TexteModule {
                nom: analyse.nom.clone(),
                revision: analyse.revision.clone(),
                texte: texte.to_owned(),
                format,
            }),
        }
        if implemente {
            let demande = Demande {
                nom: analyse.nom,
                revision: analyse.revision,
                joker: false,
            };
            if !self.demandes.contains(&demande) {
                self.demandes.push(demande);
            }
        }
        Ok(self)
    }

    /// Chaque répertoire de recherche existe et se lit.
    fn verifier_chemins(&self) -> Result<(), ErreurYang> {
        for chemin in &self.chemins {
            let io = |e: std::io::Error| ErreurYang::Io {
                chemin: chemin.clone(),
                message: e.to_string(),
            };
            let meta = std::fs::metadata(chemin).map_err(io)?;
            if !meta.is_dir() {
                return Err(ErreurYang::Io {
                    chemin: chemin.clone(),
                    message: "ce n'est pas un répertoire".to_owned(),
                });
            }
            std::fs::read_dir(chemin).map_err(io)?;
        }
        Ok(())
    }

    /// Deux révisions différentes à implémenter pour un même module.
    fn verifier_revisions(&self) -> Result<(), ErreurYang> {
        for (i, d) in self.demandes.iter().enumerate() {
            let premier = self.demandes.iter().position(|a| a.nom == d.nom);
            if premier != Some(i) {
                continue;
            }
            let mut revisions: Vec<String> = Vec::new();
            for autre in self.demandes.iter().filter(|a| a.nom == d.nom && !a.joker) {
                let r = autre
                    .revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned());
                if !revisions.contains(&r) {
                    revisions.push(r);
                }
            }
            if revisions.len() > 1 {
                revisions.sort();
                return Err(ErreurYang::RevisionEnConflit {
                    nom: d.nom.clone(),
                    revisions,
                });
            }
        }
        Ok(())
    }
}

/// `nom@révision` ou `nom`.
pub(crate) fn nom_revision(nom: &str, revision: Option<&str>) -> String {
    match revision {
        Some(r) => format!("{nom}@{r}"),
        None => nom.to_owned(),
    }
}

/// Identifiant de module acceptable : identifiant YANG de 255 octets au plus.
pub(crate) fn identifiant_valide(nom: &str) -> bool {
    nom.len() <= LONGUEUR_MAX_NOM && est_identifiant(nom)
}

/// Révision `AAAA-MM-JJ`.
pub(crate) fn revision_valide(revision: &str) -> bool {
    let b = revision.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// Nom de module quand le texte ne permet pas de le lire.
const INCONNU: &str = "(inconnu)";

/// Contrôles faits avant tout appel à libyang : taille, caractères interdits en XML 1.0 (dont NUL).
fn verifier_texte_module(texte: &str) -> Result<(), ErreurYang> {
    if texte.len() > TAILLE_MAX_MODULE {
        return Err(ErreurYang::Syntaxe {
            module: INCONNU.to_owned(),
            ligne: None,
            message: format!("le texte dépasse la taille maximale de {TAILLE_MAX_MODULE} octets"),
        });
    }
    if let Some((i, c)) = texte
        .char_indices()
        .find(|&(_, c)| !crate::schema::caractere_xml_valide(c))
    {
        let ligne = texte[..i].matches('\n').count() as u32 + 1;
        return Err(ErreurYang::Syntaxe {
            module: INCONNU.to_owned(),
            ligne: Some(ligne),
            message: format!("caractère interdit en XML 1.0 (U+{:04X})", u32::from(c)),
        });
    }
    Ok(())
}

/// Lit un fichier de module : format d'après l'extension, UTF-8.
fn lire_fichier_module(chemin: &Path) -> Result<(String, FormatSource), ErreurYang> {
    let io = |e: std::io::Error| ErreurYang::Io {
        chemin: chemin.to_path_buf(),
        message: e.to_string(),
    };
    let module = chemin
        .file_stem()
        .map_or_else(|| INCONNU.to_owned(), |s| s.to_string_lossy().into_owned());
    let syntaxe = |message: String| ErreurYang::Syntaxe {
        module: module.clone(),
        ligne: None,
        message,
    };
    let extension = chemin
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    let format = match extension.as_deref() {
        Some("yang") => FormatSource::Yang,
        Some("yin") => FormatSource::Yin,
        _ => {
            return Err(syntaxe(
                "extension de fichier inconnue (attendu .yang ou .yin)".to_owned(),
            ));
        }
    };
    let meta = std::fs::metadata(chemin).map_err(io)?;
    if meta.len() > TAILLE_MAX_MODULE as u64 {
        return Err(syntaxe(format!(
            "le fichier dépasse la taille maximale de {TAILLE_MAX_MODULE} octets"
        )));
    }
    let octets = std::fs::read(chemin).map_err(io)?;
    let texte = String::from_utf8(octets)
        .map_err(|_| syntaxe("le contenu du fichier n'est pas de l'UTF-8".to_owned()))?;
    Ok((texte, format))
}

impl ConstructeurContexte {
    /// Constructeur vide : aucun module, aucun chemin de recherche.
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau();
    /// ```
    pub fn nouveau() -> ConstructeurContexte {
        ConstructeurContexte::default()
    }

    /// Ajoute un répertoire de recherche (après les précédents). Ne lit rien.
    ///
    /// Le chemin est conservé tel quel ; s'il n'existe pas ou n'est pas lisible,
    /// `ErreurYang::Io { chemin }` (avec ce chemin exact) est rendue au plus tard par `compiler()`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().chemin_recherche(Path::new("/modeles"));
    /// ```
    pub fn chemin_recherche(mut self, chemin: &Path) -> ConstructeurContexte {
        self.chemins.push(chemin.to_path_buf());
        self
    }

    /// Ajoute et **implémente** un module donné par son texte.
    ///
    /// Le nom et la révision viennent du texte. Un texte vide ou qui n'est pas du YANG/YIN rend
    /// `Syntaxe` (jamais de panique), avec `ligne` selon la règle du module ; un texte YIN avec
    /// `<!DOCTYPE` rend `Syntaxe`. Taille maximale du texte : 16 Mio (`16 * 1024 * 1024` octets),
    /// au-delà `Syntaxe`. Le texte est refusé s'il
    /// contient un caractère interdit en XML 1.0 (dont NUL) : `Syntaxe`.
    ///
    /// ```no_run
    /// use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let texte = "module ex-court { namespace \"urn:ex:court\"; prefix c; }";
    /// let _c = ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_module_texte(
        self,
        texte: &str,
        format: FormatSource,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        self.ajouter_texte(texte, format, true)
    }

    /// Ajoute et **implémente** un module lu dans un fichier.
    ///
    /// Le format vient de l'extension : `.yang` ou `.yin` (casse indifférente). Fichier illisible :
    /// `Io { chemin }` (le chemin donné). Autre extension : `Syntaxe` (module = nom du fichier sans
    /// extension). Contenu non UTF-8 : `Syntaxe`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _c = ConstructeurContexte::nouveau()
    ///     .ajouter_fichier(Path::new("/modeles/ex-types@2024-01-10.yang"))?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_fichier(self, chemin: &Path) -> Result<ConstructeurContexte, ErreurYang> {
        let (texte, format) = lire_fichier_module(chemin)?;
        self.ajouter_texte(&texte, format, true)
    }

    /// Charge et **implémente** un module depuis les chemins de recherche.
    ///
    /// `revision: Some(r)` exige exactement `r`. `None` prend la révision la plus récente
    /// disponible. Module absent des chemins : `ModuleIntrouvable { nom, revision }` (rendu par cet
    /// appel). Ses `import` sont résolus comme décrit dans la documentation du module.
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _c = ConstructeurContexte::nouveau()
    ///     .chemin_recherche(std::path::Path::new("/modeles"))
    ///     .charger_module("ex-types", Some("2024-01-10"))?;
    /// # Ok(()) }
    /// ```
    pub fn charger_module(
        mut self,
        nom: &str,
        revision: Option<&str>,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        let revision = revision.filter(|r| !r.is_empty());
        if !identifiant_valide(nom) || revision.is_some_and(|r| !revision_valide(r)) {
            return Err(ErreurYang::ModuleIntrouvable {
                nom: nom.to_owned(),
                revision: revision.map(str::to_owned),
            });
        }
        let demande = Demande {
            nom: nom.to_owned(),
            revision: revision.map(str::to_owned),
            joker: revision.is_none(),
        };
        if !self.demandes.contains(&demande) {
            self.demandes.push(demande);
        }
        Ok(self)
    }

    /// Demande l'activation de fonctionnalités d'un module (cumulatif, sans doublon).
    ///
    /// Une liste vide ne fait rien. Rien n'est vérifié ici : à `compiler()`, un nom absent du module
    /// rend `FonctionnaliteInconnue { module, nom }` ; un module absent du contexte rend
    /// `ModuleIntrouvable { nom: module, revision: None }` ; un module non implémenté rend
    /// `Compilation`. Sans appel, **aucune** fonctionnalité n'est active (RFC 7950 §7.20.1).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().activer_fonctionnalites("ex-option", &["chiffrement"]);
    /// ```
    pub fn activer_fonctionnalites(
        mut self,
        module: &str,
        fonctionnalites: &[&str],
    ) -> ConstructeurContexte {
        let f = self.fonctions_de(module);
        for nom in fonctionnalites {
            if !f.noms.iter().any(|n| n == nom) {
                f.noms.push((*nom).to_owned());
            }
        }
        self
    }

    /// Demande l'activation de **toutes** les fonctionnalités du module (l'emporte sur
    /// `activer_fonctionnalites`).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().toutes_fonctionnalites("ex-option");
    /// ```
    pub fn toutes_fonctionnalites(mut self, module: &str) -> ConstructeurContexte {
        self.fonctions_de(module).toutes = true;
        self
    }

    /// Compile l'ensemble et rend le contexte immuable.
    ///
    /// Erreurs possibles : toutes celles de [`ErreurYang`] qui concernent les modules. Les modules
    /// sont traités dans l'ordre d'ajout ; la première erreur est rendue. Deux révisions
    /// implémentées d'un même module : `RevisionEnConflit` (RFC 7950 §5.6.5). Une déviation dont la
    /// cible n'existe pas, ou qui rendrait le modèle invalide : `Compilation` (RFC 7950 §7.20.3).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let ctx = ConstructeurContexte::nouveau()
    ///     .chemin_recherche(std::path::Path::new("/modeles"))
    ///     .charger_module("ex-reseau", None)?
    ///     .compiler()?;
    /// assert!(ctx.module("ex-reseau").is_some());
    /// # Ok(()) }
    /// ```
    pub fn compiler(self) -> Result<ContexteYang, ErreurYang> {
        self.verifier_chemins()?;
        self.verifier_revisions()?;
        let compile = liaison::compiler(&self)?;
        Ok(ContexteYang::assembler(compile))
    }
}

/// Contexte YANG compilé : immuable, `Send + Sync`, partagé par `Arc<ContexteYang>`.
///
/// Toutes les méthodes sont déterministes : mêmes modules, mêmes résultats, dans le même ordre.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_yang::contexte::ConstructeurContexte;
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let ctx = Arc::new(ConstructeurContexte::nouveau().charger_module("ex-reseau", None)?.compiler()?);
/// let ctx2 = Arc::clone(&ctx);
/// std::thread::spawn(move || ctx2.modules().len());
/// # Ok(()) }
/// ```
pub struct ContexteYang {
    /// Modules listés, triés par nom puis révision.
    modules: Vec<InfoModule>,
    /// Nom vers le module retenu par `module()`.
    par_nom: HashMap<String, usize>,
    /// Espace de noms vers le module retenu.
    par_espace: HashMap<String, usize>,
    /// Empreinte, calculée à la compilation.
    empreinte: EmpreinteSchema,
    /// Schéma copié hors de libyang.
    schema: Schema,
    /// Contexte libyang (gardé pour la vérification des motifs).
    liaison: Liaison,
}

impl fmt::Debug for ContexteYang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteYang")
            .field("modules", &self.modules.len())
            .field("noeuds", &self.schema.noeuds.len())
            .field("empreinte", &self.empreinte)
            .finish()
    }
}

impl ContexteYang {
    /// Assemble le contexte à partir du résultat de la liaison.
    fn assembler(compile: liaison::Compile) -> ContexteYang {
        let liaison::Compile {
            modules,
            schema,
            liaison,
        } = compile;
        let lignes: Vec<ModuleEmpreinte<'_>> = modules
            .iter()
            .map(|m| ModuleEmpreinte {
                nom: &m.nom,
                revision: m.revision.as_deref(),
                implemente: m.implemente,
                fonctionnalites: &m.fonctionnalites_actives,
                deviations: &m.deviations,
            })
            .collect();
        let empreinte = calculer_empreinte(&lignes);
        let par_nom = choisir(&modules, |m| m.nom.as_str());
        let par_espace = choisir(&modules, |m| m.espace_de_noms.as_str());
        ContexteYang {
            modules,
            par_nom,
            par_espace,
            empreinte,
            schema,
            liaison,
        }
    }

    pub(crate) fn schema(&self) -> &Schema {
        &self.schema
    }

    pub(crate) fn liaison(&self) -> &Liaison {
        &self.liaison
    }
}

/// Pour chaque clé, le module implémenté, sinon le plus récent (`modules` est trié).
fn choisir<'a>(
    modules: &'a [InfoModule],
    cle: impl Fn(&'a InfoModule) -> &'a str,
) -> HashMap<String, usize> {
    let mut choix: HashMap<String, usize> = HashMap::new();
    for (i, m) in modules.iter().enumerate() {
        let k = cle(m).to_owned();
        match choix.get(&k) {
            Some(&j) if modules[j].implemente && !m.implemente => {}
            _ => {
                choix.insert(k, i);
            }
        }
    }
    choix
}

impl ContexteYang {
    /// Tous les modules listés, triés par nom puis révision (absente avant les autres).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noms: Vec<String> = ctx.modules().into_iter().map(|m| m.nom).collect();
    /// # let _ = noms; }
    /// ```
    pub fn modules(&self) -> Vec<InfoModule> {
        self.modules.clone()
    }

    /// Les mêmes modules que [`ContexteYang::modules`], **par référence** (aucune copie), pour
    /// l'usage répété par élément. Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let n = ctx.modules_ref().len();
    /// # let _ = n; }
    /// ```
    pub fn modules_ref(&self) -> &[InfoModule] {
        &self.modules
    }

    /// Comme [`ContexteYang::module`], par référence ; temps constant ou logarithmique.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module_ref("ex-reseau");
    /// # }
    /// ```
    pub fn module_ref(&self, nom: &str) -> Option<&InfoModule> {
        self.par_nom.get(nom).map(|&i| &self.modules[i])
    }

    /// Le module de ce nom : sa révision **implémentée** si elle existe, sinon la plus récente.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module("ex-reseau");
    /// # }
    /// ```
    pub fn module(&self, nom: &str) -> Option<InfoModule> {
        self.module_ref(nom).cloned()
    }

    /// Le module d'un espace de noms XML (même règle de choix que [`ContexteYang::module`]).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module_par_espace_de_noms("urn:ex:reseau");
    /// # }
    /// ```
    pub fn module_par_espace_de_noms(&self, espace_de_noms: &str) -> Option<InfoModule> {
        self.par_espace
            .get(espace_de_noms)
            .map(|&i| self.modules[i].clone())
    }

    /// Nœud désigné par un chemin de schéma texte.
    ///
    /// # Format du chemin
    ///
    /// `/module:noeud/noeud/autre-module:noeud`.
    ///
    /// - Il commence par `/`. Chaque pas est un identifiant YANG (`[A-Za-z_][A-Za-z0-9_.-]*`),
    ///   éventuellement précédé de `module:` (nom du **module**, jamais le préfixe).
    /// - Le premier pas porte **toujours** le nom du module. Un pas suivant ne le porte que si le
    ///   module change par rapport au pas précédent ; un préfixe redondant (égal au module du pas
    ///   précédent) est toléré en entrée, jamais produit par `chemin_schema`.
    /// - `choice` et `case` n'apparaissent jamais dans le chemin (on passe de `interface` à `vlan`
    ///   sans nommer le choix). `input` et `output` d'un `rpc` ou d'une `action` sont de vrais pas.
    /// - Sont refusés (`CheminSchemaInvalide`, avec une raison) : chaîne vide, `/` seul, chemin
    ///   relatif, pas vide (`//`, `/` final), premier pas sans module, identifiant mal formé,
    ///   espace, prédicat (`[`), `*`, `.`, `..`.
    ///
    /// Un chemin bien formé qui ne désigne rien (module inconnu, nœud absent ou supprimé par une
    /// déviation, nœud d'une fonctionnalité inactive, préfixe manquant après un changement de
    /// module) rend `NoeudIntrouvable { chemin }`.
    ///
    /// Complexité : temps constant ou logarithmique (index construit à la compilation).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu")?;
    /// let cout = ctx.noeud("/ex-reseau:reseau/interface/ex-augment:cout")?;
    /// # let _ = (mtu, cout); Ok(()) }
    /// ```
    pub fn noeud(&self, chemin_schema: &str) -> Result<NoeudSchema<'_>, ErreurYang> {
        let idx = self.schema.resoudre(chemin_schema)?;
        Ok(NoeudSchema::nouveau(self, idx))
    }

    /// Nœud d'un identifiant (voir [`IdNoeudSchema`] pour la validité). Un identifiant produit par un
    /// contexte de **même empreinte** rend le même nœud ; un rang inexistant rend `None`. Temps
    /// constant.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let n = ctx.noeud("/ex-reseau:reseau")?;
    /// assert_eq!(ctx.noeud_par_id(n.id()), Some(n));
    /// # Ok(()) }
    /// ```
    pub fn noeud_par_id(&self, id: IdNoeudSchema) -> Option<NoeudSchema<'_>> {
        if (id.rang() as usize) < self.schema.noeuds.len() {
            Some(NoeudSchema::nouveau(self, id.rang()))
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
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// for r in ctx.racines() { println!("{}", r.chemin_schema()); }
    /// # }
    /// ```
    pub fn racines(&self) -> Vec<NoeudSchema<'_>> {
        self.schema
            .racines
            .iter()
            .map(|&r| NoeudSchema::nouveau(self, r))
            .collect()
    }

    /// Les `rpc` de premier niveau des modules **implémentés** (même ordre que
    /// [`ContexteYang::racines`] : nom de module, puis ordre de définition).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// for r in ctx.rpcs() { println!("{}:{}", r.module(), r.nom()); }
    /// # }
    /// ```
    pub fn rpcs(&self) -> Vec<NoeudSchema<'_>> {
        self.schema
            .rpcs
            .iter()
            .map(|&r| NoeudSchema::nouveau(self, r))
            .collect()
    }

    /// L'identité `module:nom` (nom du module qui la définit), ou `None` si elle n'existe pas.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _i = ctx.identite("ex-types", "ethernet");
    /// # }
    /// ```
    pub fn identite(&self, module: &str, nom: &str) -> Option<Identite> {
        let id = Identite::nouvelle(module, nom);
        if self.schema.identite_existe(&id) {
            Some(id)
        } else {
            None
        }
    }

    /// Identités dérivées de `base`, directement ou non : fermeture transitive, triée (ordre de
    /// [`Identite`]), sans doublon, **sans la base elle-même**. Vide pour une identité inconnue.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// use nos_yang::contexte::Identite;
    /// let derivees = ctx.identites_derivees(&Identite::nouvelle("ex-types", "type-interface"));
    /// # let _ = derivees; }
    /// ```
    pub fn identites_derivees(&self, base: &Identite) -> Vec<Identite> {
        self.schema.derivees(base)
    }

    /// Empreinte du jeu de modules (voir [`EmpreinteSchema`] pour le calcul). Calculée à la
    /// compilation ; temps constant.
    ///
    /// Invariant exact : `ctx.bibliotheque().empreinte() == ctx.empreinte()` (toujours). Les modules
    /// internes de libyang qui sont importés sont listés, donc comptés ; leur révision dépend de la
    /// version de libyang embarquée, qui est donc figée avec la version de `yang3`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// println!("{}", ctx.empreinte());
    /// # }
    /// ```
    pub fn empreinte(&self) -> EmpreinteSchema {
        self.empreinte
    }
}

// ---------------------------------------------------------------------------------------------
// Aides partagées avec `bibliotheque.rs` (WP111), restreintes à `pub(crate)`. `analyser_module`
// et ses types sont, eux, des API publiques documentées (consommateurs M6).
// ---------------------------------------------------------------------------------------------

/// Une ligne du calcul d'empreinte.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleEmpreinte<'a> {
    /// Nom du module.
    pub nom: &'a str,
    /// Révision, si connue.
    pub revision: Option<&'a str>,
    /// `true` si implémenté.
    pub implemente: bool,
    /// Fonctionnalités actives (ordre quelconque).
    pub fonctionnalites: &'a [String],
    /// Modules de déviation (ordre quelconque).
    pub deviations: &'a [String],
}

/// Calcule l'empreinte de modules dans un ordre quelconque. **Précondition** : les noms,
/// révisions, fonctionnalités et déviations sont déjà validés (identifiants YANG, révision
/// `AAAA-MM-JJ`, aucun espace ni saut de ligne) ; `Some("")` est normalisé en `None` **avant** (par
/// les constructeurs de `JeuDeModules` et par `ContexteYang`). La fonction ne valide rien. Calcul : trie une copie, construit le texte
/// décrit sur [`EmpreinteSchema`] puis le hache en SHA-256. Partagé par
/// [`ContexteYang::empreinte`] et `JeuDeModules::empreinte` pour garantir l'égalité des deux.
pub(crate) fn calculer_empreinte(modules: &[ModuleEmpreinte<'_>]) -> EmpreinteSchema {
    let mut tri: Vec<&ModuleEmpreinte<'_>> = modules.iter().collect();
    tri.sort_by(|a, b| {
        (a.nom, a.revision.unwrap_or_default()).cmp(&(b.nom, b.revision.unwrap_or_default()))
    });
    let mut texte = String::from("nos-yang-empreinte-v1\n");
    for m in tri {
        let revision = m.revision.filter(|r| !r.is_empty()).unwrap_or("-");
        let etat = if m.implemente { "implemente" } else { "import" };
        texte.push_str(&format!("module {} {revision} {etat}\n", m.nom));
        let mut fonctionnalites: Vec<&String> = m.fonctionnalites.iter().collect();
        fonctionnalites.sort();
        for f in fonctionnalites {
            texte.push_str(&format!("feature {f}\n"));
        }
        let mut deviations: Vec<&String> = m.deviations.iter().collect();
        deviations.sort();
        for d in deviations {
            texte.push_str(&format!("deviation {d}\n"));
        }
    }
    EmpreinteSchema(Sha256::digest(texte.as_bytes()).into())
}

/// Nature d'une dépendance d'un module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreDependance {
    /// Énoncé `import`.
    Import,
    /// Énoncé `include`.
    Inclusion,
}

/// Dépendance (`import` ou `include`) lue dans le texte d'un module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependanceModule {
    /// Nom du module ou sous-module visé.
    pub nom: String,
    /// `revision-date` demandée, si présente.
    pub revision: Option<String>,
    /// Import ou inclusion.
    pub genre: GenreDependance,
}

/// En-tête d'un module lu sans le compiler : API publique pour M6 (téléchargement des dépendances
/// d'un module, WP104 / WP105 / WP120).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyseModule {
    /// Nom du module ou du sous-module.
    pub nom: String,
    /// Révision la plus récente déclarée.
    pub revision: Option<String>,
    /// `import` et `include`, dans l'ordre du texte.
    pub dependances: Vec<DependanceModule>,
}

/// Lit le nom, la révision et les dépendances d'un texte YANG ou YIN **sans** le compiler (sans
/// résoudre aucun import). Sert à `depuis_jeu` (fermeture des dépendances), à `RepertoireModules`
/// (vérification de la révision d'un fichier sans révision dans son nom) et à M6
/// (`CacheSchemas::remplir` télécharge, après les entrées d'un jeu, les modules que leurs
/// `import` / `include` désignent hors du jeu : voir [`ConstructeurContexte::depuis_jeu`]).
///
/// Les commentaires et les chaînes sont respectés ; `AnalyseModule::dependances` suit l'ordre du
/// texte, sans doublon exact. Erreurs : `Syntaxe` (dont YIN avec `<!DOCTYPE`). Un sous-module est
/// analysé comme un module (son nom est celui du sous-module).
///
/// ```no_run
/// use nos_yang::contexte::{analyser_module, FormatSource};
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let a = analyser_module("module m { namespace \"urn:m\"; prefix m; }", FormatSource::Yang)?;
/// assert_eq!(a.nom, "m");
/// # Ok(()) }
/// ```
pub fn analyser_module(texte: &str, format: FormatSource) -> Result<AnalyseModule, ErreurYang> {
    analyser_interne(texte, format).map(|(analyse, _)| analyse)
}

impl ConstructeurContexte {
    /// Met un module à disposition des `import`/`include` **sans l'implémenter** (réservé à
    /// `depuis_jeu`). Nom et révision viennent du texte. Même erreurs que `ajouter_module_texte`.
    pub(crate) fn ajouter_import_texte(
        self,
        texte: &str,
        format: FormatSource,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        self.ajouter_texte(texte, format, false)
    }
}

/// Ne sert qu'à vérifier à la compilation que le contexte et les nœuds sont partageables entre
/// fils. WP110 conserve cette vérification.
const fn exige_send_sync<T: Send + Sync>() {}
const _: () = exige_send_sync::<ContexteYang>();
const _: () = exige_send_sync::<NoeudSchema<'static>>();
const _: () = exige_send_sync::<JeuDeModules>();
const _: () = exige_send_sync::<InfoModule>();
const _: () = exige_send_sync::<TypeFeuille<'static>>();
const _: () = exige_send_sync::<ValeurCanonique>();

// ---------------------------------------------------------------------------------------------
// Analyse d'en-tête (sans compilation) : YANG par un petit lexeur, YIN par `quick-xml`.
// ---------------------------------------------------------------------------------------------

/// Profondeur maximale d'imbrication acceptée par l'analyse d'en-tête.
const PROFONDEUR_MAX: usize = 512;

/// Numéro de ligne (à partir de 1) d'un décalage en octets.
fn ligne_de(texte: &str, decalage: usize) -> u32 {
    let fin = decalage.min(texte.len());
    let n = texte.as_bytes()[..fin]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    u32::try_from(n + 1).unwrap_or(u32::MAX)
}

/// Un énoncé YANG gardé par l'analyse (les niveaux profonds sont jetés).
struct Enonce {
    mot_cle: String,
    argument: Option<String>,
    enfants: Vec<Enonce>,
}

/// Jeton YANG.
#[derive(Debug, PartialEq, Eq)]
enum Jeton {
    /// Chaîne (le booléen vaut `true` si elle était entre guillemets).
    Mot(String, bool),
    AccoladeOuvrante,
    AccoladeFermante,
    PointVirgule,
}

/// Lexeur YANG (RFC 7950 §6.1).
struct Lexeur<'a> {
    texte: &'a str,
    pos: usize,
    /// Dernier décalage dont les fins de ligne ont été comptées, et le numéro de ligne trouvé.
    compte_pos: usize,
    compte_ligne: u32,
}

impl<'a> Lexeur<'a> {
    fn reste(&self) -> &'a str {
        &self.texte[self.pos..]
    }

    /// Numéro de ligne (à partir de 1) de la position courante. Le décalage ne recule jamais :
    /// le comptage est incrémental (temps linéaire sur tout le texte).
    fn ligne(&mut self) -> u32 {
        let n = self.texte.as_bytes()[self.compte_pos..self.pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        self.compte_pos = self.pos;
        self.compte_ligne = self
            .compte_ligne
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        self.compte_ligne
    }

    /// Saute espaces et commentaires. Rend une erreur si un commentaire n'est pas fermé.
    fn sauter_blancs(&mut self) -> Result<(), (u32, String)> {
        loop {
            let reste = self.reste();
            let trimmed = reste.trim_start_matches([' ', '\t', '\r', '\n']);
            self.pos += reste.len() - trimmed.len();
            if trimmed.starts_with("//") {
                match trimmed.find('\n') {
                    Some(fin) => self.pos += fin + 1,
                    None => self.pos = self.texte.len(),
                }
            } else if let Some(apres) = trimmed.strip_prefix("/*") {
                match apres.find("*/") {
                    Some(fin) => self.pos += fin + 4,
                    None => {
                        return Err((self.ligne(), "commentaire non fermé".to_owned()));
                    }
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Jeton suivant avec la ligne où il commence ; `None` à la fin du texte.
    fn suivant(&mut self) -> Result<Option<(Jeton, u32)>, (u32, String)> {
        self.sauter_blancs()?;
        let ligne = self.ligne();
        let reste = self.reste();
        let Some(c) = reste.chars().next() else {
            return Ok(None);
        };
        let jeton = match c {
            '{' => {
                self.pos += 1;
                Jeton::AccoladeOuvrante
            }
            '}' => {
                self.pos += 1;
                Jeton::AccoladeFermante
            }
            ';' => {
                self.pos += 1;
                Jeton::PointVirgule
            }
            '\'' => {
                let Some(fin) = reste[1..].find('\'') else {
                    return Err((ligne, "chaîne entre apostrophes non fermée".to_owned()));
                };
                self.pos += fin + 2;
                Jeton::Mot(reste[1..=fin].to_owned(), true)
            }
            '"' => {
                let mut valeur = String::new();
                let mut it = reste[1..].char_indices();
                let mut fin = None;
                while let Some((i, ch)) = it.next() {
                    match ch {
                        '"' => {
                            fin = Some(i);
                            break;
                        }
                        '\\' => match it.next() {
                            Some((_, 'n')) => valeur.push('\n'),
                            Some((_, 't')) => valeur.push('\t'),
                            Some((_, '"')) => valeur.push('"'),
                            Some((_, '\\')) => valeur.push('\\'),
                            Some((_, autre)) => {
                                valeur.push('\\');
                                valeur.push(autre);
                            }
                            None => break,
                        },
                        autre => valeur.push(autre),
                    }
                }
                let Some(fin) = fin else {
                    return Err((ligne, "chaîne entre guillemets non fermée".to_owned()));
                };
                self.pos += fin + 2;
                Jeton::Mot(valeur, true)
            }
            _ => {
                let mut fin = 0;
                for (i, ch) in reste.char_indices() {
                    let debut_commentaire =
                        reste[i..].starts_with("//") || reste[i..].starts_with("/*");
                    if matches!(ch, ' ' | '\t' | '\r' | '\n' | ';' | '{' | '}') || debut_commentaire
                    {
                        break;
                    }
                    fin = i + ch.len_utf8();
                }
                self.pos += fin;
                Jeton::Mot(reste[..fin].to_owned(), false)
            }
        };
        Ok(Some((jeton, ligne)))
    }
}

/// Analyseur d'énoncés YANG.
struct AnalyseurYang<'a> {
    lexeur: Lexeur<'a>,
    /// Jeton lu d'avance.
    pris: Option<(Jeton, u32)>,
    /// Nom du module, dès qu'il est lu.
    nom: Option<String>,
}

type ErreurLigne = (Option<u32>, String);

impl AnalyseurYang<'_> {
    fn prochain(&mut self) -> Result<Option<(Jeton, u32)>, ErreurLigne> {
        match self.pris.take() {
            Some(j) => Ok(Some(j)),
            None => self.lexeur.suivant().map_err(|(l, m)| (Some(l), m)),
        }
    }

    fn regarder(&mut self) -> Result<Option<&(Jeton, u32)>, ErreurLigne> {
        if self.pris.is_none() {
            self.pris = self.lexeur.suivant().map_err(|(l, m)| (Some(l), m))?;
        }
        Ok(self.pris.as_ref())
    }

    fn enonce(&mut self, profondeur: usize) -> Result<Enonce, ErreurLigne> {
        if profondeur > PROFONDEUR_MAX {
            return Err((
                Some(self.lexeur.ligne()),
                "imbrication trop profonde".to_owned(),
            ));
        }
        let (mot_cle, ligne) = match self.prochain()? {
            Some((Jeton::Mot(m, _), l)) => (m, l),
            Some((_, l)) => return Err((Some(l), "mot-clé attendu".to_owned())),
            None => return Err((None, "énoncé attendu en fin de texte".to_owned())),
        };
        // Argument éventuel, avec concaténation par « + ».
        let mut argument: Option<String> = None;
        if let Some((Jeton::Mot(..), _)) = self.regarder()? {
            if let Some((Jeton::Mot(a, _), _)) = self.prochain()? {
                argument = Some(a);
            }
            loop {
                let plus = matches!(self.regarder()?, Some((Jeton::Mot(p, false), _)) if p == "+");
                if !plus {
                    break;
                }
                self.prochain()?;
                match self.prochain()? {
                    Some((Jeton::Mot(suite, _), _)) => {
                        argument.get_or_insert_with(String::new).push_str(&suite);
                    }
                    Some((_, l)) => {
                        return Err((Some(l), "chaîne attendue après « + »".to_owned()));
                    }
                    None => return Err((None, "chaîne attendue après « + »".to_owned())),
                }
            }
        }
        if profondeur == 0 && self.nom.is_none() {
            self.nom = argument.clone();
        }
        let mut enfants = Vec::new();
        match self.prochain()? {
            Some((Jeton::PointVirgule, _)) => {}
            Some((Jeton::AccoladeOuvrante, _)) => loop {
                match self.regarder()? {
                    Some((Jeton::AccoladeFermante, _)) => {
                        self.prochain()?;
                        break;
                    }
                    Some(_) => {
                        let enfant = self.enonce(profondeur + 1)?;
                        if profondeur <= 1 {
                            enfants.push(enfant);
                        }
                    }
                    None => {
                        return Err((
                            Some(ligne),
                            format!("accolade non fermée pour l'énoncé « {mot_cle} »"),
                        ));
                    }
                }
            },
            Some((_, l)) => {
                return Err((
                    Some(l),
                    format!("« ; » ou « {{ » attendu après « {mot_cle} »"),
                ));
            }
            None => {
                return Err((
                    None,
                    format!("fin de texte inattendue dans l'énoncé « {mot_cle} »"),
                ));
            }
        }
        Ok(Enonce {
            mot_cle,
            argument,
            enfants,
        })
    }
}

fn syntaxe(module: Option<&str>, ligne: Option<u32>, message: String) -> ErreurYang {
    ErreurYang::Syntaxe {
        module: module.unwrap_or(INCONNU).to_owned(),
        ligne,
        message,
    }
}

/// Date la plus récente parmi des révisions `AAAA-MM-JJ`.
fn plus_recente(revisions: impl Iterator<Item = String>) -> Option<String> {
    revisions.max()
}

fn analyser_yang(texte: &str) -> Result<(AnalyseModule, bool), ErreurYang> {
    let mut analyseur = AnalyseurYang {
        lexeur: Lexeur {
            texte,
            pos: 0,
            compte_pos: 0,
            compte_ligne: 1,
        },
        pris: None,
        nom: None,
    };
    if analyseur
        .regarder()
        .map_err(|(l, m)| syntaxe(None, l, m))?
        .is_none()
    {
        return Err(syntaxe(None, None, "texte vide".to_owned()));
    }
    let racine = analyseur
        .enonce(0)
        .map_err(|(l, m)| syntaxe(analyseur.nom.as_deref(), l, m))?;
    let nom_connu = analyseur.nom.clone();
    // Rien ne doit suivre l'énoncé racine.
    if let Some((_, l)) = analyseur
        .prochain()
        .map_err(|(l, m)| syntaxe(nom_connu.as_deref(), l, m))?
    {
        return Err(syntaxe(
            nom_connu.as_deref(),
            Some(l),
            "contenu inattendu après la fin du module".to_owned(),
        ));
    }
    let sous_module = match racine.mot_cle.as_str() {
        "module" => false,
        "submodule" => true,
        autre => {
            return Err(syntaxe(
                nom_connu.as_deref(),
                Some(1),
                format!("« module » ou « submodule » attendu, « {autre} » trouvé"),
            ));
        }
    };
    let Some(nom) = racine.argument.clone() else {
        return Err(syntaxe(None, Some(1), "nom du module absent".to_owned()));
    };
    if !identifiant_valide(&nom) {
        return Err(syntaxe(
            Some(&nom),
            Some(1),
            "nom de module invalide".to_owned(),
        ));
    }
    let revision = plus_recente(
        racine
            .enfants
            .iter()
            .filter(|e| e.mot_cle == "revision")
            .filter_map(|e| e.argument.clone()),
    );
    if let Some(r) = &revision
        && !revision_valide(r)
    {
        return Err(syntaxe(
            Some(&nom),
            None,
            format!("révision invalide « {r} »"),
        ));
    }
    let mut dependances: Vec<DependanceModule> = Vec::new();
    for e in &racine.enfants {
        let genre = match e.mot_cle.as_str() {
            "import" => GenreDependance::Import,
            "include" => GenreDependance::Inclusion,
            _ => continue,
        };
        let Some(cible) = e.argument.clone() else {
            return Err(syntaxe(
                Some(&nom),
                None,
                format!("« {} » sans nom de module", e.mot_cle),
            ));
        };
        let revision = e
            .enfants
            .iter()
            .find(|x| x.mot_cle == "revision-date")
            .and_then(|x| x.argument.clone());
        let dep = DependanceModule {
            nom: cible,
            revision,
            genre,
        };
        if !dependances.contains(&dep) {
            dependances.push(dep);
        }
    }
    Ok((
        AnalyseModule {
            nom,
            revision,
            dependances,
        },
        sous_module,
    ))
}

fn valeur_attribut(
    e: &quick_xml::events::BytesStart<'_>,
    attribut: &str,
) -> Result<Option<String>, String> {
    for a in e.attributes() {
        let a = a.map_err(|x| x.to_string())?;
        if a.key.local_name().as_ref() == attribut {
            return Ok(Some(a.value.to_string()));
        }
    }
    Ok(None)
}

fn analyser_yin(texte: &str) -> Result<(AnalyseModule, bool), ErreurYang> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut lecteur = Reader::from_str(texte);
    let mut pile: Vec<String> = Vec::new();
    let mut nom: Option<String> = None;
    let mut sous_module = false;
    let mut revisions: Vec<String> = Vec::new();
    let mut dependances: Vec<DependanceModule> = Vec::new();
    let mut dependance_ouverte = false;
    loop {
        let evenement = lecteur.read_event();
        let position = usize::try_from(lecteur.error_position()).unwrap_or(usize::MAX);
        let ligne = Some(ligne_de(texte, position));
        let (debut, vide) = match evenement {
            Err(e) => return Err(syntaxe(nom.as_deref(), ligne, e.to_string())),
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(syntaxe(
                    nom.as_deref(),
                    ligne,
                    "déclaration <!DOCTYPE refusée (aucune entité n'est développée)".to_owned(),
                ));
            }
            Ok(Event::End(_)) => {
                pile.pop();
                if pile.len() <= 1 {
                    dependance_ouverte = false;
                }
                continue;
            }
            Ok(Event::Start(e)) => (e, false),
            Ok(Event::Empty(e)) => (e, true),
            Ok(_) => continue,
        };
        let element = debut.local_name().as_ref().to_owned();
        let attribut =
            |a: &str| valeur_attribut(&debut, a).map_err(|m| syntaxe(nom.as_deref(), ligne, m));
        match pile.len() {
            0 => {
                sous_module = match element.as_str() {
                    "module" => false,
                    "submodule" => true,
                    autre => {
                        return Err(syntaxe(
                            None,
                            ligne,
                            format!("élément racine « {autre} » inattendu"),
                        ));
                    }
                };
                nom = attribut("name")?;
            }
            1 => match element.as_str() {
                "revision" => {
                    if let Some(d) = attribut("date")? {
                        revisions.push(d);
                    }
                }
                "import" | "include" => {
                    let genre = if element == "import" {
                        GenreDependance::Import
                    } else {
                        GenreDependance::Inclusion
                    };
                    if let Some(cible) = attribut("module")? {
                        let dep = DependanceModule {
                            nom: cible,
                            revision: None,
                            genre,
                        };
                        if !dependances.contains(&dep) {
                            dependances.push(dep);
                            dependance_ouverte = !vide;
                        }
                    }
                }
                _ => {}
            },
            2 if element == "revision-date" && dependance_ouverte => {
                if let (Some(d), Some(derniere)) = (attribut("date")?, dependances.last_mut()) {
                    derniere.revision = Some(d);
                }
            }
            _ => {}
        }
        if !vide {
            pile.push(element);
        }
    }
    if !pile.is_empty() {
        return Err(syntaxe(
            nom.as_deref(),
            Some(ligne_de(texte, texte.len())),
            "document XML non terminé".to_owned(),
        ));
    }
    let Some(nom) = nom else {
        return Err(syntaxe(
            None,
            None,
            "élément racine module ou submodule absent".to_owned(),
        ));
    };
    if !identifiant_valide(&nom) {
        return Err(syntaxe(
            Some(&nom),
            None,
            "nom de module invalide".to_owned(),
        ));
    }
    let revision = plus_recente(revisions.into_iter());
    Ok((
        AnalyseModule {
            nom,
            revision,
            dependances,
        },
        sous_module,
    ))
}

/// Analyse d'en-tête qui dit aussi si le texte est celui d'un sous-module.
pub(crate) fn analyser_interne(
    texte: &str,
    format: FormatSource,
) -> Result<(AnalyseModule, bool), ErreurYang> {
    if texte.trim().is_empty() {
        return Err(syntaxe(None, None, "texte vide".to_owned()));
    }
    match format {
        FormatSource::Yang => analyser_yang(texte),
        FormatSource::Yin => analyser_yin(texte),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yang(texte: &str) -> Result<(AnalyseModule, bool), ErreurYang> {
        analyser_interne(texte, FormatSource::Yang)
    }

    #[test]
    fn empreinte_sans_module() {
        assert_eq!(
            calculer_empreinte(&[]).to_string(),
            "5d39eb8d52a500ad5ddf9cd0cb0a0e24d0065a3126743c9e4cea47e21e91e038"
        );
    }

    #[test]
    fn empreinte_vecteur_du_contrat() {
        let fonctions = vec!["option-a".to_owned()];
        let deviations = vec!["ex-biblio-dev".to_owned()];
        let vide: Vec<String> = Vec::new();
        let a = ModuleEmpreinte {
            nom: "ex-biblio",
            revision: Some("2024-04-01"),
            implemente: true,
            fonctionnalites: &fonctions,
            deviations: &deviations,
        };
        let b = ModuleEmpreinte {
            nom: "ex-biblio-types",
            revision: Some("2024-01-01"),
            implemente: false,
            fonctionnalites: &vide,
            deviations: &vide,
        };
        let attendu = "d93567a414d89dd6f2e15a6896a58bf3cacae23b750a55633b50f108bdf3be6e";
        assert_eq!(calculer_empreinte(&[a, b]).to_string(), attendu);
        // L'ordre des entrées ne compte pas.
        assert_eq!(calculer_empreinte(&[b, a]).to_string(), attendu);
    }

    #[test]
    fn empreinte_sensible_a_chaque_champ() {
        let vide: Vec<String> = Vec::new();
        let un = vec!["x".to_owned()];
        let base = ModuleEmpreinte {
            nom: "m",
            revision: Some("2024-01-01"),
            implemente: true,
            fonctionnalites: &vide,
            deviations: &vide,
        };
        let e0 = calculer_empreinte(&[base]);
        let variantes = [
            ModuleEmpreinte { nom: "n", ..base },
            ModuleEmpreinte {
                revision: Some("2024-01-02"),
                ..base
            },
            ModuleEmpreinte {
                revision: None,
                ..base
            },
            ModuleEmpreinte {
                implemente: false,
                ..base
            },
            ModuleEmpreinte {
                fonctionnalites: &un,
                ..base
            },
            ModuleEmpreinte {
                deviations: &un,
                ..base
            },
        ];
        let mut vues = vec![e0];
        for v in variantes {
            let e = calculer_empreinte(&[v]);
            assert!(!vues.contains(&e));
            vues.push(e);
        }
        // `Some("")` vaut `None`.
        let sans = ModuleEmpreinte {
            revision: None,
            ..base
        };
        let vide_rev = ModuleEmpreinte {
            revision: Some(""),
            ..base
        };
        assert_eq!(calculer_empreinte(&[sans]), calculer_empreinte(&[vide_rev]));
        // Les fonctionnalités sont triées.
        let ab = vec!["a".to_owned(), "b".to_owned()];
        let ba = vec!["b".to_owned(), "a".to_owned()];
        assert_eq!(
            calculer_empreinte(&[ModuleEmpreinte {
                fonctionnalites: &ab,
                ..base
            }]),
            calculer_empreinte(&[ModuleEmpreinte {
                fonctionnalites: &ba,
                ..base
            }])
        );
    }

    #[test]
    fn analyse_yang_simple() {
        let (a, sous) = yang(
            "module m { // commentaire\n  namespace \"urn:m\"; prefix m;\n  import t { prefix t; revision-date 2024-01-10; }\n  import u { prefix u; }\n  include s;\n  /* bloc */ revision 2023-01-01; revision 2024-02-03 { description \"x\"; }\n  container c { leaf f { type string; } }\n}\n",
        )
        .unwrap();
        assert!(!sous);
        assert_eq!(a.nom, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependances,
            [
                DependanceModule {
                    nom: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    genre: GenreDependance::Import
                },
                DependanceModule {
                    nom: "u".to_owned(),
                    revision: None,
                    genre: GenreDependance::Import
                },
                DependanceModule {
                    nom: "s".to_owned(),
                    revision: None,
                    genre: GenreDependance::Inclusion
                },
            ]
        );
    }

    #[test]
    fn analyse_yang_chaines_et_commentaires() {
        let (a, _) = yang(
            "module \"m\" + \"x\" { namespace 'urn:m'; prefix m; description \"import fake { prefix f; } // pas un commentaire\"; revision \"2024-\" + \"01-01\"; }",
        )
        .unwrap();
        assert_eq!(a.nom, "mx");
        assert_eq!(a.revision.as_deref(), Some("2024-01-01"));
        assert!(a.dependances.is_empty());
        let (b, sous) = yang("submodule s { belongs-to m { prefix m; } }").unwrap();
        assert!(sous);
        assert_eq!(b.nom, "s");
        assert_eq!(b.revision, None);
    }

    #[test]
    fn analyse_yang_doublons_exacts() {
        let (a, _) =
            yang("module m { import t { prefix a; } import t { prefix b; } include s; }").unwrap();
        assert_eq!(a.dependances.len(), 2);
    }

    #[test]
    fn analyse_yang_erreurs_localisees() {
        let ligne = |t: &str| match yang(t) {
            Err(ErreurYang::Syntaxe { ligne, .. }) => ligne,
            autre => panic!("Syntaxe attendue : {autre:?}"),
        };
        assert_eq!(ligne(""), None);
        assert_eq!(ligne("  \n // seulement un commentaire\n"), None);
        assert_eq!(
            ligne("module m {\n  namespace \"urn:m\";\n  prefix m;\n}\n}\n"),
            Some(5)
        );
        assert_eq!(ligne("module m {\n  prefix m;\n"), Some(1));
        assert_eq!(ligne("module m {\n  prefix \"m;\n}\n"), Some(2));
        assert_eq!(ligne("module m {\n  /* ouvert\n}\n"), Some(2));
        assert_eq!(ligne("module m {\n  prefix 'm;\n}\n"), Some(2));
        assert_eq!(ligne("container c { }\n"), Some(1));
        assert_eq!(ligne("module m { } module n { }"), Some(1));
        assert_eq!(ligne("module { }"), Some(1));
        assert_eq!(ligne("module 1m { }"), Some(1));
        assert_eq!(ligne("module m { revision 2024-1-1; }"), None);
        assert_eq!(ligne("module m {\n prefix a +;\n}"), Some(2));
        assert_eq!(
            ligne(&format!(
                "module m {}{}",
                "{ a ".repeat(600),
                "}".repeat(600)
            )),
            Some(1)
        );
        assert_eq!(ligne("module m { import ; }"), None);
    }

    #[test]
    fn analyse_yang_nom_dans_l_erreur() {
        match yang("module ex-cassee {\n  prefix c;\n  bad bad bad }\n") {
            Err(ErreurYang::Syntaxe { module, .. }) => assert_eq!(module, "ex-cassee"),
            autre => panic!("{autre:?}"),
        }
    }

    #[test]
    fn analyse_yin() {
        let texte = "<?xml version=\"1.0\"?>\n<module name=\"m\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n <namespace uri=\"urn:m\"/>\n <prefix value=\"m\"/>\n <import module=\"t\"><prefix value=\"t\"/><revision-date date=\"2024-01-10\"/></import>\n <include module=\"s\"/>\n <revision date=\"2023-01-01\"/><revision date=\"2024-02-03\"><description><text>x</text></description></revision>\n</module>\n";
        let (a, sous) = analyser_interne(texte, FormatSource::Yin).unwrap();
        assert!(!sous);
        assert_eq!(a.nom, "m");
        assert_eq!(a.revision.as_deref(), Some("2024-02-03"));
        assert_eq!(
            a.dependances,
            [
                DependanceModule {
                    nom: "t".to_owned(),
                    revision: Some("2024-01-10".to_owned()),
                    genre: GenreDependance::Import
                },
                DependanceModule {
                    nom: "s".to_owned(),
                    revision: None,
                    genre: GenreDependance::Inclusion
                },
            ]
        );
        let (b, sous) = analyser_interne(
            "<submodule name=\"s\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>",
            FormatSource::Yin,
        )
        .unwrap();
        assert!(sous);
        assert_eq!(b.nom, "s");
    }

    #[test]
    fn analyse_yin_erreurs() {
        for mauvais in [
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
                    analyser_interne(mauvais, FormatSource::Yin),
                    Err(ErreurYang::Syntaxe { .. })
                ),
                "{mauvais:?}"
            );
        }
    }

    #[test]
    fn numero_de_ligne() {
        assert_eq!(ligne_de("a\nb\nc", 0), 1);
        assert_eq!(ligne_de("a\nb\nc", 2), 2);
        assert_eq!(ligne_de("a\nb\nc", 4), 3);
        assert_eq!(ligne_de("a\nb\nc", 100), 3);
    }

    #[test]
    fn constructeur_valide_les_textes() {
        let texte = "module m { namespace \"urn:m\"; prefix m; revision 2024-01-01; }";
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(texte, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.textes().len(), 1);
        assert_eq!(
            c.demandes(),
            [Demande {
                nom: "m".to_owned(),
                revision: Some("2024-01-01".to_owned()),
                joker: false
            }]
        );
        // Même texte : idempotent.
        let c = c.ajouter_module_texte(texte, FormatSource::Yang).unwrap();
        assert_eq!(c.textes().len(), 1);
        assert_eq!(c.demandes().len(), 1);
        // Texte différent pour le même nom@révision.
        let autre = format!("{texte} // variante");
        match c.ajouter_module_texte(&autre, FormatSource::Yang) {
            Err(ErreurYang::Compilation {
                module, message, ..
            }) => {
                assert_eq!(module, "m");
                assert!(message.contains("m@2024-01-01"));
            }
            autre => panic!("{autre:?}"),
        }
    }

    #[test]
    fn constructeur_refuse_nul_taille_et_sous_module() {
        let r = ConstructeurContexte::nouveau()
            .ajouter_module_texte("module a\0b { }", FormatSource::Yang);
        assert!(matches!(r, Err(ErreurYang::Syntaxe { .. })));
        let enorme = " ".repeat(TAILLE_MAX_MODULE + 1);
        let r = ConstructeurContexte::nouveau().ajouter_module_texte(&enorme, FormatSource::Yang);
        assert!(matches!(r, Err(ErreurYang::Syntaxe { ligne: None, .. })));
        let sous = "submodule s { belongs-to m { prefix m; } }";
        let r = ConstructeurContexte::nouveau().ajouter_module_texte(sous, FormatSource::Yang);
        assert!(matches!(r, Err(ErreurYang::Compilation { .. })));
        // Mais un sous-module peut être mis à disposition d'un `include`.
        let c = ConstructeurContexte::nouveau()
            .ajouter_import_texte(sous, FormatSource::Yang)
            .unwrap();
        assert_eq!(c.textes().len(), 1);
        assert!(c.demandes().is_empty());
    }

    #[test]
    fn charger_module_valide_les_arguments() {
        let c = ConstructeurContexte::nouveau()
            .charger_module("m", Some("2024-01-01"))
            .unwrap()
            .charger_module("m", Some("2024-01-01"))
            .unwrap()
            .charger_module("n", Some(""))
            .unwrap();
        assert_eq!(c.demandes().len(), 2);
        assert_eq!(c.demandes()[1].revision, None);
        for (nom, rev) in [
            ("1m", None),
            ("m n", None),
            ("m", Some("2024-1-1")),
            ("", None),
        ] {
            assert!(
                matches!(
                    ConstructeurContexte::nouveau().charger_module(nom, rev),
                    Err(ErreurYang::ModuleIntrouvable { .. })
                ),
                "{nom:?} {rev:?}"
            );
        }
        let long = "a".repeat(LONGUEUR_MAX_NOM + 1);
        assert!(
            ConstructeurContexte::nouveau()
                .charger_module(&long, None)
                .is_err()
        );
        assert!(
            ConstructeurContexte::nouveau()
                .charger_module(&"a".repeat(LONGUEUR_MAX_NOM), None)
                .is_ok()
        );
    }

    #[test]
    fn fonctionnalites_cumulatives() {
        let c = ConstructeurContexte::nouveau()
            .activer_fonctionnalites("m", &["a", "b"])
            .activer_fonctionnalites("m", &["b", "c"])
            .activer_fonctionnalites("n", &[])
            .toutes_fonctionnalites("n");
        assert_eq!(c.fonctions().len(), 2);
        assert_eq!(c.fonctions()[0].0, "m");
        assert_eq!(c.fonctions()[0].1.noms, ["a", "b", "c"]);
        assert!(!c.fonctions()[0].1.toutes);
        assert!(c.fonctions()[1].1.toutes);
    }

    #[test]
    fn revisions_en_conflit() {
        let m =
            |rev: &str| format!("module m {{ namespace \"urn:m\"; prefix m; revision {rev}; }}");
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(
            c.verifier_revisions(),
            Err(ErreurYang::RevisionEnConflit {
                nom: "m".to_owned(),
                revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
            })
        );
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(&m("2024-02-01"), FormatSource::Yang)
            .unwrap()
            .ajouter_import_texte(&m("2023-01-01"), FormatSource::Yang)
            .unwrap();
        assert_eq!(c.verifier_revisions(), Ok(()));
    }

    #[test]
    fn chemins_de_recherche_verifies() {
        let c =
            ConstructeurContexte::nouveau().chemin_recherche(Path::new("/chemin/qui/n/existe/pas"));
        match c.verifier_chemins() {
            Err(ErreurYang::Io { chemin, message }) => {
                assert_eq!(chemin, Path::new("/chemin/qui/n/existe/pas"));
                assert!(!message.is_empty());
            }
            autre => panic!("{autre:?}"),
        }
        let c = ConstructeurContexte::nouveau().chemin_recherche(&std::env::temp_dir());
        assert_eq!(c.verifier_chemins(), Ok(()));
        let fichier = ConstructeurContexte::nouveau().chemin_recherche(Path::new(file!()));
        assert!(fichier.verifier_chemins().is_err());
    }

    #[test]
    fn fichiers_de_module() {
        assert!(matches!(
            lire_fichier_module(Path::new("/x/y/absent.yang")),
            Err(ErreurYang::Io { .. })
        ));
        assert!(matches!(
            lire_fichier_module(Path::new("/x/y/autre.txt")),
            Err(ErreurYang::Syntaxe { .. })
        ));
        assert!(matches!(
            lire_fichier_module(Path::new("/x/y/sans-extension")),
            Err(ErreurYang::Syntaxe { .. })
        ));
    }

    #[test]
    fn identifiants_et_revisions() {
        assert!(identifiant_valide("ex-types"));
        assert!(!identifiant_valide("ex types"));
        assert!(!identifiant_valide(""));
        assert!(revision_valide("2024-01-10"));
        assert!(!revision_valide("2024-1-10"));
        assert!(!revision_valide("2024/01/10"));
        assert!(!revision_valide("20240110aa"));
        assert!(!revision_valide(""));
        assert_eq!(nom_revision("m", Some("2024-01-01")), "m@2024-01-01");
        assert_eq!(nom_revision("m", None), "m");
    }

    #[test]
    fn taille_maximale_exacte_du_texte() {
        let au_plus = " ".repeat(TAILLE_MAX_MODULE);
        assert_eq!(TAILLE_MAX_MODULE, 64 * 1024 * 1024); // contrat WP101 §2 amendé (WP830)
        assert!(verifier_texte_module(&au_plus).is_ok());
        let trop = " ".repeat(TAILLE_MAX_MODULE + 1);
        assert!(matches!(
            verifier_texte_module(&trop),
            Err(ErreurYang::Syntaxe { ligne: None, .. })
        ));
        match verifier_texte_module("a\nb\0c") {
            Err(ErreurYang::Syntaxe { ligne, .. }) => assert_eq!(ligne, Some(2)),
            autre => panic!("{autre:?}"),
        }
        match verifier_texte_module("a\nb\nc\0") {
            Err(ErreurYang::Syntaxe { ligne, .. }) => assert_eq!(ligne, Some(3)),
            autre => panic!("{autre:?}"),
        }
    }

    #[test]
    fn taille_maximale_exacte_du_fichier() {
        let dossier = std::env::temp_dir().join(format!("nos-yang-wp110-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap();
        let fichier = dossier.join("gros.yang");
        let entete = "module gros { namespace \"urn:g\"; prefix g; }";
        let mut exact = entete.to_owned();
        exact.push_str(&" ".repeat(TAILLE_MAX_MODULE - entete.len()));
        std::fs::write(&fichier, &exact).unwrap();
        assert!(lire_fichier_module(&fichier).is_ok());
        exact.push(' ');
        std::fs::write(&fichier, &exact).unwrap();
        assert!(matches!(
            lire_fichier_module(&fichier),
            Err(ErreurYang::Syntaxe { .. })
        ));
        std::fs::write(&fichier, [0xFF, 0xFE]).unwrap();
        assert!(matches!(
            lire_fichier_module(&fichier),
            Err(ErreurYang::Syntaxe { .. })
        ));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn commentaires_colles_aux_enonces() {
        let (a, _) =
            yang("/*a*/module m {\n/* c */ import t { prefix t; }//fin\ninclude s;\n}").unwrap();
        let noms: Vec<&str> = a.dependances.iter().map(|d| d.nom.as_str()).collect();
        assert_eq!(noms, ["t", "s"]);
        match yang("module m {\n/* c */ prefix 'x;\n}") {
            Err(ErreurYang::Syntaxe { ligne, .. }) => assert_eq!(ligne, Some(2)),
            autre => panic!("{autre:?}"),
        }
        match yang("/* a */ /* b */\n// c\n\nbad bad bad }") {
            Err(ErreurYang::Syntaxe { ligne, .. }) => assert!(ligne.is_some()),
            autre => panic!("{autre:?}"),
        }
    }

    fn info(nom: &str, revision: Option<&str>, implemente: bool) -> InfoModule {
        InfoModule {
            nom: nom.to_owned(),
            revision: revision.map(str::to_owned),
            espace_de_noms: format!("urn:{nom}"),
            prefixe: "p".to_owned(),
            version: VersionYang::V1_0,
            implemente,
            fonctionnalites_actives: Vec::new(),
            deviations: Vec::new(),
            sous_modules: Vec::new(),
        }
    }

    #[test]
    fn choix_du_module_implemente_sinon_le_plus_recent() {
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
        let choix = choisir(&modules, |m| m.nom.as_str());
        assert_eq!(choix["a"], 0, "l'implémenté, même plus ancien");
        assert_eq!(choix["b"], 3, "le plus récent");
        assert_eq!(choix["c"], 5);
        assert_eq!(choix["d"], 7);
        assert_eq!(choix.len(), 4);
    }

    #[test]
    fn accesseurs_de_modules_et_debug() {
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module q { namespace \"urn:q\"; prefix q; revision 2024-01-01; leaf f { type string; } }",
                FormatSource::Yang,
            )
            .unwrap()
            .compiler()
            .unwrap();
        assert_eq!(ctx.modules_ref(), ctx.modules().as_slice());
        assert_eq!(ctx.modules_ref().len(), 1);
        assert_eq!(ctx.module_ref("q"), ctx.modules().first());
        assert!(ctx.module_ref("absent").is_none());
        assert_eq!(
            ctx.module_par_espace_de_noms("urn:q").map(|m| m.nom),
            Some("q".to_owned())
        );
        assert_eq!(ctx.module_par_espace_de_noms("urn:autre"), None);
        let texte = format!("{ctx:?}");
        assert!(texte.contains("ContexteYang"));
        assert!(texte.contains("noeuds"));
        assert_eq!(ctx.identite("q", "x"), None);
    }

    #[test]
    fn identite_et_empreinte_publiques() {
        let id = IdNoeudSchema::nouveau(5);
        assert_eq!(id.rang(), 5);
        assert!(IdNoeudSchema::nouveau(1) < IdNoeudSchema::nouveau(2));
        let e = EmpreinteSchema::depuis_octets([0xAB; 32]);
        assert_eq!(e.to_string(), "ab".repeat(32));
        assert_eq!(e.octets(), [0xAB; 32]);
        assert_eq!(Identite::nouvelle("m", "n").to_string(), "m:n");
    }
}
