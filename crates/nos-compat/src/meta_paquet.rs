//! Lecture de `package-meta-data.xml` des paquets NSO (contrat de WP601, corps de WP610).
//!
//! Le fichier de métadonnées décrit un paquet : nom, version, bornes de version de NSO, paquets
//! requis, machine virtuelle Python, NED pris en charge, composants (`NSO-PKG-META-01` à `-08`,
//! `NSO-PKG-COMPOSANT-01`, `-02`, `NSO-PKG-NEDID-04`, `NSO-PKG-VERSION-01`). Ce module **lit et
//! valide** ; il ne charge rien d'autre (le chargement, les dépendances et les archives sont dans
//! [`crate::chargeur`]).
//!
//! # Règles de lecture
//!
//! - Racine `ncs-package` dans l'espace de noms [`ESPACE_DE_NOMS_META`]. Les éléments suivent
//!   **l'ordre du modèle** ; un élément trop tôt donne `ElementHorsOrdre` (comportement provisoire,
//! - Valeurs par défaut : `vm-name` = nom du paquet, `callpoint-model` = `threading`,
//!   `template-loading-mode` = `strict`.
//! - Entrée hostile (`BRIEF-TEST-7`) : DOCTYPE, déclaration d'entité et entité non prédéfinie
//!   refusés ; taille limitée à [`TAILLE_MAX_META`], profondeur à [`PROFONDEUR_MAX_META`] ;
//!   jamais de lecture d'un autre fichier que celui demandé ; aucun accès réseau.
//! - Les préfixes d'espace de noms (`ned-id` en `identityref`) sont résolus par les `xmlns` en
//!   portée ; un préfixe inconnu est une `MetaInvalide` avec ligne et colonne.
//! - Dialecte des expressions de `supported-ned-id-match` : sous-ensemble écrit par le projet
//!   (alternatives `|`, groupes `( )`, classes `[...]`, quantificateurs `*` `+` `?`, ancres `^` `$`,
//!   `.`), sans dépendance ; l'expression doit correspondre à **toute** l'identité écrite
//!   `espace-de-noms:nom` (voir [`MetaPaquet::supporte_ned_id`]). Une expression hors dialecte est
//!   une `MetaInvalide` qui nomme `supported-ned-id-match`.
//!
//! - **Bornes du dialecte des expressions** : longueur [`LONGUEUR_EXPRESSION_MAX`] (256 octets),
//!   profondeur de groupes [`PROFONDEUR_EXPRESSION_MAX`] (16), au plus [`EXPRESSIONS_MAX`] (64)
//!   expressions par paquet, et un temps de correspondance **linéaire** (pas de retour arrière) : une
//!   expression ou un nombre hors bornes est une `MetaInvalide` qui nomme `supported-ned-id-match`.
//! - **Noms** : `vm-name` (1 à [`LONGUEUR_NOM_VM_MAX`] octets), nom de composant (1 à
//!   [`LONGUEUR_NOM_COMPOSANT_MAX`]) : alphabet `A-Z a-z 0-9 _ - .` ; nom de classe : identifiants
//!   Python séparés par des points, au plus [`LONGUEUR_CLASSE_MAX`] octets. Hors règle : `MetaInvalide`
//!   avec l'élément fautif. Aucun nom ne contient `/`, `:`, d'espace ni de caractère de contrôle.
//! - **Fichier ordinaire seulement** : `lire_repertoire_paquet` refuse un `package-meta-data.xml` qui est
//!   un lien symbolique, un tube nommé, un périphérique ou un dossier (`FichierNonOrdinaire`) et le lit par
//!   `take(TAILLE_MAX_META + 1)` : il ne lit jamais plus que la borne, même si le fichier grandit
//!   pendant la lecture.
//!
//! Aucune fonction de ce module n'écrit sur le disque ni n'ouvre de connexion.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_compat::meta_paquet::lire_repertoire_paquet;
//!
//! # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
//! let meta = lire_repertoire_paquet(Path::new("/var/ncs/packages/mon-paquet"))?;
//! println!("{} {}", meta.nom, meta.version);
//! # Ok(()) }
//! ```

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::erreurs::ErreurCompat;
use quick_xml::Reader;
use quick_xml::events::Event;

/// Taille maximale de `package-meta-data.xml` : 1 Mio. Au-delà, `LimiteDepassee { limite:
/// "taille-meta" }`, sans lire le reste du fichier.
pub const TAILLE_MAX_META: usize = 1_048_576;

/// Profondeur maximale d'imbrication des éléments : 64 niveaux. Au-delà, `LimiteDepassee { limite:
/// "profondeur-meta" }`.
pub const PROFONDEUR_MAX_META: usize = 64;

/// Longueur maximale (en caractères) d'un nom de paquet : 128. NSO ne dit rien de ce maximum : c'est
/// une borne du projet (`BRIEF-TEST-7`), au-delà `NomPaquetInvalide`.
pub const LONGUEUR_NOM_PAQUET_MAX: usize = 128;

/// Espace de noms de l'élément racine `ncs-package`. C'est un fait d'interopérabilité (les paquets
/// réels l'écrivent ainsi), soumis à la même validation juridique que les modèles `ncs`.
pub const ESPACE_DE_NOMS_META: &str = "http://tail-f.com/ns/ncs-packages";

/// Longueur maximale (octets) d'une expression de `supported-ned-id-match` : 256.
pub const LONGUEUR_EXPRESSION_MAX: usize = 256;

/// Profondeur maximale d'imbrication des groupes `( )` d'une expression : 16.
pub const PROFONDEUR_EXPRESSION_MAX: usize = 16;

/// Nombre maximal d'expressions `supported-ned-id-match` par paquet : 64 (et de `supported-ned-id` : 1 024).
pub const EXPRESSIONS_MAX: usize = 64;

/// Longueur maximale (octets) d'un `vm-name` : 64. Alphabet : `A-Z a-z 0-9 _ - .`, premier caractère
/// lettre ou chiffre (le nom sert de fichier de socket : jamais de `/`).
pub const LONGUEUR_NOM_VM_MAX: usize = 64;

/// Longueur maximale (octets) du nom d'un composant : 128. Alphabet : `A-Z a-z 0-9 _ - .`.
pub const LONGUEUR_NOM_COMPOSANT_MAX: usize = 128;

/// Longueur maximale (octets) d'un nom de classe Python (`python-class-name`) : 256. Forme :
/// identifiants Python (`[A-Za-z_][A-Za-z0-9_]*`) séparés par des points, au moins un.
pub const LONGUEUR_CLASSE_MAX: usize = 256;

/// Numéro de version : suite de nombres séparés par des points (`6.1.21`, `1.0`, `5.3.2.1`).
///
/// `Ord` est **numérique champ par champ** et ignore les zéros de fin : `6.10 > 6.9`, `1.0 = 1.0.0`,
/// `5.3.2.1 > 5.3.2`. `Eq` et `Hash` suivent la même règle (deux écritures de la même version sont
/// égales) ; [`Version::texte`] garde l'écriture d'origine, pour les messages.
///
/// ```no_run
/// use nos_compat::meta_paquet::Version;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// assert!(Version::analyser("6.10")? > Version::analyser("6.9")?);
/// assert_eq!(Version::analyser("1.0")?, Version::analyser("1.0.0")?);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Version {
    /// Écriture d'origine.
    texte: String,
    /// Nombres sans les zéros de fin (`1.0.0` donne `[1]`).
    nombres: Vec<u64>,
}

impl Version {
    /// Analyse une version : chiffres et points seulement, au moins un nombre, aucun champ vide,
    /// chaque nombre tient dans un `u64`, au plus 32 champs (`NSO-PKG-STRUCTURE-05`).
    ///
    /// # Erreurs
    ///
    /// `VersionInvalide { version }` (`1..0`, `a.b`, `1.0-x`, texte vide, nombre trop grand).
    ///
    /// ```no_run
    /// use nos_compat::meta_paquet::Version;
    ///
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let v = Version::analyser("6.1.21")?;
    /// assert_eq!(v.texte(), "6.1.21");
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str) -> Result<Version, ErreurCompat> {
        let invalide = || ErreurCompat::VersionInvalide {
            version: texte.chars().take(64).collect(),
        };
        if texte.is_empty() || texte.len() > 256 || texte.split('.').count() > 32 {
            return Err(invalide());
        }
        let mut nombres = Vec::new();
        for champ in texte.split('.') {
            if champ.is_empty() || !champ.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalide());
            }
            nombres.push(champ.parse::<u64>().map_err(|_| invalide())?);
        }
        while nombres.len() > 1 && nombres.last() == Some(&0) {
            nombres.pop();
        }
        Ok(Version {
            texte: texte.to_owned(),
            nombres,
        })
    }

    /// L'écriture d'origine, telle que lue. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(v: &nos_compat::meta_paquet::Version) {
    /// println!("{}", v.texte());
    /// # }
    /// ```
    pub fn texte(&self) -> &str {
        &self.texte
    }

    /// Les nombres, **sans** les zéros de fin. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(v: &nos_compat::meta_paquet::Version) {
    /// let _premier = v.nombres().first();
    /// # }
    /// ```
    pub fn nombres(&self) -> &[u64] {
        &self.nombres
    }
}

impl fmt::Display for Version {
    /// L'écriture d'origine.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texte)
    }
}

impl PartialEq for Version {
    /// Égalité numérique (`1.0 == 1.0.0`).
    fn eq(&self, autre: &Version) -> bool {
        self.nombres == autre.nombres
    }
}

impl Eq for Version {}

impl Hash for Version {
    /// Même règle que `Eq`.
    fn hash<H: Hasher>(&self, etat: &mut H) {
        self.nombres.hash(etat);
    }
}

impl PartialOrd for Version {
    /// Voir [`Ord`].
    fn partial_cmp(&self, autre: &Version) -> Option<Ordering> {
        Some(self.cmp(autre))
    }
}

impl Ord for Version {
    /// Ordre lexicographique des nombres sans zéros de fin : un préfixe strict est plus petit
    /// (`5.3.2 < 5.3.2.1`).
    fn cmp(&self, autre: &Version) -> Ordering {
        self.nombres.cmp(&autre.nombres)
    }
}

/// Compare deux versions écrites en texte (`NSO-PKG-VERSION-01`).
///
/// # Erreurs
///
/// `VersionInvalide` si l'une des deux est mal écrite.
///
/// ```no_run
/// use std::cmp::Ordering;
/// use nos_compat::meta_paquet::comparer_versions;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// assert_eq!(comparer_versions("6.10", "6.9")?, Ordering::Greater);
/// # Ok(()) }
/// ```
pub fn comparer_versions(a: &str, b: &str) -> Result<Ordering, ErreurCompat> {
    let a = Version::analyser(a)?;
    let b = Version::analyser(b)?;
    Ok(a.cmp(&b))
}

/// Contrôle l'alphabet d'un nom de paquet (`NSO-PKG-STRUCTURE-05`) : non vide, au plus
/// [`LONGUEUR_NOM_PAQUET_MAX`] caractères, lettres ASCII, chiffres, `_` et `-` ; un chiffre ne suit
/// jamais immédiatement `_` ou `-`.
///
/// # Erreurs
///
/// `NomPaquetInvalide { nom }`.
///
/// ```no_run
/// use nos_compat::meta_paquet::valider_nom_paquet;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// valider_nom_paquet("a-b_c")?;
/// assert!(valider_nom_paquet("x-1y").is_err());
/// # Ok(()) }
/// ```
pub fn valider_nom_paquet(nom: &str) -> Result<(), ErreurCompat> {
    let valide = !nom.is_empty()
        && nom.len() <= LONGUEUR_NOM_PAQUET_MAX
        && nom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !nom
            .as_bytes()
            .windows(2)
            .any(|w| (w[0] == b'_' || w[0] == b'-') && w[1].is_ascii_digit());
    let valide = valide && !nom.ends_with(['-', '_']);
    if valide {
        Ok(())
    } else {
        Err(ErreurCompat::NomPaquetInvalide {
            nom: nom.to_owned(),
        })
    }
}

/// Identité d'un NED : espace de noms et nom (`identityref` : `NSO-PKG-NEDID-04`). Le préfixe écrit
/// dans le fichier n'est pas gardé : il est résolu en espace de noms.
///
/// ```
/// use nos_compat::meta_paquet::IdentiteNed;
///
/// let id = IdentiteNed::nouveau("urn:exemple:ned", "ned-reseau");
/// assert_eq!(id.to_string(), "urn:exemple:ned:ned-reseau");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentiteNed {
    /// Espace de noms du module qui définit l'identité.
    pub espace_de_noms: String,
    /// Nom de l'identité.
    pub nom: String,
}

impl IdentiteNed {
    /// Construit une identité, sans contrôle. Fonction écrite.
    ///
    /// ```
    /// let id = nos_compat::meta_paquet::IdentiteNed::nouveau("urn:a", "b");
    /// assert_eq!(id.nom, "b");
    /// ```
    pub fn nouveau(espace_de_noms: &str, nom: &str) -> IdentiteNed {
        IdentiteNed {
            espace_de_noms: espace_de_noms.to_owned(),
            nom: nom.to_owned(),
        }
    }
}

impl fmt::Display for IdentiteNed {
    /// `espace-de-noms:nom` : c'est le texte sur lequel s'appliquent les expressions de
    /// `supported-ned-id-match`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.espace_de_noms, self.nom)
    }
}

/// Modèle d'exécution des rappels d'un paquet Python (`callpoint-model`, `NSO-PKG-META-04`).
///
/// ```
/// use nos_compat::meta_paquet::ModeleRappel;
///
/// assert_eq!(ModeleRappel::default(), ModeleRappel::Threading);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeleRappel {
    /// Un seul groupe de fils pour tous les points de rappel (défaut).
    #[default]
    Threading,
    /// Un sous-processus par point de rappel. **Lu et accepté**, mais la VM tourne en `Threading`
    /// avec un avertissement (décision à valider : `NSO-PYAPI-VM-05`).
    Multiprocessing,
}

/// Mode de chargement des templates (`template-loading-mode`, `NSO-PKG-META-05`).
///
/// ```
/// use nos_compat::meta_paquet::ModeChargementTemplates;
///
/// assert_eq!(ModeChargementTemplates::default(), ModeChargementTemplates::Strict);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeChargementTemplates {
    /// Interprétation stricte (défaut).
    #[default]
    Strict,
    /// Interprétation tolérante (`relaxed` dans le fichier) : un espace de noms de NED non chargé
    /// n'est pas une erreur (`NSO-TEMPLATE-NAMESPACE-04` à `-07`).
    Relache,
}

/// Bloc `python-package` : la machine virtuelle Python du paquet.
///
/// ```
/// use nos_compat::meta_paquet::{ConfigPython, ModeleRappel};
///
/// let c = ConfigPython { vm_name: "mon-paquet".to_owned(), modele_rappel: ModeleRappel::Threading };
/// assert_eq!(c.vm_name, "mon-paquet");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPython {
    /// `vm-name` ; défaut : le nom du paquet. Des paquets de même nom de VM partagent la machine.
    pub vm_name: String,
    /// `callpoint-model` ; défaut `Threading`.
    pub modele_rappel: ModeleRappel,
}

/// Les quatre sortes de NED (`NSO-PKG-COMPOSANT-02`). Seul `Netconf` est pris en charge.
///
/// ```
/// use nos_compat::meta_paquet::GenreNed;
///
/// assert_ne!(GenreNed::Netconf, GenreNed::Cli);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreNed {
    /// NED NETCONF (aucun code Java).
    Netconf,
    /// NED SNMP.
    Snmp,
    /// NED CLI (code Java écrit à la main).
    Cli,
    /// NED générique (code Java écrit à la main).
    Generique,
}

/// Langage d'un composant `application` ou `upgrade`.
///
/// ```
/// use nos_compat::meta_paquet::LangageApplication;
///
/// assert_ne!(LangageApplication::Java, LangageApplication::Python);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LangageApplication {
    /// `java-class-name` : refusé par le chargeur (`ComposantNonSupporte`).
    Java,
    /// `python-class-name` : exécuté dans la VM Python.
    Python,
}

/// Composant `ned`.
///
/// ```
/// use nos_compat::meta_paquet::{DefinitionNed, GenreNed};
///
/// let n = DefinitionNed { genre: GenreNed::Netconf, ned_id: None, fournisseur: None, classe_java: None };
/// assert_eq!(n.genre, GenreNed::Netconf);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionNed {
    /// La sorte de NED.
    pub genre: GenreNed,
    /// `ned-id`, résolu en (espace de noms, nom) ; `None` si l'élément est absent.
    pub ned_id: Option<IdentiteNed>,
    /// Nom du fournisseur de l'équipement (`vendor`), s'il est donné.
    pub fournisseur: Option<String>,
    /// Classe Java (NED CLI ou générique), conservée pour le message de refus.
    pub classe_java: Option<String>,
}

/// Composant `callback` (rappels Java : refusé par le chargeur, `NSO-PKG-COMPOSANT-03`).
///
/// ```
/// let c = nos_compat::meta_paquet::DefinitionCallback { classes_java: vec!["a.B".to_owned()] };
/// assert_eq!(c.classes_java.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionCallback {
    /// Classes Java déclarées, dans l'ordre du fichier.
    pub classes_java: Vec<String>,
}

/// Composant `application` (`NSO-PKG-COMPOSANT-04`).
///
/// ```
/// use nos_compat::meta_paquet::{DefinitionApplication, LangageApplication};
///
/// let a = DefinitionApplication {
///     langage: LangageApplication::Python,
///     classe: "mon_paquet.main.Main".to_owned(),
///     phase_demarrage: None,
/// };
/// assert_eq!(a.classe, "mon_paquet.main.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionApplication {
    /// Langage de la classe.
    pub langage: LangageApplication,
    /// Nom de classe, en notation pointée pour Python (`module.Classe`).
    pub classe: String,
    /// Phase de démarrage (`start-phase`), si donnée : `phase0`, `phase1`, `phase2`.
    pub phase_demarrage: Option<String>,
}

/// Composant `upgrade` (`NSO-PKG-COMPOSANT-05`) : reconnu à la lecture, **non exécuté en J6**.
///
/// ```
/// use nos_compat::meta_paquet::{DefinitionUpgrade, LangageApplication};
///
/// let u = DefinitionUpgrade { langage: LangageApplication::Python, classe: "x.Maj".to_owned() };
/// assert_eq!(u.langage, LangageApplication::Python);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionUpgrade {
    /// Langage de la classe.
    pub langage: LangageApplication,
    /// Nom de classe.
    pub classe: String,
}

/// Type d'un composant : exactement un parmi quatre (`NSO-PKG-COMPOSANT-01`).
///
/// **Attention au nom** : `chargeur::GenreComposant` (J3) est un autre type, à deux valeurs ; il reste
/// pour le chargeur minimal de J3.
///
/// ```
/// use nos_compat::meta_paquet::{DefinitionCallback, GenreComposant};
///
/// let g = GenreComposant::Callback(DefinitionCallback { classes_java: Vec::new() });
/// assert_eq!(g.etiquette(), "callback-java");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenreComposant {
    /// `ned`.
    Ned(DefinitionNed),
    /// `callback`.
    Callback(DefinitionCallback),
    /// `application`.
    Application(DefinitionApplication),
    /// `upgrade`.
    Upgrade(DefinitionUpgrade),
}

impl GenreComposant {
    /// Étiquette stable du genre, utilisée dans les messages d'erreur et par `paquets lister` :
    /// `ned-netconf`, `ned-snmp`, `ned-cli`, `ned-generique`, `callback-java`, `application-java`,
    /// `application-python`, `upgrade-java`, `upgrade-python`. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_compat::meta_paquet::{DefinitionNed, GenreComposant, GenreNed};
    ///
    /// let g = GenreComposant::Ned(DefinitionNed {
    ///     genre: GenreNed::Snmp, ned_id: None, fournisseur: None, classe_java: None,
    /// });
    /// assert_eq!(g.etiquette(), "ned-snmp");
    /// ```
    pub fn etiquette(&self) -> &'static str {
        match self {
            GenreComposant::Ned(n) => match n.genre {
                GenreNed::Netconf => "ned-netconf",
                GenreNed::Snmp => "ned-snmp",
                GenreNed::Cli => "ned-cli",
                GenreNed::Generique => "ned-generique",
            },
            GenreComposant::Callback(_) => "callback-java",
            GenreComposant::Application(a) => match a.langage {
                LangageApplication::Java => "application-java",
                LangageApplication::Python => "application-python",
            },
            GenreComposant::Upgrade(u) => match u.langage {
                LangageApplication::Java => "upgrade-java",
                LangageApplication::Python => "upgrade-python",
            },
        }
    }
}

/// Un composant du paquet : nom unique dans le paquet, un seul type.
///
/// ```
/// use nos_compat::meta_paquet::{Composant, DefinitionCallback, GenreComposant};
///
/// let c = Composant {
///     nom: "main".to_owned(),
///     description: None,
///     genre: GenreComposant::Callback(DefinitionCallback { classes_java: Vec::new() }),
/// };
/// assert_eq!(c.nom, "main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composant {
    /// Nom du composant (unique dans le paquet).
    pub nom: String,
    /// Description, si donnée.
    pub description: Option<String>,
    /// Type du composant et ses données.
    pub genre: GenreComposant,
}

/// Un `required-package` (`NSO-PKG-META-07`, `NSO-PKG-VERSION-02`).
///
/// ```
/// use nos_compat::meta_paquet::PaquetRequis;
///
/// let r = PaquetRequis { nom: "outils".to_owned(), version_min: None, version_max: None };
/// assert!(r.version_min.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaquetRequis {
    /// Nom du paquet requis.
    pub nom: String,
    /// Version minimale (`min-version`), incluse.
    pub version_min: Option<Version>,
    /// Version maximale (`max-version`), incluse.
    pub version_max: Option<Version>,
}

/// Contenu de `package-meta-data.xml`, tous les champs du modèle (`NSO-PKG-META-01`).
///
/// Les listes gardent **l'ordre du fichier**. La lecture est pure : deux lectures du même contenu
/// donnent des valeurs égales (`BRIEF-TEST-1`).
///
/// ```no_run
/// use nos_compat::meta_paquet::{MetaPaquet, ModeChargementTemplates, Version};
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let m = MetaPaquet::nouveau("mon-paquet", Version::analyser("1.0")?);
/// assert_eq!(m.mode_templates, ModeChargementTemplates::Strict);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaPaquet {
    /// `name`.
    pub nom: String,
    /// `package-version` (administrative : `NSO-PKG-META-03`).
    pub version: Version,
    /// `display-name`.
    pub nom_affichage: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `single-sign-on-url` (adresse d'authentification unique).
    pub adresse_authentification_unique: Option<String>,
    /// `ncs-min-version`, un par branche majeure ; **toutes** doivent être satisfaites (provisoire,
    /// question « plusieurs `ncs-min-version` », étiquette `interop`).
    pub ncs_min_version: Vec<Version>,
    /// `ncs-max-version`.
    pub ncs_max_version: Vec<Version>,
    /// Bloc `python-package` ; `None` si absent (le dossier `python/` du paquet décide de la VM, pas
    /// ce bloc).
    pub python: Option<ConfigPython>,
    /// `directory` : répertoire déclaré du paquet.
    pub repertoire: Option<String>,
    /// `templates` : noms des templates listés.
    pub templates: Vec<String>,
    /// `template-loading-mode` ; défaut `Strict`.
    pub mode_templates: ModeChargementTemplates,
    /// `supported-ned-id`, résolus en (espace de noms, nom).
    pub ned_id_pris_en_charge: Vec<IdentiteNed>,
    /// `supported-ned-id-match` : expressions **telles qu'écrites**, déjà vérifiées dans le dialecte.
    pub ned_id_expressions: Vec<String>,
    /// `required-package`.
    pub paquets_requis: Vec<PaquetRequis>,
    /// `component`, dans l'ordre du fichier.
    pub composants: Vec<Composant>,
}

impl MetaPaquet {
    /// Métadonnées minimales : nom et version, toutes les listes vides, aucun bloc Python, mode
    /// `Strict`. Fonction écrite (sert aux tests et aux faux paquets).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let m = nos_compat::meta_paquet::MetaPaquet::nouveau("p", nos_compat::meta_paquet::Version::analyser("1")?);
    /// assert!(m.composants.is_empty() && m.python.is_none());
    /// # Ok(()) }
    /// ```
    pub fn nouveau(nom: &str, version: Version) -> MetaPaquet {
        MetaPaquet {
            nom: nom.to_owned(),
            version,
            nom_affichage: None,
            description: None,
            adresse_authentification_unique: None,
            ncs_min_version: Vec::new(),
            ncs_max_version: Vec::new(),
            python: None,
            repertoire: None,
            templates: Vec::new(),
            mode_templates: ModeChargementTemplates::default(),
            ned_id_pris_en_charge: Vec::new(),
            ned_id_expressions: Vec::new(),
            paquets_requis: Vec::new(),
            composants: Vec::new(),
        }
    }

    /// Le paquet prend-il en charge ce NED ? Vrai si l'identité est listée dans
    /// `supported-ned-id`, **ou** si le texte `espace-de-noms:nom` correspond **en entier** à l'une
    /// des expressions de `supported-ned-id-match` (`NSO-PKG-META-06`, `NSO-PKG-NEDID-04`). Fonction
    /// pure, sans panique ; une expression qui n'est pas dans le dialecte ne correspond à rien (elle
    /// aurait déjà été refusée à la lecture).
    ///
    /// ```no_run
    /// use nos_compat::meta_paquet::{IdentiteNed, MetaPaquet};
    ///
    /// # fn exemple(meta: &MetaPaquet) {
    /// let id = IdentiteNed::nouveau("urn:exemple:ned", "ned-reseau");
    /// if meta.supporte_ned_id(&id) {
    ///     println!("pris en charge");
    /// }
    /// # }
    /// ```
    pub fn supporte_ned_id(&self, id: &IdentiteNed) -> bool {
        self.ned_id_pris_en_charge.contains(id)
            || self
                .ned_id_expressions
                .iter()
                .any(|p| regex_mini::correspond(p, &id.to_string()))
    }
}

/// Nom d'une archive de paquet, analysé (`NSO-PKG-STRUCTURE-04`, `NSO-PKG-VERSION-04`).
///
/// ```no_run
/// use nos_compat::meta_paquet::{CompressionArchive, NomArchive};
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let n = nos_compat::meta_paquet::analyser_nom_archive("mon-paquet-1.2.tgz")?;
/// assert_eq!(n.compression, CompressionArchive::Gzip);
/// # let _: Option<NomArchive> = None;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NomArchive {
    /// Version de NSO du préfixe `ncs-<version>-`, si le nom en a un.
    pub version_ncs: Option<Version>,
    /// Nom du paquet d'après le nom de fichier (**indicatif** : le nom qui compte est celui des
    /// métadonnées ; une différence donne un avertissement du chargeur, pas une erreur).
    pub nom: String,
    /// Version du paquet d'après le nom de fichier.
    pub version: Version,
    /// Compression d'après l'extension.
    pub compression: CompressionArchive,
}

/// Compression d'une archive d'après son extension.
///
/// ```
/// assert_ne!(
///     nos_compat::meta_paquet::CompressionArchive::Aucune,
///     nos_compat::meta_paquet::CompressionArchive::Gzip
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionArchive {
    /// `.tar`.
    Aucune,
    /// `.tar.gz` ou `.tgz`.
    Gzip,
}

/// Analyse un **nom de fichier** d'archive : `ncs-<version-ncs>-<nom>-<version>.tar.gz`,
/// `<nom>-<version>.tar.gz`, et les extensions `.tar` et `.tgz`. Le nom peut contenir des tirets
/// suivis de lettres ; la version est la dernière suite « chiffres et points » après un tiret. Fonction
/// pure, sans accès au disque.
///
/// # Erreurs
///
/// `ArchiveInvalide { fichier: <le nom>, raison }` pour une extension inconnue (`.zip`), un nom sans
/// version ou une version mal écrite ; `NomPaquetInvalide` si la partie nom viole l'alphabet de
/// [`valider_nom_paquet`]. Jamais de panique.
///
/// ```no_run
/// use nos_compat::meta_paquet::analyser_nom_archive;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// assert_eq!(n.nom, "mon-paquet");
/// # Ok(()) }
/// ```
pub fn analyser_nom_archive(nom: &str) -> Result<NomArchive, ErreurCompat> {
    let invalide = || ErreurCompat::ArchiveInvalide {
        fichier: PathBuf::from(nom),
        raison: "nom ou extension invalide".to_owned(),
    };
    let (base, compression) = if let Some(x) = nom.strip_suffix(".tar.gz") {
        (x, CompressionArchive::Gzip)
    } else if let Some(x) = nom.strip_suffix(".tgz") {
        (x, CompressionArchive::Gzip)
    } else if let Some(x) = nom.strip_suffix(".tar") {
        (x, CompressionArchive::Aucune)
    } else {
        return Err(invalide());
    };
    let Some(tiret) = base.rfind('-') else {
        return Err(invalide());
    };
    let nom_version = &base[tiret + 1..];
    if nom_version.len() > 256 {
        return Err(invalide());
    }
    let version = Version::analyser(nom_version).map_err(|_| invalide())?;
    let prefixe = &base[..tiret];
    let (version_ncs, paquet) = if let Some(rest) = prefixe.strip_prefix("ncs-") {
        if let Some(pos) = rest.find('-') {
            let possible = &rest[..pos];
            if !possible.is_empty() && possible.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                (
                    Some(Version::analyser(possible).map_err(|_| invalide())?),
                    &rest[pos + 1..],
                )
            } else {
                (None, prefixe)
            }
        } else {
            (None, prefixe)
        }
    } else {
        (None, prefixe)
    };
    valider_nom_paquet(paquet)?;
    Ok(NomArchive {
        version_ncs,
        nom: paquet.to_owned(),
        version,
        compression,
    })
}

/// Lit des métadonnées déjà en mémoire. `origine` n'est **pas ouvert** : il ne sert qu'à nommer le
/// fichier dans les erreurs.
///
/// Étapes : taille (`LimiteDepassee`) → flux XML → DOCTYPE, entités refusés → racine et espace de
/// noms → éléments dans l'ordre du modèle (profondeur comptée) → préfixes résolus → valeurs par
/// défaut → contrôles de cohérence (noms de composants uniques, un type par composant, versions bien
/// formées, expressions dans le dialecte, nom de paquet valide).
///
/// # Erreurs
///
/// `LimiteDepassee` (taille, profondeur), `MetaInvalide` (XML mal formé, encodage, DOCTYPE, élément
/// inconnu ou manquant, valeur refusée, `vm-name`, nom de composant ou de classe hors de l'alphabet ou
/// de la longueur, expression hors dialecte ou hors bornes), `ElementHorsOrdre`, `NomPaquetInvalide`.
/// Jamais de panique, quel que soit le contenu.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::meta_paquet::lire_meta;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let xml = br#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
///   <name>mon-paquet</name><package-version>1.0</package-version></ncs-package>"#;
/// let meta = lire_meta(xml, Path::new("mon-paquet/package-meta-data.xml"))?;
/// assert_eq!(meta.nom, "mon-paquet");
/// # Ok(()) }
/// ```
pub fn lire_meta(xml: &[u8], origine: &Path) -> Result<MetaPaquet, ErreurCompat> {
    parser_meta(xml, origine)
}

/// Lit `package-meta-data.xml` à la racine d'un répertoire de paquet et vérifie que le nom du
/// répertoire est le `name` du fichier (`NSO-PKG-STRUCTURE-02`). Ouvre **seulement** ce fichier,
/// jamais en entier avant d'avoir contrôlé sa taille ; ne suit pas un lien qui sort du répertoire.
///
/// # Erreurs
///
/// `PaquetIntrouvable` (pas un répertoire), `Io` (fichier absent ou illisible, qui nomme le
/// répertoire), `FichierNonOrdinaire` (lien, tube nommé, périphérique), `NomRepertoireDifferent {
/// repertoire, nom }`, et celles de [`lire_meta`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::meta_paquet::lire_repertoire_paquet;
///
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let meta = lire_repertoire_paquet(Path::new("/var/ncs/packages/mon-paquet"))?;
/// println!("{}", meta.version);
/// # Ok(()) }
/// ```
pub fn lire_repertoire_paquet(dossier: &Path) -> Result<MetaPaquet, ErreurCompat> {
    let md = fs::metadata(dossier).map_err(|_| ErreurCompat::PaquetIntrouvable {
        dossier: dossier.to_owned(),
    })?;
    if !md.is_dir() {
        return Err(ErreurCompat::PaquetIntrouvable {
            dossier: dossier.to_owned(),
        });
    }
    let fichier = dossier.join("package-meta-data.xml");
    let sm = fs::symlink_metadata(&fichier).map_err(|e| ErreurCompat::Io {
        chemin: fichier.clone(),
        message: e.to_string(),
    })?;
    if !sm.file_type().is_file() {
        return Err(ErreurCompat::FichierNonOrdinaire { fichier });
    }
    let opened = File::open(&fichier).map_err(|e| ErreurCompat::Io {
        chemin: fichier.clone(),
        message: e.to_string(),
    })?;
    let om = opened.metadata().map_err(|e| ErreurCompat::Io {
        chemin: fichier.clone(),
        message: e.to_string(),
    })?;
    if !om.is_file() {
        return Err(ErreurCompat::FichierNonOrdinaire { fichier });
    }
    let mut octets = Vec::new();
    opened
        .take(TAILLE_MAX_META as u64 + 1)
        .read_to_end(&mut octets)
        .map_err(|e| ErreurCompat::Io {
            chemin: fichier.clone(),
            message: e.to_string(),
        })?;
    let meta = lire_meta(&octets, &fichier)?;
    let repertoire = dossier
        .file_name()
        .and_then(|x| x.to_str())
        .unwrap_or_default();
    if repertoire != meta.nom {
        return Err(ErreurCompat::NomRepertoireDifferent {
            repertoire: repertoire.to_owned(),
            nom: meta.nom,
        });
    }
    Ok(meta)
}

#[derive(Debug)]
struct Noeud {
    nom: String,
    espace: String,
    texte: String,
    enfants: Vec<Noeud>,
    ns: Rc<PorteeEspaces>,
    position: (u32, u32),
}

#[derive(Debug)]
struct PorteeEspaces {
    parent: Option<Rc<PorteeEspaces>>,
    declarations: HashMap<String, String>,
}

fn espace_portee(scope: &PorteeEspaces, prefixe: &str) -> Option<String> {
    scope.declarations.get(prefixe).cloned().or_else(|| {
        scope
            .parent
            .as_deref()
            .and_then(|parent| espace_portee(parent, prefixe))
    })
}

fn erreur_meta(f: &Path, n: &str, pos: (u32, u32), raison: &str) -> ErreurCompat {
    ErreurCompat::MetaInvalide {
        fichier: f.to_owned(),
        ligne: Some(pos.0),
        colonne: Some(pos.1),
        element: Some(n.to_owned()),
        raison: raison.to_owned(),
    }
}

fn position(o: &[u8], p: usize) -> (u32, u32) {
    let p = p.min(o.len());
    let avant = &o[..p];
    let ligne = avant.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
    let colonne = avant
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(p + 1, |x| p - x) as u32;
    (ligne, colonne)
}

fn parser_meta(xml: &[u8], origine: &Path) -> Result<MetaPaquet, ErreurCompat> {
    if xml.len() > TAILLE_MAX_META {
        return Err(ErreurCompat::LimiteDepassee {
            fichier: origine.to_owned(),
            limite: "taille-meta".into(),
            maximum: TAILLE_MAX_META as u64,
        });
    }
    if xml.is_empty()
        || std::str::from_utf8(xml).is_err()
        || xml.contains(&0)
        || xml.starts_with(&[0xff, 0xfe])
        || xml.starts_with(&[0xfe, 0xff])
    {
        return Err(erreur_meta(
            origine,
            "ncs-package",
            (1, 1),
            "encodage ou document vide invalide",
        ));
    }
    let mut r = Reader::from_reader(xml);
    r.config_mut().trim_text(false);
    let mut pile: Vec<Noeud> = Vec::new();
    let mut racine: Option<Noeud> = None;
    let mut profondeur = 0usize;
    loop {
        let pos = position(xml, r.buffer_position() as usize);
        let ev = r.read_event().map_err(|_| {
            erreur_meta(
                origine,
                pile.last().map_or("ncs-package", |n| n.nom.as_str()),
                pos,
                "XML mal formé",
            )
        })?;
        let evenement_vide = matches!(&ev, Event::Empty(_));
        match ev {
            Event::Start(e) | Event::Empty(e) => {
                let vide = evenement_vide;
                profondeur += 1;
                if profondeur > PROFONDEUR_MAX_META {
                    return Err(ErreurCompat::LimiteDepassee {
                        fichier: origine.to_owned(),
                        limite: "profondeur-meta".into(),
                        maximum: PROFONDEUR_MAX_META as u64,
                    });
                }
                let qname = e.name().as_ref().to_owned();
                let (prefixe, local) = qname
                    .split_once(':')
                    .map_or(("", qname.as_str()), |(p, l)| (p, l));
                let parent_ns = pile.last().map(|n| Rc::clone(&n.ns));
                let mut declarations = HashMap::new();
                for a in e.attributes().with_checks(true) {
                    let Ok(a) = a else {
                        return Err(erreur_meta(origine, local, pos, "attribut XML mal formé"));
                    };
                    let cle = a.key.as_ref().to_owned();
                    if cle == "xmlns" || cle.starts_with("xmlns:") {
                        let valeur = a
                            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .map_err(|_| {
                                erreur_meta(origine, local, pos, "espace de noms invalide")
                            })?
                            .into_owned();
                        declarations.insert(
                            if cle == "xmlns" {
                                "".to_owned()
                            } else {
                                cle[6..].to_owned()
                            },
                            valeur,
                        );
                    }
                }
                let ns = Rc::new(PorteeEspaces {
                    parent: parent_ns,
                    declarations,
                });
                let espace = espace_portee(&ns, prefixe).unwrap_or_default();
                let noeud = Noeud {
                    nom: local.to_owned(),
                    espace,
                    texte: String::new(),
                    enfants: Vec::new(),
                    ns,
                    position: pos,
                };
                if vide {
                    if let Some(parent) = pile.last_mut() {
                        parent.enfants.push(noeud);
                    } else if racine.replace(noeud).is_some() {
                        return Err(erreur_meta(origine, local, pos, "plusieurs racines XML"));
                    }
                    profondeur -= 1;
                } else {
                    pile.push(noeud);
                }
            }
            Event::Text(t) => {
                if let Some(n) = pile.last_mut() {
                    let dec = t.xml10_content();
                    let val = quick_xml::escape::unescape(&dec).map_err(|_| {
                        erreur_meta(origine, &n.nom, pos, "entité XML non reconnue")
                    })?;
                    n.texte.push_str(&val);
                } else if !t.xml10_content().chars().all(char::is_whitespace) {
                    return Err(erreur_meta(
                        origine,
                        "ncs-package",
                        pos,
                        "texte hors racine",
                    ));
                }
            }
            Event::CData(text) => {
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(&text.xml10_content());
                } else {
                    return Err(erreur_meta(
                        origine,
                        "ncs-package",
                        pos,
                        "CDATA hors racine",
                    ));
                }
            }
            Event::GeneralRef(reference) => {
                let brut = reference.xml10_content();
                let valeur = if let Some(c) = reference.resolve_char_ref().map_err(|_| {
                    erreur_meta(
                        origine,
                        pile.last().map_or("ncs-package", |n| n.nom.as_str()),
                        pos,
                        "référence XML invalide",
                    )
                })? {
                    c.to_string()
                } else if let Some(v) = quick_xml::escape::resolve_predefined_entity(&brut) {
                    v.to_owned()
                } else {
                    return Err(erreur_meta(
                        origine,
                        pile.last().map_or("ncs-package", |n| n.nom.as_str()),
                        pos,
                        "entité non prédéfinie refusée",
                    ));
                };
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(&valeur);
                } else {
                    return Err(erreur_meta(
                        origine,
                        "ncs-package",
                        pos,
                        "référence hors racine",
                    ));
                }
            }
            Event::DocType(_) => {
                return Err(erreur_meta(origine, "ncs-package", pos, "DOCTYPE refusé"));
            }
            Event::End(e) => {
                let nom = e.name().as_ref().to_owned();
                let Some(n) = pile.pop() else {
                    return Err(erreur_meta(origine, &nom, pos, "fermeture sans ouverture"));
                };
                if n.nom != nom.rsplit(':').next().unwrap_or(&nom) {
                    return Err(erreur_meta(origine, &n.nom, pos, "balises incohérentes"));
                }
                if let Some(parent) = pile.last_mut() {
                    parent.enfants.push(n);
                } else if racine.replace(n).is_some() {
                    return Err(erreur_meta(origine, &nom, pos, "plusieurs racines XML"));
                }
                profondeur -= 1;
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    if !pile.is_empty() {
        return Err(erreur_meta(
            origine,
            "ncs-package",
            (1, 1),
            "document tronqué",
        ));
    }
    let root =
        racine.ok_or_else(|| erreur_meta(origine, "ncs-package", (1, 1), "racine absente"))?;
    if root.nom != "ncs-package" || root.espace != ESPACE_DE_NOMS_META {
        return Err(erreur_meta(
            origine,
            &root.nom,
            root.position,
            "racine ou espace de noms invalide",
        ));
    }
    let ordre = [
        "name",
        "package-version",
        "display-name",
        "description",
        "ncs-min-version",
        "ncs-max-version",
        "single-sign-on-url",
        "python-package",
        "directory",
        "templates",
        "template-loading-mode",
        "supported-ned-id",
        "supported-ned-id-match",
        "required-package",
        "component",
    ];
    let mut dernier = 0usize;
    for n in &root.enfants {
        if n.espace != ESPACE_DE_NOMS_META {
            return Err(erreur_meta(
                origine,
                &n.nom,
                n.position,
                "espace de noms d'élément invalide",
            ));
        }
        let Some(idx) = ordre.iter().position(|x| *x == n.nom) else {
            return Err(erreur_meta(origine, &n.nom, n.position, "élément inconnu"));
        };
        if idx < dernier {
            return Err(ErreurCompat::ElementHorsOrdre {
                fichier: origine.to_owned(),
                element: n.nom.clone(),
                attendu_apres: ordre[dernier].to_owned(),
            });
        }
        dernier = idx;
    }
    verifier_espaces_et_enfants(&root, origine)?;
    construire_meta(root, origine)
}

fn verifier_espaces_et_enfants(n: &Noeud, f: &Path) -> Result<(), ErreurCompat> {
    const ELEMENTS: &[&str] = &[
        "ncs-package",
        "name",
        "package-version",
        "display-name",
        "description",
        "ncs-min-version",
        "ncs-max-version",
        "single-sign-on-url",
        "python-package",
        "vm-name",
        "callpoint-model",
        "directory",
        "templates",
        "template-loading-mode",
        "supported-ned-id",
        "supported-ned-id-match",
        "required-package",
        "min-version",
        "max-version",
        "component",
        "ned",
        "netconf",
        "snmp",
        "cli",
        "generic",
        "ned-id",
        "device",
        "vendor",
        "java-class-name",
        "python-class-name",
        "callback",
        "application",
        "upgrade",
        "start-phase",
        "management-protocol",
        "description",
    ];
    for c in &n.enfants {
        if c.espace != ESPACE_DE_NOMS_META || !ELEMENTS.contains(&c.nom.as_str()) {
            return Err(erreur_meta(
                f,
                &c.nom,
                c.position,
                "élément ou espace de noms inconnu",
            ));
        }
        verifier_espaces_et_enfants(c, f)?;
    }
    Ok(())
}

fn contenu<'a>(n: &'a Noeud, nom: &str, f: &Path) -> Result<&'a str, ErreurCompat> {
    if !n.enfants.is_empty() {
        return Err(erreur_meta(f, nom, n.position, "élément texte attendu"));
    }
    Ok(n.texte.trim())
}
fn enfant<'a>(n: &'a Noeud, nom: &str) -> Option<&'a Noeud> {
    n.enfants.iter().find(|x| x.nom == nom)
}
fn texte_enfant(n: &Noeud, nom: &str, f: &Path) -> Result<Option<String>, ErreurCompat> {
    enfant(n, nom)
        .map(|x| contenu(x, nom, f).map(str::to_owned))
        .transpose()
}
fn identite(n: &Noeud, f: &Path) -> Result<IdentiteNed, ErreurCompat> {
    let s = contenu(n, &n.nom, f)?;
    let Some((p, nom)) = s.split_once(':') else {
        return Err(erreur_meta(f, &n.nom, n.position, "identité sans préfixe"));
    };
    if p.is_empty() || nom.is_empty() || nom.contains(':') {
        return Err(erreur_meta(f, &n.nom, n.position, "identité invalide"));
    }
    let Some(ns) = espace_portee(&n.ns, p) else {
        return Err(erreur_meta(f, &n.nom, n.position, "préfixe inconnu"));
    };
    Ok(IdentiteNed::nouveau(&ns, nom))
}
fn classe_valide(s: &str) -> bool {
    s.len() <= LONGUEUR_CLASSE_MAX
        && !s.is_empty()
        && s.split('.').all(|x| {
            let mut b = x.bytes();
            b.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}
fn nom_simple(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
}

fn construire_meta(root: Noeud, f: &Path) -> Result<MetaPaquet, ErreurCompat> {
    let n = enfant(&root, "name")
        .ok_or_else(|| erreur_meta(f, "name", root.position, "champ obligatoire absent"))?;
    let nom = contenu(n, "name", f)?.to_owned();
    valider_nom_paquet(&nom)?;
    let v = enfant(&root, "package-version").ok_or_else(|| {
        erreur_meta(
            f,
            "package-version",
            root.position,
            "champ obligatoire absent",
        )
    })?;
    let version = Version::analyser(contenu(v, "package-version", f)?)
        .map_err(|_| erreur_meta(f, "package-version", v.position, "version invalide"))?;
    let mut m = MetaPaquet::nouveau(&nom, version);
    for x in &root.enfants {
        match x.nom.as_str() {
            "display-name" => m.nom_affichage = Some(contenu(x, &x.nom, f)?.to_owned()),
            "description" => m.description = Some(contenu(x, &x.nom, f)?.to_owned()),
            "single-sign-on-url" => {
                m.adresse_authentification_unique = Some(contenu(x, &x.nom, f)?.to_owned())
            }
            "directory" => m.repertoire = Some(contenu(x, &x.nom, f)?.to_owned()),
            "ncs-min-version" => m.ncs_min_version.push(
                Version::analyser(contenu(x, &x.nom, f)?)
                    .map_err(|_| erreur_meta(f, &x.nom, x.position, "version invalide"))?,
            ),
            "ncs-max-version" => m.ncs_max_version.push(
                Version::analyser(contenu(x, &x.nom, f)?)
                    .map_err(|_| erreur_meta(f, &x.nom, x.position, "version invalide"))?,
            ),
            "templates" => m.templates.push(contenu(x, &x.nom, f)?.to_owned()),
            "template-loading-mode" => {
                m.mode_templates = match contenu(x, &x.nom, f)? {
                    "strict" => ModeChargementTemplates::Strict,
                    "relaxed" => ModeChargementTemplates::Relache,
                    _ => return Err(erreur_meta(f, &x.nom, x.position, "mode inconnu")),
                }
            }
            "supported-ned-id" => {
                if m.ned_id_pris_en_charge.len() >= 1024 {
                    return Err(erreur_meta(f, &x.nom, x.position, "trop d'identités"));
                }
                m.ned_id_pris_en_charge.push(identite(x, f)?);
            }
            "supported-ned-id-match" => {
                let p = contenu(x, &x.nom, f)?;
                if m.ned_id_expressions.len() >= EXPRESSIONS_MAX || !regex_mini::valide(p) {
                    return Err(erreur_meta(
                        f,
                        &x.nom,
                        x.position,
                        "expression invalide ou hors limites",
                    ));
                }
                m.ned_id_expressions.push(p.to_owned());
            }
            "python-package" => {
                let vm = texte_enfant(x, "vm-name", f)?.unwrap_or_else(|| nom.clone());
                if !nom_simple(&vm, LONGUEUR_NOM_VM_MAX) {
                    return Err(erreur_meta(
                        f,
                        "vm-name",
                        enfant(x, "vm-name").map_or(x.position, |y| y.position),
                        "nom de VM invalide",
                    ));
                }
                let modele = match texte_enfant(x, "callpoint-model", f)?
                    .as_deref()
                    .unwrap_or("threading")
                {
                    "threading" => ModeleRappel::Threading,
                    "multiprocessing" => ModeleRappel::Multiprocessing,
                    _ => {
                        return Err(erreur_meta(
                            f,
                            "callpoint-model",
                            x.position,
                            "modèle inconnu",
                        ));
                    }
                };
                m.python = Some(ConfigPython {
                    vm_name: vm,
                    modele_rappel: modele,
                });
            }
            "required-package" => {
                let nn = enfant(x, "name")
                    .ok_or_else(|| erreur_meta(f, "name", x.position, "nom requis absent"))?;
                let pn = contenu(nn, "name", f)?.to_owned();
                valider_nom_paquet(&pn)?;
                let parse = |key: &str| -> Result<Option<Version>, ErreurCompat> {
                    texte_enfant(x, key, f)?
                        .map(|s| {
                            Version::analyser(&s).map_err(|_| {
                                erreur_meta(
                                    f,
                                    key,
                                    enfant(x, key).map_or(x.position, |y| y.position),
                                    "version invalide",
                                )
                            })
                        })
                        .transpose()
                };
                m.paquets_requis.push(PaquetRequis {
                    nom: pn,
                    version_min: parse("min-version")?,
                    version_max: parse("max-version")?,
                });
            }
            "component" => m.composants.push(composant(x, f)?),
            _ => {}
        }
    }
    let mut noms = HashSet::new();
    for c in &m.composants {
        if !noms.insert(&c.nom) {
            return Err(erreur_meta(
                f,
                &c.nom,
                root.position,
                "nom de composant en double",
            ));
        }
    }
    Ok(m)
}

fn composant(n: &Noeud, f: &Path) -> Result<Composant, ErreurCompat> {
    let nn = enfant(n, "name")
        .ok_or_else(|| erreur_meta(f, "name", n.position, "nom de composant absent"))?;
    let nom = contenu(nn, "name", f)?.to_owned();
    if !nom_simple(&nom, LONGUEUR_NOM_COMPOSANT_MAX) {
        return Err(erreur_meta(
            f,
            "name",
            nn.position,
            "nom de composant invalide",
        ));
    }
    let types = ["ned", "callback", "application", "upgrade"]
        .iter()
        .filter_map(|x| enfant(n, x).map(|v| (*x, v)))
        .collect::<Vec<_>>();
    if types.len() != 1 {
        return Err(erreur_meta(
            f,
            "component",
            n.position,
            "un composant doit avoir exactement un type",
        ));
    }
    let description = texte_enfant(n, "description", f)?;
    let (t, b) = types[0];
    let genre = match t {
        "callback" => GenreComposant::Callback(DefinitionCallback {
            classes_java: b
                .enfants
                .iter()
                .filter(|x| x.nom == "java-class-name")
                .map(|x| contenu(x, &x.nom, f).map(str::to_owned))
                .collect::<Result<_, _>>()?,
        }),
        "application" | "upgrade" => {
            let (lang, classe) = if let Some(x) = enfant(b, "python-class-name") {
                let c = contenu(x, &x.nom, f)?;
                if !classe_valide(c) {
                    return Err(erreur_meta(f, &x.nom, x.position, "classe invalide"));
                }
                (LangageApplication::Python, c.to_owned())
            } else if let Some(x) = enfant(b, "java-class-name") {
                (LangageApplication::Java, contenu(x, &x.nom, f)?.to_owned())
            } else {
                return Err(erreur_meta(f, t, b.position, "classe absente"));
            };
            if t == "application" {
                GenreComposant::Application(DefinitionApplication {
                    langage: lang,
                    classe,
                    phase_demarrage: texte_enfant(b, "start-phase", f)?,
                })
            } else {
                GenreComposant::Upgrade(DefinitionUpgrade {
                    langage: lang,
                    classe,
                })
            }
        }
        _ => {
            let (key, genre) = if enfant(b, "netconf").is_some() {
                ("netconf", GenreNed::Netconf)
            } else if enfant(b, "snmp").is_some() {
                ("snmp", GenreNed::Snmp)
            } else if enfant(b, "cli").is_some() {
                ("cli", GenreNed::Cli)
            } else if enfant(b, "generic").is_some() {
                ("generic", GenreNed::Generique)
            } else {
                return Err(erreur_meta(f, "ned", b.position, "type de NED absent"));
            };
            let def =
                enfant(b, key).ok_or_else(|| erreur_meta(f, "ned", b.position, "type absent"))?;
            let device = enfant(b, "device");
            let id = enfant(def, "ned-id").map(|x| identite(x, f)).transpose()?;
            let vendor = device
                .and_then(|d| enfant(d, "vendor"))
                .map(|x| contenu(x, &x.nom, f).map(str::to_owned))
                .transpose()?;
            let jc = enfant(def, "java-class-name")
                .map(|x| contenu(x, &x.nom, f).map(str::to_owned))
                .transpose()?;
            GenreComposant::Ned(DefinitionNed {
                genre,
                ned_id: id,
                fournisseur: vendor,
                classe_java: jc,
            })
        }
    };
    Ok(Composant {
        nom,
        description,
        genre,
    })
}

mod regex_mini {
    #[derive(Clone)]
    enum Expr {
        Atom(Atom),
        Seq(Vec<Expr>),
        Alt(Vec<Expr>),
        Repeat(Box<Expr>, u8),
    }
    #[derive(Clone)]
    enum Atom {
        Literal(u8),
        Any,
        Digit,
        Word,
        Space,
        Class(Vec<(u8, u8)>),
    }
    struct Parser {
        b: Vec<u8>,
        i: usize,
        depth: usize,
    }
    impl Parser {
        fn parse(p: &str) -> Option<Expr> {
            let mut x = Self {
                b: p.as_bytes().to_vec(),
                i: 0,
                depth: 0,
            };
            let e = x.alt()?;
            if x.i == x.b.len() { Some(e) } else { None }
        }
        fn alt(&mut self) -> Option<Expr> {
            let mut v = vec![self.seq()?];
            while self.peek() == Some(b'|') {
                self.i += 1;
                v.push(self.seq()?);
            }
            if v.len() == 1 {
                v.pop()
            } else {
                Some(Expr::Alt(v))
            }
        }
        fn seq(&mut self) -> Option<Expr> {
            let mut v = Vec::new();
            while self.i < self.b.len() && !matches!(self.peek(), Some(b')' | b'|')) {
                let mut e = self.atom()?;
                if let Some(q @ (b'*' | b'+' | b'?')) = self.peek() {
                    self.i += 1;
                    if matches!(self.peek(), Some(b'*' | b'+' | b'?')) {
                        return None;
                    }
                    e = Expr::Repeat(Box::new(e), q);
                }
                v.push(e);
            }
            if v.is_empty() {
                None
            } else if v.len() == 1 {
                v.pop()
            } else {
                Some(Expr::Seq(v))
            }
        }
        fn atom(&mut self) -> Option<Expr> {
            let c = self.take()?;
            let a = match c {
                b'(' => {
                    self.depth += 1;
                    if self.depth > super::PROFONDEUR_EXPRESSION_MAX {
                        return None;
                    }
                    let e = self.alt()?;
                    if self.take()? != b')' {
                        return None;
                    }
                    self.depth -= 1;
                    return Some(e);
                }
                b')' | b'|' | b'*' | b'+' | b'?' => return None,
                b'.' => Atom::Any,
                b'[' => {
                    let mut ranges = Vec::new();
                    while self.peek() != Some(b']') {
                        let first = self.take()?;
                        let (lo, hi) =
                            if self.peek() == Some(b'-') && self.b.get(self.i + 1) != Some(&b']') {
                                self.i += 1;
                                (first, self.take()?)
                            } else {
                                (first, first)
                            };
                        if lo > hi {
                            return None;
                        }
                        ranges.push((lo, hi));
                        if ranges.len() > 128 {
                            return None;
                        }
                    }
                    self.i += 1;
                    if ranges.is_empty() {
                        return None;
                    }
                    Atom::Class(ranges)
                }
                b'\\' => match self.take()? {
                    b'd' => Atom::Digit,
                    b'w' => Atom::Word,
                    b's' => Atom::Space,
                    c => Atom::Literal(c),
                },
                c => Atom::Literal(c),
            };
            Some(Expr::Atom(a))
        }
        fn peek(&self) -> Option<u8> {
            self.b.get(self.i).copied()
        }
        fn take(&mut self) -> Option<u8> {
            let x = self.peek()?;
            self.i += 1;
            Some(x)
        }
    }
    pub(super) fn valide(p: &str) -> bool {
        if p.is_empty() || p.len() > super::LONGUEUR_EXPRESSION_MAX {
            return false;
        }
        let b = p.as_bytes();
        let mut a = 0;
        let mut z = b.len();
        if b.first() == Some(&b'^') {
            a = 1;
        }
        if z > a && b[z - 1] == b'$' {
            z -= 1;
        }
        let core = &p[a..z];
        Parser::parse(core).is_some()
    }
    pub(super) fn correspond(p: &str, s: &str) -> bool {
        if !valide(p) || s.len() > 4096 {
            return false;
        }
        let b = p.as_bytes();
        let ancre_g = b.first() == Some(&b'^');
        let ancre_d = b.last() == Some(&b'$');
        let a = usize::from(ancre_g);
        let z = b.len() - usize::from(ancre_d);
        let Some(ast) = Parser::parse(&p[a..z]) else {
            return false;
        };
        let mut starts = std::iter::once(0);
        let input = s.as_bytes();
        starts.any(|start| {
            let ends = eval(&ast, &[start], input);
            let _ = (ancre_g, ancre_d);
            ends.contains(&input.len())
        })
    }
    fn eval(e: &Expr, positions: &[usize], input: &[u8]) -> Vec<usize> {
        match e {
            Expr::Atom(a) => positions
                .iter()
                .filter_map(|&i| input.get(i).filter(|&&c| matches(a, c)).map(|_| i + 1))
                .collect(),
            Expr::Seq(v) => {
                let mut p = positions.to_vec();
                for e in v {
                    p = eval(e, &p, input);
                    if p.is_empty() {
                        break;
                    }
                }
                p
            }
            Expr::Alt(v) => {
                let mut out = Vec::new();
                for e in v {
                    out.extend(eval(e, positions, input));
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            Expr::Repeat(e, q) => {
                let mut seen = vec![false; input.len() + 1];
                let mut queue = std::collections::VecDeque::new();
                if *q != b'+' {
                    for &p in positions {
                        if p <= input.len() {
                            seen[p] = true;
                            queue.push_back(p);
                        }
                    }
                } else {
                    for p in eval(e, positions, input) {
                        if p <= input.len() && !seen[p] {
                            seen[p] = true;
                            queue.push_back(p);
                        }
                    }
                }
                if *q == b'?' {
                    for p in eval(e, positions, input) {
                        if p <= input.len() {
                            seen[p] = true;
                        }
                    }
                } else {
                    while let Some(p) = queue.pop_front() {
                        for x in eval(e, &[p], input) {
                            if x != p && !seen[x] {
                                seen[x] = true;
                                queue.push_back(x);
                            }
                        }
                    }
                }
                seen.into_iter()
                    .enumerate()
                    .filter_map(|(i, yes)| yes.then_some(i))
                    .collect()
            }
        }
    }
    fn matches(a: &Atom, c: u8) -> bool {
        match a {
            Atom::Literal(x) => *x == c,
            Atom::Any => true,
            Atom::Digit => c.is_ascii_digit(),
            Atom::Word => c.is_ascii_alphanumeric() || c == b'_',
            Atom::Space => c.is_ascii_whitespace(),
            Atom::Class(r) => r.iter().any(|(a, b)| *a <= c && c <= *b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_et_nfa_couvrent_les_bornes() {
        assert_eq!(
            Version::analyser("1.0.0").map(|v| v.nombres().to_vec()),
            Ok(vec![1])
        );
        assert!(Version::analyser("1..0").is_err());
        assert!(regex_mini::valide("^urn:(a|b)+\\d*$"));
        assert!(!regex_mini::valide("[]"));
        assert!(regex_mini::correspond("^urn:(a|b)+\\d*$", "urn:abba12"));
        assert!(!regex_mini::correspond("urn:(a|b)+\\d*$", "xurn:abba12"));
        assert!(regex_mini::correspond("\\w+\\s\\d", "abc 7"));
        assert!(!regex_mini::correspond("\\w+\\s\\d", "abc x"));
        assert!(regex_mini::valide(&"a".repeat(LONGUEUR_EXPRESSION_MAX)));
        assert!(!regex_mini::valide(
            &"a".repeat(LONGUEUR_EXPRESSION_MAX + 1)
        ));
    }

    #[test]
    fn qname_garde_la_portee_et_le_modele_est_ordonne() {
        let xml = format!(
            r#"<ncs-package xmlns="{ESPACE_DE_NOMS_META}" xmlns:p="urn:test"><name>mon-paquet</name><package-version>1</package-version><supported-ned-id>p:routeur</supported-ned-id></ncs-package>"#
        );
        let meta = lire_meta(xml.as_bytes(), Path::new("inconnu.xml"));
        assert!(meta.is_ok());
        let ordre = format!(
            r#"<ncs-package xmlns="{ESPACE_DE_NOMS_META}"><name>mon-paquet</name><package-version>1</package-version><description>x</description><display-name>y</display-name></ncs-package>"#
        );
        assert!(matches!(
            lire_meta(ordre.as_bytes(), Path::new("inconnu.xml")),
            Err(ErreurCompat::ElementHorsOrdre { .. })
        ));
    }

    #[test]
    fn lecture_de_meta_a_la_taille_maximale() {
        let mut xml = format!(
            r#"<ncs-package xmlns="{ESPACE_DE_NOMS_META}"><name>mon-paquet</name><package-version>1</package-version></ncs-package>"#
        )
        .into_bytes();
        xml.resize(TAILLE_MAX_META, b' ');
        let debut = std::time::Instant::now();
        let resultat = lire_meta(&xml, Path::new("mesure/package-meta-data.xml"));
        println!("lecture meta 1 Mio: {:?}", debut.elapsed());
        assert!(resultat.is_ok());
    }
}
