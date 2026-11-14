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
use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::Path;

use crate::erreurs::ErreurCompat;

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
        let _ = texte;
        unimplemented!("WP610")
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
    let _ = (a, b);
    unimplemented!("WP610")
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
    let _ = nom;
    unimplemented!("WP610")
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
        let _ = id;
        unimplemented!("WP610")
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
    let _ = nom;
    unimplemented!("WP610")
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
    let _ = (xml, origine);
    unimplemented!("WP610")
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
    let _ = dossier;
    unimplemented!("WP610")
}
