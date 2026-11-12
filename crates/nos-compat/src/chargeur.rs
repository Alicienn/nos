//! Chargement minimal d'un paquet NSO en dossier (contrat de WP301).
//!
//! Un paquet NSO est un dossier dont le nom est le nom du paquet et qui contient
//! `package-meta-data.xml` à sa racine (`NSO-PKG-STRUCTURE-01`, `-02`). J3 lit seulement :
//!
//! - le descripteur : `name`, `package-version`, `required-package/name`, `component/name`,
//!   `component/application/python-class-name` ;
//! - les modèles YANG sources `src/yang/*.yang` (les fichiers compilés `load-dir/*.fxs` sont
//!   ignorés) ;
//! - les templates : tous les `*.xml` de `templates/` et de ses sous-dossiers.
//!
//! Les composants Python sont lus mais jamais exécutés en J3 ([`ComposantPaquet::execute`] rend
//! toujours `false`). Les archives `.tar` / `.tar.gz` sont hors J3. Le chargeur n'écrit rien sur le
//! disque, n'ouvre aucune connexion et ne lance aucun processus.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_compat::chargeur::{charger_dossier, resoudre_noms_templates};
//! # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
//! let paquets = charger_dossier(Path::new("/var/ncs/packages"))?;
//! for (nom, template) in resoudre_noms_templates(&paquets) {
//!     println!("{nom} -> {}", template.fichier().display());
//! }
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::erreurs::ErreurCompat;

/// Nom du fichier descripteur, à la racine du paquet.
pub const FICHIER_DESCRIPTEUR: &str = "package-meta-data.xml";

/// Dossier des templates, sous la racine du paquet.
pub const DOSSIER_TEMPLATES: &str = "templates";

/// Dossier des modèles YANG sources, sous la racine du paquet.
pub const DOSSIER_YANG: &str = "src/yang";

/// Un template XML d'un paquet.
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::chargeur::TemplatePaquet;
///
/// let t = TemplatePaquet::nouveau("l3vpn/pe", PathBuf::from("/p/l3vpn/templates/l3vpn/pe.xml"));
/// assert_eq!(t.nom(), "l3vpn/pe");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePaquet {
    /// Chemin relatif à `templates/`, sans `.xml`, séparateur `/`.
    nom: String,
    /// Le fichier, construit à partir du dossier donné au chargement.
    fichier: PathBuf,
}

impl TemplatePaquet {
    /// Construit un template, sans aucun contrôle ni accès au disque.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::TemplatePaquet;
    ///
    /// let t = TemplatePaquet::nouveau("a", PathBuf::from("a.xml"));
    /// assert_eq!(t.fichier().to_str(), Some("a.xml"));
    /// ```
    pub fn nouveau(nom: &str, fichier: PathBuf) -> TemplatePaquet {
        TemplatePaquet {
            nom: nom.to_owned(),
            fichier,
        }
    }

    /// Nom du template : chemin relatif à `templates/`, sans `.xml`, séparateur `/`.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::TemplatePaquet;
    ///
    /// assert_eq!(TemplatePaquet::nouveau("a/b", PathBuf::new()).nom(), "a/b");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Le fichier du template.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::TemplatePaquet;
    ///
    /// assert!(TemplatePaquet::nouveau("a", PathBuf::from("x.xml")).fichier().ends_with("x.xml"));
    /// ```
    pub fn fichier(&self) -> &Path {
        &self.fichier
    }
}

/// Genre d'un composant de paquet.
///
/// ```
/// use nos_compat::chargeur::GenreComposant;
///
/// assert_ne!(GenreComposant::Python, GenreComposant::Autre);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreComposant {
    /// `component/application/python-class-name` présent.
    Python,
    /// Tout autre composant (Java, NED, mise à jour...), lu mais ignoré.
    Autre,
}

/// Un composant déclaré par le descripteur.
///
/// ```
/// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
///
/// let c = ComposantPaquet::nouveau("main", GenreComposant::Python, Some("l3vpn.Main"));
/// assert!(!c.execute());
/// assert_eq!(c.classe_python(), Some("l3vpn.Main"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposantPaquet {
    /// Nom du composant.
    nom: String,
    /// Genre.
    genre: GenreComposant,
    /// Classe Python, pour un composant Python.
    classe_python: Option<String>,
}

impl ComposantPaquet {
    /// Construit un composant, sans aucun contrôle.
    ///
    /// ```
    /// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
    ///
    /// let c = ComposantPaquet::nouveau("c", GenreComposant::Autre, None);
    /// assert_eq!(c.genre(), GenreComposant::Autre);
    /// ```
    pub fn nouveau(
        nom: &str,
        genre: GenreComposant,
        classe_python: Option<&str>,
    ) -> ComposantPaquet {
        ComposantPaquet {
            nom: nom.to_owned(),
            genre,
            classe_python: classe_python.map(str::to_owned),
        }
    }

    /// Nom du composant.
    ///
    /// ```
    /// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
    ///
    /// assert_eq!(ComposantPaquet::nouveau("c", GenreComposant::Autre, None).nom(), "c");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Genre du composant.
    ///
    /// ```
    /// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
    ///
    /// let c = ComposantPaquet::nouveau("c", GenreComposant::Python, Some("m.C"));
    /// assert_eq!(c.genre(), GenreComposant::Python);
    /// ```
    pub fn genre(&self) -> GenreComposant {
        self.genre
    }

    /// Classe Python (`python-class-name`) d'un composant Python, `None` sinon.
    ///
    /// ```
    /// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
    ///
    /// assert_eq!(ComposantPaquet::nouveau("c", GenreComposant::Autre, None).classe_python(), None);
    /// ```
    pub fn classe_python(&self) -> Option<&str> {
        self.classe_python.as_deref()
    }

    /// Le composant est-il exécuté ? Toujours `false` en J3 (aucun interpréteur avant J6).
    ///
    /// ```
    /// use nos_compat::chargeur::{ComposantPaquet, GenreComposant};
    ///
    /// assert!(!ComposantPaquet::nouveau("c", GenreComposant::Python, None).execute());
    /// ```
    pub fn execute(&self) -> bool {
        false
    }
}

/// Un paquet NSO lu depuis un dossier.
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::chargeur::Paquet;
///
/// let p = Paquet::nouveau("l3vpn", Some("1.0"), PathBuf::from("/p/l3vpn"), vec!["outils".to_owned()],
///     Vec::new(), Vec::new(), Vec::new());
/// assert_eq!(p.nom(), "l3vpn");
/// assert_eq!(p.dependances(), ["outils".to_owned()]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paquet {
    /// Nom du dossier.
    nom: String,
    /// `package-version`.
    version: Option<String>,
    /// Le dossier tel que donné au chargement.
    dossier: PathBuf,
    /// Noms des `required-package`, dans l'ordre du descripteur, sans doublon.
    dependances: Vec<String>,
    /// Fichiers `src/yang/*.yang`, triés par nom de fichier.
    modeles_yang: Vec<PathBuf>,
    /// Templates, triés par nom.
    templates: Vec<TemplatePaquet>,
    /// Composants, dans l'ordre du descripteur.
    composants: Vec<ComposantPaquet>,
}

impl Paquet {
    /// Construit un paquet à la main, sans aucun contrôle (ni disque, ni validité du nom). Utile
    /// pour `ordonner` et `resoudre_noms_templates` dans les tests.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::from("a"), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.version(), None);
    /// ```
    pub fn nouveau(
        nom: &str,
        version: Option<&str>,
        dossier: PathBuf,
        dependances: Vec<String>,
        modeles_yang: Vec<PathBuf>,
        templates: Vec<TemplatePaquet>,
        composants: Vec<ComposantPaquet>,
    ) -> Paquet {
        Paquet {
            nom: nom.to_owned(),
            version: version.map(str::to_owned),
            dossier,
            dependances,
            modeles_yang,
            templates,
            composants,
        }
    }

    /// Nom du paquet : le nom du **dossier** (`NSO-PKG-STRUCTURE-02`), pas le `name` du descripteur.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.nom(), "a");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// `package-version` du descripteur, `None` si absent (le texte n'est pas contrôlé en J3).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", Some("2.1"), PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.version(), Some("2.1"));
    /// ```
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Le dossier du paquet, tel que donné à `charger`.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::from("/x/a"), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.dossier().ends_with("a"));
    /// ```
    pub fn dossier(&self) -> &Path {
        &self.dossier
    }

    /// Noms des paquets requis (`required-package/name`), dans l'ordre du descripteur ; un nom
    /// répété n'est gardé qu'une fois (première occurrence).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.dependances().is_empty());
    /// ```
    pub fn dependances(&self) -> &[String] {
        &self.dependances
    }

    /// Les fichiers `src/yang/*.yang` du paquet (pas de sous-dossier), triés par nom de fichier.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.modeles_yang().is_empty());
    /// ```
    pub fn modeles_yang(&self) -> &[PathBuf] {
        &self.modeles_yang
    }

    /// Les templates du paquet, triés par nom (ordre des octets).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.templates().is_empty());
    /// ```
    pub fn templates(&self) -> &[TemplatePaquet] {
        &self.templates
    }

    /// Les composants du descripteur, dans l'ordre du texte.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::chargeur::Paquet;
    ///
    /// let p = Paquet::nouveau("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.composants().is_empty());
    /// ```
    pub fn composants(&self) -> &[ComposantPaquet] {
        &self.composants
    }

    /// Charge le paquet du dossier donné. Le nom du paquet est le dernier élément du chemin tel
    /// que donné (voir la proposition WP301, §4). Règles et erreurs : `PaquetIntrouvable` (pas un
    /// dossier), `NomPaquetInvalide`, `DescripteurInvalide` (absent, mal formé, sans `name`, racine
    /// autre que `ncs-package`, `DOCTYPE`, plus de 1 Mio), `LienHorsPaquet`, `Io`. Aucune écriture.
    ///
    /// Corps : `unimplemented!("WP312")`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::chargeur::Paquet;
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let p = Paquet::charger(Path::new("/var/ncs/packages/example-service"))?;
    /// println!("{} {:?}", p.nom(), p.version());
    /// # Ok(()) }
    /// ```
    pub fn charger(_dossier: &Path) -> Result<Paquet, ErreurCompat> {
        unimplemented!("WP312")
    }
}

/// Charge chaque sous-dossier de `dossier` qui contient `package-meta-data.xml`, puis les ordonne
/// avec [`ordonner`]. Les fichiers et les sous-dossiers sans descripteur sont ignorés.
///
/// Erreurs : `PaquetIntrouvable` (le dossier n'existe pas), celles de [`Paquet::charger`], celles
/// d'[`ordonner`].
///
/// Corps : `unimplemented!("WP312")`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::chargeur::charger_dossier;
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let paquets = charger_dossier(Path::new("/var/ncs/packages"))?;
/// println!("{} paquets", paquets.len());
/// # Ok(()) }
/// ```
pub fn charger_dossier(_dossier: &Path) -> Result<Vec<Paquet>, ErreurCompat> {
    unimplemented!("WP312")
}

/// Résultat de [`charger_dossier_tolerant`] : les paquets sains et ceux qui ont été écartés.
///
/// ```
/// use nos_compat::chargeur::ResultatChargement;
///
/// let r = ResultatChargement { paquets: Vec::new(), ecartes: Vec::new() };
/// assert!(r.ecartes.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatChargement {
    /// Paquets chargés, ordonnés comme par [`ordonner`].
    pub paquets: Vec<Paquet>,
    /// Paquets écartés : (nom du dossier, erreur), dans l'ordre où ils ont été écartés.
    pub ecartes: Vec<(String, ErreurCompat)>,
}

/// Comme [`charger_dossier`], mais un paquet défaillant est écarté et signalé au lieu d'arrêter le
/// chargement. Procédure : sous-dossiers par ordre de nom ; [`Paquet::charger`] un par un (une
/// erreur écarte ce paquet seul) ; [`ordonner`] ; sur `DependanceManquante` le paquet désigné est
/// retiré, sur `CycleDependances` tous les paquets du cycle sont retirés, puis `ordonner` est
/// rappelé jusqu'au succès. Seule `PaquetIntrouvable` (le dossier lui-même) est une erreur.
///
/// Corps : `unimplemented!("WP312")`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::chargeur::charger_dossier_tolerant;
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let r = charger_dossier_tolerant(Path::new("/var/ncs/packages"))?;
/// for (nom, erreur) in &r.ecartes {
///     eprintln!("paquet {nom} écarté : {erreur}");
/// }
/// # Ok(()) }
/// ```
pub fn charger_dossier_tolerant(_dossier: &Path) -> Result<ResultatChargement, ErreurCompat> {
    unimplemented!("WP312")
}

/// Ordonne les paquets : un paquet vient après tous ceux qu'il requiert ; à chaque pas, parmi les
/// paquets prêts, le plus petit nom (ordre des octets) passe en premier.
///
/// Erreurs, dans cet ordre : `PaquetEnDouble`, `DependanceManquante`, `CycleDependances`.
///
/// Corps : `unimplemented!("WP312")`.
///
/// ```no_run
/// use nos_compat::chargeur::{ordonner, Paquet};
/// # fn exemple(paquets: Vec<Paquet>) -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let ordre: Vec<String> = ordonner(paquets)?.iter().map(|p| p.nom().to_owned()).collect();
/// println!("{ordre:?}");
/// # Ok(()) }
/// ```
pub fn ordonner(_paquets: Vec<Paquet>) -> Result<Vec<Paquet>, ErreurCompat> {
    unimplemented!("WP312")
}

/// Noms des templates de tous les paquets (`NSO-TEMPLATE-STRUCTURE-05`) : le nom simple (chemin
/// sans `.xml`) quand un seul paquet le définit ; `<paquet>:<chemin>` pour **chacun** des paquets
/// qui le définissent quand il y en a plusieurs (le nom simple disparaît). Dans le préfixe, `:` et
/// `\` sont précédés de `\`.
///
/// Corps : `unimplemented!("WP312")`.
///
/// ```no_run
/// use nos_compat::chargeur::{resoudre_noms_templates, Paquet};
/// # fn exemple(paquets: &[Paquet]) {
/// let noms = resoudre_noms_templates(paquets);
/// println!("{:?}", noms.keys().collect::<Vec<_>>());
/// # }
/// ```
pub fn resoudre_noms_templates(_paquets: &[Paquet]) -> BTreeMap<String, TemplatePaquet> {
    unimplemented!("WP312")
}

/// Lit le contenu d'un template (texte UTF-8). Erreur `Io` si le fichier est illisible ou n'est
/// pas de l'UTF-8.
///
/// Corps : `unimplemented!("WP312")`.
///
/// ```no_run
/// use nos_compat::chargeur::{contenu_template, TemplatePaquet};
/// # fn exemple(t: &TemplatePaquet) -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let xml = contenu_template(t)?;
/// assert!(xml.contains("<config-template"));
/// # Ok(()) }
/// ```
pub fn contenu_template(_template: &TemplatePaquet) -> Result<String, ErreurCompat> {
    unimplemented!("WP312")
}
