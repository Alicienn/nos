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
//! **J6 (WP601)** : la seconde moitié du fichier (après `resoudre_noms_templates` et
//! `contenu_template`) ajoute le chargeur complet : [`Chargeur`], [`ConfigChargeur`],
//! [`EnsemblePaquets`], [`EtatPaquet`], [`RapportRechargement`]... Les fonctions de J3 ne changent pas.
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
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use quick_xml::Reader;
use quick_xml::events::Event;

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
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::chargeur::Paquet;
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let p = Paquet::charger(Path::new("/var/ncs/packages/example-service"))?;
    /// println!("{} {:?}", p.nom(), p.version());
    /// # Ok(()) }
    /// ```
    pub fn charger(dossier: &Path) -> Result<Paquet, ErreurCompat> {
        let metadata = match fs::metadata(dossier) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ErreurCompat::PaquetIntrouvable {
                    dossier: dossier.to_path_buf(),
                });
            }
            Err(error) => return Err(erreur_io(dossier, error)),
        };
        if !metadata.is_dir() {
            return Err(ErreurCompat::PaquetIntrouvable {
                dossier: dossier.to_path_buf(),
            });
        }
        let nom = dossier
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if !nom_paquet_valide(&nom) {
            return Err(ErreurCompat::NomPaquetInvalide { nom });
        }

        let racine = fs::canonicalize(dossier).map_err(|e| erreur_io(dossier, e))?;
        let descripteur = dossier.join(FICHIER_DESCRIPTEUR);
        let templates_dir = dossier.join(DOSSIER_TEMPLATES);
        let source_dir = dossier.join("src");
        let yang_dir = dossier.join(DOSSIER_YANG);

        // Toutes les cibles sont contrôlées avant d'interpréter le descripteur : c'est l'ordre
        // d'erreur fixé par WP301 §4.2.
        verifier_lien(&racine, &descripteur)?;
        verifier_arborescence(&racine, &templates_dir, true)?;
        verifier_lien(&racine, &source_dir)?;
        verifier_arborescence(&racine, &yang_dir, false)?;

        let metadata_descripteur = match fs::metadata(&descripteur) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(erreur_descripteur(
                    &descripteur,
                    None,
                    None,
                    "fichier absent",
                ));
            }
            Err(error) => return Err(erreur_io(&descripteur, error)),
        };
        if !metadata_descripteur.is_file() {
            return Err(ErreurCompat::FichierNonOrdinaire {
                fichier: descripteur.clone(),
            });
        }

        let mut contenu = Vec::new();
        let fichier = match fs::File::open(&descripteur) {
            Ok(fichier) => fichier,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(erreur_descripteur(
                    &descripteur,
                    None,
                    None,
                    "fichier absent",
                ));
            }
            Err(e) => return Err(erreur_io(&descripteur, e)),
        };
        std::io::Read::take(fichier, 1024 * 1024 + 1)
            .read_to_end(&mut contenu)
            .map_err(|e| erreur_io(&descripteur, e))?;
        if contenu.len() > 1024 * 1024 {
            return Err(erreur_descripteur(
                &descripteur,
                None,
                None,
                "taille supérieure à 1 Mio",
            ));
        }
        let texte = std::str::from_utf8(&contenu).map_err(|e| {
            let (ligne, colonne) = position_texte(&contenu, e.valid_up_to());
            erreur_descripteur(
                &descripteur,
                Some(ligne),
                Some(colonne),
                "texte qui n'est pas UTF-8",
            )
        })?;
        let meta = analyser_descripteur(texte, &descripteur)?;
        let modeles_yang = lister_fichiers(&yang_dir, false)?;
        let templates = lister_fichiers(&templates_dir, true)?
            .into_iter()
            .filter_map(|fichier| {
                let relatif = fichier.strip_prefix(&templates_dir).ok()?;
                let texte = relatif.to_str()?;
                let sans_extension = texte.strip_suffix(".xml")?;
                if sans_extension.is_empty() {
                    return None;
                }
                Some(TemplatePaquet::nouveau(
                    &sans_extension.replace(std::path::MAIN_SEPARATOR, "/"),
                    fichier,
                ))
            })
            .collect::<Vec<_>>();
        let mut templates = templates;
        templates.sort_by(|a, b| a.nom.as_bytes().cmp(b.nom.as_bytes()));

        Ok(Paquet::nouveau(
            &nom,
            meta.version.as_deref(),
            dossier.to_path_buf(),
            meta.dependances,
            modeles_yang,
            templates,
            meta.composants,
        ))
    }
}

/// Charge chaque sous-dossier de `dossier` qui contient `package-meta-data.xml`, puis les ordonne
/// avec [`ordonner`]. Les fichiers et les sous-dossiers sans descripteur sont ignorés.
///
/// Erreurs : `PaquetIntrouvable` (le dossier n'existe pas), celles de [`Paquet::charger`], celles
/// d'[`ordonner`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::chargeur::charger_dossier;
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let paquets = charger_dossier(Path::new("/var/ncs/packages"))?;
/// println!("{} paquets", paquets.len());
/// # Ok(()) }
/// ```
pub fn charger_dossier(dossier: &Path) -> Result<Vec<Paquet>, ErreurCompat> {
    let entrees = sous_dossiers_paquets(dossier)?;
    let mut paquets = Vec::with_capacity(entrees.len());
    for entree in entrees {
        paquets.push(Paquet::charger(&entree)?);
    }
    ordonner(paquets)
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
pub fn charger_dossier_tolerant(dossier: &Path) -> Result<ResultatChargement, ErreurCompat> {
    let entrees = sous_dossiers_paquets(dossier)?;
    let mut paquets = Vec::new();
    let mut ecartes = Vec::new();
    for entree in entrees {
        match Paquet::charger(&entree) {
            Ok(paquet) => paquets.push(paquet),
            Err(erreur) => ecartes.push((nom_chemin(&entree), erreur)),
        }
    }
    loop {
        match ordonner(paquets.clone()) {
            Ok(ordonnes) => {
                return Ok(ResultatChargement {
                    paquets: ordonnes,
                    ecartes,
                });
            }
            Err(ErreurCompat::DependanceManquante { paquet, requis }) => {
                if let Some(index) = paquets.iter().position(|p| p.nom == paquet) {
                    let retire = paquets.remove(index);
                    ecartes.push((
                        retire.nom,
                        ErreurCompat::DependanceManquante { paquet, requis },
                    ));
                } else {
                    return Err(ErreurCompat::DependanceManquante {
                        paquet,
                        requis: String::new(),
                    });
                }
            }
            Err(ErreurCompat::CycleDependances { paquets: cycle }) => {
                let set: HashSet<String> = cycle.iter().cloned().collect();
                let mut gardes = Vec::new();
                for paquet in paquets.drain(..) {
                    if set.contains(&paquet.nom) {
                        ecartes.push((
                            paquet.nom.clone(),
                            ErreurCompat::CycleDependances {
                                paquets: cycle.clone(),
                            },
                        ));
                    } else {
                        gardes.push(paquet);
                    }
                }
                paquets = gardes;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Ordonne les paquets : un paquet vient après tous ceux qu'il requiert ; à chaque pas, parmi les
/// paquets prêts, le plus petit nom (ordre des octets) passe en premier.
///
/// Erreurs, dans cet ordre : `PaquetEnDouble`, `DependanceManquante`, `CycleDependances`.
///
/// ```no_run
/// use nos_compat::chargeur::{ordonner, Paquet};
/// # fn exemple(paquets: Vec<Paquet>) -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let ordre: Vec<String> = ordonner(paquets)?.iter().map(|p| p.nom().to_owned()).collect();
/// println!("{ordre:?}");
/// # Ok(()) }
/// ```
pub fn ordonner(paquets: Vec<Paquet>) -> Result<Vec<Paquet>, ErreurCompat> {
    let mut par_nom = BTreeMap::new();
    for paquet in paquets {
        if par_nom.contains_key(&paquet.nom) {
            return Err(ErreurCompat::PaquetEnDouble { nom: paquet.nom });
        }
        par_nom.insert(paquet.nom.clone(), paquet);
    }
    for paquet in par_nom.values() {
        for requis in &paquet.dependances {
            if !par_nom.contains_key(requis) {
                return Err(ErreurCompat::DependanceManquante {
                    paquet: paquet.nom.clone(),
                    requis: requis.clone(),
                });
            }
        }
    }
    let mut restants: BTreeSet<String> = par_nom.keys().cloned().collect();
    let mut places = HashSet::new();
    let mut resultat = Vec::with_capacity(par_nom.len());
    while !restants.is_empty() {
        let pret = restants
            .iter()
            .find(|nom| {
                par_nom
                    .get(*nom)
                    .is_some_and(|p| p.dependances.iter().all(|d| places.contains(d)))
            })
            .cloned();
        match pret {
            Some(nom) => {
                restants.remove(&nom);
                places.insert(nom.clone());
                if let Some(paquet) = par_nom.remove(&nom) {
                    resultat.push(paquet);
                }
            }
            None => {
                return Err(ErreurCompat::CycleDependances {
                    paquets: trouver_cycle(&restants, &par_nom),
                });
            }
        }
    }
    Ok(resultat)
}

/// Noms des templates de tous les paquets (`NSO-TEMPLATE-STRUCTURE-05`) : le nom simple (chemin
/// sans `.xml`) quand un seul paquet le définit ; `<paquet>:<chemin>` pour **chacun** des paquets
/// qui le définissent quand il y en a plusieurs (le nom simple disparaît). Dans le préfixe, `:` et
/// `\` sont précédés de `\`.
///
/// ```no_run
/// use nos_compat::chargeur::{resoudre_noms_templates, Paquet};
/// # fn exemple(paquets: &[Paquet]) {
/// let noms = resoudre_noms_templates(paquets);
/// println!("{:?}", noms.keys().collect::<Vec<_>>());
/// # }
/// ```
pub fn resoudre_noms_templates(paquets: &[Paquet]) -> BTreeMap<String, TemplatePaquet> {
    let mut definitions: BTreeMap<String, Vec<(&Paquet, &TemplatePaquet)>> = BTreeMap::new();
    for paquet in paquets {
        for template in &paquet.templates {
            definitions
                .entry(template.nom.clone())
                .or_default()
                .push((paquet, template));
        }
    }
    let mut resultat = BTreeMap::new();
    for (nom, templates) in definitions {
        if templates.len() == 1 {
            if let Some((_, template)) = templates.first() {
                resultat.insert(nom, (*template).clone());
            }
        } else {
            for (paquet, template) in templates {
                let prefixe = paquet.nom.replace('\\', "\\\\").replace(':', "\\:");
                resultat.insert(format!("{prefixe}:{nom}"), template.clone());
            }
        }
    }
    resultat
}

/// Lit le contenu d'un template (texte UTF-8). Erreur `Io` si le fichier est illisible ou n'est
/// pas de l'UTF-8.
///
/// ```no_run
/// use nos_compat::chargeur::{contenu_template, TemplatePaquet};
/// # fn exemple(t: &TemplatePaquet) -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let xml = contenu_template(t)?;
/// assert!(xml.contains("<config-template"));
/// # Ok(()) }
/// ```
pub fn contenu_template(template: &TemplatePaquet) -> Result<String, ErreurCompat> {
    fs::read_to_string(&template.fichier).map_err(|e| erreur_io(&template.fichier, e))
}

struct MetaDescripteur {
    version: Option<String>,
    dependances: Vec<String>,
    composants: Vec<ComposantPaquet>,
}

fn erreur_io(chemin: &Path, erreur: std::io::Error) -> ErreurCompat {
    ErreurCompat::Io {
        chemin: chemin.to_path_buf(),
        message: erreur.to_string(),
    }
}

fn erreur_descripteur(
    fichier: &Path,
    ligne: Option<u32>,
    colonne: Option<u32>,
    raison: &str,
) -> ErreurCompat {
    ErreurCompat::DescripteurInvalide {
        fichier: fichier.to_path_buf(),
        ligne,
        colonne,
        raison: raison.to_owned(),
    }
}

fn nom_paquet_valide(nom: &str) -> bool {
    !nom.is_empty()
        && nom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !nom
            .as_bytes()
            .windows(2)
            .any(|w| (w[0] == b'_' || w[0] == b'-') && w[1].is_ascii_digit())
}

fn nom_chemin(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

fn sous_dossiers_paquets(dossier: &Path) -> Result<Vec<PathBuf>, ErreurCompat> {
    let meta = fs::metadata(dossier).map_err(|_| ErreurCompat::PaquetIntrouvable {
        dossier: dossier.to_path_buf(),
    })?;
    if !meta.is_dir() {
        return Err(ErreurCompat::PaquetIntrouvable {
            dossier: dossier.to_path_buf(),
        });
    }
    let mut resultat = Vec::new();
    for entree in fs::read_dir(dossier).map_err(|e| erreur_io(dossier, e))? {
        let entree = entree.map_err(|e| erreur_io(dossier, e))?;
        let chemin = entree.path();
        if fs::metadata(&chemin).is_ok_and(|m| m.is_dir())
            && chemin.join(FICHIER_DESCRIPTEUR).exists()
        {
            if resultat.len() >= 10_000 {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: chemin,
                    limite: "fichiers-paquet".to_owned(),
                    maximum: 10_000,
                });
            }
            resultat.push(chemin);
        }
    }
    resultat.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .as_encoded_bytes()
            .cmp(b.file_name().unwrap_or_default().as_encoded_bytes())
    });
    Ok(resultat)
}

fn verifier_lien(racine: &Path, chemin: &Path) -> Result<(), ErreurCompat> {
    let metadata = match fs::symlink_metadata(chemin) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(erreur_io(chemin, e)),
    };
    if metadata.file_type().is_symlink() {
        let cible = fs::canonicalize(chemin).map_err(|e| erreur_io(chemin, e))?;
        if !cible.starts_with(racine) {
            return Err(ErreurCompat::LienHorsPaquet {
                chemin: chemin.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn verifier_arborescence(
    racine: &Path,
    dossier: &Path,
    recursif: bool,
) -> Result<(), ErreurCompat> {
    verifier_lien(racine, dossier)?;
    let metadata = match fs::metadata(dossier) {
        Ok(m) if m.is_dir() => m,
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(erreur_io(dossier, e)),
    };
    let _ = metadata;
    let mut entrees = fs::read_dir(dossier)
        .map_err(|e| erreur_io(dossier, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| erreur_io(dossier, e))?;
    entrees.sort_by(|a, b| {
        a.file_name()
            .as_encoded_bytes()
            .cmp(b.file_name().as_encoded_bytes())
    });
    for entree in entrees {
        let chemin = entree.path();
        verifier_lien(racine, &chemin)?;
        let lien = fs::symlink_metadata(&chemin)
            .map_err(|e| erreur_io(&chemin, e))?
            .file_type()
            .is_symlink();
        if recursif && !lien && fs::metadata(&chemin).is_ok_and(|m| m.is_dir()) {
            verifier_arborescence(racine, &chemin, recursif)?;
        }
    }
    Ok(())
}

fn lister_fichiers(dossier: &Path, recursif: bool) -> Result<Vec<PathBuf>, ErreurCompat> {
    let metadata = match fs::metadata(dossier) {
        Ok(m) if m.is_dir() => m,
        Ok(_) => return Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(erreur_io(dossier, e)),
    };
    let _ = metadata;
    let mut resultat = Vec::new();
    let mut entrees = fs::read_dir(dossier)
        .map_err(|e| erreur_io(dossier, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| erreur_io(dossier, e))?;
    entrees.sort_by(|a, b| {
        a.file_name()
            .as_encoded_bytes()
            .cmp(b.file_name().as_encoded_bytes())
    });
    for entree in entrees {
        let chemin = entree.path();
        let sm = fs::symlink_metadata(&chemin).map_err(|e| erreur_io(&chemin, e))?;
        let is_link = sm.file_type().is_symlink();
        let m = fs::metadata(&chemin).map_err(|e| erreur_io(&chemin, e))?;
        if recursif && m.is_dir() && !is_link {
            resultat.extend(lister_fichiers(&chemin, true)?);
        } else if m.is_file() {
            resultat.push(chemin);
        }
    }
    resultat.retain(|p| {
        if recursif {
            p.extension().is_some_and(|e| e == "xml") && p.file_name().is_some_and(|n| n != ".xml")
        } else {
            p.extension().is_some_and(|e| e == "yang")
        }
    });
    resultat.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .as_encoded_bytes()
            .cmp(b.file_name().unwrap_or_default().as_encoded_bytes())
    });
    Ok(resultat)
}

fn position_texte(texte: &[u8], decalage: usize) -> (u32, u32) {
    let prefixe = String::from_utf8_lossy(&texte[..decalage.min(texte.len())]);
    let ligne = prefixe.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let colonne = prefixe.rsplit('\n').next().unwrap_or("").chars().count() as u32 + 1;
    (ligne, colonne)
}

fn position_fin_texte(texte: &str) -> (u32, u32) {
    let (ligne, colonne_apres) = position_texte(texte.as_bytes(), texte.len());
    (ligne, colonne_apres.saturating_sub(1).max(1))
}

fn analyser_descripteur(texte: &str, fichier: &Path) -> Result<MetaDescripteur, ErreurCompat> {
    let mut lecteur = Reader::from_str(texte);
    lecteur.config_mut().trim_text(false);
    let mut pile: Vec<String> = Vec::new();
    let mut nom_racine = None;
    let mut name = false;
    let mut version = None;
    let mut dependances = Vec::new();
    let mut composants: Vec<ComposantPaquet> = Vec::new();
    let mut texte_actuel = String::new();
    let mut cible_texte: Option<Vec<String>> = None;
    loop {
        let offset = lecteur.buffer_position() as usize;
        let evenement = match lecteur.read_event() {
            Ok(e) => e,
            Err(e) => {
                let (ligne, colonne) = if offset >= texte.len() {
                    position_fin_texte(texte)
                } else {
                    position_texte(texte.as_bytes(), offset)
                };
                return Err(erreur_descripteur(
                    fichier,
                    Some(ligne),
                    Some(colonne),
                    &format!("XML mal formé : {e}"),
                ));
            }
        };
        let est_vide = matches!(&evenement, Event::Empty(_));
        match evenement {
            Event::Start(e) | Event::Empty(e) => {
                let local = e.local_name();
                let nom = local.as_ref().to_owned();
                if pile.is_empty() {
                    if nom_racine.is_some() || nom != "ncs-package" {
                        return Err(erreur_descripteur(
                            fichier,
                            Some(1),
                            Some(1),
                            "racine attendue : ncs-package",
                        ));
                    }
                    nom_racine = Some(nom.clone());
                }
                let mut chemin = pile.clone();
                chemin.push(nom.clone());
                if chemin == ["ncs-package", "name"] {
                    name = true;
                    cible_texte = Some(chemin.clone());
                    texte_actuel.clear();
                } else if chemin == ["ncs-package", "package-version"]
                    || chemin == ["ncs-package", "required-package", "name"]
                {
                    cible_texte = Some(chemin.clone());
                    texte_actuel.clear();
                } else if chemin == ["ncs-package", "component"] {
                    composants.push(ComposantPaquet::nouveau("", GenreComposant::Autre, None));
                } else if chemin == ["ncs-package", "component", "name"]
                    || chemin
                        == [
                            "ncs-package",
                            "component",
                            "application",
                            "python-class-name",
                        ]
                {
                    cible_texte = Some(chemin.clone());
                    texte_actuel.clear();
                }
                if est_vide {
                    terminer_texte(
                        &chemin,
                        &texte_actuel,
                        &mut version,
                        &mut dependances,
                        &mut composants,
                    );
                } else {
                    pile.push(nom);
                }
            }
            Event::Text(e) => {
                if cible_texte.is_some() {
                    match quick_xml::escape::unescape(e.as_ref()) {
                        Ok(valeur) => texte_actuel.push_str(&valeur),
                        Err(err) => {
                            let (ligne, colonne) =
                                position_texte(texte.as_bytes(), offset.min(texte.len()));
                            return Err(erreur_descripteur(
                                fichier,
                                Some(ligne),
                                Some(colonne),
                                &format!("texte XML invalide : {err}"),
                            ));
                        }
                    }
                }
            }
            Event::CData(e) => {
                if cible_texte.is_some() {
                    texte_actuel.push_str(e.as_ref());
                }
            }
            Event::End(e) => {
                let local = e.local_name().as_ref().to_owned();
                let chemin = pile.clone();
                if cible_texte.as_ref() == Some(&chemin) {
                    terminer_texte(
                        &chemin,
                        &texte_actuel,
                        &mut version,
                        &mut dependances,
                        &mut composants,
                    );
                    cible_texte = None;
                    texte_actuel.clear();
                }
                if pile.pop().as_deref() != Some(local.as_str()) {
                    let (ligne, colonne) =
                        position_texte(texte.as_bytes(), offset.min(texte.len()));
                    return Err(erreur_descripteur(
                        fichier,
                        Some(ligne),
                        Some(colonne),
                        "balises incohérentes",
                    ));
                }
            }
            Event::DocType(_) => {
                return Err(erreur_descripteur(fichier, None, None, "DOCTYPE interdit"));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !pile.is_empty() {
        let (ligne, colonne) = position_fin_texte(texte);
        return Err(erreur_descripteur(
            fichier,
            Some(ligne),
            Some(colonne),
            "balise non fermée",
        ));
    }
    if nom_racine.is_none() {
        return Err(erreur_descripteur(
            fichier,
            Some(1),
            Some(1),
            "racine ncs-package absente",
        ));
    }
    if !name {
        return Err(erreur_descripteur(
            fichier,
            None,
            None,
            "élément name absent",
        ));
    }
    composants.retain(|c| !c.nom.is_empty());
    Ok(MetaDescripteur {
        version,
        dependances,
        composants,
    })
}

fn terminer_texte(
    chemin: &[String],
    contenu: &str,
    version: &mut Option<String>,
    dependances: &mut Vec<String>,
    composants: &mut [ComposantPaquet],
) {
    let valeur = contenu.trim();
    match chemin
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["ncs-package", "package-version"] => *version = Some(valeur.to_owned()),
        ["ncs-package", "required-package", "name"] if !dependances.iter().any(|v| v == valeur) => {
            dependances.push(valeur.to_owned())
        }
        ["ncs-package", "component", "name"] => {
            if let Some(c) = composants.last_mut() {
                c.nom = valeur.to_owned();
            }
        }
        [
            "ncs-package",
            "component",
            "application",
            "python-class-name",
        ] => {
            if let Some(c) = composants.last_mut() {
                c.genre = GenreComposant::Python;
                c.classe_python = Some(valeur.to_owned());
            }
        }
        _ => {}
    }
}

fn trouver_cycle(restants: &BTreeSet<String>, paquets: &BTreeMap<String, Paquet>) -> Vec<String> {
    fn visite(
        nom: &str,
        paquets: &BTreeMap<String, Paquet>,
        etats: &mut HashMap<String, u8>,
        chemin: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        etats.insert(nom.to_owned(), 1);
        chemin.push(nom.to_owned());
        if let Some(paquet) = paquets.get(nom) {
            for dep in &paquet.dependances {
                if !paquets.contains_key(dep) {
                    continue;
                }
                match etats.get(dep).copied().unwrap_or(0) {
                    0 => {
                        if let Some(cycle) = visite(dep, paquets, etats, chemin) {
                            return Some(cycle);
                        }
                    }
                    1 => {
                        let index = chemin.iter().position(|n| n == dep).unwrap_or(0);
                        let mut cycle = chemin[index..].to_vec();
                        if let Some((i, _)) =
                            cycle.iter().enumerate().min_by_key(|(_, n)| n.as_bytes())
                        {
                            cycle.rotate_left(i);
                        }
                        return Some(cycle);
                    }
                    _ => {}
                }
            }
        }
        chemin.pop();
        etats.insert(nom.to_owned(), 2);
        None
    }
    let mut etats = HashMap::new();
    let mut chemin = Vec::new();
    for nom in restants {
        if etats.get(nom).copied().unwrap_or(0) == 0
            && let Some(cycle) = visite(nom, paquets, &mut etats, &mut chemin)
        {
            return cycle;
        }
    }
    Vec::new()
}

// =================================================================================================
// J6 (contrat de WP601, corps de WP611) : chargement complet, composants, archives, rechargement.
//
// Tout ce qui précède dans ce fichier est le chargeur minimal de J3 et **ne change pas** : les
// tests de `tests/chargeur_j3.rs` compilent toujours. Les types ci-dessous sont nouveaux ; deux noms
// existent aussi dans `meta_paquet` : `GenreComposant` (J3, ici : deux valeurs ; J6, dans
// `meta_paquet` : les quatre types d'un composant). Aucun ne remplace l'autre.
// =================================================================================================

/// Taille maximale d'un fichier de paquet lu par le chargeur (YANG, template, métadonnées) : 8 Mio. Le
/// chargeur lit toujours par `take(TAILLE_MAX_FICHIER_PAQUET + 1)` : s'il obtient un octet de plus que
/// la borne, il rend `LimiteDepassee` (jamais une lecture sans borne, même si le fichier grandit entre
/// le contrôle et la lecture).
pub const TAILLE_MAX_FICHIER_PAQUET: u64 = 8 * 1024 * 1024;

/// Limites appliquées à l'ouverture d'une archive (`.tar`, `.tar.gz`, `.tgz`). Une archive est une
/// donnée externe : aucun chemin, taille ou nombre annoncé n'est utilisé avant d'avoir été borné
/// (`BRIEF-TEST-7`). Au-delà d'une limite : `ArchiveInvalide` ou `LimiteDepassee`.
///
/// ```
/// use nos_compat::chargeur::LimitesArchive;
///
/// let l = LimitesArchive::default();
/// assert_eq!(l.fichiers_max, 10_000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitesArchive {
    /// Taille totale décompressée au plus, en octets (défaut 512 Mio).
    pub taille_totale_max: u64,
    /// Taille d'un fichier au plus, en octets (défaut 128 Mio).
    pub taille_fichier_max: u64,
    /// Nombre d'entrées au plus (défaut 10 000).
    pub fichiers_max: u32,
    /// Rapport taille décompressée / taille compressée au plus (défaut 100) : garde contre la bombe de
    /// décompression.
    pub rapport_compression_max: u32,
    /// Profondeur d'un chemin au plus (défaut 32 composants).
    pub profondeur_max: u32,
}

impl Default for LimitesArchive {
    /// Valeurs du contrat (voir la documentation du type). Fonction écrite.
    fn default() -> LimitesArchive {
        LimitesArchive {
            taille_totale_max: 512 * 1024 * 1024,
            taille_fichier_max: 128 * 1024 * 1024,
            fichiers_max: 10_000,
            rapport_compression_max: 100,
            profondeur_max: 32,
        }
    }
}

/// Réglages du [`Chargeur`] (`Default` : version NSO émulée 6.1.21).
///
/// ```
/// use nos_compat::chargeur::ConfigChargeur;
///
/// let c = ConfigChargeur::default();
/// assert_eq!(c.version_ncs_emulee, "6.1.21");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigChargeur {
    /// Version de NSO émulée (`BRIEF-PROD-8`), comparée à `ncs-min-version` / `ncs-max-version` et
    /// exposée à Python (`__nos_compat__`). Défaut `6.1.21`, réglable.
    pub version_ncs_emulee: String,
    /// Répertoire d'état : les archives y sont extraites (jamais à côté de l'archive), sous
    /// `<état>/paquets/<nom-d-archive>/`. Défaut `nos-etat`.
    pub repertoire_etat: PathBuf,
    /// Limites d'ouverture des archives.
    pub limites_archive: LimitesArchive,
    /// Dossier des modèles `ncs` compatibles (`SourceModelesNcs::depuis_dossier`) ; `None` :
    /// `SourceModelesNcs::depuis_environnement`.
    pub modeles_ncs: Option<PathBuf>,
}

impl Default for ConfigChargeur {
    /// 6.1.21, `nos-etat`, limites par défaut, modèles `ncs` pris dans l'environnement. Fonction
    /// écrite.
    fn default() -> ConfigChargeur {
        ConfigChargeur {
            version_ncs_emulee: "6.1.21".to_owned(),
            repertoire_etat: PathBuf::from("nos-etat"),
            limites_archive: LimitesArchive::default(),
            modeles_ncs: None,
        }
    }
}

/// Statut d'un paquet (`oper-status` de NSO, `NSO-PKG-META-08`).
///
/// ```
/// assert_eq!(nos_compat::chargeur::StatutPaquet::Actif.texte(), "actif");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatutPaquet {
    /// Chargé : modèles, templates et composants pris en charge sont en service.
    Actif,
    /// En erreur : l'erreur est dans `EtatPaquet::erreur` ; les autres paquets ne sont pas touchés.
    Erreur,
}

impl StatutPaquet {
    /// Texte stable de `paquets lister` : `actif`, `erreur`. Fonction écrite.
    pub fn texte(self) -> &'static str {
        match self {
            StatutPaquet::Actif => "actif",
            StatutPaquet::Erreur => "erreur",
        }
    }
}

/// Statut d'un composant dans un paquet.
///
/// ```
/// assert_eq!(nos_compat::chargeur::StatutComposant::NedSansProfil.texte(), "ned-sans-profil");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatutComposant {
    /// Pris en charge : classe Python à démarrer, NED NETCONF associé à un profil, `upgrade` reconnu.
    Actif,
    /// Erreur propre au composant.
    Erreur,
    /// Genre non pris en charge (Java, `ned` CLI, générique, SNMP) : `ComposantNonSupporte`.
    NonSupporte,
    /// `ned` NETCONF sans profil associé : `NedSansProfil`.
    NedSansProfil,
}

impl StatutComposant {
    /// Texte stable de `paquets lister` : `actif`, `erreur`, `non-supporte`, `ned-sans-profil`.
    /// Fonction écrite.
    pub fn texte(self) -> &'static str {
        match self {
            StatutComposant::Actif => "actif",
            StatutComposant::Erreur => "erreur",
            StatutComposant::NonSupporte => "non-supporte",
            StatutComposant::NedSansProfil => "ned-sans-profil",
        }
    }
}

/// État d'un composant d'un paquet chargé (`show packages`, `NSO-PKG-META-08`).
///
/// ```
/// use nos_compat::chargeur::{EtatComposant, StatutComposant};
///
/// # fn exemple(e: &EtatComposant) {
/// if e.statut == StatutComposant::Actif {
///     println!("{} {}", e.nom, e.genre.etiquette());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatComposant {
    /// Nom du composant.
    pub nom: String,
    /// Type du composant et ses données (genre, langage, classe).
    pub genre: crate::meta_paquet::GenreComposant,
    /// Classe Python pour une application Python ; texte `espace-de-noms:nom` du `ned-id` pour un NED
    /// NETCONF ; `None` sinon. C'est la colonne « classe » de `paquets lister`.
    pub classe: Option<String>,
    /// Statut.
    pub statut: StatutComposant,
    /// Profil `nos-connect` associé (NED NETCONF), si `associer_ned_id` en a donné un.
    pub profil: Option<String>,
    /// Erreur du composant (`ComposantNonSupporte`, `NedSansProfil`...), si le statut n'est pas `Actif`.
    pub erreur: Option<ErreurCompat>,
}

/// État d'un paquet : tout ce que `paquets lister` affiche. Équivalent de `show packages` (nom,
/// version, `oper-status`, composants : `NSO-PKG-META-08`, `NSO-DEVICE-NEDID-02`).
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::chargeur::{EtatPaquet, StatutPaquet};
///
/// let e = EtatPaquet {
///     nom: "l3vpn".to_owned(),
///     version: "1.0".to_owned(),
///     origine: PathBuf::from("/var/ncs/packages/l3vpn"),
///     statut: StatutPaquet::Actif,
///     erreur: None,
///     avertissements: Vec::new(),
///     composants: Vec::new(),
///     vm: None,
/// };
/// assert!(e.erreur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatPaquet {
    /// Nom du paquet (celui des métadonnées ; en cas d'échec de lecture : le nom du dossier).
    pub nom: String,
    /// `package-version`, en texte ; vide si les métadonnées sont illisibles.
    pub version: String,
    /// Dossier ou archive d'où vient le paquet, tel que donné au chargement.
    pub origine: PathBuf,
    /// Statut.
    pub statut: StatutPaquet,
    /// Erreur du paquet (jamais plusieurs : la première rencontrée dans l'ordre du contrat).
    pub erreur: Option<ErreurCompat>,
    /// Avertissements (`multiprocessing` ramené à `threading`, nom d'archive incohérent, retrait
    /// forcé...), un texte par avertissement, dans l'ordre où ils ont été produits.
    pub avertissements: Vec<String>,
    /// Composants, dans l'ordre du fichier.
    pub composants: Vec<EtatComposant>,
    /// Nom de la VM Python qui sert ce paquet, s'il en a une.
    pub vm: Option<String>,
}

/// Un paquet chargé : son état, ses métadonnées et son contenu J3 (dossier, modèles, templates).
/// Un paquet en erreur n'a ni `meta` ni `paquet` si la lecture a échoué plus tôt.
///
/// ```
/// # fn exemple(p: &nos_compat::chargeur::PaquetCharge) {
/// println!("{}", p.etat.nom);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaquetCharge {
    /// État affichable.
    pub etat: EtatPaquet,
    /// Métadonnées lues par `meta_paquet::lire_repertoire_paquet`.
    pub meta: Option<crate::meta_paquet::MetaPaquet>,
    /// Contenu du paquet : dossier (extrait si archive), `src/yang/`, `templates/`.
    pub paquet: Option<Paquet>,
}

/// L'ensemble des paquets chargés : **un instantané immuable**, publié d'un coup par `charger` et
/// `recharger` ; une transaction qui l'a pris le garde jusqu'à sa fin (`recharger_template_modifie`).
///
/// ```no_run
/// # fn exemple(e: &nos_compat::chargeur::EnsemblePaquets) {
/// for p in &e.paquets {
///     println!("{} {}", p.etat.nom, p.etat.statut.texte());
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct EnsemblePaquets {
    /// Les paquets **dans l'ordre de chargement** : un paquet vient après ceux qu'il requiert, à égalité
    /// le plus petit nom d'abord (règle de J3, `ordonner`) ; stable d'un lancement à l'autre. Les paquets
    /// en erreur sont en fin, triés par nom.
    pub paquets: Vec<PaquetCharge>,
    /// Contexte YANG compilé : modèles `ncs` compatibles puis `src/yang/` de chaque paquet actif.
    /// `None` : aucun paquet actif.
    pub contexte_yang: Option<std::sync::Arc<nos_yang::contexte::ContexteYang>>,
    /// Version de NSO émulée avec laquelle l'ensemble a été validé.
    pub version_ncs_emulee: String,
}

impl std::fmt::Debug for EnsemblePaquets {
    /// Les noms et statuts des paquets seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let noms: Vec<(&str, StatutPaquet)> = self
            .paquets
            .iter()
            .map(|p| (p.etat.nom.as_str(), p.etat.statut))
            .collect();
        f.debug_struct("EnsemblePaquets")
            .field("paquets", &noms)
            .field("version_ncs_emulee", &self.version_ncs_emulee)
            .finish()
    }
}

/// Ce que le serveur sait des instances de service, que le chargeur ignore (M7) : par paquet, les
/// identifiants des instances. Sert à refuser le retrait d'un paquet qui a des instances
/// (`NSO-PKG-CHARGEMENT-06`).
///
/// ```
/// use nos_compat::chargeur::OptionsRechargement;
///
/// let o = OptionsRechargement::default();
/// assert!(!o.forcer && o.instances_par_paquet.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OptionsRechargement {
    /// `--forcer` : passe outre le refus de retrait d'un paquet qui a des instances (un avertissement
    /// est écrit). Ne passe **jamais** outre `SchemaModifie`.
    pub forcer: bool,
    /// Instances de service par nom de paquet (identifiants texte), renseigné par le serveur à partir
    /// de la mémoire de service.
    pub instances_par_paquet: BTreeMap<String, Vec<String>>,
}

/// Résultat d'un paquet dans un rechargement : `<nom> : true|false` de `packages reload`
/// (`NSO-PKG-CHARGEMENT-04`).
///
/// ```
/// use nos_compat::chargeur::ResultatPaquet;
///
/// let r = ResultatPaquet { nom: "p".to_owned(), ok: true, erreur: None };
/// assert!(r.ok);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatPaquet {
    /// Nom du paquet.
    pub nom: String,
    /// Vrai : le paquet est chargé (nouveau, inchangé ou modifié). Faux : en erreur.
    pub ok: bool,
    /// Erreur, quand `ok` est faux.
    pub erreur: Option<ErreurCompat>,
}

/// Rapport d'un rechargement **publié** (un rechargement refusé rend une erreur, pas un rapport). Les
/// listes de noms sont triées.
///
/// Un paquet devenu invalide pendant que d'autres changent n'est pas un refus : le rechargement est
/// **tout ou rien**, donc l'ancien ensemble reste en service, rien n'est publié, et le rapport est
/// rendu avec `publie = false`, `ok = false` pour ce paquet et l'erreur (`NSO-PKG-CHARGEMENT-03`).
///
/// ```
/// use nos_compat::chargeur::RapportRechargement;
///
/// assert!(!RapportRechargement::default().publie);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RapportRechargement {
    /// `true` : le nouvel ensemble a remplacé l'ancien. `false` : l'ancien reste (paquet invalide).
    pub publie: bool,
    /// Un résultat par paquet connu (ancien ou nouveau), trié par nom.
    pub resultats: Vec<ResultatPaquet>,
    /// Paquets ajoutés.
    pub ajoutes: Vec<String>,
    /// Paquets retirés.
    pub retires: Vec<String>,
    /// Paquets dont le contenu a changé (comparaison d'octets ou `DefaultHasher`, sans nouvelle
    /// dépendance).
    pub modifies: Vec<String>,
    /// Paquets identiques : **non relancés**.
    pub inchanges: Vec<String>,
    /// Paquets en erreur avec leur erreur.
    pub en_erreur: Vec<(String, ErreurCompat)>,
    /// Avertissements (retrait forcé d'un paquet qui avait des instances, ...).
    pub avertissements: Vec<String>,
    /// VM à lancer (nouvelle VM).
    pub vm_a_lancer: Vec<String>,
    /// VM à arrêter (plus aucun paquet).
    pub vm_a_arreter: Vec<String>,
    /// VM à relancer : celles des paquets ajoutés à une VM existante, modifiés (code Python changé) ou
    /// retirés d'une VM qui continue, et seulement celles-là (`NSO-PYAPI-VM-03`).
    pub vm_a_relancer: Vec<String>,
}

type ContenuPaquet = Vec<(String, u64)>;
type EmpreintesPaquets = BTreeMap<String, ContenuPaquet>;
type EmpreintesSchemas = BTreeMap<(String, String), u64>;

/// Le chargeur complet de J6 : charge un ou plusieurs répertoires ou archives de paquets, résout
/// dépendances et versions, décrit les VM Python et recharge en **tout ou rien**.
///
/// Ne lance aucun processus (les VM sont décrites, pas lancées : WP612), n'écrit **jamais** dans les
/// répertoires de paquets (seulement dans le répertoire d'état), n'ouvre jamais un fichier compilé
/// (`load-dir/*.fxs`, `*.ccl`, `ncsc-out/`, `private-jar/`, `shared-jar/` : `BRIEF-JUR-1`) et
/// n'exécute aucun composant Java.
///
/// `Chargeur` est `Send + Sync` : le serveur le partage ; `charger` et `recharger` s'excluent entre
/// eux ; `etat`, `definitions_vm` et `ensemble` ne bloquent pas.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_compat::chargeur::{Chargeur, ConfigChargeur, OptionsRechargement};
///
/// # async fn exemple() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let chargeur = Chargeur::nouveau(ConfigChargeur::default());
/// let ensemble = chargeur.charger(&[PathBuf::from("/var/ncs/packages")]).await?;
/// println!("{} paquets", ensemble.paquets.len());
/// let rapport = chargeur.recharger(&OptionsRechargement::default()).await?;
/// println!("{} ajouté(s)", rapport.ajoutes.len());
/// # Ok(()) }
/// ```
pub struct Chargeur {
    config: ConfigChargeur,
    ned_vers_profil: std::sync::RwLock<BTreeMap<crate::meta_paquet::IdentiteNed, String>>,
    chemins: std::sync::RwLock<Vec<PathBuf>>,
    courant: std::sync::RwLock<Option<std::sync::Arc<EnsemblePaquets>>>,
    empreintes_contenu: std::sync::RwLock<EmpreintesPaquets>,
    schemas_contenu: std::sync::RwLock<EmpreintesSchemas>,
}

impl Chargeur {
    /// Chargeur vide : aucun chemin, aucune association de NED. Fonction écrite.
    ///
    /// ```no_run
    /// use nos_compat::chargeur::{Chargeur, ConfigChargeur};
    ///
    /// let c = Chargeur::nouveau(ConfigChargeur::default());
    /// assert!(c.etat().is_empty());
    /// ```
    pub fn nouveau(config: ConfigChargeur) -> Chargeur {
        Chargeur {
            config,
            ned_vers_profil: std::sync::RwLock::new(BTreeMap::new()),
            chemins: std::sync::RwLock::new(Vec::new()),
            courant: std::sync::RwLock::new(None),
            empreintes_contenu: std::sync::RwLock::new(BTreeMap::new()),
            schemas_contenu: std::sync::RwLock::new(BTreeMap::new()),
        }
    }

    /// Les réglages. Fonction écrite.
    ///
    /// ```
    /// # use nos_compat::chargeur::{Chargeur, ConfigChargeur};
    /// let c = Chargeur::nouveau(ConfigChargeur::default());
    /// assert_eq!(c.config().version_ncs_emulee, "6.1.21");
    /// ```
    pub fn config(&self) -> &ConfigChargeur {
        &self.config
    }

    fn sauver_contenu(&self, ensemble: &EnsemblePaquets) -> Result<(), ErreurCompat> {
        let mut empreintes = BTreeMap::new();
        let mut schemas = BTreeMap::new();
        for p in &ensemble.paquets {
            let contenu = empreinte_paquet(p)?;
            let index_contenu: BTreeMap<_, _> = contenu
                .iter()
                .map(|(chemin, empreinte)| (chemin.as_str(), *empreinte))
                .collect();
            if let Some(q) = &p.paquet {
                for f in q.modeles_yang() {
                    if let Some(nom) = f.file_stem() {
                        let chemin = f.to_string_lossy();
                        if let Some(empreinte) = index_contenu.get(chemin.as_ref()) {
                            schemas.insert(
                                (p.etat.nom.clone(), nom.to_string_lossy().into_owned()),
                                *empreinte,
                            );
                        }
                    }
                }
            }
            empreintes.insert(p.etat.nom.clone(), contenu);
        }
        *self
            .empreintes_contenu
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = empreintes;
        *self
            .schemas_contenu
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = schemas;
        Ok(())
    }

    /// Associe un `ned-id` NSO à un profil `nos-connect` (option B du contrat : une table de la
    /// configuration du serveur, appliquée par WP618 **avant** `charger` ; réversible,
    /// `NSO-PKG-NEDID-01`, `BRIEF-PROD-3`). Sans association, un composant `ned` NETCONF est
    /// `NedSansProfil`. Une seconde association du même `ned-id` remplace la première.
    ///
    /// ```no_run
    /// use nos_compat::chargeur::{Chargeur, ConfigChargeur};
    /// use nos_compat::meta_paquet::IdentiteNed;
    ///
    /// let c = Chargeur::nouveau(ConfigChargeur::default());
    /// c.associer_ned_id(IdentiteNed::nouveau("urn:exemple:ned", "ned-reseau"), "netconf-standard");
    /// ```
    pub fn associer_ned_id(&self, ned_id: crate::meta_paquet::IdentiteNed, profil: &str) {
        self.ned_vers_profil
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ned_id, profil.to_owned());
    }

    /// Charge les chemins donnés (chaque chemin est un **répertoire de paquets** dont les
    /// sous-dossiers sont des paquets, ou un **paquet** lui-même, ou une **archive** `.tar`, `.tar.gz`,
    /// `.tgz`) et publie l'ensemble d'un coup. Retient les chemins pour `recharger`.
    ///
    /// **Fichiers de paquet** (YANG, templates, métadonnées, `python/`) : seuls les fichiers
    /// **ordinaires** sont lus (`symlink_metadata`, puis contrôle du type sur le fichier ouvert) ; un
    /// lien, un tube nommé ou un périphérique est refusé (`FichierNonOrdinaire`) ; chaque lecture est
    /// bornée par `take(TAILLE_MAX_FICHIER_PAQUET + 1)`. Dans un paquet **en dossier**, un lien
    /// symbolique de `src/yang`, de `templates` ou de `python/` est résolu : s'il sort du dossier du
    /// paquet, `LienHorsPaquet` ; s'il reste dedans il est suivi, au plus `fichiers_max` entrées et sans
    /// visiter deux fois la même cible (une boucle de liens est une `LimiteDepassee`).
    ///
    /// **Archives** : refus de chemins absolus, de `..`, de **tous** les liens (symboliques **et
    /// physiques**), des fichiers spéciaux, des droits `setuid`, `setgid` et `sticky`, et des **entrées en
    /// double** (même chemin deux fois). Extraction dans un dossier **temporaire** du répertoire d'état
    /// (`<état>/paquets/.<nom>.tmp-<n>`, créé à neuf), fichiers créés en `create_new` (aucun lien suivi),
    /// droits normalisés (`0644`, `0755` pour les dossiers) ; une fois l'archive entièrement acceptée, le
    /// dossier temporaire est **renommé** en `<état>/paquets/<nom>` (l'ancien est déplacé d'abord puis
    /// supprimé) ; en cas d'erreur, le temporaire est supprimé et rien n'est publié.
    ///
    /// Étapes : lister chaque entrée → extraire les archives sous le répertoire d'état (chemins
    /// absolus, `..`, liens, fichiers spéciaux refusés ; limites de `LimitesArchive`) → lire les
    /// métadonnées (`meta_paquet`) → repérer les doublons (`PaquetDuplique`, aucun des deux chargé) →
    /// trier selon `required-package` → pour chaque paquet : versions et dépendances, `src/yang/`
    /// compilé dans un nouveau contexte M1, templates (J3), classement des composants → regrouper les
    /// VM → publier.
    ///
    /// Une erreur **d'un paquet** (métadonnées, version, dépendance, composant, YANG) n'arrête pas les
    /// autres : le paquet est en `StatutPaquet::Erreur` dans l'ensemble. Seules les erreurs qui
    /// concernent le chemin lui-même sont rendues ici.
    ///
    /// # Erreurs
    ///
    /// `PaquetIntrouvable` (chemin absent), `Io`, `ArchiveInvalide`, `LimiteDepassee` (archive
    /// hostile : l'archive seule est écartée si les autres chemins sont valides, sinon l'erreur est
    /// rendue), `Yang` (contexte `ncs` illisible).
    ///
    /// ```no_run
    /// # use std::path::PathBuf;
    /// # async fn exemple(c: &nos_compat::chargeur::Chargeur) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let _ensemble = c.charger(&[PathBuf::from("/var/ncs/packages")]).await?;
    /// # Ok(()) }
    /// ```
    pub async fn charger(
        &self,
        chemins: &[PathBuf],
    ) -> Result<std::sync::Arc<EnsemblePaquets>, ErreurCompat> {
        let prepare = self.preparer(chemins, false, &mut Vec::new())?;
        self.sauver_contenu(&prepare)?;
        *self
            .chemins
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = chemins.to_vec();
        *self
            .courant
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prepare.clone());
        Ok(prepare)
    }

    /// Recharge les chemins retenus (`packages reload`) : **tout ou rien**. Prépare un nouvel
    /// ensemble à côté de l'ancien, le compare (ajouts, retraits, modifications par contenu), refuse
    /// ce qui doit l'être, puis l'échange d'un coup. L'ancien ensemble reste utilisable pendant toute
    /// l'opération et après un échec.
    ///
    /// Refus (`RechargementRefuse`) : un module YANG **déjà chargé** dont le texte change
    /// (`SchemaModifie` : la mise à jour de schéma est le travail de J8) ; le retrait d'un paquet dont
    /// `instances_par_paquet` liste des instances, sauf `forcer` (`RetraitAvecInstances`, avertissement
    /// avec `forcer`). L'ajout d'un paquet et le changement de templates ou de code Python sont acceptés.
    /// Un paquet devenu invalide donne `publie = false` (voir [`RapportRechargement`]). Dans
    /// `RetraitAvecInstances`, la liste d'instances est bornée (10 premières, 128 octets chacune,
    /// `total` donné).
    ///
    /// **Publication au registre** : après un `recharger` réussi, WP618 remplace le rappel externe de
    /// chaque point concerné par `RegistreServicePoint::remplacer_rappel_externe` (échange **atomique**,
    /// sans trou) ; il ne fait jamais « retirer puis enregistrer ».
    ///
    /// # Erreurs
    ///
    /// `RechargementRefuse`, `PaquetIntrouvable` (le répertoire a disparu : ancien ensemble intact),
    /// `Io`, et celles de `charger`. `PaquetIntrouvable` aussi si `charger` n'a jamais été appelé.
    ///
    /// ```no_run
    /// # use nos_compat::chargeur::{Chargeur, OptionsRechargement};
    /// # async fn exemple(c: &Chargeur) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let rapport = c.recharger(&OptionsRechargement::default()).await?;
    /// for r in &rapport.resultats {
    ///     println!("{} : {}", r.nom, r.ok);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn recharger(
        &self,
        options: &OptionsRechargement,
    ) -> Result<RapportRechargement, ErreurCompat> {
        let chemins = self
            .chemins
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if chemins.is_empty() {
            return Err(ErreurCompat::PaquetIntrouvable {
                dossier: PathBuf::new(),
            });
        }
        let ancien = self
            .ensemble()
            .ok_or_else(|| ErreurCompat::PaquetIntrouvable {
                dossier: PathBuf::new(),
            })?;
        let mut snapshots = NettoyeurSnapshots {
            chemins: Vec::new(),
            conserver: false,
        };
        let nouveau = self.preparer(&chemins, true, &mut snapshots.chemins)?;
        let anciennes_empreintes = self
            .empreintes_contenu
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let anciennes_schemas = self
            .schemas_contenu
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut rapport = comparer_ensembles(&ancien, &nouveau, &anciennes_empreintes)?;
        if let Some((paquet, module)) = schema_modifie(&nouveau, &anciennes_schemas)? {
            return Err(ErreurCompat::RechargementRefuse {
                raison: crate::erreurs::RaisonRechargement::SchemaModifie { paquet, module },
            });
        }
        for nom in &rapport.retires {
            if let Some(instances) = options
                .instances_par_paquet
                .get(nom)
                .filter(|v| !v.is_empty())
            {
                if !options.forcer {
                    let mut instances = instances.clone();
                    instances.sort();
                    let total = instances.len();
                    instances.truncate(10);
                    for i in &mut instances {
                        *i = tronquer_texte(i, 128);
                    }
                    return Err(ErreurCompat::RechargementRefuse {
                        raison: crate::erreurs::RaisonRechargement::RetraitAvecInstances {
                            paquet: nom.clone(),
                            total,
                            instances,
                        },
                    });
                }
                rapport.avertissements.push(format!(
                    "retrait forcé de {nom} avec {} instance(s)",
                    instances.len()
                ));
            }
        }
        if nouveau
            .paquets
            .iter()
            .any(|p| p.etat.statut == StatutPaquet::Erreur)
        {
            rapport.publie = false;
            let mut par_nom = BTreeMap::new();
            for p in &ancien.paquets {
                par_nom.insert(
                    p.etat.nom.clone(),
                    ResultatPaquet {
                        nom: p.etat.nom.clone(),
                        ok: true,
                        erreur: None,
                    },
                );
            }
            for p in &nouveau.paquets {
                par_nom.insert(
                    p.etat.nom.clone(),
                    ResultatPaquet {
                        nom: p.etat.nom.clone(),
                        ok: p.etat.statut == StatutPaquet::Actif,
                        erreur: p.etat.erreur.clone(),
                    },
                );
            }
            rapport.resultats = par_nom.into_values().collect();
            rapport.en_erreur = nouveau
                .paquets
                .iter()
                .filter(|p| p.etat.statut == StatutPaquet::Erreur)
                .map(|p| {
                    (
                        p.etat.nom.clone(),
                        p.etat
                            .erreur
                            .clone()
                            .unwrap_or_else(|| ErreurCompat::ArchiveInvalide {
                                fichier: p.etat.origine.clone(),
                                raison: "paquet invalide".to_owned(),
                            }),
                    )
                })
                .collect();
            rapport.en_erreur.sort_by(|a, b| a.0.cmp(&b.0));
            rapport.resultats.sort_by(|a, b| a.nom.cmp(&b.nom));
            rapport.resultats.dedup_by(|a, b| a.nom == b.nom);
            return Ok(rapport);
        }
        rapport.publie = true;
        rapport.resultats = nouveau
            .paquets
            .iter()
            .map(|p| ResultatPaquet {
                nom: p.etat.nom.clone(),
                ok: p.etat.statut == StatutPaquet::Actif,
                erreur: p.etat.erreur.clone(),
            })
            .collect();
        self.sauver_contenu(&nouveau)?;
        calculer_vms(&ancien, &nouveau, &mut rapport);
        *self
            .courant
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(nouveau);
        snapshots.conserver = true;
        Ok(rapport)
    }

    /// L'ensemble courant, s'il y en a un (instantané : un `Arc`). Fonction rapide.
    ///
    /// ```
    /// # use nos_compat::chargeur::{Chargeur, ConfigChargeur};
    /// let c = Chargeur::nouveau(ConfigChargeur::default());
    /// assert!(c.ensemble().is_none());
    /// ```
    pub fn ensemble(&self) -> Option<std::sync::Arc<EnsemblePaquets>> {
        self.courant
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// L'état de chaque paquet, trié par nom (`paquets lister`). Vide avant le premier `charger`.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_compat::chargeur::Chargeur) {
    /// for p in c.etat() {
    ///     println!("{} {}", p.nom, p.statut.texte());
    /// }
    /// # }
    /// ```
    pub fn etat(&self) -> Vec<EtatPaquet> {
        let mut e: Vec<EtatPaquet> = self
            .ensemble()
            .map(|x| x.paquets.iter().map(|p| p.etat.clone()).collect())
            .unwrap_or_default();
        e.sort_by(|a: &EtatPaquet, b| a.nom.cmp(&b.nom));
        e
    }

    /// Les VM Python à lancer pour l'ensemble courant, triées par nom : une par `vm-name` (ou par
    /// paquet sans `vm-name`) pour les paquets **actifs** qui ont un dossier `python/` et un composant
    /// `application` Python (`NSO-PYAPI-VM-01`, `-03`). `PYTHONPATH` = dossier `python/` de chaque
    /// paquet de la VM, puis ceux des paquets requis qui en ont un (`NSO-PYAPI-VM-02`) ; `multiprocessing`
    /// est ramené à `Threading` avec un avertissement dans `EtatPaquet::avertissements`. Un paquet
    /// sans `python/` (template seul) n'a aucune VM. Le chargeur ne dépend pas du pont : il ne fait que
    /// décrire.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_compat::chargeur::Chargeur) {
    /// for vm in c.definitions_vm() {
    ///     println!("{} : {:?}", vm.nom, vm.paquets);
    /// }
    /// # }
    /// ```
    pub fn definitions_vm(&self) -> Vec<crate::python_pont::DefinitionVm> {
        construire_definitions_vm(self.ensemble().as_deref())
    }
}

fn io_compat(path: &Path, e: std::io::Error) -> ErreurCompat {
    ErreurCompat::Io {
        chemin: path.to_path_buf(),
        message: e.to_string(),
    }
}

fn lire_fichier_paquet(path: &Path) -> Result<Vec<u8>, ErreurCompat> {
    let metadata = fs::metadata(path).map_err(|e| io_compat(path, e))?;
    if !metadata.is_file() {
        return Err(ErreurCompat::FichierNonOrdinaire {
            fichier: path.to_path_buf(),
        });
    }
    if metadata.len() > TAILLE_MAX_FICHIER_PAQUET {
        return Err(ErreurCompat::LimiteDepassee {
            fichier: path.to_path_buf(),
            limite: "taille-fichier".to_owned(),
            maximum: TAILLE_MAX_FICHIER_PAQUET,
        });
    }
    let file = fs::File::open(path).map_err(|e| io_compat(path, e))?;
    let mut bytes = Vec::new();
    std::io::Read::take(file, TAILLE_MAX_FICHIER_PAQUET.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_compat(path, e))?;
    if bytes.len() as u64 > TAILLE_MAX_FICHIER_PAQUET {
        return Err(ErreurCompat::LimiteDepassee {
            fichier: path.to_path_buf(),
            limite: "taille-fichier".to_owned(),
            maximum: TAILLE_MAX_FICHIER_PAQUET,
        });
    }
    Ok(bytes)
}

fn empreinte_octets(octets: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    octets.hash(&mut hasher);
    hasher.finish()
}

fn empreinte_fichier(path: &Path) -> Result<u64, ErreurCompat> {
    Ok(empreinte_octets(&lire_fichier_paquet(path)?))
}

fn charge_erreur(path: &Path, erreur: ErreurCompat) -> PaquetCharge {
    let nom = path
        .file_name()
        .and_then(|x| x.to_str())
        .unwrap_or("inconnu")
        .to_owned();
    PaquetCharge {
        etat: EtatPaquet {
            nom,
            version: String::new(),
            origine: path.to_path_buf(),
            statut: StatutPaquet::Erreur,
            erreur: Some(erreur),
            avertissements: Vec::new(),
            composants: Vec::new(),
            vm: None,
        },
        meta: None,
        paquet: None,
    }
}

fn verifier_bornes_paquet(dir: &Path) -> Result<(), ErreurCompat> {
    for rel in ["package-meta-data.xml", "src/yang", "templates", "python"] {
        let p = dir.join(rel);
        let md = match fs::symlink_metadata(&p) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_compat(&p, e)),
        };
        if md.file_type().is_symlink() {
            let cible = fs::canonicalize(&p).map_err(|e| io_compat(&p, e))?;
            let racine = fs::canonicalize(dir).map_err(|e| io_compat(dir, e))?;
            if !cible.starts_with(racine) {
                return Err(ErreurCompat::LienHorsPaquet { chemin: p });
            }
        }
    }
    let mut count = 0usize;
    parcourir_fichiers(&dir.join("src/yang"), &mut count, &mut |p| {
        let m = fs::symlink_metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.file_type().is_file() && !m.file_type().is_symlink() {
            return Err(ErreurCompat::FichierNonOrdinaire {
                fichier: p.to_path_buf(),
            });
        }
        if m.len() > TAILLE_MAX_FICHIER_PAQUET {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: p.to_path_buf(),
                limite: "taille-fichier".to_owned(),
                maximum: TAILLE_MAX_FICHIER_PAQUET,
            });
        }
        Ok(())
    })?;
    parcourir_fichiers(&dir.join("templates"), &mut count, &mut |p| {
        let m = fs::metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.file_type().is_file() && !m.file_type().is_symlink() {
            return Err(ErreurCompat::FichierNonOrdinaire {
                fichier: p.to_path_buf(),
            });
        }
        if m.len() > TAILLE_MAX_FICHIER_PAQUET {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: p.to_path_buf(),
                limite: "taille-fichier".to_owned(),
                maximum: TAILLE_MAX_FICHIER_PAQUET,
            });
        }
        Ok(())
    })?;
    parcourir_fichiers(&dir.join("python"), &mut count, &mut |p| {
        let m = fs::metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.is_file() {
            return Err(ErreurCompat::FichierNonOrdinaire {
                fichier: p.to_path_buf(),
            });
        }
        if m.len() > TAILLE_MAX_FICHIER_PAQUET {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: p.to_path_buf(),
                limite: "taille-fichier".to_owned(),
                maximum: TAILLE_MAX_FICHIER_PAQUET,
            });
        }
        Ok(())
    })?;
    Ok(())
}

fn parcourir_fichiers<F>(dir: &Path, compte: &mut usize, f: &mut F) -> Result<(), ErreurCompat>
where
    F: FnMut(&Path) -> Result<(), ErreurCompat>,
{
    let Ok(racine) = fs::canonicalize(dir) else {
        return if !dir.exists() {
            Ok(())
        } else {
            Err(io_compat(dir, std::io::Error::other("racine inaccessible")))
        };
    };
    let mut vus = HashSet::new();
    let mut actifs = HashSet::new();
    let mut pile = vec![(dir.to_path_buf(), false)];
    while let Some((chemin, sortie)) = pile.pop() {
        let canon = fs::canonicalize(&chemin).map_err(|e| io_compat(&chemin, e))?;
        if !canon.starts_with(&racine) {
            return Err(ErreurCompat::LienHorsPaquet { chemin });
        }
        if sortie {
            actifs.remove(&canon);
            continue;
        }
        if actifs.contains(&canon) {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: chemin,
                limite: "boucle-liens".to_owned(),
                maximum: 10_000,
            });
        }
        if !vus.insert(canon.clone()) {
            continue;
        }
        actifs.insert(canon.clone());
        let rd = fs::read_dir(&canon).map_err(|e| io_compat(&canon, e))?;
        let mut entrees = Vec::new();
        for entree in rd {
            let entree = entree.map_err(|e| io_compat(&canon, e))?;
            *compte = compte.saturating_add(1);
            if *compte > 10_000 {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: entree.path(),
                    limite: "fichiers-paquet".to_owned(),
                    maximum: 10_000,
                });
            }
            entrees.push(entree.path());
        }
        entrees.sort();
        pile.push((canon.clone(), true));
        for entree in entrees.into_iter().rev() {
            let metadata = fs::symlink_metadata(&entree).map_err(|e| io_compat(&entree, e))?;
            if metadata.file_type().is_symlink() {
                let cible = fs::canonicalize(&entree).map_err(|e| io_compat(&entree, e))?;
                if !cible.starts_with(&racine) {
                    return Err(ErreurCompat::LienHorsPaquet { chemin: entree });
                }
                if fs::metadata(&cible)
                    .map_err(|e| io_compat(&entree, e))?
                    .is_dir()
                {
                    if actifs.contains(&cible) {
                        return Err(ErreurCompat::LimiteDepassee {
                            fichier: entree,
                            limite: "boucle-liens".to_owned(),
                            maximum: 10_000,
                        });
                    }
                    pile.push((cible, false));
                } else {
                    f(&entree)?;
                }
            } else if metadata.is_dir() {
                pile.push((entree, false));
            } else {
                f(&entree)?;
            }
        }
    }
    Ok(())
}

fn classer_composant(
    nom: &str,
    c: &crate::meta_paquet::Composant,
    table: &std::sync::RwLock<BTreeMap<crate::meta_paquet::IdentiteNed, String>>,
) -> (
    crate::meta_paquet::GenreComposant,
    Option<String>,
    StatutComposant,
    Option<String>,
    Option<ErreurCompat>,
) {
    use crate::meta_paquet::{GenreComposant as G, GenreNed, LangageApplication};
    match &c.genre {
        G::Application(a) if a.langage == LangageApplication::Python => (
            c.genre.clone(),
            Some(a.classe.clone()),
            StatutComposant::Actif,
            None,
            None,
        ),
        G::Upgrade(_) => (c.genre.clone(), None, StatutComposant::Actif, None, None),
        G::Ned(n) if n.genre == GenreNed::Netconf => {
            let id = n.ned_id.clone();
            if let Some(id) = id {
                let profil = table
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&id)
                    .cloned();
                match profil {
                    Some(p) => (
                        c.genre.clone(),
                        Some(id.to_string()),
                        StatutComposant::Actif,
                        Some(p),
                        None,
                    ),
                    None => {
                        let e = ErreurCompat::NedSansProfil {
                            paquet: nom.to_owned(),
                            ned_id: id.to_string(),
                        };
                        (
                            c.genre.clone(),
                            Some(id.to_string()),
                            StatutComposant::NedSansProfil,
                            None,
                            Some(e),
                        )
                    }
                }
            } else {
                let e = ErreurCompat::NedSansProfil {
                    paquet: nom.to_owned(),
                    ned_id: String::new(),
                };
                (
                    c.genre.clone(),
                    None,
                    StatutComposant::NedSansProfil,
                    None,
                    Some(e),
                )
            }
        }
        _ => {
            let genre = c.genre.etiquette().to_owned();
            let e = ErreurCompat::ComposantNonSupporte {
                paquet: nom.to_owned(),
                composant: c.nom.clone(),
                genre,
            };
            (
                c.genre.clone(),
                None,
                StatutComposant::NonSupporte,
                None,
                Some(e),
            )
        }
    }
}

fn compiler_contexte(
    ncs: &Option<PathBuf>,
    actifs: &[(String, crate::meta_paquet::MetaPaquet, Paquet)],
) -> Result<Option<std::sync::Arc<nos_yang::contexte::ContexteYang>>, ErreurCompat> {
    if actifs.is_empty() {
        return Ok(None);
    }
    let mut c = nos_yang::contexte::ConstructeurContexte::nouveau();
    if let Some(d) = ncs {
        c = crate::modeles_ncs::SourceModelesNcs::depuis_dossier(d)?.ajouter_au_constructeur(c)?;
    } else if let Some(s) = crate::modeles_ncs::SourceModelesNcs::depuis_environnement()? {
        c = s.ajouter_au_constructeur(c)?;
    }
    for (_, _, p) in actifs {
        for y in p.modeles_yang() {
            c = c.ajouter_fichier(y)?;
        }
    }
    Ok(Some(std::sync::Arc::new(c.compiler()?)))
}

fn valider_chemin_archive(path: &Path, profondeur: u32) -> Option<PathBuf> {
    if path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    let mut n = 0u32;
    for c in path.components() {
        match c {
            std::path::Component::Normal(x) => {
                n = n.saturating_add(1);
                if n > profondeur {
                    return None;
                }
                out.push(x)
            }
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}
fn archive_err(f: &Path, e: impl std::fmt::Display) -> ErreurCompat {
    archive_err_msg(f, &e.to_string())
}
fn archive_err_msg(f: &Path, s: &str) -> ErreurCompat {
    ErreurCompat::ArchiveInvalide {
        fichier: f.to_path_buf(),
        raison: s.to_owned(),
    }
}

fn rapport_compression_depasse(decompresse: u64, compresse: u64, maximum: u32) -> bool {
    if maximum == 0 {
        return decompresse > 0;
    }
    decompresse > compresse.saturating_mul(u64::from(maximum))
}

struct NettoyeurTemporaire(PathBuf);
impl Drop for NettoyeurTemporaire {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct NettoyeurSnapshots {
    chemins: Vec<PathBuf>,
    conserver: bool,
}

impl Drop for NettoyeurSnapshots {
    fn drop(&mut self) {
        if !self.conserver {
            for chemin in &self.chemins {
                let _ = fs::remove_dir_all(chemin);
            }
        }
    }
}

fn construire_definitions_vm(e: Option<&EnsemblePaquets>) -> Vec<crate::python_pont::DefinitionVm> {
    let Some(e) = e else { return Vec::new() };
    let mut groupe = BTreeMap::<String, crate::python_pont::DefinitionVm>::new();
    let par_paquet: BTreeMap<_, _> = e
        .paquets
        .iter()
        .map(|paquet| (paquet.etat.nom.as_str(), paquet))
        .collect();
    let mut paquets_ordonnes: Vec<_> = e.paquets.iter().collect();
    paquets_ordonnes.sort_by(|a, b| a.etat.nom.cmp(&b.etat.nom));
    for p in paquets_ordonnes {
        if p.etat.statut != StatutPaquet::Actif {
            continue;
        }
        let (Some(meta), Some(q)) = (&p.meta, &p.paquet) else {
            continue;
        };
        if !meta.composants.iter().any(|c| matches!(&c.genre,crate::meta_paquet::GenreComposant::Application(a) if a.langage==crate::meta_paquet::LangageApplication::Python)) { continue; }
        let config = meta
            .python
            .clone()
            .unwrap_or(crate::meta_paquet::ConfigPython {
                vm_name: meta.nom.clone(),
                modele_rappel: crate::meta_paquet::ModeleRappel::Threading,
            });
        let py = q.dossier().join("python");
        if !py.is_dir() {
            continue;
        }
        let vm = groupe.entry(config.vm_name.clone()).or_insert_with(|| {
            crate::python_pont::DefinitionVm {
                nom: config.vm_name.clone(),
                paquets: Vec::new(),
                python_path: Vec::new(),
                modele_rappel: config.modele_rappel,
                composants: Vec::new(),
                commande: None,
            }
        });
        vm.paquets.push(p.etat.nom.clone());
        if let Ok(x) = fs::canonicalize(py) {
            vm.python_path.push(x)
        }
        for c in &meta.composants {
            if let crate::meta_paquet::GenreComposant::Application(a) = &c.genre
                && a.langage == crate::meta_paquet::LangageApplication::Python
            {
                vm.composants.push(crate::python_pont::ComposantPython {
                    paquet: p.etat.nom.clone(),
                    composant: c.nom.clone(),
                    classe: a.classe.clone(),
                    phase_demarrage: a.phase_demarrage.clone(),
                })
            }
        }
    }
    for vm in groupe.values_mut() {
        vm.paquets.sort();
        vm.paquets.dedup();
        let mut chemins_python: BTreeSet<_> = vm.python_path.iter().cloned().collect();
        let base = vm.paquets.clone();
        for n in base {
            if let Some(p) = par_paquet.get(n.as_str())
                && let Some(m) = &p.meta
            {
                for d in &m.paquets_requis {
                    if let Some(q) = par_paquet
                        .get(d.nom.as_str())
                        .filter(|q| q.etat.statut == StatutPaquet::Actif)
                        .and_then(|q| q.paquet.as_ref())
                    {
                        let path = q.dossier().join("python");
                        if path.is_dir()
                            && let Ok(x) = fs::canonicalize(path)
                            && chemins_python.insert(x.clone())
                        {
                            vm.python_path.push(x)
                        }
                    }
                }
            }
        }
        if vm.modele_rappel == crate::meta_paquet::ModeleRappel::Multiprocessing {
            vm.modele_rappel = crate::meta_paquet::ModeleRappel::Threading;
        }
    }
    groupe.into_values().collect()
}

fn calculer_vms(
    ancien: &EnsemblePaquets,
    nouveau: &EnsemblePaquets,
    rapport: &mut RapportRechargement,
) {
    let noms_vm = |e: &EnsemblePaquets| -> BTreeMap<String, BTreeSet<String>> {
        let mut resultat = BTreeMap::new();
        for p in &e.paquets {
            if p.etat.statut != StatutPaquet::Actif {
                continue;
            }
            let Some(nom) = p.etat.vm.as_ref() else {
                continue;
            };
            resultat
                .entry(nom.clone())
                .or_insert_with(BTreeSet::new)
                .insert(p.etat.nom.clone());
        }
        resultat
    };
    let a = noms_vm(ancien);
    let b = noms_vm(nouveau);
    for n in b.keys() {
        if !a.contains_key(n) {
            rapport.vm_a_lancer.push(n.clone());
        }
    }
    for n in a.keys() {
        if !b.contains_key(n) {
            rapport.vm_a_arreter.push(n.clone());
        }
    }
    for (vm, anciens_membres) in &a {
        let Some(nouveaux_membres) = b.get(vm) else {
            continue;
        };
        let composition_modifiee = anciens_membres != nouveaux_membres;
        let contenu_modifie = anciens_membres
            .iter()
            .chain(nouveaux_membres)
            .any(|p| rapport.modifies.contains(p));
        if composition_modifiee || contenu_modifie {
            rapport.vm_a_relancer.push(vm.clone());
        }
    }
    for p in &ancien.paquets {
        if rapport.retires.contains(&p.etat.nom)
            && let Some(vm) = &p.etat.vm
        {
            let reste = nouveau
                .paquets
                .iter()
                .any(|n| n.etat.vm.as_ref() == Some(vm));
            if !reste && !rapport.vm_a_arreter.contains(vm) {
                rapport.vm_a_arreter.push(vm.clone());
            }
        }
    }
    rapport.vm_a_lancer.sort();
    rapport.vm_a_arreter.sort();
    rapport.vm_a_relancer.sort();
}

fn tronquer_texte(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut fin = max.min(s.len());
    while !s.is_char_boundary(fin) {
        fin -= 1;
    }
    s[..fin].to_owned()
}

fn comparer_ensembles(
    a: &EnsemblePaquets,
    b: &EnsemblePaquets,
    avant: &EmpreintesPaquets,
) -> Result<RapportRechargement, ErreurCompat> {
    let ma: BTreeMap<_, _> = a.paquets.iter().map(|p| (p.etat.nom.as_str(), p)).collect();
    let mb: BTreeMap<_, _> = b.paquets.iter().map(|p| (p.etat.nom.as_str(), p)).collect();
    let mut r = RapportRechargement::default();
    for n in mb.keys() {
        if !ma.contains_key(n) {
            r.ajoutes.push((*n).to_owned());
        } else if avant.get(*n).cloned().unwrap_or_default() == empreinte_paquet(mb[n])? {
            r.inchanges.push((*n).to_owned());
        } else {
            r.modifies.push((*n).to_owned());
        }
    }
    for n in ma.keys() {
        if !mb.contains_key(n) {
            r.retires.push((*n).to_owned());
        }
    }
    Ok(r)
}

fn empreinte_paquet(p: &PaquetCharge) -> Result<ContenuPaquet, ErreurCompat> {
    let mut v = Vec::new();
    if let Some(q) = &p.paquet {
        let descripteur = q.dossier().join(FICHIER_DESCRIPTEUR);
        v.push((
            descripteur.to_string_lossy().into_owned(),
            empreinte_fichier(&descripteur)?,
        ));
        for f in q.modeles_yang() {
            v.push((f.to_string_lossy().into_owned(), empreinte_fichier(f)?));
        }
        for t in q.templates() {
            v.push((
                t.fichier().to_string_lossy().into_owned(),
                empreinte_fichier(t.fichier())?,
            ));
        }
        let py = q.dossier().join("python");
        let mut compte = 0;
        parcourir_fichiers(&py, &mut compte, &mut |f| {
            v.push((f.to_string_lossy().into_owned(), empreinte_fichier(f)?));
            Ok(())
        })?;
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

fn schema_modifie(
    b: &EnsemblePaquets,
    avant: &EmpreintesSchemas,
) -> Result<Option<(String, String)>, ErreurCompat> {
    let mut vus = BTreeSet::new();
    for nouveau in &b.paquets {
        let Some(q) = nouveau.paquet.as_ref() else {
            continue;
        };
        for f in q.modeles_yang() {
            let Some(nom) = f.file_stem() else {
                continue;
            };
            let module = nom.to_string_lossy().into_owned();
            let cle = (nouveau.etat.nom.clone(), module.clone());
            vus.insert(cle.clone());
            if let Some(ancien) = avant.get(&cle)
                && *ancien != empreinte_fichier(f)?
            {
                return Ok(Some((nouveau.etat.nom.clone(), module)));
            }
        }
    }
    let paquets_actifs: BTreeSet<_> = b
        .paquets
        .iter()
        .filter(|p| p.etat.statut == StatutPaquet::Actif && p.paquet.is_some())
        .map(|p| p.etat.nom.as_str())
        .collect();
    Ok(avant
        .keys()
        .find(|cle| paquets_actifs.contains(cle.0.as_str()) && !vus.contains(*cle))
        .map(|(paquet, module)| (paquet.clone(), module.clone())))
}

impl Chargeur {
    fn preparer(
        &self,
        chemins: &[PathBuf],
        isoler_archives: bool,
        snapshots: &mut Vec<PathBuf>,
    ) -> Result<std::sync::Arc<EnsemblePaquets>, ErreurCompat> {
        let mut sources = Vec::new();
        let mut erreurs_archives = Vec::new();
        let mut compte_entrees = 0usize;
        let maximum_entrees = self.config.limites_archive.fichiers_max as usize;
        for chemin in chemins {
            compte_entrees = compte_entrees.saturating_add(1);
            if compte_entrees > maximum_entrees {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: chemin.clone(),
                    limite: "fichiers-paquet".to_owned(),
                    maximum: maximum_entrees as u64,
                });
            }
            let md = fs::metadata(chemin).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ErreurCompat::PaquetIntrouvable {
                        dossier: chemin.clone(),
                    }
                } else {
                    io_compat(chemin, e)
                }
            })?;
            if md.is_file() {
                match self.extraire_archive(chemin, isoler_archives, snapshots) {
                    Ok(source) => sources.push(source),
                    Err(erreur) => erreurs_archives.push(erreur),
                }
            } else if md.is_dir() {
                if chemin.join(FICHIER_DESCRIPTEUR).is_file() {
                    sources.push(chemin.clone());
                } else {
                    let rd = fs::read_dir(chemin).map_err(|e| io_compat(chemin, e))?;
                    let mut entrees = Vec::new();
                    for entree in rd {
                        let entree = entree.map_err(|e| io_compat(chemin, e))?;
                        compte_entrees = compte_entrees.saturating_add(1);
                        if compte_entrees > maximum_entrees {
                            return Err(ErreurCompat::LimiteDepassee {
                                fichier: entree.path(),
                                limite: "fichiers-paquet".to_owned(),
                                maximum: maximum_entrees as u64,
                            });
                        }
                        let path = entree.path();
                        if path.is_dir() {
                            entrees.push(path);
                        }
                    }
                    entrees.sort();
                    sources.extend(entrees);
                }
            } else {
                return Err(ErreurCompat::PaquetIntrouvable {
                    dossier: chemin.clone(),
                });
            }
        }
        if sources.is_empty()
            && let Some(erreur) = erreurs_archives.into_iter().next()
        {
            return Err(erreur);
        }
        let mut charges = Vec::new();
        let mut metas = BTreeMap::<String, crate::meta_paquet::MetaPaquet>::new();
        let mut sources_par_nom = BTreeMap::<String, PathBuf>::new();
        let mut doubles = BTreeMap::<String, Vec<PathBuf>>::new();
        for source in &sources {
            let meta = crate::meta_paquet::lire_repertoire_paquet(source);
            match meta {
                Ok(m) => {
                    doubles
                        .entry(m.nom.clone())
                        .or_default()
                        .push(source.clone());
                    sources_par_nom
                        .entry(m.nom.clone())
                        .or_insert_with(|| source.clone());
                    metas.entry(m.nom.clone()).or_insert(m);
                }
                Err(e) => charges.push(charge_erreur(source, e)),
            }
        }
        for (nom, chemins) in &doubles {
            if chemins.len() > 1 {
                for p in chemins {
                    charges.push(charge_erreur(
                        p,
                        ErreurCompat::PaquetDuplique {
                            nom: nom.clone(),
                            chemins: chemins.clone(),
                        },
                    ));
                }
            }
        }
        let noms: BTreeSet<String> = doubles
            .iter()
            .filter(|(_, v)| v.len() == 1)
            .map(|(n, _)| n.clone())
            .collect();
        struct ParcoursDependances<'a> {
            metas: &'a BTreeMap<String, crate::meta_paquet::MetaPaquet>,
            noms: &'a BTreeSet<String>,
            temporaire: BTreeSet<String>,
            permanent: BTreeSet<String>,
            ordre: Vec<String>,
            cycles: BTreeSet<String>,
        }
        struct CadreDependance {
            nom: String,
            dependances: Vec<String>,
            suivante: usize,
        }
        impl ParcoursDependances<'_> {
            fn visiter(&mut self, nom: &str) {
                if self.permanent.contains(nom) {
                    return;
                }
                let mut pile = Vec::<CadreDependance>::new();
                let mut positions = HashMap::<String, usize>::new();
                self.commencer(nom, &mut pile, &mut positions);
                while !pile.is_empty() {
                    let prochaine = pile.last_mut().and_then(|cadre| {
                        let nom = cadre.dependances.get(cadre.suivante).cloned();
                        cadre.suivante = cadre.suivante.saturating_add(1);
                        nom
                    });
                    if let Some(dependance) = prochaine {
                        if self.permanent.contains(&dependance) {
                            continue;
                        }
                        if self.temporaire.contains(&dependance) {
                            if let Some(position) = positions.get(&dependance).copied() {
                                self.cycles
                                    .extend(pile[position..].iter().map(|cadre| cadre.nom.clone()));
                            }
                            continue;
                        }
                        self.commencer(&dependance, &mut pile, &mut positions);
                    } else if let Some(cadre) = pile.pop() {
                        positions.remove(&cadre.nom);
                        self.temporaire.remove(&cadre.nom);
                        self.permanent.insert(cadre.nom.clone());
                        self.ordre.push(cadre.nom);
                    }
                }
            }

            fn commencer(
                &mut self,
                nom: &str,
                pile: &mut Vec<CadreDependance>,
                positions: &mut HashMap<String, usize>,
            ) {
                self.temporaire.insert(nom.to_owned());
                positions.insert(nom.to_owned(), pile.len());
                let mut dependances = self
                    .metas
                    .get(nom)
                    .into_iter()
                    .flat_map(|meta| meta.paquets_requis.iter())
                    .map(|d| d.nom.clone())
                    .filter(|d| self.noms.contains(d))
                    .collect::<Vec<_>>();
                dependances.sort();
                pile.push(CadreDependance {
                    nom: nom.to_owned(),
                    dependances,
                    suivante: 0,
                });
            }
        }
        let mut dependants = BTreeMap::<String, BTreeSet<String>>::new();
        let mut indegres = BTreeMap::<String, usize>::new();
        for nom in &noms {
            let dependances: BTreeSet<_> = metas[nom]
                .paquets_requis
                .iter()
                .map(|d| d.nom.clone())
                .filter(|d| noms.contains(d))
                .collect();
            indegres.insert(nom.clone(), dependances.len());
            for dependance in dependances {
                dependants
                    .entry(dependance)
                    .or_default()
                    .insert(nom.clone());
            }
        }
        let mut prets: BTreeSet<_> = indegres
            .iter()
            .filter(|(_, degre)| **degre == 0)
            .map(|(nom, _)| nom.clone())
            .collect();
        let mut ordre = Vec::with_capacity(noms.len());
        while let Some(nom) = prets.pop_first() {
            ordre.push(nom.clone());
            if let Some(paquets_dependants) = dependants.get(&nom) {
                for dependant in paquets_dependants {
                    if let Some(degre) = indegres.get_mut(dependant) {
                        *degre = degre.saturating_sub(1);
                        if *degre == 0 {
                            prets.insert(dependant.clone());
                        }
                    }
                }
            }
        }
        let restants: BTreeSet<_> = indegres
            .iter()
            .filter(|(_, degre)| **degre > 0)
            .map(|(nom, _)| nom.clone())
            .collect();
        let mut parcours = ParcoursDependances {
            metas: &metas,
            noms: &restants,
            temporaire: BTreeSet::new(),
            permanent: BTreeSet::new(),
            ordre: Vec::new(),
            cycles: BTreeSet::new(),
        };
        for nom in &restants {
            parcours.visiter(nom);
        }
        ordre.extend(parcours.ordre);
        let cycles = parcours.cycles;
        let mut actifs = Vec::new();
        for n in ordre {
            let Some(meta_lue) = metas.get(&n) else {
                continue;
            };
            let mut m = meta_lue.clone();
            let Some(source) = sources_par_nom.get(&n).cloned() else {
                continue;
            };
            let mut e = if cycles.contains(&n) {
                Some(ErreurCompat::CycleDependances {
                    paquets: cycles.iter().cloned().collect(),
                })
            } else {
                None
            };
            if e.is_none() {
                for d in &m.paquets_requis {
                    if !noms.contains(&d.nom) {
                        e = Some(ErreurCompat::DependanceManquante {
                            paquet: n.clone(),
                            requis: d.nom.clone(),
                        });
                        break;
                    }
                    if let Some(dep) = metas.get(&d.nom) {
                        let v = dep.version.texte();
                        if d.version_min.as_ref().is_some_and(|x| {
                            crate::meta_paquet::comparer_versions(v, x.texte())
                                .is_ok_and(|o| o.is_lt())
                        }) {
                            e = Some(ErreurCompat::VersionRequiseIncompatible {
                                paquet: n.clone(),
                                requis: d.nom.clone(),
                                trouvee: v.to_owned(),
                                contrainte: format!(
                                    "min-version {}",
                                    d.version_min
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .unwrap_or_default()
                                ),
                            });
                            break;
                        }
                        if d.version_max.as_ref().is_some_and(|x| {
                            crate::meta_paquet::comparer_versions(v, x.texte())
                                .is_ok_and(|o| o.is_gt())
                        }) {
                            e = Some(ErreurCompat::VersionRequiseIncompatible {
                                paquet: n.clone(),
                                requis: d.nom.clone(),
                                trouvee: v.to_owned(),
                                contrainte: format!(
                                    "max-version {}",
                                    d.version_max
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .unwrap_or_default()
                                ),
                            });
                            break;
                        }
                    }
                }
            }
            if e.is_none() {
                let v = &self.config.version_ncs_emulee;
                if crate::meta_paquet::Version::analyser(v).is_err()
                    || m.ncs_min_version.iter().any(|x| {
                        crate::meta_paquet::comparer_versions(v, x.texte()).is_ok_and(|o| o.is_lt())
                    })
                    || m.ncs_max_version.iter().any(|x| {
                        crate::meta_paquet::comparer_versions(v, x.texte()).is_ok_and(|o| o.is_gt())
                    })
                {
                    e = Some(ErreurCompat::VersionNcsIncompatible {
                        paquet: n.clone(),
                        min: m.ncs_min_version.iter().map(ToString::to_string).collect(),
                        max: m.ncs_max_version.iter().map(ToString::to_string).collect(),
                        emulee: v.clone(),
                    });
                }
            }
            let mut composants = Vec::new();
            for c in &m.composants {
                let (genre, classe, statut, profil, erreur) =
                    classer_composant(&n, c, &self.ned_vers_profil);
                if e.is_none()
                    && erreur.is_some()
                    && matches!(genre, crate::meta_paquet::GenreComposant::Ned(_))
                { /* NED reste une erreur de composant seulement */
                }
                composants.push(EtatComposant {
                    nom: c.nom.clone(),
                    genre: genre.clone(),
                    classe,
                    statut,
                    profil,
                    erreur,
                });
            }
            let mut warnings = Vec::new();
            if m.mode_templates == crate::meta_paquet::ModeChargementTemplates::Strict
                && !m.ned_id_pris_en_charge.is_empty()
                && !m.ned_id_pris_en_charge.iter().any(|id| {
                    self.ned_vers_profil
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(id)
                })
            {
                m.mode_templates = crate::meta_paquet::ModeChargementTemplates::Relache;
            }
            if source.parent().and_then(Path::parent)
                == Some(self.config.repertoire_etat.join("paquets").as_path())
                && source
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|x| x.to_str())
                    .is_some_and(|archive_nom| archive_nom != n)
            {
                warnings.push("nom d’archive différent du nom des métadonnées".to_owned());
            }
            if m.python.as_ref().is_some_and(|p| {
                p.modele_rappel == crate::meta_paquet::ModeleRappel::Multiprocessing
            }) {
                warnings.push("multiprocessing ramené à threading".to_owned());
            }
            if m.composants
                .iter()
                .any(|c| matches!(&c.genre, crate::meta_paquet::GenreComposant::Upgrade(_)))
            {
                warnings.push("composant upgrade reconnu mais non exécuté".to_owned());
            }
            if e.is_none() && !source.join(DOSSIER_YANG).is_dir() {
                e = Some(ErreurCompat::YangSourceAbsent { paquet: n.clone() });
            }
            let paquet = if e.is_none() {
                match verifier_bornes_paquet(&source).and_then(|_| Paquet::charger(&source)) {
                    Ok(p) => Some(p),
                    Err(err) => {
                        e = Some(err);
                        None
                    }
                }
            } else {
                None
            };
            let state = EtatPaquet {
                nom: n.clone(),
                version: m.version.to_string(),
                origine: source.clone(),
                statut: if e.is_some() {
                    StatutPaquet::Erreur
                } else {
                    StatutPaquet::Actif
                },
                erreur: e.clone(),
                avertissements: warnings,
                composants,
                vm: if m.composants.iter().any(|c| matches!(&c.genre,crate::meta_paquet::GenreComposant::Application(a) if a.langage==crate::meta_paquet::LangageApplication::Python)) && source.join("python").is_dir() { Some(m.python.as_ref().map_or_else(||m.nom.clone(),|p|p.vm_name.clone())) } else { None },
            };
            if let Some(p) = &paquet {
                actifs.push((n.clone(), m.clone(), p.clone()));
            }
            charges.push(PaquetCharge {
                etat: state,
                meta: Some(m.clone()),
                paquet,
            });
        }
        charges.sort_by_key(|a| a.etat.statut == StatutPaquet::Erreur);
        let contexte = compiler_contexte(&self.config.modeles_ncs, &actifs)?;
        Ok(std::sync::Arc::new(EnsemblePaquets {
            paquets: charges,
            contexte_yang: contexte,
            version_ncs_emulee: self.config.version_ncs_emulee.clone(),
        }))
    }

    fn extraire_archive(
        &self,
        fichier: &Path,
        isoler: bool,
        snapshots: &mut Vec<PathBuf>,
    ) -> Result<PathBuf, ErreurCompat> {
        let nom = fichier.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let parsed = crate::meta_paquet::analyser_nom_archive(nom)?;
        let meta = fs::metadata(fichier).map_err(|e| io_compat(fichier, e))?;
        if meta.len() > self.config.limites_archive.taille_totale_max {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: fichier.to_path_buf(),
                limite: "taille-archive".to_owned(),
                maximum: self.config.limites_archive.taille_totale_max,
            });
        }
        let base = self.config.repertoire_etat.join("paquets");
        fs::create_dir_all(&base).map_err(|e| io_compat(&base, e))?;
        let dst = base.join(&parsed.nom);
        static SEQUENCE_EXTRACTION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let sequence = SEQUENCE_EXTRACTION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffixe = format!("{}-{sequence}", std::process::id());
        let tmp = base.join(format!(".{}.tmp-{suffixe}", parsed.nom));
        let sauvegarde = base.join(format!(".{}.bak-{suffixe}", parsed.nom));
        fs::create_dir(&tmp).map_err(|e| io_compat(&tmp, e))?;
        let _garde = NettoyeurTemporaire(tmp.clone());
        let taille_compressee = meta.len().max(1);
        let input = fs::File::open(fichier).map_err(|e| io_compat(fichier, e))?;
        let reader: Box<dyn std::io::Read> = if nom.ends_with(".gz") || nom.ends_with(".tgz") {
            Box::new(flate2::read::GzDecoder::new(input))
        } else {
            Box::new(input)
        };
        let mut archive = tar::Archive::new(reader);
        let entries = archive.entries().map_err(|e| archive_err(fichier, e))?;
        let mut seen = HashSet::new();
        let mut racine_archive = None;
        let mut total = 0u64;
        let mut count = 0u32;
        for entry in entries {
            let entry = entry.map_err(|e| archive_err(fichier, e))?;
            let path = entry
                .path()
                .map_err(|e| archive_err(fichier, e))?
                .into_owned();
            let rel = valider_chemin_archive(&path, self.config.limites_archive.profondeur_max)
                .ok_or_else(|| archive_err_msg(fichier, "chemin dangereux"))?;
            if racine_archive.is_none() {
                racine_archive = rel
                    .components()
                    .next()
                    .map(|c| PathBuf::from(c.as_os_str()));
            }
            if !seen.insert(rel.clone()) {
                return Err(archive_err_msg(fichier, "entrée en double"));
            }
            count = count.saturating_add(1);
            if count > self.config.limites_archive.fichiers_max {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: fichier.to_path_buf(),
                    limite: "fichiers-archive".to_owned(),
                    maximum: self.config.limites_archive.fichiers_max as u64,
                });
            }
            let h = entry.header();
            let ty = h.entry_type();
            if !(ty.is_file() || ty.is_dir()) {
                return Err(archive_err_msg(fichier, "lien ou fichier spécial"));
            }
            let mode = h.mode().unwrap_or(0);
            if mode & 0o7000 != 0 {
                return Err(archive_err_msg(fichier, "droits spéciaux"));
            }
            let size = entry.size();
            if size > self.config.limites_archive.taille_fichier_max {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: fichier.to_path_buf(),
                    limite: "taille-fichier-archive".to_owned(),
                    maximum: self.config.limites_archive.taille_fichier_max,
                });
            }
            total = total.saturating_add(size);
            if total > self.config.limites_archive.taille_totale_max {
                return Err(ErreurCompat::LimiteDepassee {
                    fichier: fichier.to_path_buf(),
                    limite: "taille-archive".to_owned(),
                    maximum: self.config.limites_archive.taille_totale_max,
                });
            }
            let out = tmp.join(&rel);
            if ty.is_dir() {
                fs::create_dir_all(&out).map_err(|e| io_compat(&out, e))?;
                #[cfg(unix)]
                fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                    .map_err(|e| io_compat(&out, e))?;
            } else {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent).map_err(|e| io_compat(parent, e))?;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .map_err(|e| io_compat(&out, e))?;
                #[cfg(unix)]
                fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                    .map_err(|e| io_compat(&out, e))?;
                let copies = std::io::copy(
                    &mut std::io::Read::take(entry, size.saturating_add(1)),
                    &mut f,
                )
                .map_err(|e| io_compat(&out, e))?;
                if copies != size {
                    return Err(archive_err_msg(fichier, "taille de fichier tronquée"));
                }
            }
        }
        if rapport_compression_depasse(
            total,
            taille_compressee,
            self.config.limites_archive.rapport_compression_max,
        ) {
            return Err(ErreurCompat::LimiteDepassee {
                fichier: fichier.to_path_buf(),
                limite: "rapport-compression".to_owned(),
                maximum: u64::from(self.config.limites_archive.rapport_compression_max),
            });
        }
        let destination = if isoler {
            fs::create_dir_all(&dst).map_err(|e| io_compat(&dst, e))?;
            let revision = dst.join(format!(".snapshot-{suffixe}"));
            snapshots.push(revision.clone());
            revision
        } else {
            dst.clone()
        };
        if !isoler && dst.exists() {
            fs::rename(&dst, &sauvegarde).map_err(|e| io_compat(&dst, e))?;
        }
        if let Err(e) = fs::rename(&tmp, &destination) {
            if !isoler && sauvegarde.exists() {
                let _ = fs::rename(&sauvegarde, &dst);
            }
            return Err(io_compat(&dst, e));
        }
        if !isoler && sauvegarde.exists() {
            let _ = fs::remove_dir_all(&sauvegarde);
        }
        let racine = destination.join(racine_archive.unwrap_or_else(|| PathBuf::from(&parsed.nom)));
        Ok(if racine.is_dir() { racine } else { destination })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

    struct DossierTemp(PathBuf);

    impl DossierTemp {
        fn nouveau() -> Self {
            let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
            let instant = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!("nos-wp312-{instant}-{n}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("création du dossier de test");
            Self(path)
        }
    }

    impl Drop for DossierTemp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn paquet(nom: &str, dependances: &[&str]) -> Paquet {
        Paquet::nouveau(
            nom,
            None,
            PathBuf::from(nom),
            dependances.iter().map(|s| (*s).to_owned()).collect(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    // exigence: NSO-PKG-META-01
    #[test]
    fn descripteur_ignore_les_balises_inattendues() {
        let xml = "<ncs-package><extra><name>faux</name></extra><name>paquet</name><package-version>2.0</package-version><ailleurs><package-version>3.0</package-version></ailleurs></ncs-package>";
        let resultat = analyser_descripteur(xml, Path::new("package-meta-data.xml"));
        assert!(matches!(resultat, Ok(MetaDescripteur { version: Some(v), .. }) if v == "2.0"));
    }

    // exigence: NSO-TEMPLATE-STRUCTURE-04, NSO-TEMPLATE-STRUCTURE-05
    #[test]
    fn templates_sont_trouves_dans_les_sous_dossiers_profonds() {
        let temp = DossierTemp::nouveau();
        let paquet_dir = temp.0.join("p1");
        fs::create_dir_all(paquet_dir.join("templates/a/b")).expect("création des sous-dossiers");
        fs::write(
            paquet_dir.join(FICHIER_DESCRIPTEUR),
            "<ncs-package><name>p1</name></ncs-package>",
        )
        .expect("écriture du descripteur");
        fs::write(paquet_dir.join("templates/a/b/t.xml"), "<template/>")
            .expect("écriture du template");
        let resultat = Paquet::charger(&paquet_dir);
        assert!(matches!(resultat, Ok(ref p) if p.templates().iter().any(|t| t.nom() == "a/b/t")));
    }

    // exigence: NSO-PKG-META-07
    #[test]
    fn dependances_en_diamant_sont_ordonnees_stablement() {
        let ordre = ordonner(vec![
            paquet("a", &["b", "c"]),
            paquet("c", &["d"]),
            paquet("b", &["d"]),
            paquet("d", &[]),
        ]);
        assert!(
            matches!(ordre, Ok(ref p) if p.iter().map(Paquet::nom).collect::<Vec<_>>() == ["d", "b", "c", "a"])
        );
    }

    // exigence: NSO-TEMPLATE-STRUCTURE-05
    #[test]
    fn prefixe_de_template_echappe_deux_points_et_antislashs() {
        let paquets = [
            Paquet::nouveau(
                "p:a\\x",
                None,
                PathBuf::new(),
                Vec::new(),
                Vec::new(),
                vec![TemplatePaquet::nouveau("t", PathBuf::from("1"))],
                Vec::new(),
            ),
            Paquet::nouveau(
                "p2",
                None,
                PathBuf::new(),
                Vec::new(),
                Vec::new(),
                vec![TemplatePaquet::nouveau("t", PathBuf::from("2"))],
                Vec::new(),
            ),
        ];
        let noms = resoudre_noms_templates(&paquets);
        assert!(noms.contains_key("p\\:a\\\\x:t"));
        assert!(noms.contains_key("p2:t"));
        assert!(!noms.contains_key("t"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn chemin_archive_borne_et_refuse_les_composants_dangereux() {
        assert_eq!(
            valider_chemin_archive(Path::new("p/src/m.yang"), 3),
            Some(PathBuf::from("p/src/m.yang"))
        );
        assert_eq!(valider_chemin_archive(Path::new("../hors"), 8), None);
        assert_eq!(valider_chemin_archive(Path::new("p/a/b/c"), 3), None);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn rapport_compression_est_compare_sans_debordement() {
        assert!(!rapport_compression_depasse(100, 1, 100));
        assert!(rapport_compression_depasse(101, 1, 100));
        assert!(rapport_compression_depasse(u64::MAX, 1, 2));
    }

    // exigence: NSO-PKG-CHARGEMENT-03
    #[test]
    fn comparaison_ensembles_classe_ajout_retrait_et_changement() {
        let etat = |nom: &str| EtatPaquet {
            nom: nom.to_owned(),
            version: "1".to_owned(),
            origine: PathBuf::new(),
            statut: StatutPaquet::Actif,
            erreur: None,
            avertissements: Vec::new(),
            composants: Vec::new(),
            vm: None,
        };
        let ancien = EnsemblePaquets {
            paquets: vec![
                PaquetCharge {
                    etat: etat("reste"),
                    meta: None,
                    paquet: None,
                },
                PaquetCharge {
                    etat: etat("retire"),
                    meta: None,
                    paquet: None,
                },
                PaquetCharge {
                    etat: etat("change"),
                    meta: None,
                    paquet: None,
                },
            ],
            contexte_yang: None,
            version_ncs_emulee: "6.1.21".to_owned(),
        };
        let nouveau = EnsemblePaquets {
            paquets: vec![
                PaquetCharge {
                    etat: etat("reste"),
                    meta: None,
                    paquet: None,
                },
                PaquetCharge {
                    etat: etat("change"),
                    meta: None,
                    paquet: None,
                },
                PaquetCharge {
                    etat: etat("ajoute"),
                    meta: None,
                    paquet: None,
                },
            ],
            contexte_yang: None,
            version_ncs_emulee: "6.1.21".to_owned(),
        };
        let avant = BTreeMap::from([
            ("reste".to_owned(), Vec::new()),
            ("change".to_owned(), vec![("contenu".to_owned(), 1_u64)]),
        ]);
        let Ok(rapport) = comparer_ensembles(&ancien, &nouveau, &avant) else {
            panic!("la comparaison de paquets valides doit réussir");
        };
        assert_eq!(rapport.ajoutes, ["ajoute"]);
        assert_eq!(rapport.retires, ["retire"]);
        assert_eq!(rapport.inchanges, ["reste"]);
        assert_eq!(rapport.modifies, ["change"]);
    }

    // exigence: NSO-PKG-CHARGEMENT-03
    #[tokio::test]
    async fn rechargement_detecte_une_modification_des_metadonnees() {
        let temp = DossierTemp::nouveau();
        let paquet = temp.0.join("p1");
        fs::create_dir_all(paquet.join("src/yang")).expect("création du dossier YANG");
        let descripteur = |version: &str| {
            format!(
                "<ncs-package xmlns=\"{}\"><name>p1</name><package-version>{version}</package-version></ncs-package>",
                crate::meta_paquet::ESPACE_DE_NOMS_META
            )
        };
        fs::write(paquet.join(FICHIER_DESCRIPTEUR), descripteur("1.0"))
            .expect("écriture des métadonnées initiales");
        fs::write(
            paquet.join("src/yang/m.yang"),
            "module m { namespace \"urn:m\"; prefix m; }",
        )
        .expect("écriture du module YANG");
        let chargeur = Chargeur::nouveau(ConfigChargeur {
            repertoire_etat: temp.0.join("etat"),
            ..ConfigChargeur::default()
        });
        let charge = chargeur.charger(std::slice::from_ref(&paquet)).await;
        assert!(matches!(charge, Ok(ref e) if e.paquets[0].etat.statut == StatutPaquet::Actif));

        fs::write(paquet.join(FICHIER_DESCRIPTEUR), descripteur("1.1"))
            .expect("mise à jour des métadonnées");
        let rechargement = chargeur.recharger(&OptionsRechargement::default()).await;
        assert!(matches!(
            rechargement,
            Ok(ref rapport) if rapport.publie && rapport.modifies == ["p1"]
        ));
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn archive_limite_fichiers_chargee_et_mesuree() {
        let racine = std::env::current_dir()
            .expect("répertoire courant")
            .join("target/wp611-perf-archive");
        let _ = fs::remove_dir_all(&racine);
        fs::create_dir_all(&racine).expect("création du dossier de mesure");
        let archive = racine.join("mon-paquet-1.0.tar.gz");
        let fichier = fs::File::create(&archive).expect("création de l'archive");
        let gzip = flate2::write::GzEncoder::new(fichier, flate2::Compression::default());
        let mut tar = tar::Builder::new(gzip);
        let ajouter = |tar: &mut tar::Builder<_>, chemin: &str, contenu: &[u8], dossier: bool| {
            let mut header = tar::Header::new_gnu();
            header.set_path(chemin).expect("chemin tar valide");
            header.set_size(contenu.len() as u64);
            header.set_mode(if dossier { 0o755 } else { 0o644 });
            header.set_entry_type(if dossier {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            header.set_mtime(0);
            header.set_cksum();
            tar.append(&header, contenu).expect("écriture entrée tar");
        };
        ajouter(&mut tar, "mon-paquet/", &[], true);
        ajouter(
            &mut tar,
            "mon-paquet/package-meta-data.xml",
            format!(
                "<ncs-package xmlns=\"{}\"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>",
                crate::meta_paquet::ESPACE_DE_NOMS_META
            )
            .as_bytes(),
            false,
        );
        ajouter(&mut tar, "mon-paquet/src/", &[], true);
        ajouter(&mut tar, "mon-paquet/src/yang/", &[], true);
        ajouter(
            &mut tar,
            "mon-paquet/src/yang/m.yang",
            b"module m { namespace \"urn:m\"; prefix m; }",
            false,
        );
        ajouter(&mut tar, "mon-paquet/python/", &[], true);
        for index in 0..9_994 {
            let marqueur = (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let source = format!(
                "# module_{index:05} contenu={marqueur:016x}\nclass Handler{index}:\n    pass\n"
            );
            ajouter(
                &mut tar,
                &format!("mon-paquet/python/f{index:05}.py"),
                source.as_bytes(),
                false,
            );
        }
        tar.finish().expect("fin du tar");
        tar.into_inner()
            .expect("fermeture du tar")
            .finish()
            .expect("fermeture gzip");

        let config = ConfigChargeur {
            repertoire_etat: racine.join("etat"),
            ..ConfigChargeur::default()
        };
        let chargeur = Chargeur::nouveau(config);
        let debut = std::time::Instant::now();
        let resultat = chargeur.charger(std::slice::from_ref(&archive)).await;
        let elapsed = debut.elapsed();
        let Ok(ensemble) = resultat else {
            panic!("l'archive à la limite doit être chargée : {resultat:?}");
        };
        println!(
            "chargement archive 10000 entrées: {:.6} s",
            elapsed.as_secs_f64()
        );
        assert_eq!(ensemble.paquets.len(), 1);
        assert_eq!(ensemble.paquets[0].etat.statut, StatutPaquet::Actif);
        fs::remove_dir_all(&racine).expect("nettoyage du dossier de mesure");
    }
}
