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

        let contenu = match fs::read(&descripteur) {
            Ok(octets) => octets,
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
        let _ = (&self.ned_vers_profil, ned_id, profil);
        unimplemented!("WP611")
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
        let _ = (&self.chemins, &self.courant, chemins);
        unimplemented!("WP611")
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
        let _ = options;
        unimplemented!("WP611")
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
        unimplemented!("WP611")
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
        unimplemented!("WP611")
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
}
