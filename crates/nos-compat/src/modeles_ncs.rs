//! Modèles YANG `ncs` compatibles, vue d'inventaire et traduction de chemins (contrat de WP301).
//!
//! Un paquet NSO importe `tailf-ncs` et `tailf-common`. Le projet écrit ses **propres** versions de
//! ces deux modèles, d'après la documentation publique, sur une surface minimale (§3 de la
//! proposition de contrat). Elles ne sont **pas** dans le dépôt : elles viennent d'un dossier
//! donné par la variable d'environnement [`VARIABLE_MODELES_NCS`] (`NOS_MODELES_NCS`) et
//! [`SourceModelesNcs`] les ajoute au constructeur de contexte de M1.
//!
//! Ce fichier donne aussi :
//!
//! - [`projeter_inventaire`] : l'arbre `/ncs:devices/ncs:device[name=…]` construit à partir de
//!   lignes d'inventaire neutres ([`LigneInventaire`] : `nos-compat` ne dépend pas de
//!   `nos-devices`) ;
//! - [`traduire_chemin`] : sépare un chemin sous `…/ncs:device[name='r1']/ncs:config/…` (donnée
//!   d'un équipement) d'un chemin interne ([`CibleChemin`]).
//!
//! ```no_run
//! use nos_compat::modeles_ncs::SourceModelesNcs;
//! use nos_yang::contexte::ConstructeurContexte;
//! # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
//! if let Some(source) = SourceModelesNcs::depuis_environnement()? {
//!     let _constructeur = source.ajouter_au_constructeur(ConstructeurContexte::nouveau())?;
//! }
//! # Ok(()) }
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{collections::BTreeSet, fs};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang};

use crate::erreurs::ErreurCompat;

/// Nom de la variable d'environnement qui donne le dossier des modèles `ncs`.
pub const VARIABLE_MODELES_NCS: &str = "NOS_MODELES_NCS";

/// Première ligne exigée de chaque fichier `.yang` du dossier (voir `depuis_dossier`).
pub const ENTETE_PROVENANCE: &str =
    "// Modèle de compatibilité écrit par le projet NOS d'après la documentation publique";

/// Nom du module `tailf-common` (préfixe `tailf`).
pub const MODULE_TAILF_COMMON: &str = "tailf-common";

/// Dossier qui contient `tailf-common.yang` et `tailf-ncs.yang` écrits par le projet.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::modeles_ncs::SourceModelesNcs;
/// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let s = SourceModelesNcs::depuis_dossier(Path::new("/home/moi/nos-modeles-ncs"))?;
/// assert!(s.dossier().ends_with("nos-modeles-ncs"));
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceModelesNcs {
    /// Le dossier tel que donné.
    dossier: PathBuf,
}

impl SourceModelesNcs {
    /// Lit la variable `NOS_MODELES_NCS`. Variable absente ou vide : `Ok(None)`. Sinon, comme
    /// [`SourceModelesNcs::depuis_dossier`] sur sa valeur, avec `Some` en cas de succès.
    ///
    /// Erreurs : `ModeleIntrouvable`, `EnteteProvenanceAbsent`, `Io` (voir `depuis_dossier`).
    ///
    /// ```no_run
    /// use nos_compat::modeles_ncs::SourceModelesNcs;
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// match SourceModelesNcs::depuis_environnement()? {
    ///     Some(s) => println!("modèles ncs : {}", s.dossier().display()),
    ///     None => println!("NOS_MODELES_NCS n'est pas définie"),
    /// }
    /// # Ok(()) }
    /// ```
    pub fn depuis_environnement() -> Result<Option<SourceModelesNcs>, ErreurCompat> {
        let Some(valeur) = std::env::var_os(VARIABLE_MODELES_NCS) else {
            return Ok(None);
        };
        let dossier = PathBuf::from(valeur);
        if dossier.as_os_str().is_empty() {
            return Ok(None);
        }
        Self::depuis_dossier(&dossier).map(Some)
    }

    /// Vérifie le dossier puis le garde. Ordre des contrôles : le dossier existe (sinon
    /// `ModeleIntrouvable` avec le dossier) ; `tailf-common.yang` puis `tailf-ncs.yang` existent
    /// et ne sont pas vides (sinon `ModeleIntrouvable` avec le fichier) ; la première ligne de
    /// `tailf-common.yang` puis de `tailf-ncs.yang` est [`ENTETE_PROVENANCE`] (sinon
    /// `EnteteProvenanceAbsent`). La comparaison ignore un BOM initial, les espaces et le retour
    /// chariot en fin de ligne ; l'apostrophe peut être `'` ou `’`. Fichier non UTF-8 :
    /// `EnteteProvenanceAbsent`. Lecture impossible : `Io`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::modeles_ncs::SourceModelesNcs;
    /// # fn main() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let s = SourceModelesNcs::depuis_dossier(Path::new("/modeles-ncs"))?;
    /// println!("{}", s.dossier().display());
    /// # Ok(()) }
    /// ```
    pub fn depuis_dossier(dossier: &Path) -> Result<SourceModelesNcs, ErreurCompat> {
        if !dossier.is_dir() {
            return Err(ErreurCompat::ModeleIntrouvable {
                fichier: dossier.to_path_buf(),
            });
        }
        let fichiers = [
            dossier.join("tailf-common.yang"),
            dossier.join("tailf-ncs.yang"),
        ];
        for fichier in &fichiers {
            let metadonnees = match fs::metadata(fichier) {
                Ok(metadonnees) => metadonnees,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ErreurCompat::ModeleIntrouvable {
                        fichier: fichier.clone(),
                    });
                }
                Err(e) => {
                    return Err(ErreurCompat::Io {
                        chemin: fichier.clone(),
                        message: e.to_string(),
                    });
                }
            };
            if !metadonnees.is_file() || metadonnees.len() == 0 {
                return Err(ErreurCompat::ModeleIntrouvable {
                    fichier: fichier.clone(),
                });
            }
        }
        for fichier in &fichiers {
            let contenu = fs::read(fichier).map_err(|e| ErreurCompat::Io {
                chemin: fichier.clone(),
                message: e.to_string(),
            })?;
            let Ok(texte) = std::str::from_utf8(&contenu) else {
                return Err(ErreurCompat::EnteteProvenanceAbsent {
                    fichier: fichier.clone(),
                });
            };
            let premiere = texte.lines().next().unwrap_or_default();
            let premiere = premiere.strip_prefix('\u{feff}').unwrap_or(premiere).trim();
            let attendu = ENTETE_PROVENANCE.replace('\'', "’");
            let attendu_ascii = ENTETE_PROVENANCE;
            if premiere != attendu && premiere != attendu_ascii {
                return Err(ErreurCompat::EnteteProvenanceAbsent {
                    fichier: fichier.clone(),
                });
            }
        }
        Ok(SourceModelesNcs {
            dossier: dossier.to_path_buf(),
        })
    }

    /// Le dossier tel que donné à `depuis_dossier`.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_compat::modeles_ncs::SourceModelesNcs) {
    /// println!("{}", s.dossier().display());
    /// # }
    /// ```
    pub fn dossier(&self) -> &Path {
        &self.dossier
    }

    /// Ajoute `tailf-common` puis `tailf-ncs` (dans cet ordre) au constructeur, comme modules
    /// implémentés, par `ConstructeurContexte::ajouter_fichier`. Toute erreur de M1 devient
    /// `Yang(..)`, sans être réécrite.
    ///
    /// ```no_run
    /// use nos_compat::modeles_ncs::SourceModelesNcs;
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn exemple(s: &SourceModelesNcs) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let ctx = s.ajouter_au_constructeur(ConstructeurContexte::nouveau())?.compiler()?;
    /// assert!(ctx.module("tailf-ncs").is_some());
    /// # Ok(()) }
    /// ```
    pub fn ajouter_au_constructeur(
        &self,
        constructeur: ConstructeurContexte,
    ) -> Result<ConstructeurContexte, ErreurCompat> {
        let constructeur = constructeur.ajouter_fichier(&self.dossier.join("tailf-common.yang"))?;
        Ok(constructeur.ajouter_fichier(&self.dossier.join("tailf-ncs.yang"))?)
    }
}

/// Une ligne de l'inventaire des équipements (type neutre, indépendant de `nos-devices`).
///
/// `profil` est conservé pour l'appelant mais n'est pas projeté en J3 (pas de `ned-id`).
///
/// ```
/// use nos_compat::modeles_ncs::LigneInventaire;
///
/// let l = LigneInventaire {
///     nom: "r1".to_owned(),
///     adresse: "192.0.2.1".to_owned(),
///     port: 830,
///     profil: "sros".to_owned(),
/// };
/// assert_eq!(l.port, 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LigneInventaire {
    /// Nom de l'équipement (clé de `ncs:device`).
    pub nom: String,
    /// Adresse (nom d'hôte ou adresse IP), texte non vide.
    pub adresse: String,
    /// Port NETCONF, de 1 à 65535.
    pub port: u16,
    /// Nom du profil M6 de l'équipement.
    pub profil: String,
}

/// Construit l'arbre `/tailf-ncs:devices/device[name=…]` : pour chaque ligne, `name`, `address`,
/// `port` et le conteneur à présence `device-type/netconf`. Les entrées sont triées par nom
/// (ordre des octets UTF-8). Liste vide : arbre vide (`est_vide()`).
///
/// Contrôles, faits sur **toutes** les lignes avant toute construction, dans l'ordre des lignes :
/// nom vide, adresse vide, port 0, nom déjà vu (erreur sur la deuxième occurrence), tous
/// `InventaireInvalide`. Contexte sans le module `tailf-ncs` : `ModelesAbsents`. Refus de M2 :
/// `Donnees(..)`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_compat::modeles_ncs::{projeter_inventaire, LigneInventaire};
/// # fn exemple(ctx: &Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let lignes = vec![LigneInventaire {
///     nom: "r1".to_owned(),
///     adresse: "192.0.2.1".to_owned(),
///     port: 830,
///     profil: "sros".to_owned(),
/// }];
/// let arbre = projeter_inventaire(ctx, &lignes)?;
/// assert!(!arbre.est_vide());
/// # Ok(()) }
/// ```
pub fn projeter_inventaire(
    contexte: &Arc<ContexteYang>,
    lignes: &[LigneInventaire],
) -> Result<ArbreDonnees, ErreurCompat> {
    if !contexte.module("tailf-ncs").is_some_and(|m| m.implemente) {
        return Err(ErreurCompat::ModelesAbsents);
    }
    let mut noms = BTreeSet::new();
    for ligne in lignes {
        let raison = if ligne.nom.is_empty() {
            Some("le nom ne peut pas être vide")
        } else if ligne.adresse.is_empty() {
            Some("l’adresse ne peut pas être vide")
        } else if ligne.port == 0 {
            Some("le port doit être compris entre 1 et 65535")
        } else if !noms.insert(ligne.nom.as_str()) {
            Some("le nom est déjà utilisé par une autre ligne")
        } else {
            None
        };
        if let Some(raison) = raison {
            return Err(ErreurCompat::InventaireInvalide {
                equipement: ligne.nom.clone(),
                raison: raison.to_owned(),
            });
        }
    }
    let mut triees: Vec<_> = lignes.iter().collect();
    triees.sort_by(|a, b| a.nom.as_bytes().cmp(b.nom.as_bytes()));
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(contexte));
    for ligne in triees {
        let device = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("tailf-ncs"), "devices"),
            Etape::nouvelle(
                Some("tailf-ncs"),
                "device",
                Predicat::Cles(vec![("name".to_owned(), ligne.nom.clone())]),
            ),
        ]);
        let port = ligne.port.to_string();
        for (feuille, valeur) in [
            ("name", ligne.nom.as_str()),
            ("address", ligne.adresse.as_str()),
            ("port", port.as_str()),
        ] {
            let chemin = CheminDonnees::depuis_etapes({
                let mut pas = device.etapes().to_vec();
                pas.push(Etape::simple(Some("tailf-ncs"), feuille));
                pas
            });
            arbre.definir_texte(&chemin, valeur)?;
        }
        let presence = CheminDonnees::depuis_etapes({
            let mut pas = device.etapes().to_vec();
            pas.push(Etape::simple(Some("tailf-ncs"), "device-type"));
            pas.push(Etape::simple(Some("tailf-ncs"), "netconf"));
            pas
        });
        arbre.creer(&presence)?;
    }
    Ok(arbre)
}

/// Où mène un chemin de données ([`traduire_chemin`]).
///
/// ```
/// use nos_compat::modeles_ncs::CibleChemin;
///
/// let c = CibleChemin::Equipement {
///     equipement: "r1".to_owned(),
///     chemin_natif: "/ex:interface[nom='eth0']".to_owned(),
/// };
/// assert!(matches!(c, CibleChemin::Equipement { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CibleChemin {
    /// Donnée d'un équipement : son nom et le reste du chemin en texte.
    Equipement {
        /// Valeur du prédicat `name` de `ncs:device`.
        equipement: String,
        /// Le reste du chemin après `ncs:config`, en texte absolu (`CheminDonnees::to_string`
        /// des pas restants ; `/` s'il n'en reste aucun), à analyser par l'appelant sur le schéma
        /// de l'équipement. Un pas dont le module est `tailf-ncs` ou `ncs` (module hérité de
        /// `config`) est écrit sans module : `.../ncs:config/interfaces/interface[name='eth0']`
        /// donne `/interfaces/interface[name='eth0']` ; un autre module écrit explicitement est
        /// gardé (`/ex:interface[nom='eth0']`).
        chemin_natif: String,
    },
    /// Tout autre chemin : donnée du serveur lui-même.
    Interne(CheminDonnees),
}

/// Traduit un chemin sous `/ncs:devices/ncs:device[name='r1']/ncs:config/…` en
/// [`CibleChemin::Equipement`] ; tout autre chemin (racine, `…/ncs:address`, autre module) donne
/// `Interne`. Les trois pas `devices`, `device`, `config` sont reconnus avec le module
/// `tailf-ncs` ou le préfixe `ncs` (et, pour `device` et `config`, sans module).
/// Dans `chemin_natif`, le module `tailf-ncs` ou `ncs` hérité par un pas restant est omis.
///
/// Erreur `CheminInvalide` : un chemin qui atteint `ncs:config` sans prédicat `name` exact
/// (`Aucun`, `Valeur`, ou clés différentes de `[name]`), ou avec un nom vide.
///
/// ```no_run
/// use nos_compat::modeles_ncs::{traduire_chemin, CibleChemin};
/// use nos_data::chemin::CheminDonnees;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let c = CheminDonnees::analyser("/ncs:devices/device[name='r1']/config/ex:interface[nom='eth0']")?;
/// assert!(matches!(traduire_chemin(&c)?, CibleChemin::Equipement { .. }));
/// # Ok(()) }
/// ```
pub fn traduire_chemin(chemin: &CheminDonnees) -> Result<CibleChemin, ErreurCompat> {
    let pas = chemin.etapes();
    if pas.len() < 2
        || !module_ncs(pas[0].module.as_deref())
        || pas[0].nom != "devices"
        || !(module_ncs(pas[1].module.as_deref()) || pas[1].module.is_none())
        || pas[1].nom != "device"
    {
        return Ok(CibleChemin::Interne(chemin.clone()));
    }
    if pas.len() < 3
        || !(module_ncs(pas[2].module.as_deref()) || pas[2].module.is_none())
        || pas[2].nom != "config"
    {
        return Ok(CibleChemin::Interne(chemin.clone()));
    }
    let equipement = match &pas[1].predicat {
        Predicat::Cles(cles) if cles.len() == 1 && cles[0].0 == "name" && !cles[0].1.is_empty() => {
            cles[0].1.clone()
        }
        _ => {
            return Err(ErreurCompat::CheminInvalide {
                chemin: chemin.to_string(),
                raison: "le chemin sous ncs:config exige un prédicat [name] non vide".to_owned(),
            });
        }
    };
    let etapes = pas[3..]
        .iter()
        .cloned()
        .map(|mut etape| {
            if module_ncs(etape.module.as_deref()) {
                etape.module = None;
            }
            etape
        })
        .collect();
    let chemin_natif = CheminDonnees::depuis_etapes(etapes).to_string();
    Ok(CibleChemin::Equipement {
        equipement,
        chemin_natif,
    })
}

fn module_ncs(module: Option<&str>) -> bool {
    matches!(module, Some("ncs" | "tailf-ncs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::FormatSource;

    #[test]
    fn traduction_sans_predicat_de_name_est_refusee() {
        let chemin = CheminDonnees::analyser("/ncs:devices/ncs:device/ncs:config/interfaces")
            .expect("chemin valide");
        let resultat = traduire_chemin(&chemin);
        assert!(matches!(resultat, Err(ErreurCompat::CheminInvalide { .. })));
    }

    #[test]
    fn traduction_preserve_apostrophe_du_nom() {
        let chemin = CheminDonnees::analyser(
            "/ncs:devices/ncs:device[name=\"o'brien\"]/ncs:config/interfaces",
        )
        .expect("chemin valide");
        assert_eq!(
            traduire_chemin(&chemin),
            Ok(CibleChemin::Equipement {
                equipement: "o'brien".to_owned(),
                chemin_natif: "/interfaces".to_owned()
            })
        );
    }

    #[test]
    fn projection_vide_est_un_arbre_vide() {
        let texte = "module tailf-ncs { namespace 'urn:ncs'; prefix ncs; }";
        let contexte = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(texte, FormatSource::Yang)
                .expect("module")
                .compiler()
                .expect("compilation"),
        );
        assert!(
            projeter_inventaire(&contexte, &[])
                .expect("projection")
                .est_vide()
        );
    }

    #[test]
    fn projection_refuse_une_adresse_vide() {
        let texte = "module tailf-ncs { namespace 'urn:ncs'; prefix ncs; }";
        let contexte = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(texte, FormatSource::Yang)
                .expect("module")
                .compiler()
                .expect("compilation"),
        );
        let ligne = LigneInventaire {
            nom: "r1".to_owned(),
            adresse: String::new(),
            port: 830,
            profil: "p".to_owned(),
        };
        assert!(matches!(
            projeter_inventaire(&contexte, &[ligne]),
            Err(ErreurCompat::InventaireInvalide { .. })
        ));
    }
}
