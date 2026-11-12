//! Prévisualisation d'un plan de service (contrat de WP302, corps de WP317) : `dry-run` identique à
//! l'application (`BRIEF-SIG-1`).
//!
//! Aucune fonction d'ici ne recalcule un plan : elles **mettent en forme** un `PlanService` (et, pour
//! `Natif`, le `PlanTransaction` de `nos-txn`). Formats exacts : proposition §6.

use std::fmt;
use std::str::FromStr;

use nos_txn::transaction::PlanTransaction;

use crate::cycle::PlanService;
use crate::erreurs::ErreurService;
use crate::memoire::ModificationInstance;
use crate::template::evaluation::FournisseurSchemas;

/// Format d'une prévisualisation (`--format`). `FromStr` : `natif`, `xml`, `diff` (minuscules
/// seulement ; sinon erreur qui nomme la valeur et les trois choix).
///
/// ```no_run
/// use nos_services::previsualisation::FormatPrevisualisation;
///
/// assert_eq!("diff".parse::<FormatPrevisualisation>().ok(), Some(FormatPrevisualisation::Diff));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatPrevisualisation {
    /// Les octets exacts de `Plan::charge` de chaque équipement (opérations dans la langue de
    /// l'équipement, `NSO-TXN-DRYRUN-03`).
    Natif,
    /// Arbre XML des éditions nettes par équipement.
    Xml,
    /// Lignes `-` / `+` par équipement, comme `Plan::resume`.
    Diff,
}

impl fmt::Display for FormatPrevisualisation {
    /// `natif`, `xml` ou `diff` (fonction écrite : `FormatIndisponible` s'en sert).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FormatPrevisualisation::Natif => "natif",
            FormatPrevisualisation::Xml => "xml",
            FormatPrevisualisation::Diff => "diff",
        })
    }
}

impl FromStr for FormatPrevisualisation {
    type Err = String;

    /// Voir le type.
    fn from_str(_texte: &str) -> Result<FormatPrevisualisation, String> {
        unimplemented!("WP317")
    }
}

/// Format de `get-modifications` (`--format`) : `cli` (accolades) ou `xml` (un `edit-config` par
/// équipement). `FromStr` : `cli`, `xml`.
///
/// ```no_run
/// use nos_services::previsualisation::FormatModifications;
///
/// assert_eq!("cli".parse::<FormatModifications>().ok(), Some(FormatModifications::Cli));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatModifications {
    /// Accolades, à la manière de la CLI de NSO.
    Cli,
    /// `edit-config` NETCONF.
    Xml,
}

impl fmt::Display for FormatModifications {
    /// `cli` ou `xml` (fonction écrite).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FormatModifications::Cli => "cli",
            FormatModifications::Xml => "xml",
        })
    }
}

impl FromStr for FormatModifications {
    type Err = String;

    /// Voir le type.
    fn from_str(_texte: &str) -> Result<FormatModifications, String> {
        unimplemented!("WP317")
    }
}

/// Options de prévisualisation.
///
/// ```
/// use nos_services::previsualisation::OptionsPrevisualisation;
///
/// assert!(!OptionsPrevisualisation::default().avec_meta_donnees);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsPrevisualisation {
    /// Ajoute compteurs et pointeurs arrière (`NSO-SERVICE-REFCOUNT-06`, `NSO-TXN-DRYRUN-07`) au
    /// format `Diff`.
    pub avec_meta_donnees: bool,
}

/// Met en forme un plan de service. `plan_transaction` : le plan de `nos-txn` rendu par
/// `CycleServices::planifier` pour **ce** plan ; il est obligatoire pour `Natif` quand le plan n'est pas
/// vide.
///
/// # Erreurs
///
/// `FormatIndisponible { format: Natif }` si `plan_transaction` est `None` et que le plan de service
/// n'est pas vide, ou si une charge n'est pas de l'UTF-8 ; `Donnees` si l'édition d'un équipement ne
/// s'encode pas (`Xml`). Les autres formats n'échouent pas.
///
/// ```no_run
/// use nos_services::previsualisation::*;
///
/// # fn exemple(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
/// let texte = previsualiser(plan, None, FormatPrevisualisation::Diff, &OptionsPrevisualisation::default())?;
/// print!("{texte}");
/// # Ok(()) }
/// ```
pub fn previsualiser(
    _plan: &PlanService,
    _plan_transaction: Option<&PlanTransaction>,
    _format: FormatPrevisualisation,
    _options: &OptionsPrevisualisation,
) -> Result<String, ErreurService> {
    unimplemented!("WP317")
}

/// Met en forme les modifications d'une instance (`get-modifications`, vue directe ou inverse selon la
/// liste donnée, qui vient de `MemoireService::modifications` ou `modifications_inverses`).
/// `schemas` donne les espaces de noms (`Xml`).
///
/// # Erreurs
///
/// `SchemaEquipementAbsent` (équipement sans schéma), `Donnees` (chemin hors schéma).
///
/// ```no_run
/// use nos_services::previsualisation::*;
///
/// # fn exemple(m: &[nos_services::memoire::ModificationInstance], s: &dyn nos_services::template::evaluation::FournisseurSchemas) -> Result<(), nos_services::erreurs::ErreurService> {
/// let texte = rendre_modifications(m, FormatModifications::Cli, s)?;
/// print!("{texte}");
/// # Ok(()) }
/// ```
pub fn rendre_modifications(
    _modifications: &[ModificationInstance],
    _format: FormatModifications,
    _schemas: &dyn FournisseurSchemas,
) -> Result<String, ErreurService> {
    unimplemented!("WP317")
}
