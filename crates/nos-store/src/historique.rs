//! Historique minimal : journal des commits et relecture d'une version passée (BRIEF-SIG-3).
//!
//! Chaque commit garde son numéro, son auteur, son heure, son message et les équipements touchés ;
//! on relit la config d'un équipement à n'importe quel commit. L'historique est en ajout seul : un
//! commit écrit ne change plus jamais. Recherche par date, « qui a changé ce chemin » et retour en
//! arrière : J2 (WP202, WP212, WP213).
//!
//! ```no_run
//! use nos_store::historique::FiltreJournal;
//! # fn exemple(magasin: &nos_store::moteur::Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let derniers = magasin.journal(&FiltreJournal { limite: Some(10), ..FiltreJournal::default() })?;
//! for c in derniers {
//!     println!("{} {} {}", c.numero, c.auteur, c.message);
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurStockage;
use crate::format::{ChangementEnregistre, FournisseurSchemas};
use crate::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

/// Filtre de [`Magasin::journal`]. Tous les champs à `None` : tout le journal.
///
/// ```
/// use nos_store::historique::FiltreJournal;
/// let f = FiltreJournal::default();
/// assert!(f.equipement.is_none() && f.depuis.is_none() && f.limite.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltreJournal {
    /// Ne garde que les commits qui touchent cet équipement (config ou fiche).
    pub equipement: Option<IdEquipement>,
    /// Ne garde que les commits de numéro supérieur ou égal (borne incluse).
    pub depuis: Option<NumeroCommit>,
    /// Nombre maximal de commits rendus (les plus récents d'abord). Appliqué après les autres
    /// filtres.
    pub limite: Option<usize>,
}

/// Résumé d'un commit, sans ses différences.
///
/// ```no_run
/// # use nos_store::historique::ResumeCommit;
/// # fn exemple(r: &ResumeCommit) {
/// println!("{} par {} : {}", r.numero, r.auteur, r.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeCommit {
    /// Numéro du commit.
    pub numero: NumeroCommit,
    /// Qui.
    pub auteur: String,
    /// Quand.
    pub horodatage: Horodatage,
    /// Pourquoi.
    pub message: String,
    /// Équipements touchés (config ou fiche), triés, sans doublon.
    pub equipements: Vec<IdEquipement>,
}

/// Détail d'un commit : le résumé et les changements enregistrés (avec les différences).
///
/// ```no_run
/// # use nos_store::historique::DetailCommit;
/// # fn exemple(d: &DetailCommit) {
/// for c in &d.changements {
///     println!("{} touché par le commit {}", c.equipement(), d.resume.numero);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DetailCommit {
    /// Résumé.
    pub resume: ResumeCommit,
    /// Changements dans l'ordre d'application.
    pub changements: Vec<ChangementEnregistre>,
}

impl Magasin {
    /// Journal des commits, **du plus récent au plus ancien**, selon le filtre.
    ///
    /// Coût : proportionnel au nombre de commits rendus (index par équipement quand le filtre en
    /// nomme un), pas à la taille du journal.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_store::historique::FiltreJournal;
    /// # use nos_store::moteur::{IdEquipement, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let filtre = FiltreJournal { equipement: Some(IdEquipement::nouveau("pe1")?), ..FiltreJournal::default() };
    /// let commits = magasin.journal(&filtre)?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn journal(&self, _filtre: &FiltreJournal) -> Result<Vec<ResumeCommit>, ErreurStockage> {
        unimplemented!("WP117")
    }

    /// Détail d'un commit (résumé et différences par équipement), ou `None` si ce numéro n'existe
    /// pas. `schemas` sert à relire les différences (par empreinte de schéma).
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`].
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Magasin, NumeroCommit};
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// if let Some(detail) = magasin.detail_commit(NumeroCommit(1), schemas)? {
    ///     println!("{} changements", detail.changements.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        _numero: NumeroCommit,
        _schemas: &dyn FournisseurSchemas,
    ) -> Result<Option<DetailCommit>, ErreurStockage> {
        unimplemented!("WP117")
    }

    /// Config de l'équipement **juste après** le commit `numero`, même si ce commit ne l'a pas
    /// touchée (dernière config écrite à ou avant ce numéro). Rend `None` si l'équipement n'avait
    /// pas encore de config à ce moment, ou si elle venait d'être retirée.
    ///
    /// Propriété testable : pour tout commit `n`, `lire_version(eq, n, s)` est égal à l'application
    /// successive, depuis un arbre vide, des différences de `eq` des commits `1..=n`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::CommitInconnu`] si `numero` n'existe pas ;
    /// [`ErreurStockage::SchemaIncompatible`] si la config à relire a été écrite avec un autre
    /// schéma que `schema` ; [`ErreurStockage::Corrompu`] ; [`ErreurStockage::Donnees`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{IdEquipement, Magasin, NumeroCommit};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let ancienne = magasin.lire_version(&IdEquipement::nouveau("pe1")?, NumeroCommit(3), &schema)?;
    /// # let _: Option<nos_data::arbre::ArbreDonnees> = ancienne;
    /// # Ok(()) }
    /// ```
    pub fn lire_version(
        &self,
        _equipement: &IdEquipement,
        _numero: NumeroCommit,
        _schema: &Arc<ContexteYang>,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        unimplemented!("WP117")
    }
}
