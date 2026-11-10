//! Format de stockage sur disque, versionné et déterministe, prêt pour la réplication Raft.
//!
//! Le **journal** est l'objet qui sera répliqué (J8, BRIEF-TECH-8) : une suite d'entrées
//! numérotées `(index, terme)`, sans trou, ajoutées en fin seulement. L'**état courant** (tables
//! `configs` et `fiches`) est le résultat déterministe de l'application, dans l'ordre, de toutes
//! les entrées à partir d'un état vide (invariant **S1**) : [`EtatApplique::appliquer`] est la
//! seule fonction qui définit ce résultat, aussi bien pour l'écriture d'un commit que pour le rejeu.
//!
//! L'encodage est écrit à la main (aucune dépendance de plus), **déterministe** (mêmes données,
//! mêmes octets, sur toutes les machines : entiers petit-boutistes, longueurs explicites, aucun
//! ordre de table de hachage) et protégé par une somme de contrôle. Une entrée corrompue donne
//! [`ErreurStockage::Corrompu`], jamais un `panic!`. La description octet par octet est dans la
//! proposition de contrat WP103 (§4).
//!
//! ```no_run
//! use nos_store::format::{decoder_entree, encoder_entree, EntreeJournal};
//! # fn exemple(entree: EntreeJournal, schemas: &dyn nos_store::format::FournisseurSchemas)
//! #     -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let octets = encoder_entree(&entree)?;
//! let relue = decoder_entree(&octets, schemas)?;
//! assert_eq!(relue.index, entree.index);
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::erreurs::ErreurStockage;
use crate::historique::ResumeCommit;
use crate::moteur::{
    ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};

/// Version du format sur disque écrite par ce code (2 octets dans la table `meta` et dans l'en-tête
/// de chaque enregistrement). Une version inconnue à l'ouverture donne
/// [`ErreurStockage::FormatInconnu`].
pub const VERSION_FORMAT: u16 = 1;

/// Étiquette de l'algorithme d'empreinte de schéma (WP101 : SHA-256 du texte canonique
/// `nos-yang-empreinte-v1`), écrite en texte avant chaque empreinte de 32 octets sur disque.
pub const ETIQUETTE_EMPREINTE: &str = "nos-yang-empreinte-v1";
/// Nom de la table du journal : index `u64` → entrée encadrée (voir [`encoder_entree`]).
pub const TABLE_JOURNAL: &str = "journal";
/// Nom de la table des configs courantes : identifiant d'équipement → enregistrement de config
/// (voir [`encoder_config`]).
pub const TABLE_CONFIGS: &str = "configs";
/// Nom de la table des fiches d'inventaire : identifiant d'équipement → octets de la fiche.
pub const TABLE_FICHES: &str = "fiches";
/// Nom de la table des métadonnées : clé texte → octets (voir [`META_VERSION_FORMAT`] et
/// [`META_DERNIER_INDEX`]).
pub const TABLE_META: &str = "meta";
/// Nom de la table d'index des versions : (identifiant d'équipement, index du commit) → marque
/// (voir la proposition, §4.4). Ajout à la liste de la spec, pour borner le coût de `lire_version`.
pub const TABLE_VERSIONS: &str = "versions";
/// Clé de `meta` : version de format, `u16` petit-boutiste (2 octets).
pub const META_VERSION_FORMAT: &str = "version_format";
/// Clé de `meta` : index du dernier commit appliqué, `u64` petit-boutiste (8 octets). Absente tant
/// que le journal est vide.
pub const META_DERNIER_INDEX: &str = "dernier_index";

/// Fournit le contexte YANG correspondant à une empreinte de schéma.
///
/// Le journal garde l'empreinte du schéma de chaque changement de config ; pour le relire (détail
/// d'un commit, rejeu, `lire_version`), il faut retrouver le contexte. `Arc<ContexteYang>`
/// implémente ce trait pour le cas d'un seul schéma (J1).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::FournisseurSchemas;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(schema: Arc<ContexteYang>) {
/// let fournisseur: &dyn FournisseurSchemas = &schema;
/// let trouve = fournisseur.schema(schema.empreinte());
/// # let _ = trouve;
/// # }
/// ```
pub trait FournisseurSchemas {
    /// Le contexte dont l'empreinte est `empreinte`, ou `None` s'il est inconnu.
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>>;
}

impl FournisseurSchemas for Arc<ContexteYang> {
    /// Rend ce contexte si son empreinte est `empreinte`, `None` sinon.
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        if self.empreinte() == empreinte {
            Some(Arc::clone(self))
        } else {
            None
        }
    }
}

/// Un changement tel qu'il est écrit dans le journal.
///
/// Même contenu que [`ChangementEquipement`](crate::moteur::ChangementEquipement), mais le schéma
/// est remplacé par son empreinte.
///
/// ```no_run
/// # use nos_store::format::ChangementEnregistre;
/// # fn exemple(c: &ChangementEnregistre) {
/// println!("{}", c.equipement());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ChangementEnregistre {
    /// Modification de config.
    Config {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Version sur laquelle la différence s'appuyait.
        base: Option<NumeroCommit>,
        /// Empreinte du schéma de la différence.
        empreinte_schema: EmpreinteSchema,
        /// Ce qui a changé.
        difference: Difference,
    },
    /// Enregistrement (`Some`) ou retrait (`None`) d'une fiche d'inventaire.
    Fiche {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Nouvelle fiche, ou `None` pour retirer l'équipement.
        fiche: Option<Vec<u8>>,
    },
}

impl ChangementEnregistre {
    /// L'équipement visé par ce changement.
    ///
    /// ```no_run
    /// # use nos_store::format::ChangementEnregistre;
    /// # fn exemple(c: &ChangementEnregistre) {
    /// let _eq = c.equipement();
    /// # }
    /// ```
    pub fn equipement(&self) -> &IdEquipement {
        match self {
            ChangementEnregistre::Config { equipement, .. }
            | ChangementEnregistre::Fiche { equipement, .. } => equipement,
        }
    }
}

/// Contenu d'un commit tel qu'il est écrit dans le journal : le contenu de
/// [`NouveauCommit`] plus, par changement de config, l'empreinte du schéma.
///
/// ```no_run
/// # use nos_store::format::CommitEnregistre;
/// # use nos_store::moteur::NouveauCommit;
/// # fn exemple(commit: &NouveauCommit) {
/// let enregistre = CommitEnregistre::depuis_commit(commit);
/// println!("{} : {}", enregistre.auteur, enregistre.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct CommitEnregistre {
    /// Qui.
    pub auteur: String,
    /// Pourquoi.
    pub message: String,
    /// Quand.
    pub horodatage: Horodatage,
    /// Les changements, dans l'ordre d'application.
    pub changements: Vec<ChangementEnregistre>,
}

impl CommitEnregistre {
    /// Convertit un commit à enregistrer (le schéma de chaque changement de config devient son
    /// empreinte).
    ///
    /// ```no_run
    /// # use nos_store::format::CommitEnregistre;
    /// # use nos_store::moteur::NouveauCommit;
    /// # fn exemple(commit: &NouveauCommit) {
    /// let _enregistre = CommitEnregistre::depuis_commit(commit);
    /// # }
    /// ```
    pub fn depuis_commit(_commit: &NouveauCommit) -> CommitEnregistre {
        unimplemented!("WP116")
    }
}

/// Une entrée du journal : l'objet qui sera répliqué par Raft.
///
/// `index` est le numéro du commit (1, 2, 3… sans trou). `terme` vaut 0 en J1 (réservé à Raft).
///
/// ```no_run
/// # use nos_store::format::{CommitEnregistre, EntreeJournal};
/// # fn exemple(commit: CommitEnregistre) {
/// let entree = EntreeJournal { index: 1, terme: 0, commit };
/// # let _ = entree;
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct EntreeJournal {
    /// Numéro du commit.
    pub index: u64,
    /// Terme Raft (0 en J1).
    pub terme: u64,
    /// Contenu.
    pub commit: CommitEnregistre,
}

/// Somme de contrôle CRC-32 (variante ISO-HDLC, celle de zlib : polynôme réfléchi `0xEDB88320`,
/// valeur initiale et finale `0xFFFFFFFF`). Vecteur de test : les 9 octets `123456789` donnent
/// `0xCBF43926`.
///
/// ```no_run
/// use nos_store::format::somme_controle;
/// assert_eq!(somme_controle(b"123456789"), 0xCBF4_3926);
/// ```
pub fn somme_controle(_octets: &[u8]) -> u32 {
    unimplemented!("WP116")
}

/// Encode une entrée de journal, en octets **déterministes** : encadrement
/// `version u16 | longueur u32 | corps | CRC-32 u32` (proposition §4.2, §4.3).
///
/// L'ordre des changements est écrit tel quel (déterminisme **pour une même suite ordonnée** de
/// changements : l'égalité de `Difference` ignore l'ordre, les octets non). Décoder puis ré-encoder
/// redonne les mêmes octets.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si un champ `octets` / `texte` dépasse `u32::MAX` octets, si
/// une liste dépasse `u32::MAX` éléments, ou si le corps `L` (sans les 10 octets d'encadrement)
/// dépasse `u32::MAX` : `L = u32::MAX` est accepté, `L = u32::MAX + 1` est refusé. Jamais de
/// troncature ni de `panic!`. [`ErreurStockage::Corrompu`] si un `empreinte_schema` d'un
/// changement diffère de `difference.empreinte_schema()` (entrée incohérente) ou si `terme` n'est
/// pas 0 (J1).
///
/// ```no_run
/// # use nos_store::format::{encoder_entree, EntreeJournal};
/// # fn exemple(entree: &EntreeJournal) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_entree(entree)?;
/// assert_eq!(octets, encoder_entree(entree)?);
/// # Ok(()) }
/// ```
pub fn encoder_entree(_entree: &EntreeJournal) -> Result<Vec<u8>, ErreurStockage> {
    unimplemented!("WP116")
}

/// Décode une entrée de journal. Le fournisseur sert à retrouver le contexte YANG de chaque
/// changement de config (par son empreinte), nécessaire pour relire les valeurs.
///
/// # Erreurs
///
/// Ordre des contrôles d'encadrement : (1) au moins 10 octets, sinon `Corrompu` ; (2) **version**
/// d'en-tête, sinon `FormatInconnu` (une entrée d'une version future est donc reconnue comme telle
/// même si sa somme de contrôle est autre) ; (3) longueur `L` cohérente avec la taille des octets
/// (`6 + L + 4`), sinon `Corrompu` ; (4) **CRC-32**, sinon `Corrompu` ; puis le corps.
/// [`ErreurStockage::Corrompu`] aussi pour : balise inconnue, texte non UTF-8, octets en trop,
/// liste `equipements` de l'en-tête différente de celle déduite des changements (triée, sans
/// doublon), `terme` différent de 0 (J1), `empreinte_schema` d'un changement différente de
/// l'empreinte du contexte rendu par le fournisseur. Autres erreurs :
/// [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::Donnees`]. Aucune longueur lue n'est utilisée pour allouer avant d'avoir été
/// comparée à la taille des octets restants.
///
/// ```no_run
/// # use nos_store::format::{decoder_entree, FournisseurSchemas};
/// # fn exemple(octets: &[u8], schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let entree = decoder_entree(octets, schemas)?;
/// # let _ = entree;
/// # Ok(()) }
/// ```
pub fn decoder_entree(
    _octets: &[u8],
    _schemas: &dyn FournisseurSchemas,
) -> Result<EntreeJournal, ErreurStockage> {
    unimplemented!("WP116")
}

/// Lit le résumé d'une entrée de journal (numéro, auteur, heure, message, équipements touchés)
/// **sans schéma** : vérifie l'encadrement et la somme de contrôle, lit l'en-tête de l'entrée et
/// s'arrête avant les changements. Sert à `Magasin::journal`.
///
/// # Erreurs
///
/// [`ErreurStockage::Corrompu`], [`ErreurStockage::FormatInconnu`].
///
/// ```no_run
/// # use nos_store::format::decoder_resume;
/// # fn exemple(octets: &[u8]) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let resume = decoder_resume(octets)?;
/// println!("{} par {}", resume.numero, resume.auteur);
/// # Ok(()) }
/// ```
pub fn decoder_resume(_octets: &[u8]) -> Result<ResumeCommit, ErreurStockage> {
    unimplemented!("WP116")
}

/// Encode un arbre de données (corps seul, sans encadrement) : liste des nœuds dans l'ordre de
/// `ArbreDonnees::parcourir`, chacun avec son chemin et, pour une feuille, sa valeur canonique
/// (proposition §4.5). Mêmes arbres (au sens de `==`), mêmes octets.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si le nombre de nœuds, un chemin ou une valeur dépasse
/// `u32::MAX` (même règle de taille que [`encoder_entree`]).
///
/// ```no_run
/// # use nos_data::arbre::ArbreDonnees;
/// # use nos_store::format::encoder_arbre;
/// # fn exemple(arbre: &ArbreDonnees) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_arbre(arbre)?;
/// # let _ = octets;
/// # Ok(()) }
/// ```
pub fn encoder_arbre(_arbre: &ArbreDonnees) -> Result<Vec<u8>, ErreurStockage> {
    unimplemented!("WP116")
}

/// Décode un arbre écrit par [`encoder_arbre`] dans le contexte `schema`. Propriété :
/// `decoder_arbre(&encoder_arbre(&a), &schema)? == a` (égalité sémantique de `nos-data`, I6).
///
/// # Erreurs
///
/// [`ErreurStockage::Corrompu`] (octets mal formés), [`ErreurStockage::Donnees`] (chemin ou valeur
/// que `schema` refuse).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decoder_arbre;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(octets: &[u8], schema: &Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let arbre = decoder_arbre(octets, schema)?;
/// # let _ = arbre;
/// # Ok(()) }
/// ```
pub fn decoder_arbre(
    _octets: &[u8],
    _schema: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, ErreurStockage> {
    unimplemented!("WP116")
}

/// Encode un enregistrement de config (valeur des tables `configs`, et instantanés de `versions`) :
/// encadrement `version u16 | longueur u32 | corps | CRC-32 u32` où le corps est
/// `version de la config u64 | empreinte (étiquette texte + 32 octets) | arbre (encoder_arbre)`.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si le corps `L` (sans les 10 octets d'encadrement) dépasse
/// `u32::MAX` (`L = u32::MAX` accepté, `u32::MAX + 1` refusé), comme [`encoder_entree`]. La même
/// borne vaut pour les instantanés de la table `versions`.
///
/// ```no_run
/// # use nos_data::arbre::ArbreDonnees;
/// # use nos_store::format::encoder_config;
/// # use nos_store::moteur::NumeroCommit;
/// # use nos_yang::contexte::EmpreinteSchema;
/// # fn exemple(arbre: &ArbreDonnees, empreinte: EmpreinteSchema) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_config(NumeroCommit(3), empreinte, arbre)?;
/// # let _ = octets;
/// # Ok(()) }
/// ```
pub fn encoder_config(
    _version: NumeroCommit,
    _empreinte: EmpreinteSchema,
    _arbre: &ArbreDonnees,
) -> Result<Vec<u8>, ErreurStockage> {
    unimplemented!("WP116")
}

/// Décode un enregistrement de config écrit par [`encoder_config`] dans le contexte `schema`.
///
/// # Erreurs
///
/// [`ErreurStockage::SchemaIncompatible`] si l'empreinte lue n'est pas celle de `schema` ;
/// [`ErreurStockage::Corrompu`] ; [`ErreurStockage::FormatInconnu`] ; [`ErreurStockage::Donnees`].
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decoder_config;
/// # use nos_store::moteur::IdEquipement;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(octets: &[u8], schema: &Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let config = decoder_config(&IdEquipement::nouveau("pe1")?, octets, schema)?;
/// # let _ = config;
/// # Ok(()) }
/// ```
pub fn decoder_config(
    _equipement: &IdEquipement,
    _octets: &[u8],
    _schema: &Arc<ContexteYang>,
) -> Result<ConfigStockee, ErreurStockage> {
    unimplemented!("WP116")
}

/// État courant calculé en mémoire par l'application d'entrées de journal : la « machine à états »
/// déterministe que Raft rejouera (invariant S1).
///
/// ```no_run
/// # use nos_store::format::{EntreeJournal, EtatApplique, FournisseurSchemas};
/// # fn exemple(entrees: &[EntreeJournal], schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let mut etat = EtatApplique::vide();
/// for entree in entrees {
///     etat.appliquer(entree, schemas)?;
/// }
/// println!("{} fiches", etat.fiches().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct EtatApplique {
    _configs: BTreeMap<IdEquipement, ConfigStockee>,
    _fiches: BTreeMap<IdEquipement, Vec<u8>>,
    _dernier_index: u64,
}

impl EtatApplique {
    /// État vide (aucun commit appliqué).
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// let etat = EtatApplique::vide();
    /// # let _ = etat;
    /// ```
    pub fn vide() -> EtatApplique {
        EtatApplique::default()
    }

    /// Applique une entrée. Règles (identiques pour l'écriture d'un commit et pour le rejeu) :
    /// l'index doit être le dernier index + 1 ; les changements s'appliquent dans l'ordre ;
    /// `Fiche` enregistre ou retire la fiche (retirer la fiche retire la config) ; `Config`
    /// exige une fiche, compare `base` à la version courante, exige la même empreinte de schéma
    /// que la config courante, applique la différence avec `nos_data::diff::appliquer` et donne à
    /// la config la version `index`. Atomique : en cas d'erreur, l'état est inchangé.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`] (index non consécutif, base qui ne correspond pas : le journal
    /// est incohérent), [`ErreurStockage::EquipementInconnu`], [`ErreurStockage::SchemaAbsent`],
    /// [`ErreurStockage::SchemaIncompatible`], [`ErreurStockage::Donnees`].
    ///
    /// ```no_run
    /// # use nos_store::format::{EntreeJournal, EtatApplique, FournisseurSchemas};
    /// # fn exemple(etat: &mut EtatApplique, entree: &EntreeJournal, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// etat.appliquer(entree, schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn appliquer(
        &mut self,
        _entree: &EntreeJournal,
        _schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        unimplemented!("WP116")
    }

    /// Les configs courantes, par équipement.
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// for (id, config) in etat.configs() {
    ///     println!("{id} : version {}", config.version);
    /// }
    /// # }
    /// ```
    pub fn configs(&self) -> &BTreeMap<IdEquipement, ConfigStockee> {
        &self._configs
    }

    /// Les fiches courantes, par équipement.
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// println!("{} fiches", etat.fiches().len());
    /// # }
    /// ```
    pub fn fiches(&self) -> &BTreeMap<IdEquipement, Vec<u8>> {
        &self._fiches
    }

    /// Index du dernier commit appliqué (0 si aucun).
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// let _n = etat.dernier_index();
    /// # }
    /// ```
    pub fn dernier_index(&self) -> u64 {
        self._dernier_index
    }
}

impl Magasin {
    /// Vérifie l'invariant **S1** : rejoue tout le journal depuis un état vide
    /// ([`EtatApplique`]) et compare le résultat à l'état stocké (tables `configs`, `fiches`,
    /// `versions`, `meta`). Lecture seule ; travaille sur un instantané ; sert aussi de base à la
    /// reconstruction par Raft (J8).
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`] au premier écart (la table et la clé sont dans l'erreur),
    /// [`ErreurStockage::SchemaAbsent`] si `schemas` ne connaît pas une empreinte du journal,
    /// ainsi que les erreurs de décodage de [`decoder_entree`].
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// magasin.reconstruire_depuis_journal(schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn reconstruire_depuis_journal(
        &self,
        _schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        unimplemented!("WP116")
    }
}
