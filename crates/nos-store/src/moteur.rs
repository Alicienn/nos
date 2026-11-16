//! Moteur de stockage transactionnel de M3 : ouverture du magasin, lecture de la config courante,
//! écriture atomique d'un commit.
//!
//! Le magasin garde, par équipement, la config de référence (l'équivalent de la config « intended »
//! que l'outil pousse, RFC 8342 §5.1) et une fiche d'inventaire opaque. Toute modification passe
//! par un **commit** : un numéro, un auteur, un message, une heure et une liste de changements,
//! écrits dans le journal et dans l'état courant **dans une seule transaction** `redb`.
//!
//! - L'API est **synchrone** ; [`Magasin`] est `Send + Sync`, ses méthodes prennent `&self`. Les
//!   appelants asynchrones utilisent `tokio::task::spawn_blocking`.
//! - Un seul écrivain à la fois (les autres attendent), lecteurs concurrents : un lecteur ne voit
//!   jamais un commit à moitié écrit (RFC 8342 §5.1.3).
//! - Aucun type de `redb` n'apparaît dans une signature publique (BRIEF-TECH-7).
//!
//! ```no_run
//! use std::path::Path;
//! use nos_store::moteur::{Magasin, OptionsMagasin};
//!
//! # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let magasin = Magasin::ouvrir(Path::new("nos-donnees/store.redb"), OptionsMagasin::default())?;
//! let dernier = magasin.dernier_commit()?;
//! # let _ = dernier;
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fmt::Debug;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
use sha2::{Digest, Sha256};

use crate::audit::{
    CHEMINS_EVENEMENT_MAX, CLE_ANNEXE_ANCRE, CLE_ANNEXE_TETE, CheminTouche, DETAILS_EVENEMENT_MAX,
    Empreinte, EntreeAudit, EvenementAudit, GenreEvenement, IdentiteActeur, LOT_AUDIT_MAX_OCTETS,
    LOT_MAX, OperationChemin, PorteEntree, Resultat, TAILLE_EVENEMENT_MAX, cle_annexe_entree,
};
use crate::erreurs::ErreurStockage;
use crate::format::{
    ChangementEnregistre, CommitEnregistre, EntreeJournal, FournisseurSchemas, VERSION_FORMAT,
};

pub(crate) const TABLE_JOURNAL: TableDefinition<u64, &[u8]> =
    TableDefinition::new(crate::format::TABLE_JOURNAL);
pub(crate) const TABLE_CONFIGS: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_CONFIGS);
pub(crate) const TABLE_FICHES: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_FICHES);
pub(crate) const TABLE_META: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_META);
pub(crate) const TABLE_VERSIONS: TableDefinition<(&str, u64), &[u8]> =
    TableDefinition::new(crate::format::TABLE_VERSIONS);
pub(crate) const TABLE_ANNEXES: TableDefinition<&str, &[u8]> =
    TableDefinition::new(crate::format::TABLE_ANNEXES);
pub(crate) const TABLE_ANNEXES_VERSIONS: TableDefinition<&str, u64> =
    TableDefinition::new(crate::format::TABLE_ANNEXES_VERSIONS);

#[derive(Debug, Clone, Copy)]
struct SuiviEquipement {
    a_config: bool,
    zeros_consecutifs: u32,
    est_premier: bool,
}

fn est_disque_plein_storage(e: &redb::StorageError) -> bool {
    if let redb::StorageError::Io(io_err) = e {
        io_err.kind() == std::io::ErrorKind::StorageFull
    } else {
        false
    }
}

/// Identifiant d'équipement : 1 à 64 caractères parmi `[A-Za-z0-9._-]`.
///
/// Défini ici parce que M3 est le premier module qui en a besoin ; M4, M5 et M8 le réutilisent.
/// L'ordre (`Ord`) est l'ordre des octets du texte. `Display` écrit le texte tel quel.
///
/// ```no_run
/// use nos_store::moteur::IdEquipement;
///
/// # fn main() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let id = IdEquipement::nouveau("pe1.sr-os_01")?;
/// assert_eq!(id.to_string(), "pe1.sr-os_01");
/// assert!(IdEquipement::nouveau("").is_err());
/// assert!(IdEquipement::nouveau("a b").is_err());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdEquipement(String);

impl IdEquipement {
    /// Valide et construit un identifiant.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::IdentifiantInvalide`] si le texte est vide, dépasse 64 caractères ou
    /// contient un caractère hors `[A-Za-z0-9._-]`.
    ///
    /// ```no_run
    /// use nos_store::moteur::IdEquipement;
    /// assert!(IdEquipement::nouveau("routeur-1").is_ok());
    /// assert!(IdEquipement::nouveau(&"x".repeat(65)).is_err());
    /// ```
    pub fn nouveau(texte: &str) -> Result<IdEquipement, ErreurStockage> {
        if texte.is_empty() || texte.len() > 64 {
            return Err(ErreurStockage::IdentifiantInvalide {
                valeur: texte.to_owned(),
                raison: format!(
                    "identifiant d'équipement de longueur {} invalide (attendu 1 à 64)",
                    texte.len()
                ),
            });
        }
        for c in texte.chars() {
            if !c.is_ascii_alphanumeric() && c != '.' && c != '_' && c != '-' {
                return Err(ErreurStockage::IdentifiantInvalide {
                    valeur: texte.to_owned(),
                    raison: format!(
                        "caractère '{c}' interdit dans l'identifiant (attendu [A-Za-z0-9._-])"
                    ),
                });
            }
        }
        Ok(IdEquipement(texte.to_owned()))
    }

    /// Le texte de l'identifiant.
    ///
    /// ```no_run
    /// use nos_store::moteur::IdEquipement;
    /// # fn main() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let id = IdEquipement::nouveau("pe1")?;
    /// assert_eq!(id.as_str(), "pe1");
    /// # Ok(()) }
    /// ```
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdEquipement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for IdEquipement {
    type Err = ErreurStockage;

    /// Même règle que [`IdEquipement::nouveau`].
    fn from_str(texte: &str) -> Result<IdEquipement, ErreurStockage> {
        IdEquipement::nouveau(texte)
    }
}

/// Numéro d'un commit : commence à 1, strictement croissant, **sans trou**.
///
/// C'est aussi l'`index` de l'entrée de journal correspondante (futur index Raft). Il sert de
/// « version » à la config d'un équipement : la version d'une config est le numéro du dernier commit
/// qui l'a écrite.
///
/// ```
/// use nos_store::moteur::NumeroCommit;
/// assert_eq!(NumeroCommit::PREMIER, NumeroCommit(1));
/// assert_eq!(NumeroCommit(41).suivant(), NumeroCommit(42));
/// assert_eq!(NumeroCommit(7).to_string(), "7");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NumeroCommit(pub u64);

impl NumeroCommit {
    /// Le premier numéro (1).
    pub const PREMIER: NumeroCommit = NumeroCommit(1);

    /// Le numéro suivant (saturé à `u64::MAX`, jamais atteint en pratique).
    pub fn suivant(self) -> NumeroCommit {
        NumeroCommit(self.0.saturating_add(1))
    }
}

impl fmt::Display for NumeroCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Heure d'un commit : millisecondes depuis l'époque Unix, en UTC.
///
/// **Fournie par l'appelant** (testabilité ; déterminisme pour la réplication : tous les serveurs
/// rejouent la même valeur). Le magasin ne lit jamais l'horloge.
///
/// ```
/// use nos_store::moteur::Horodatage;
/// assert_eq!(Horodatage(1_700_000_000_000).to_string(), "1700000000000");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Horodatage(pub u64);

impl fmt::Display for Horodatage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Réglages d'ouverture du magasin.
///
/// ```
/// use nos_store::moteur::OptionsMagasin;
/// let options = OptionsMagasin { intervalle_instantanes: 8, ..OptionsMagasin::default() };
/// assert_eq!(options.intervalle_instantanes, 8);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsMagasin {
    /// Une config complète (instantané) est gardée toutes les `intervalle_instantanes` versions
    /// d'un équipement, pour borner le coût de `lire_version` (voir la proposition, §4.4).
    /// Défaut : 16. Valeur 0 interdite : traitée comme 1.
    ///
    /// Cet intervalle est enregistré dans la table `meta` à la création du magasin (clé
    /// `intervalle_instantanes`, u64 petit-boutiste). À l'ouverture d'un magasin existant, la
    /// valeur enregistrée fait foi ; si la valeur passée en option diffère, la valeur enregistrée
    /// est conservée sans erreur.
    pub intervalle_instantanes: u32,
    /// Taille du cache de pages du moteur, en octets (mémoire bornée, brief). Défaut : 64 Mio.
    pub cache_octets: usize,
}

impl Default for OptionsMagasin {
    fn default() -> OptionsMagasin {
        OptionsMagasin {
            intervalle_instantanes: 16,
            cache_octets: 64 * 1024 * 1024,
        }
    }
}

/// Config courante d'un équipement, telle que relue du magasin.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::moteur::{IdEquipement, Magasin};
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let eq = IdEquipement::nouveau("pe1")?;
/// if let Some(config) = magasin.lire_config(&eq, &schema)? {
///     println!("version {} ({} nœuds)", config.version, config.arbre.taille());
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct ConfigStockee {
    /// L'arbre de données, dans le schéma demandé à la lecture.
    pub arbre: ArbreDonnees,
    /// Numéro du dernier commit qui a écrit cette config (à donner comme `base` au commit suivant).
    pub version: NumeroCommit,
    /// Empreinte du schéma avec lequel la config a été écrite (égale à celle du schéma demandé).
    pub empreinte_schema: EmpreinteSchema,
}

/// Un changement visant un équipement, dans un commit.
///
/// Les changements d'un commit s'appliquent **dans l'ordre**. Les changements d'inventaire passent
/// par le journal, comme tout ce qui devra être répliqué par Raft.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::moteur::{ChangementEquipement, IdEquipement};
/// # use nos_yang::contexte::ContexteYang;
/// # use nos_data::diff::Difference;
/// # fn exemple(difference: Difference) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let eq = IdEquipement::nouveau("pe1")?;
/// let _fiche = ChangementEquipement::Fiche { equipement: eq.clone(), fiche: Some(b"fiche".to_vec()) };
/// let _config = ChangementEquipement::Config { equipement: eq, base: None, difference };
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub enum ChangementEquipement {
    /// Modification de la config de l'équipement.
    ///
    /// `base` est la version sur laquelle la différence a été calculée (`None` : pas de config
    /// jusque-là, la différence part d'un arbre vide). Si elle n'est pas égale à la version de la
    /// config au moment où ce changement s'applique → [`ErreurStockage::BaseObsolete`]. La
    /// différence est appliquée par `nos_data::diff::appliquer` (stricte : un désaccord est une
    /// [`ErreurStockage::Donnees`]). L'équipement doit avoir une fiche (déjà enregistrée, ou
    /// ajoutée plus tôt dans le même commit), sinon [`ErreurStockage::EquipementInconnu`].
    ///
    /// Le schéma de la config est celui de la différence (`Difference::schema`) ; son empreinte
    /// est enregistrée dans le journal.
    Config {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Version de la config sur laquelle la différence s'appuie.
        base: Option<NumeroCommit>,
        /// Ce qui change (porte son propre schéma : `Difference::schema`).
        difference: Difference,
    },
    /// Enregistre (`Some`) ou retire (`None`) la fiche d'inventaire de l'équipement, octets
    /// opaques encodés par M5. Retirer la fiche retire aussi la config courante de l'équipement
    /// (le journal la garde). Retirer la fiche d'un équipement qui n'en a pas est permis : sans
    /// effet sur l'état, mais le changement est écrit dans le journal.
    Fiche {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Nouvelle fiche, ou `None` pour retirer l'équipement.
        fiche: Option<Vec<u8>>,
    },
    /// Écrit (`Some`, remplace) ou retire (`None`) une **annexe** : des octets opaques rangés sous
    /// une clé, qui ne sont ni une config ni une fiche d'équipement (WP325T ; par exemple la mémoire
    /// d'un service, WP316). L'annexe entre dans le **même** commit atomique que les autres
    /// changements : tout est écrit ou rien. Les annexes ne comptent pas parmi les équipements
    /// touchés du commit. Retirer une annexe absente est permis : sans effet sur l'état, mais le
    /// changement est écrit dans le journal. Pas de version par annexe : le dernier écrit gagne
    /// (le numéro du commit qui l'a écrite se lit par [`Magasin::numero_commit_annexe`]).
    ///
    /// La clé est validée par [`valider_cle_annexe`] avant toute écriture
    /// ([`ErreurStockage::IdentifiantInvalide`]).
    ///
    /// ```no_run
    /// # use nos_store::moteur::ChangementEquipement;
    /// let _ecrit = ChangementEquipement::Annexe { cle: "service_memoire/a".to_owned(), octets: Some(b"x".to_vec()) };
    /// let _retire = ChangementEquipement::Annexe { cle: "service_memoire/a".to_owned(), octets: None };
    /// ```
    Annexe {
        /// Clé de l'annexe (voir [`valider_cle_annexe`]).
        cle: String,
        /// Nouveaux octets, ou `None` pour retirer l'annexe.
        octets: Option<Vec<u8>>,
    },
}

/// Longueur maximale, en **octets** UTF-8, d'une clé d'annexe.
///
/// ```
/// assert_eq!(nos_store::moteur::LONGUEUR_MAX_CLE_ANNEXE, 4096);
/// ```
pub const LONGUEUR_MAX_CLE_ANNEXE: usize = 4096;

/// Vérifie une clé d'annexe. Règle fixée par WP325T (elle remplace `[A-Za-z0-9._-]` de 1 à 128
/// caractères de la spec, parce que le contrat WP302 §4.5 range le texte d'une `IdInstance`, par
/// exemple `/l3vpn:vpn[name='v1']`, après le préfixe `service_memoire/`) : de 1 à
/// [`LONGUEUR_MAX_CLE_ANNEXE`] **octets** UTF-8, aucun caractère de contrôle (`char::is_control` :
/// NUL, retour à la ligne, tabulation, etc.). Espaces, `/`, `[`, `'`, `:` et lettres accentuées sont admis.
///
/// # Erreurs
///
/// [`ErreurStockage::IdentifiantInvalide`] (clé vide, trop longue ou avec un caractère de contrôle).
///
/// ```no_run
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// nos_store::moteur::valider_cle_annexe("service_memoire//l3vpn:vpn[name='v1']")?;
/// # Ok(()) }
/// ```
pub fn valider_cle_annexe(cle: &str) -> Result<(), ErreurStockage> {
    if cle.is_empty() || cle.len() > LONGUEUR_MAX_CLE_ANNEXE || cle.chars().any(char::is_control) {
        return Err(ErreurStockage::IdentifiantInvalide {
            valeur: cle.to_owned(),
            raison: format!(
                "clé d'annexe invalide : attendu 1 à {LONGUEUR_MAX_CLE_ANNEXE} octets UTF-8 sans caractère de contrôle"
            ),
        });
    }
    Ok(())
}

fn valider_espace_aux(espace: &str) -> Result<(), ErreurStockage> {
    if espace.is_empty()
        || espace.len() > 128
        || !espace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ErreurStockage::IdentifiantInvalide {
            valeur: espace.to_owned(),
            raison: "espace auxiliaire invalide".to_owned(),
        });
    }
    Ok(())
}

fn valider_cle_aux(cle: &str) -> Result<(), ErreurStockage> {
    if cle.is_empty() || cle.len() > LONGUEUR_MAX_CLE_ANNEXE || cle.chars().any(char::is_control) {
        return Err(ErreurStockage::IdentifiantInvalide {
            valeur: cle.to_owned(),
            raison: "clé auxiliaire invalide".to_owned(),
        });
    }
    Ok(())
}

/// Un commit à enregistrer.
///
/// Un commit sans changement est accepté et enregistré (le refus d'un commit vide relève de M4).
///
/// ```no_run
/// # use nos_store::moteur::{Horodatage, Magasin, NouveauCommit};
/// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let numero = magasin.valider_commit(NouveauCommit {
///     auteur: "alice".to_owned(),
///     message: "commit à blanc".to_owned(),
///     horodatage: Horodatage(1_700_000_000_000),
///     changements: Vec::new(),
/// })?;
/// println!("commit {numero}");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct NouveauCommit {
    /// Qui fait le changement. Non vide, sinon [`ErreurStockage::IdentifiantInvalide`].
    pub auteur: String,
    /// Pourquoi (peut être vide, jusqu'à 64 Kio au moins).
    pub message: String,
    /// Quand.
    pub horodatage: Horodatage,
    /// Les changements, appliqués dans l'ordre.
    pub changements: Vec<ChangementEquipement>,
}

/// Opération sur l'espace auxiliaire atomique avec un commit appliqué.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationAux {
    /// Espace logique (par exemple `file` ou `migration`).
    pub espace: String,
    /// Clé UTF-8 dans cet espace.
    pub cle: String,
    /// Octets à écrire, ou `None` pour supprimer la clé.
    pub valeur: Option<Vec<u8>>,
    /// Version à comparer avant modification, ou `None` sans comparaison.
    pub version_attendue: Option<u64>,
}

/// Commit et opérations auxiliaires proposés ensemble au journal Raft.
#[derive(Debug, Clone)]
pub struct EcritureRepliquee {
    /// Commit métier à appliquer.
    pub commit: NouveauCommit,
    /// Modifications atomiques des espaces auxiliaires.
    pub auxiliaires: Vec<OperationAux>,
    /// Entrées d'audit J7 déjà masquées et bornées, incluses dans la même application atomique.
    pub audit: Vec<crate::audit::EntreeAudit>,
}

/// Valeur auxiliaire et version de sa dernière modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValeurAux {
    /// Octets persistés.
    pub octets: Vec<u8>,
    /// Version incrémentée à chaque modification.
    pub version: u64,
}

/// Résultat idempotent de l'application d'un index Raft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultatApplication {
    /// L'entrée a avancé le journal local.
    Appliquee,
    /// L'entrée avait déjà été appliquée et n'a rien modifié.
    DejaApplicable,
}

/// Passerelle synchrone utilisée par le magasin pour proposer une écriture à Raft.
pub trait PasserelleEcriture: Send + Sync + Debug {
    /// Propose une écriture et rend son numéro après majorité et application locale.
    fn proposer(&self, ecriture: EcritureRepliquee) -> Result<NumeroCommit, ErreurStockage>;
}

#[derive(Debug)]
struct VerrouEcrivain {
    etat: Mutex<Option<ThreadId>>,
    cond: Condvar,
}

impl VerrouEcrivain {
    fn nouveau() -> VerrouEcrivain {
        VerrouEcrivain {
            etat: Mutex::new(None),
            cond: Condvar::new(),
        }
    }

    fn acquerir(&self) -> Result<GardeEcrivain<'_>, ErreurStockage> {
        let id_courant = std::thread::current().id();
        let mut garde = self.etat.lock().unwrap_or_else(|p| p.into_inner());
        if *garde == Some(id_courant) {
            return Err(ErreurStockage::Moteur {
                message: "transaction d'écriture déjà ouverte dans ce fil".to_owned(),
            });
        }
        while garde.is_some() {
            garde = self.cond.wait(garde).unwrap_or_else(|p| p.into_inner());
            if *garde == Some(id_courant) {
                return Err(ErreurStockage::Moteur {
                    message: "transaction d'écriture déjà ouverte dans ce fil".to_owned(),
                });
            }
        }
        *garde = Some(id_courant);
        Ok(GardeEcrivain { verrou: self })
    }
}

#[derive(Debug)]
struct GardeEcrivain<'a> {
    verrou: &'a VerrouEcrivain,
}

impl Drop for GardeEcrivain<'_> {
    fn drop(&mut self) {
        let mut garde = self.verrou.etat.lock().unwrap_or_else(|p| p.into_inner());
        *garde = None;
        self.verrou.cond.notify_one();
    }
}

/// Le magasin transactionnel (un fichier `redb`, ou la mémoire pour les tests).
///
/// `Send + Sync`. Garanties de durabilité : voir la proposition de contrat, §6. Après une erreur
/// d'entrée-sortie ou de disque plein pendant un commit, le magasin passe à l'état « à rouvrir » :
/// toute écriture suivante rend [`ErreurStockage::Moteur`] (« magasin à rouvrir ») ; il faut le
/// refermer et le rouvrir, la relecture donne alors l'état d'avant le commit échoué. Résumé : quand
/// `valider_commit` (ou `TransactionEcriture::valider`) rend `Ok`, le commit est sur disque ;
/// après un arrêt brutal, la relecture donne l'état d'avant ou l'état d'après un commit, jamais
/// un état intermédiaire.
///
/// ```no_run
/// use nos_store::moteur::Magasin;
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let magasin = Magasin::en_memoire()?;
/// assert!(magasin.equipements()?.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Magasin {
    db: Arc<redb::Database>,
    options: OptionsMagasin,
    verrou: Arc<VerrouEcrivain>,
    a_rouvrir: Arc<AtomicBool>,
    passerelle: Mutex<Option<Arc<dyn PasserelleEcriture>>>,
    lecture_seule: AtomicBool,
}

const _: fn() = || {
    fn exige_send_sync<T: Send + Sync>() {}
    exige_send_sync::<Magasin>();
};

fn initialiser_base(
    db: &redb::Database,
    intervalle_instantanes: u32,
) -> Result<(), ErreurStockage> {
    let write_tx = db.begin_write().map_err(|e| ErreurStockage::Moteur {
        message: format!("impossible d'ouvrir la transaction d'initialisation : {e}"),
    })?;
    {
        let _ = write_tx
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("création table journal : {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_CONFIGS)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("création table configs : {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_FICHES)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("création table fiches : {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_VERSIONS)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("création table versions : {e}"),
            })?;
        let _ = write_tx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("création table annexes : {e}"),
            })?;
        let _ =
            write_tx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| ErreurStockage::Moteur {
                    message: format!("création table annexes_versions : {e}"),
                })?;
        let mut table_meta =
            write_tx
                .open_table(TABLE_META)
                .map_err(|e| ErreurStockage::Moteur {
                    message: format!("création table meta : {e}"),
                })?;
        table_meta
            .insert("version_format", &VERSION_FORMAT.to_le_bytes()[..])
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("écriture version_format : {e}"),
            })?;
        let intervalle = (intervalle_instantanes.max(1)) as u64;
        table_meta
            .insert("intervalle_instantanes", &intervalle.to_le_bytes()[..])
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("écriture intervalle_instantanes : {e}"),
            })?;
    }
    write_tx.commit().map_err(|e| ErreurStockage::Moteur {
        message: format!("validation initialisation base : {e}"),
    })?;
    Ok(())
}

fn initialiser_tables_annexes(db: &redb::Database) -> Result<(), ErreurStockage> {
    let write_tx = db.begin_write().map_err(|e| ErreurStockage::Moteur {
        message: format!("impossible d'ouvrir la transaction de création des annexes : {e}"),
    })?;
    let _ = write_tx
        .open_table(TABLE_ANNEXES)
        .map_err(|e| ErreurStockage::Moteur {
            message: format!("création table annexes : {e}"),
        })?;
    let _ = write_tx
        .open_table(TABLE_ANNEXES_VERSIONS)
        .map_err(|e| ErreurStockage::Moteur {
            message: format!("création table annexes_versions : {e}"),
        })?;
    write_tx.commit().map_err(|e| ErreurStockage::Moteur {
        message: format!("validation création des tables annexes : {e}"),
    })
}

fn verifier_base_existante(
    chemin: &Path,
    options: &OptionsMagasin,
) -> Result<(bool, Option<u32>), ErreurStockage> {
    let ro_db = redb::Builder::new()
        .set_cache_size(options.cache_octets)
        .open_read_only(chemin)
        .map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => ErreurStockage::Moteur {
                message: format!("fichier déjà ouvert ailleurs : {}", chemin.display()),
            },
            autre => ErreurStockage::Corrompu {
                table: "fichier".to_owned(),
                cle: chemin.display().to_string(),
                raison: format!("base redb invalide ou corrompue : {autre}"),
            },
        })?;

    let rx = ro_db.begin_read().map_err(|e| ErreurStockage::Moteur {
        message: format!("erreur begin_read sur {} : {e}", chemin.display()),
    })?;

    let tables_res = rx.list_tables().map_err(|e| ErreurStockage::Moteur {
        message: format!("erreur list_tables sur {} : {e}", chemin.display()),
    })?;
    let mut tables = Vec::new();
    for h in tables_res {
        tables.push(h.name().to_string());
    }

    if tables.is_empty() {
        return Ok((true, None));
    }

    if !tables.iter().any(|t| t == "meta") {
        return Err(ErreurStockage::FormatInconnu {
            trouvee: 0,
            attendue: VERSION_FORMAT,
        });
    }

    let table_meta = rx
        .open_table(TABLE_META)
        .map_err(|e| ErreurStockage::Corrompu {
            table: "meta".to_owned(),
            cle: "meta".to_owned(),
            raison: format!("impossible d'ouvrir la table meta : {e}"),
        })?;

    let format_val = table_meta
        .get("version_format")
        .map_err(|e| ErreurStockage::Corrompu {
            table: "meta".to_owned(),
            cle: "version_format".to_owned(),
            raison: format!("lecture de version_format : {e}"),
        })?;

    match format_val {
        None => {
            return Err(ErreurStockage::FormatInconnu {
                trouvee: 0,
                attendue: VERSION_FORMAT,
            });
        }
        Some(val) => {
            let octets = val.value();
            if octets.len() != 2 {
                return Err(ErreurStockage::Corrompu {
                    table: "meta".to_owned(),
                    cle: "version_format".to_owned(),
                    raison: format!(
                        "taille de version_format invalide : {} octets (attendu 2)",
                        octets.len()
                    ),
                });
            }
            let version = u16::from_le_bytes([octets[0], octets[1]]);
            if version != VERSION_FORMAT {
                return Err(ErreurStockage::FormatInconnu {
                    trouvee: version,
                    attendue: VERSION_FORMAT,
                });
            }
        }
    }

    let intervalle_enregistre =
        match table_meta
            .get("intervalle_instantanes")
            .map_err(|e| ErreurStockage::Corrompu {
                table: "meta".to_owned(),
                cle: "intervalle_instantanes".to_owned(),
                raison: format!("lecture de intervalle_instantanes : {e}"),
            })? {
            Some(val) => {
                let octets = val.value();
                if octets.len() != 8 {
                    return Err(ErreurStockage::Corrompu {
                        table: "meta".to_owned(),
                        cle: "intervalle_instantanes".to_owned(),
                        raison: format!(
                            "taille de intervalle_instantanes invalide : {} octets (attendu 8)",
                            octets.len()
                        ),
                    });
                }
                let raw = u64::from_le_bytes([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7],
                ]);
                let interv = raw.clamp(1, u32::MAX as u64) as u32;
                Some(interv)
            }
            None => None,
        };

    Ok((false, intervalle_enregistre))
}

impl Magasin {
    pub(crate) fn lire_journal_brut(&self) -> Result<Vec<(u64, Vec<u8>)>, ErreurStockage> {
        let vue = self.lecture()?;
        let table = vue
            .rx
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: "journal".to_owned(),
                raison: e.to_string(),
            })?;
        let mut lignes = Vec::new();
        let mut total = 0u64;
        for ligne in table.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: "journal".to_owned(),
            raison: e.to_string(),
        })? {
            let (cle, valeur) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: "journal".to_owned(),
                raison: e.to_string(),
            })?;
            total = total
                .checked_add(valeur.value().len() as u64)
                .ok_or_else(|| ErreurStockage::EspaceInsuffisant {
                    message: "taille du journal historique débordée pendant l'instantané"
                        .to_owned(),
                })?;
            if total > 570_425_344 {
                return Err(ErreurStockage::EspaceInsuffisant {
                    message: "journal historique supérieur au plafond mémoire J8".to_owned(),
                });
            }
            lignes.push((cle.value(), valeur.value().to_vec()));
        }
        Ok(lignes)
    }

    /// Ouvre le fichier (le crée s'il n'existe pas ; le dossier parent doit exister) et vérifie
    /// `VERSION_FORMAT`. Deux processus ne peuvent pas ouvrir le même fichier.
    ///
    /// Un fichier absent, de taille 0, ou une base `redb` sans aucune table est **neuve** : les
    /// cinq tables et `meta.version_format` ainsi que `meta.intervalle_instantanes` sont créées dans
    /// **une seule** transaction (une coupure laisse donc une base neuve, jamais une base à moitié
    /// créée). Une base qui contient d'autres tables mais pas notre table `meta` avec `version_format`
    /// n'est pas à nous : elle est refusée sans être modifiée, par
    /// `FormatInconnu { trouvee: 0, attendue: VERSION_FORMAT }`.
    ///
    /// À l'ouverture d'un magasin existant, la valeur d'`intervalle_instantanes` enregistrée dans `meta`
    /// fait foi pour l'écriture des balises et pour `reconstruire_depuis_journal`. La valeur passée
    /// dans `options` ne sert qu'à la création : si elle diffère sur une base existante, la valeur
    /// enregistrée est conservée sans erreur.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Io`] (chemin inaccessible), [`ErreurStockage::Moteur`] (fichier déjà
    /// ouvert ailleurs), [`ErreurStockage::FormatInconnu`] (autre version de format),
    /// [`ErreurStockage::Corrompu`] (table `meta` illisible).
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_store::moteur::{Magasin, OptionsMagasin};
    /// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let magasin = Magasin::ouvrir(Path::new("store.redb"), OptionsMagasin::default())?;
    /// # let _ = magasin;
    /// # Ok(()) }
    /// ```
    pub fn ouvrir(chemin: &Path, mut options: OptionsMagasin) -> Result<Magasin, ErreurStockage> {
        let parent = match chemin.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if !parent.exists() {
            return Err(ErreurStockage::Io {
                chemin: parent.to_path_buf(),
                message: format!("dossier parent inexistant : {}", parent.display()),
            });
        }
        if !parent.is_dir() {
            return Err(ErreurStockage::Io {
                chemin: parent.to_path_buf(),
                message: format!("le parent n'est pas un dossier : {}", parent.display()),
            });
        }

        let base_neuve = match std::fs::metadata(chemin) {
            Ok(meta) => meta.len() == 0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                return Err(ErreurStockage::Io {
                    chemin: chemin.to_path_buf(),
                    message: e.to_string(),
                });
            }
        };

        let db = if base_neuve {
            let db = redb::Builder::new()
                .set_cache_size(options.cache_octets)
                .create(chemin)
                .map_err(|e| match e {
                    redb::DatabaseError::DatabaseAlreadyOpen => ErreurStockage::Moteur {
                        message: format!("fichier déjà ouvert ailleurs : {}", chemin.display()),
                    },
                    autre => ErreurStockage::Moteur {
                        message: format!(
                            "impossible de créer la base sur {} : {autre}",
                            chemin.display()
                        ),
                    },
                })?;
            initialiser_base(&db, options.intervalle_instantanes)?;
            options.intervalle_instantanes = options.intervalle_instantanes.max(1);
            db
        } else {
            let (sans_table, intervalle_enregistre) = verifier_base_existante(chemin, &options)?;
            let db = redb::Builder::new()
                .set_cache_size(options.cache_octets)
                .open(chemin)
                .map_err(|e| match e {
                    redb::DatabaseError::DatabaseAlreadyOpen => ErreurStockage::Moteur {
                        message: format!("fichier déjà ouvert ailleurs : {}", chemin.display()),
                    },
                    autre => ErreurStockage::Corrompu {
                        table: "fichier".to_owned(),
                        cle: chemin.display().to_string(),
                        raison: format!("base redb invalide ou corrompue : {autre}"),
                    },
                })?;
            if sans_table {
                initialiser_base(&db, options.intervalle_instantanes)?;
                options.intervalle_instantanes = options.intervalle_instantanes.max(1);
            } else {
                initialiser_tables_annexes(&db)?;
            }
            if !sans_table {
                options.intervalle_instantanes =
                    intervalle_enregistre.unwrap_or(options.intervalle_instantanes.max(1));
            }
            db
        };

        Ok(Magasin {
            db: Arc::new(db),
            options,
            verrou: Arc::new(VerrouEcrivain::nouveau()),
            a_rouvrir: Arc::new(AtomicBool::new(false)),
            passerelle: Mutex::new(None),
            lecture_seule: AtomicBool::new(false),
        })
    }

    /// Magasin en mémoire, vide, perdu à la fermeture (tests). Mêmes règles que `ouvrir`, mais
    /// **sans durabilité** : rien n'est écrit sur disque, un arrêt du processus perd tout.
    ///
    /// ```no_run
    /// use nos_store::moteur::Magasin;
    /// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let magasin = Magasin::en_memoire()?;
    /// # let _ = magasin;
    /// # Ok(()) }
    /// ```
    pub fn en_memoire() -> Result<Magasin, ErreurStockage> {
        let mut options = OptionsMagasin::default();
        options.intervalle_instantanes = options.intervalle_instantanes.max(1);
        let backend = redb::backends::InMemoryBackend::new();
        let db = redb::Builder::new()
            .set_cache_size(options.cache_octets)
            .create_with_backend(backend)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("impossible de créer la base en mémoire : {e}"),
            })?;
        initialiser_base(&db, options.intervalle_instantanes)?;
        Ok(Magasin {
            db: Arc::new(db),
            options,
            verrou: Arc::new(VerrouEcrivain::nouveau()),
            a_rouvrir: Arc::new(AtomicBool::new(false)),
            passerelle: Mutex::new(None),
            lecture_seule: AtomicBool::new(false),
        })
    }

    /// Les réglages avec lesquels le magasin a été ouvert.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) {
    /// println!("{}", magasin.options().intervalle_instantanes);
    /// # }
    /// ```
    pub fn options(&self) -> &OptionsMagasin {
        &self.options
    }

    /// Branche une passerelle de réplication; un second branchement est refusé.
    pub fn brancher_replication(
        &self,
        passerelle: Arc<dyn PasserelleEcriture>,
    ) -> Result<(), ErreurStockage> {
        let mut garde = self.passerelle.lock().unwrap_or_else(|p| p.into_inner());
        if garde.is_some() {
            return Err(ErreurStockage::Moteur {
                message: "une passerelle de réplication est déjà branchée".to_owned(),
            });
        }
        *garde = Some(passerelle);
        Ok(())
    }

    /// Retire la passerelle de réplication du magasin.
    pub fn debrancher_replication(&self) {
        *self.passerelle.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Valide un commit métier et ses écritures auxiliaires en une seule entrée Raft.
    pub fn valider_commit_avec_aux(
        &self,
        commit: NouveauCommit,
        auxiliaires: Vec<OperationAux>,
    ) -> Result<NumeroCommit, ErreurStockage> {
        if self.est_en_lecture_seule() {
            return Err(ErreurStockage::LectureSeule);
        }
        let passerelle = self
            .passerelle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(passerelle) = passerelle {
            return passerelle.proposer(EcritureRepliquee {
                commit,
                auxiliaires,
                audit: Vec::new(),
            });
        }
        if auxiliaires.is_empty() {
            return self.valider_commit(commit);
        }
        let mut tx = self.ecriture()?;
        for changement in commit.changements {
            tx.ajouter(changement)?;
        }
        for operation in auxiliaires {
            tx.ajouter_aux(operation)?;
        }
        tx.valider(commit.auteur, commit.message, commit.horodatage)
    }

    /// Lit une valeur auxiliaire versionnée.
    pub fn lire_aux(&self, espace: &str, cle: &str) -> Result<Option<ValeurAux>, ErreurStockage> {
        valider_espace_aux(espace)?;
        valider_cle_aux(cle)?;
        let cle_complete = format!("{espace}/{cle}");
        let Some(octets) = self.lire_annexe(&cle_complete)? else {
            return Ok(None);
        };
        let version = self
            .numero_commit_annexe(&cle_complete)?
            .map(|n| n.0)
            .unwrap_or(0);
        Ok(Some(ValeurAux { octets, version }))
    }

    /// Liste les valeurs dont la clé commence par le préfixe, dans l'ordre des clés.
    pub fn lister_aux(
        &self,
        espace: &str,
        prefixe: &str,
        limite: Option<usize>,
    ) -> Result<Vec<(String, ValeurAux)>, ErreurStockage> {
        valider_espace_aux(espace)?;
        if prefixe.len() > LONGUEUR_MAX_CLE_ANNEXE || prefixe.chars().any(char::is_control) {
            return Err(ErreurStockage::IdentifiantInvalide {
                valeur: prefixe.to_owned(),
                raison: "préfixe auxiliaire invalide".to_owned(),
            });
        }
        if limite == Some(0) {
            return Ok(Vec::new());
        }
        let prefixe_complet = format!("{espace}/{prefixe}");
        let mut resultat = Vec::new();
        for cle in self.cles_annexes(&prefixe_complet)? {
            let Some((_, suffixe)) = cle.split_once('/') else {
                continue;
            };
            if let Some(valeur) = self.lire_aux(espace, suffixe)? {
                resultat.push((suffixe.to_owned(), valeur));
                if limite.is_some_and(|n| resultat.len() >= n) {
                    break;
                }
            }
        }
        Ok(resultat)
    }

    /// Applique une entrée répliquée au numéro de commit fourni, de façon idempotente.
    pub fn appliquer_entree_repliquee(
        &self,
        numero: NumeroCommit,
        ecriture: &EcritureRepliquee,
    ) -> Result<ResultatApplication, ErreurStockage> {
        if numero.0 == 0 {
            return Err(ErreurStockage::Moteur {
                message: "trou dans les commits répliqués : attendu 1, reçu 0".to_owned(),
            });
        }
        let dernier = self.dernier_commit()?;
        if dernier.is_some_and(|d| d >= numero) {
            return Ok(ResultatApplication::DejaApplicable);
        }
        let mut tx = self.ecriture_interne(true)?;
        if tx.numero > numero {
            return Ok(ResultatApplication::DejaApplicable);
        }
        if tx.numero != numero {
            return Err(ErreurStockage::Moteur {
                message: format!(
                    "trou dans les commits répliqués : attendu {}, reçu {}",
                    tx.numero.0, numero.0
                ),
            });
        }
        for changement in ecriture.commit.changements.clone() {
            tx.ajouter(changement)?;
        }
        for operation in ecriture.auxiliaires.clone() {
            tx.ajouter_aux(operation)?;
        }
        tx.ajouter_audit(&ecriture.audit, &BTreeMap::new())?;
        let ecrit = tx.valider_interne(
            ecriture.commit.auteur.clone(),
            ecriture.commit.message.clone(),
            ecriture.commit.horodatage,
            false,
        )?;
        if ecrit != numero {
            return Err(ErreurStockage::Moteur {
                message: "numéro de commit répliqué incohérent".to_owned(),
            });
        }
        Ok(ResultatApplication::Appliquee)
    }

    /// Applique atomiquement un lot continu d'entrées répliquées en une seule transaction `redb`.
    pub(crate) fn appliquer_lot_replique(
        &self,
        premier: NumeroCommit,
        ecritures: &[EcritureRepliquee],
    ) -> Result<(), ErreurStockage> {
        if ecritures.is_empty() {
            return Ok(());
        }
        if premier.0 == 0 {
            return Err(ErreurStockage::InstantaneInvalide {
                raison: "numéro de premier commit invalide (0)".to_owned(),
            });
        }
        if self.a_rouvrir.load(Ordering::SeqCst) {
            return Err(ErreurStockage::Moteur {
                message: "magasin à rouvrir".to_owned(),
            });
        }
        let _garde = self.verrou.acquerir()?;
        let dernier = self.dernier_commit()?;
        let attendu = dernier.map_or(1, |n| n.0.saturating_add(1));
        if premier.0 != attendu {
            return Err(ErreurStockage::Moteur {
                message: format!(
                    "trou dans les commits répliqués : attendu {attendu}, reçu {}",
                    premier.0
                ),
            });
        }

        let mut overlay = OverlayLot {
            fiches: BTreeMap::new(),
            configs: BTreeMap::new(),
            annexes: BTreeMap::new(),
            annexes_versions: BTreeMap::new(),
        };
        let mut prepares = Vec::with_capacity(ecritures.len());
        for (i, ecriture) in ecritures.iter().enumerate() {
            let num = premier
                .0
                .checked_add(i as u64)
                .map(NumeroCommit)
                .ok_or_else(|| ErreurStockage::EspaceInsuffisant {
                    message: "débordement du numéro de commit pendant l'installation".to_owned(),
                })?;
            let mut tx = TransactionEcriture::nouvelle_dans_lot(self, num);
            for changement in ecriture.commit.changements.clone() {
                tx.ajouter_avec_overlay(changement, Some(&overlay))?;
            }
            for operation in ecriture.auxiliaires.clone() {
                tx.ajouter_aux_avec_overlay(operation, Some(&overlay))?;
            }
            tx.ajouter_audit(&ecriture.audit, &overlay.annexes)?;
            let prepare = tx.preparer(
                ecriture.commit.auteur.clone(),
                ecriture.commit.message.clone(),
                ecriture.commit.horodatage,
            )?;
            overlay.appliquer(&prepare);
            prepares.push(prepare);
        }

        let write_tx = self.db.begin_write().map_err(|e| ErreurStockage::Moteur {
            message: format!("impossible d'ouvrir la transaction d'écriture : {e}"),
        })?;
        for prepare in &prepares {
            prepare.appliquer_dans_write_tx(self, &write_tx)?;
        }
        valider_write_tx(self, write_tx)
    }

    /// Active ou désactive le refus des écritures locales.
    pub fn definir_lecture_seule(&self, actif: bool) {
        self.lecture_seule.store(actif, Ordering::SeqCst);
    }

    /// Indique si le magasin refuse les écritures locales.
    pub fn est_en_lecture_seule(&self) -> bool {
        self.lecture_seule.load(Ordering::SeqCst)
    }

    /// Config courante de l'équipement, ou `None` s'il n'en a pas (équipement inconnu, sans config,
    /// ou fiche retirée). Ouvre un instantané le temps de l'appel.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::SchemaIncompatible`] si l'empreinte enregistrée diffère de celle de
    /// `schema` (l'appelant convertit alors avec `nos_data::validation::revalider_dans`, en
    /// décodant avec le schéma d'origine) ; [`ErreurStockage::Corrompu`] ; [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{IdEquipement, Magasin};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let config = magasin.lire_config(&IdEquipement::nouveau("pe1")?, &schema)?;
    /// # let _ = config;
    /// # Ok(()) }
    /// ```
    pub fn lire_config(
        &self,
        equipement: &IdEquipement,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ConfigStockee>, ErreurStockage> {
        self.lecture()?.lire_config(equipement, schema)
    }

    /// Enregistre un commit, **atomiquement** : tout est écrit dans une seule transaction `redb`
    /// (entrée de journal, configs, fiches, index), ou rien. Rend le numéro du commit.
    ///
    /// Si un changement échoue, le commit entier est refusé et rien n'est écrit. Les horodatages
    /// ne sont pas contrôlés : un horodatage plus ancien que celui du commit précédent est permis
    /// (l'ordre de l'historique est celui des numéros).
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::IdentifiantInvalide`] (auteur vide), [`ErreurStockage::BaseObsolete`],
    /// [`ErreurStockage::EquipementInconnu`], [`ErreurStockage::Donnees`] (différence qui ne
    /// s'applique pas), [`ErreurStockage::EspaceInsuffisant`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let numero = magasin.valider_commit(NouveauCommit {
    ///     auteur: "alice".to_owned(),
    ///     message: "ajoute pe1".to_owned(),
    ///     horodatage: Horodatage(1_700_000_000_000),
    ///     changements: vec![ChangementEquipement::Fiche {
    ///         equipement: IdEquipement::nouveau("pe1")?,
    ///         fiche: Some(b"fiche".to_vec()),
    ///     }],
    /// })?;
    /// # let _ = numero;
    /// # Ok(()) }
    /// ```
    pub fn valider_commit(&self, commit: NouveauCommit) -> Result<NumeroCommit, ErreurStockage> {
        if self.est_en_lecture_seule() {
            return Err(ErreurStockage::LectureSeule);
        }
        if let Some(passerelle) = self
            .passerelle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return passerelle.proposer(EcritureRepliquee {
                commit,
                auxiliaires: Vec::new(),
                audit: Vec::new(),
            });
        }
        if commit.auteur.is_empty() {
            return Err(ErreurStockage::IdentifiantInvalide {
                valeur: commit.auteur,
                raison: "l'auteur du commit ne peut pas être vide".to_owned(),
            });
        }
        let mut tx = self.ecriture()?;
        for changement in commit.changements {
            tx.ajouter(changement)?;
        }
        tx.valider(commit.auteur, commit.message, commit.horodatage)
    }

    /// Ouvre une transaction d'écriture explicite (pour les appelants qui écrivent en plusieurs
    /// appels). Un seul écrivain à la fois.
    ///
    /// - Si une `TransactionEcriture` (ou un `valider_commit`) est encore ouverte **dans le même
    ///   fil**, cet appel rend tout de suite [`ErreurStockage::Moteur`] (« transaction d'écriture déjà
    ///   ouverte dans ce fil ») : pas de blocage silencieux.
    /// - Depuis un **autre fil**, cet appel attend la fin de l'écrivain précédent, **sans délai
    ///   maximal**. Gardez les transactions courtes ; les appelants asynchrones passent par
    ///   `spawn_blocking`.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let tx = magasin.ecriture()?;
    /// let numero = tx.valider("alice".to_owned(), "vide".to_owned(), Horodatage(1))?;
    /// # let _ = numero;
    /// # Ok(()) }
    /// ```
    pub fn ecriture(&self) -> Result<TransactionEcriture<'_>, ErreurStockage> {
        self.ecriture_interne(false)
    }

    fn ecriture_interne(
        &self,
        ignorer_lecture_seule: bool,
    ) -> Result<TransactionEcriture<'_>, ErreurStockage> {
        if !ignorer_lecture_seule && self.est_en_lecture_seule() {
            return Err(ErreurStockage::LectureSeule);
        }
        if self.a_rouvrir.load(Ordering::SeqCst) {
            return Err(ErreurStockage::Moteur {
                message: "magasin à rouvrir".to_owned(),
            });
        }
        let garde = self.verrou.acquerir()?;
        let dernier = self.dernier_commit()?;
        let numero = match dernier {
            None => NumeroCommit::PREMIER,
            Some(n) => n.suivant(),
        };

        Ok(TransactionEcriture {
            magasin: self,
            _garde: Some(garde),
            numero,
            changements: Vec::new(),
            fiches_modifiees: BTreeMap::new(),
            configs_modifiees: BTreeMap::new(),
            fiches_initiales: HashMap::new(),
            configs_retirees: std::collections::BTreeSet::new(),
            configs_retirees_puis_recreees: std::collections::BTreeSet::new(),
            annexes_modifiees: BTreeMap::new(),
            annexes: Vec::new(),
            numero_aux: Vec::new(),
        })
    }

    /// Ouvre une vue figée de l'état (instantané `redb`).
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let vue = magasin.lecture()?;
    /// let dernier = vue.dernier_commit()?;
    /// # let _ = dernier;
    /// # Ok(()) }
    /// ```
    pub fn lecture(&self) -> Result<Instantane<'_>, ErreurStockage> {
        let rx = self.db.begin_read().map_err(|e| ErreurStockage::Moteur {
            message: format!("impossible d'ouvrir la lecture redb : {e}"),
        })?;
        Ok(Instantane {
            rx,
            _magasin: PhantomData,
        })
    }

    /// Fiche d'inventaire de l'équipement, ou `None`.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{IdEquipement, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let fiche = magasin.lire_fiche(&IdEquipement::nouveau("pe1")?)?;
    /// # let _ = fiche;
    /// # Ok(()) }
    /// ```
    pub fn lire_fiche(&self, equipement: &IdEquipement) -> Result<Option<Vec<u8>>, ErreurStockage> {
        self.lecture()?.lire_fiche(equipement)
    }

    /// Toutes les fiches, triées par identifiant.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// for (id, fiche) in magasin.fiches()? {
    ///     println!("{id} : {} octets", fiche.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn fiches(&self) -> Result<Vec<(IdEquipement, Vec<u8>)>, ErreurStockage> {
        self.lecture()?.fiches()
    }

    /// Numéro du dernier commit, ou `None` si le journal est vide.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let dernier = magasin.dernier_commit()?;
    /// # let _ = dernier;
    /// # Ok(()) }
    /// ```
    pub fn dernier_commit(&self) -> Result<Option<NumeroCommit>, ErreurStockage> {
        self.lecture()?.dernier_commit()
    }

    /// Octets de l'annexe, ou `None` si elle n'a jamais été écrite ou a été retirée. Des octets
    /// vides (`Some(vec![])`) sont distincts de l'absence.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let octets = magasin.lire_annexe("service_memoire/a")?;
    /// # let _ = octets;
    /// # Ok(()) }
    /// ```
    pub fn lire_annexe(&self, cle: &str) -> Result<Option<Vec<u8>>, ErreurStockage> {
        self.lecture()?.lire_annexe(cle)
    }

    /// Clés des annexes présentes qui commencent par `prefixe` (`""` : toutes), triées par octets.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let cles = magasin.cles_annexes("service_memoire/")?;
    /// # let _ = cles;
    /// # Ok(()) }
    /// ```
    pub fn cles_annexes(&self, prefixe: &str) -> Result<Vec<String>, ErreurStockage> {
        self.lecture()?.cles_annexes(prefixe)
    }

    /// Numéro du commit qui a écrit la valeur **courante** de l'annexe, ou `None` si elle est
    /// absente (jamais écrite ou retirée). Sert au contrôle de fraîcheur de `nos-services`
    /// (`FraicheurService`, contrat WP302 §5.3) : une annexe réécrite avec les mêmes octets reçoit
    /// quand même le numéro du nouveau commit.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let vu = magasin.numero_commit_annexe("service_memoire/a")?;
    /// # let _ = vu;
    /// # Ok(()) }
    /// ```
    pub fn numero_commit_annexe(&self, cle: &str) -> Result<Option<NumeroCommit>, ErreurStockage> {
        self.lecture()?.numero_commit_annexe(cle)
    }

    /// Équipements qui ont une config, triés par identifiant.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let ids = magasin.equipements()?;
    /// # let _ = ids;
    /// # Ok(()) }
    /// ```
    pub fn equipements(&self) -> Result<Vec<IdEquipement>, ErreurStockage> {
        let rx = self.db.begin_read().map_err(|e| ErreurStockage::Moteur {
            message: format!("impossible d'ouvrir la lecture redb : {e}"),
        })?;
        let table_configs = rx
            .open_table(TABLE_CONFIGS)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: "configs".to_owned(),
                raison: e.to_string(),
            })?;
        let mut der_cle = String::from("(debut)");
        let iter = table_configs.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "configs".to_owned(),
            cle: der_cle.clone(),
            raison: e.to_string(),
        })?;
        let mut ids = Vec::new();
        for ligne in iter {
            let (cle, _) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: der_cle.clone(),
                raison: e.to_string(),
            })?;
            der_cle = cle.value().to_string();
            let id_eq =
                IdEquipement::nouveau(cle.value()).map_err(|e| ErreurStockage::Corrompu {
                    table: "configs".to_owned(),
                    cle: cle.value().to_string(),
                    raison: e.to_string(),
                })?;
            ids.push(id_eq);
        }
        ids.sort();
        Ok(ids)
    }

    pub(crate) fn reconstruire_depuis_journal_interne(
        &self,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        let vue = self.lecture()?;
        let table_journal =
            vue.rx
                .open_table(TABLE_JOURNAL)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "journal".to_owned(),
                    raison: e.to_string(),
                })?;

        let mut index_journal_attendu: u64 = 1;
        let iter = table_journal.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: index_journal_attendu.to_string(),
            raison: e.to_string(),
        })?;

        let mut etat = crate::format::EtatApplique::vide();
        let mut suivi_map: HashMap<IdEquipement, SuiviEquipement> = HashMap::new();
        let mut versions_attendues: BTreeMap<(String, u64), Vec<u8>> = BTreeMap::new();
        let mut versions_annexes_attendues: BTreeMap<String, u64> = BTreeMap::new();
        let intervalle = self.options.intervalle_instantanes.max(1);

        for ligne in iter {
            let (cle, octets) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: index_journal_attendu.to_string(),
                raison: e.to_string(),
            })?;
            index_journal_attendu = cle.value().saturating_add(1);
            let (entree, annexes) =
                crate::format::decoder_entree_avec_annexes(octets.value(), schemas).map_err(
                    |e| match e {
                        ErreurStockage::Corrompu {
                            table,
                            cle: c,
                            raison,
                        } if c == "entree" => ErreurStockage::Corrompu {
                            table,
                            cle: cle.value().to_string(),
                            raison,
                        },
                        autre => autre,
                    },
                )?;
            if entree.index != cle.value() {
                return Err(ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: cle.value().to_string(),
                    raison: format!(
                        "l'index de l'entrée ({}) ne correspond pas à la clé ({})",
                        entree.index,
                        cle.value()
                    ),
                });
            }
            etat.appliquer_avec_annexes(&entree, &annexes, schemas)?;
            for annexe in &annexes {
                if annexe.octets.is_some() {
                    versions_annexes_attendues.insert(annexe.cle.clone(), entree.index);
                } else {
                    versions_annexes_attendues.remove(&annexe.cle);
                }
            }

            let mut equipements_touches = std::collections::BTreeSet::new();
            for ch in &entree.commit.changements {
                equipements_touches.insert(ch.equipement().clone());
            }

            for eq in equipements_touches {
                let suivi = suivi_map.entry(eq.clone()).or_insert(SuiviEquipement {
                    a_config: false,
                    zeros_consecutifs: 0,
                    est_premier: true,
                });
                let avait_config = suivi.a_config;
                let mut retiree_puis_recreee = false;
                let mut modifie_config = false;
                let mut retire_config = false;

                for ch in &entree.commit.changements {
                    if ch.equipement() == &eq {
                        match ch {
                            ChangementEnregistre::Fiche { fiche, .. } => {
                                if fiche.is_none() {
                                    retire_config = true;
                                    modifie_config = false;
                                }
                            }
                            ChangementEnregistre::Config { .. } => {
                                if retire_config && avait_config {
                                    retiree_puis_recreee = true;
                                }
                                modifie_config = true;
                                retire_config = false;
                            }
                        }
                    }
                }

                if modifie_config {
                    let est_instantane = retiree_puis_recreee
                        || suivi.est_premier
                        || suivi.zeros_consecutifs >= intervalle.saturating_sub(1);
                    if est_instantane {
                        suivi.est_premier = false;
                        suivi.zeros_consecutifs = 0;
                        suivi.a_config = true;
                        let config_rejouee =
                            etat.configs()
                                .get(&eq)
                                .ok_or_else(|| ErreurStockage::Corrompu {
                                    table: "configs".to_owned(),
                                    cle: eq.to_string(),
                                    raison: "config absente après rejeu".to_owned(),
                                })?;
                        let octets_cfg = crate::format::encoder_config(
                            config_rejouee.version,
                            config_rejouee.empreinte_schema,
                            &config_rejouee.arbre,
                        )?;
                        let mut val = Vec::with_capacity(1 + octets_cfg.len());
                        val.push(1u8);
                        val.extend_from_slice(&octets_cfg);
                        versions_attendues.insert((eq.to_string(), entree.index), val);
                    } else {
                        suivi.est_premier = false;
                        suivi.zeros_consecutifs = suivi.zeros_consecutifs.saturating_add(1);
                        suivi.a_config = true;
                        versions_attendues.insert((eq.to_string(), entree.index), vec![0u8]);
                    }
                } else if retire_config {
                    suivi.a_config = false;
                    let balise = if avait_config { 2u8 } else { 3u8 };
                    if balise == 2 {
                        suivi.est_premier = true;
                        suivi.zeros_consecutifs = 0;
                    }
                    versions_attendues.insert((eq.to_string(), entree.index), vec![balise]);
                } else {
                    versions_attendues.insert((eq.to_string(), entree.index), vec![3u8]);
                }
            }
        }

        let dernier_commit = vue.dernier_commit()?;
        let index_attendu = if etat.dernier_index() == 0 {
            None
        } else {
            Some(NumeroCommit(etat.dernier_index()))
        };
        if dernier_commit != index_attendu {
            return Err(ErreurStockage::Corrompu {
                table: "meta".to_owned(),
                cle: "dernier_index".to_owned(),
                raison: format!(
                    "incohérence dernier_index : stocké {:?}, rejoué {:?}",
                    dernier_commit, index_attendu
                ),
            });
        }

        let table_meta = vue
            .rx
            .open_table(TABLE_META)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "meta".to_owned(),
                cle: "meta".to_owned(),
                raison: e.to_string(),
            })?;
        if let Some(val) =
            table_meta
                .get("intervalle_instantanes")
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "meta".to_owned(),
                    cle: "intervalle_instantanes".to_owned(),
                    raison: e.to_string(),
                })?
        {
            let octets = val.value();
            if octets.len() != 8 {
                return Err(ErreurStockage::Corrompu {
                    table: "meta".to_owned(),
                    cle: "intervalle_instantanes".to_owned(),
                    raison: format!(
                        "taille de intervalle_instantanes invalide : {} octets (attendu 8)",
                        octets.len()
                    ),
                });
            }
        }

        let fiches_stockees = vue.fiches()?;
        let fiches_rejouees: Vec<(IdEquipement, Vec<u8>)> = etat
            .fiches()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if fiches_stockees != fiches_rejouees {
            return Err(ErreurStockage::Corrompu {
                table: "fiches".to_owned(),
                cle: "fiches".to_owned(),
                raison: "les fiches rejouées diffèrent des fiches stockées".to_owned(),
            });
        }

        let table_configs =
            vue.rx
                .open_table(TABLE_CONFIGS)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "configs".to_owned(),
                    cle: "configs".to_owned(),
                    raison: e.to_string(),
                })?;
        let mut der_cle_cfg = String::from("(debut)");
        let iter_configs = table_configs.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "configs".to_owned(),
            cle: der_cle_cfg.clone(),
            raison: e.to_string(),
        })?;
        let mut configs_stockees_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for ligne in iter_configs {
            let (cle, val) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: der_cle_cfg.clone(),
                raison: e.to_string(),
            })?;
            der_cle_cfg = cle.value().to_string();
            configs_stockees_map.insert(cle.value().to_string(), val.value().to_vec());
        }

        if configs_stockees_map.len() != etat.configs().len() {
            return Err(ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: "taille".to_owned(),
                raison: format!(
                    "nombre de configs stockées ({}) différent du rejeu ({})",
                    configs_stockees_map.len(),
                    etat.configs().len()
                ),
            });
        }

        for (eq, config_rejouee) in etat.configs() {
            let octets =
                configs_stockees_map
                    .get(eq.as_str())
                    .ok_or_else(|| ErreurStockage::Corrompu {
                        table: "configs".to_owned(),
                        cle: eq.to_string(),
                        raison: format!("config de {eq} absente de la table configs"),
                    })?;
            let schema = schemas.schema(config_rejouee.empreinte_schema).ok_or(
                ErreurStockage::SchemaAbsent {
                    empreinte: config_rejouee.empreinte_schema,
                },
            )?;
            let config_stockee = crate::format::decoder_config(eq, octets, &schema)?;
            if config_stockee.version != config_rejouee.version {
                return Err(ErreurStockage::Corrompu {
                    table: "configs".to_owned(),
                    cle: eq.to_string(),
                    raison: format!(
                        "version de {eq} stockée ({}) != version rejouée ({})",
                        config_stockee.version, config_rejouee.version
                    ),
                });
            }
            if config_stockee.arbre != config_rejouee.arbre {
                return Err(ErreurStockage::Corrompu {
                    table: "configs".to_owned(),
                    cle: eq.to_string(),
                    raison: format!("arbre de {eq} stocké diffère du rejeu"),
                });
            }
        }

        let table_versions =
            vue.rx
                .open_table(TABLE_VERSIONS)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: "versions".to_owned(),
                    raison: e.to_string(),
                })?;
        let mut der_cle_ver = String::from("(debut)");
        let iter_versions = table_versions
            .iter()
            .map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: der_cle_ver.clone(),
                raison: e.to_string(),
            })?;
        let mut versions_stockees_map: BTreeMap<(String, u64), Vec<u8>> = BTreeMap::new();
        for ligne in iter_versions {
            let (cle_guard, val) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: der_cle_ver.clone(),
                raison: e.to_string(),
            })?;
            let (eq_str, num) = cle_guard.value();
            der_cle_ver = format!("({eq_str}, {num})");
            versions_stockees_map.insert((eq_str.to_string(), num), val.value().to_vec());
        }

        if versions_stockees_map.len() != versions_attendues.len() {
            return Err(ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: "taille".to_owned(),
                raison: format!(
                    "nombre de lignes dans versions ({}) différent du rejeu ({})",
                    versions_stockees_map.len(),
                    versions_attendues.len()
                ),
            });
        }

        for (cle, val_attendue) in &versions_attendues {
            let val_stockee =
                versions_stockees_map
                    .get(cle)
                    .ok_or_else(|| ErreurStockage::Corrompu {
                        table: "versions".to_owned(),
                        cle: format!("({}, {})", cle.0, cle.1),
                        raison: format!(
                            "ligne ({}, {}) absente de la table versions",
                            cle.0, cle.1
                        ),
                    })?;
            if val_stockee != val_attendue {
                return Err(ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: format!("({}, {})", cle.0, cle.1),
                    raison: "contenu de la table versions différent du rejeu".to_owned(),
                });
            }
        }

        let mut annexes_stockees = BTreeMap::new();
        for cle in vue.cles_annexes("")? {
            let octets = vue
                .lire_annexe(&cle)?
                .ok_or_else(|| ErreurStockage::Corrompu {
                    table: "annexes".to_owned(),
                    cle: cle.clone(),
                    raison: "clé listée sans valeur".to_owned(),
                })?;
            annexes_stockees.insert(cle, octets);
        }
        if annexes_stockees != *etat.annexes() {
            return Err(ErreurStockage::Corrompu {
                table: "annexes".to_owned(),
                cle: "annexes".to_owned(),
                raison: "les annexes rejouées diffèrent des annexes stockées".to_owned(),
            });
        }
        let table_versions_annexes =
            vue.rx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "annexes_versions".to_owned(),
                    cle: "annexes_versions".to_owned(),
                    raison: e.to_string(),
                })?;
        let mut versions_annexes_stockees = BTreeMap::new();
        for ligne in table_versions_annexes
            .iter()
            .map_err(|e| ErreurStockage::Corrompu {
                table: "annexes_versions".to_owned(),
                cle: "annexes_versions".to_owned(),
                raison: e.to_string(),
            })?
        {
            let (cle, numero) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "annexes_versions".to_owned(),
                cle: "annexes_versions".to_owned(),
                raison: e.to_string(),
            })?;
            versions_annexes_stockees.insert(cle.value().to_owned(), numero.value());
        }
        if versions_annexes_stockees != versions_annexes_attendues {
            return Err(ErreurStockage::Corrompu {
                table: "annexes_versions".to_owned(),
                cle: "annexes_versions".to_owned(),
                raison: "les numéros de commit des annexes diffèrent du rejeu".to_owned(),
            });
        }

        Ok(())
    }
}

fn audit_corrompu(cle: String, raison: impl Into<String>) -> ErreurStockage {
    ErreurStockage::Corrompu {
        table: "annexes".to_owned(),
        cle,
        raison: raison.into(),
    }
}

fn ecrire_chaine_audit(sortie: &mut Vec<u8>, valeur: &str) -> Result<(), ErreurStockage> {
    let n = u32::try_from(valeur.len()).map_err(|_| ErreurStockage::EspaceInsuffisant {
        message: "champ d'audit supérieur à u32::MAX".to_owned(),
    })?;
    sortie.extend_from_slice(&n.to_le_bytes());
    sortie.extend_from_slice(valeur.as_bytes());
    Ok(())
}

fn lire_octet_audit(b: &[u8], p: &mut usize) -> Result<u8, ErreurStockage> {
    let x = *b
        .get(*p)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "entrée d'audit tronquée"))?;
    *p += 1;
    Ok(x)
}

fn lire_u32_audit(b: &[u8], p: &mut usize) -> Result<u32, ErreurStockage> {
    let fin = p
        .checked_add(4)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "décalage d'audit invalide"))?;
    let octets = b
        .get(*p..fin)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "entier u32 d'audit tronqué"))?;
    *p = fin;
    Ok(u32::from_le_bytes([
        octets[0], octets[1], octets[2], octets[3],
    ]))
}

fn lire_u64_audit(b: &[u8], p: &mut usize) -> Result<u64, ErreurStockage> {
    let fin = p
        .checked_add(8)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "décalage d'audit invalide"))?;
    let octets = b
        .get(*p..fin)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "entier u64 d'audit tronqué"))?;
    *p = fin;
    Ok(u64::from_le_bytes([
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7],
    ]))
}

fn lire_chaine_audit(b: &[u8], p: &mut usize, max: usize) -> Result<String, ErreurStockage> {
    let n = lire_u32_audit(b, p)? as usize;
    if n > max || n > b.len().saturating_sub(*p) {
        return Err(audit_corrompu(
            "audit".to_owned(),
            "longueur de texte d'audit invalide ou tronquée",
        ));
    }
    let fin = *p + n;
    let texte = std::str::from_utf8(&b[*p..fin])
        .map_err(|_| audit_corrompu("audit".to_owned(), "texte d'audit UTF-8 invalide"))?
        .to_owned();
    *p = fin;
    Ok(texte)
}

fn lire_option_chaine_audit(
    b: &[u8],
    p: &mut usize,
    max: usize,
) -> Result<Option<String>, ErreurStockage> {
    match lire_octet_audit(b, p)? {
        0 => Ok(None),
        1 => Ok(Some(lire_chaine_audit(b, p, max)?)),
        _ => Err(audit_corrompu(
            "audit".to_owned(),
            "drapeau d'option d'audit invalide",
        )),
    }
}

fn valider_entree_audit(entree: &EntreeAudit) -> Result<(), ErreurStockage> {
    let ev = &entree.evenement;
    let cle = cle_annexe_entree(entree.index);
    if ev.acteur.utilisateur.is_empty()
        || ev.acteur.utilisateur.len() > 256
        || ev.acteur.utilisateur.chars().any(char::is_control)
    {
        return Err(audit_corrompu(cle, "utilisateur d'audit invalide"));
    }
    if ev
        .acteur
        .session
        .as_ref()
        .is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control))
    {
        return Err(audit_corrompu(cle, "session d'audit invalide"));
    }
    if ev.transaction.as_ref().is_some_and(|t| t.len() > 128)
        || ev.details.len() > DETAILS_EVENEMENT_MAX
        || ev.chemins.len() > CHEMINS_EVENEMENT_MAX
    {
        return Err(audit_corrompu(cle, "limite de champs d'audit dépassée"));
    }
    if matches!(&ev.resultat, Resultat::Echec { cause } if cause.len() > 1024) {
        return Err(audit_corrompu(cle, "cause d'échec d'audit trop longue"));
    }
    if ev
        .trace
        .as_ref()
        .is_some_and(|t| t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(audit_corrompu(cle, "identifiant de trace d'audit invalide"));
    }
    for c in &ev.chemins {
        if c.chemin.len() > 4096 || c.valeur.as_ref().is_some_and(|v| v.len() > 16 * 1024) {
            return Err(audit_corrompu(cle, "chemin ou valeur d'audit trop long"));
        }
    }
    for d in &ev.details {
        if d.len() > 1024 {
            return Err(audit_corrompu(cle, "détail d'audit trop long"));
        }
    }
    Ok(())
}

/// Encode une entrée d'audit selon le format exact de J7 (`audit.rs`).
pub(crate) fn encoder_entree_audit(e: &EntreeAudit) -> Result<Vec<u8>, ErreurStockage> {
    valider_entree_audit(e)?;
    let mut b = Vec::new();
    b.extend_from_slice(&e.index.to_le_bytes());
    b.extend_from_slice(&e.evenement.horodatage.0.to_le_bytes());
    ecrire_chaine_audit(&mut b, &e.evenement.acteur.utilisateur)?;
    b.push(e.evenement.acteur.porte as u8);
    match e.evenement.acteur.adresse_source {
        Some(a) => {
            b.push(1);
            ecrire_chaine_audit(&mut b, &a.to_string())?;
        }
        None => b.push(0),
    }
    match &e.evenement.acteur.session {
        Some(s) => {
            b.push(1);
            ecrire_chaine_audit(&mut b, s)?;
        }
        None => b.push(0),
    }
    b.push(e.evenement.genre as u8);
    for option in [&e.evenement.transaction, &e.evenement.trace] {
        match option {
            Some(s) => {
                b.push(1);
                ecrire_chaine_audit(&mut b, s)?;
            }
            None => b.push(0),
        }
    }
    match e.evenement.commit {
        Some(c) => {
            b.push(1);
            b.extend_from_slice(&c.0.to_le_bytes());
        }
        None => b.push(0),
    }
    let nb_chemins = u32::try_from(e.evenement.chemins.len())
        .map_err(|_| audit_corrompu(cle_annexe_entree(e.index), "trop de chemins dans l'audit"))?;
    b.extend_from_slice(&nb_chemins.to_le_bytes());
    for c in &e.evenement.chemins {
        match &c.equipement {
            Some(id) => {
                b.push(1);
                ecrire_chaine_audit(&mut b, id.as_str())?;
            }
            None => b.push(0),
        }
        ecrire_chaine_audit(&mut b, &c.chemin)?;
        b.push(c.operation as u8);
        match &c.valeur {
            Some(v) => {
                b.push(1);
                ecrire_chaine_audit(&mut b, v)?;
            }
            None => b.push(0),
        }
    }
    match &e.evenement.resultat {
        Resultat::Succes => b.push(0),
        Resultat::Echec { cause } => {
            b.push(1);
            ecrire_chaine_audit(&mut b, cause)?;
        }
    }
    let nb_details = u32::try_from(e.evenement.details.len())
        .map_err(|_| audit_corrompu(cle_annexe_entree(e.index), "trop de détails dans l'audit"))?;
    b.extend_from_slice(&nb_details.to_le_bytes());
    for d in &e.evenement.details {
        ecrire_chaine_audit(&mut b, d)?;
    }
    b.extend_from_slice(e.empreinte_precedente.octets());
    b.extend_from_slice(e.empreinte.octets());
    if b.len() > TAILLE_EVENEMENT_MAX {
        return Err(audit_corrompu(
            cle_annexe_entree(e.index),
            "événement d'audit supérieur à la taille maximale",
        ));
    }
    Ok(b)
}

/// Décode et valide une entrée d'audit selon le format exact de J7 (`audit.rs`).
pub(crate) fn decoder_entree_audit(b: &[u8]) -> Result<EntreeAudit, ErreurStockage> {
    if b.len() > TAILLE_EVENEMENT_MAX {
        return Err(audit_corrompu(
            "audit".to_owned(),
            "événement d'audit supérieur à la taille maximale",
        ));
    }
    let mut p = 0usize;
    let index = lire_u64_audit(b, &mut p)?;
    let horodatage = Horodatage(lire_u64_audit(b, &mut p)?);
    let utilisateur = lire_chaine_audit(b, &mut p, 256)?;
    let porte = match lire_octet_audit(b, &mut p)? {
        0 => PorteEntree::Netconf,
        1 => PorteEntree::Restconf,
        2 => PorteEntree::Cli,
        3 => PorteEntree::JsonRpc,
        4 => PorteEntree::Python,
        5 => PorteEntree::Interne,
        _ => return Err(audit_corrompu("audit".to_owned(), "porte d'audit inconnue")),
    };
    let adresse_source = match lire_octet_audit(b, &mut p)? {
        0 => None,
        1 => {
            let s = lire_chaine_audit(b, &mut p, 64)?;
            let ip: IpAddr = s
                .parse()
                .map_err(|_| audit_corrompu("audit".to_owned(), "adresse d'audit invalide"))?;
            Some(ip)
        }
        _ => {
            return Err(audit_corrompu(
                "audit".to_owned(),
                "drapeau adresse d'audit invalide",
            ));
        }
    };
    let session = lire_option_chaine_audit(b, &mut p, 128)?;
    let genre = match lire_octet_audit(b, &mut p)? {
        0 => GenreEvenement::Commit,
        1 => GenreEvenement::Connexion,
        2 => GenreEvenement::Deconnexion,
        3 => GenreEvenement::EchecAuthentification,
        4 => GenreEvenement::Action,
        5 => GenreEvenement::Derogation,
        6 => GenreEvenement::Proposition,
        7 => GenreEvenement::Vague,
        8 => GenreEvenement::RetourArriere,
        9 => GenreEvenement::Purge,
        _ => return Err(audit_corrompu("audit".to_owned(), "genre d'audit inconnu")),
    };
    let transaction = lire_option_chaine_audit(b, &mut p, 128)?;
    let trace = lire_option_chaine_audit(b, &mut p, 32)?;
    let commit = match lire_octet_audit(b, &mut p)? {
        0 => None,
        1 => Some(NumeroCommit(lire_u64_audit(b, &mut p)?)),
        _ => {
            return Err(audit_corrompu(
                "audit".to_owned(),
                "drapeau commit d'audit invalide",
            ));
        }
    };
    let n_chemins = lire_u32_audit(b, &mut p)? as usize;
    if n_chemins > CHEMINS_EVENEMENT_MAX || n_chemins > b.len().saturating_sub(p) / 6 {
        return Err(audit_corrompu(
            "audit".to_owned(),
            "nombre de chemins d'audit supérieur aux octets restants",
        ));
    }
    let mut chemins = Vec::with_capacity(n_chemins);
    for _ in 0..n_chemins {
        let equipement = match lire_octet_audit(b, &mut p)? {
            0 => None,
            1 => {
                let s = lire_chaine_audit(b, &mut p, 64)?;
                Some(IdEquipement::nouveau(&s).map_err(|_| {
                    audit_corrompu("audit".to_owned(), "équipement d'audit invalide")
                })?)
            }
            _ => {
                return Err(audit_corrompu(
                    "audit".to_owned(),
                    "drapeau équipement d'audit invalide",
                ));
            }
        };
        let chemin = lire_chaine_audit(b, &mut p, 4096)?;
        let operation = match lire_octet_audit(b, &mut p)? {
            0 => OperationChemin::Creer,
            1 => OperationChemin::Modifier,
            2 => OperationChemin::Supprimer,
            3 => OperationChemin::Action,
            _ => {
                return Err(audit_corrompu(
                    "audit".to_owned(),
                    "opération d'audit inconnue",
                ));
            }
        };
        let valeur = lire_option_chaine_audit(b, &mut p, 16 * 1024)?;
        chemins.push(CheminTouche {
            equipement,
            chemin,
            operation,
            valeur,
        });
    }
    let resultat = match lire_octet_audit(b, &mut p)? {
        0 => Resultat::Succes,
        1 => Resultat::Echec {
            cause: lire_chaine_audit(b, &mut p, 1024)?,
        },
        _ => {
            return Err(audit_corrompu(
                "audit".to_owned(),
                "résultat d'audit inconnu",
            ));
        }
    };
    let n_details = lire_u32_audit(b, &mut p)? as usize;
    if n_details > DETAILS_EVENEMENT_MAX || n_details > b.len().saturating_sub(p) / 4 {
        return Err(audit_corrompu(
            "audit".to_owned(),
            "nombre de détails d'audit supérieur aux octets restants",
        ));
    }
    let mut details = Vec::with_capacity(n_details);
    for _ in 0..n_details {
        details.push(lire_chaine_audit(b, &mut p, 1024)?);
    }
    let fin = p
        .checked_add(64)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "décalage empreintes invalide"))?;
    let hashes = b
        .get(p..fin)
        .ok_or_else(|| audit_corrompu("audit".to_owned(), "empreintes d'audit tronquées"))?;
    if fin != b.len() {
        return Err(audit_corrompu(
            "audit".to_owned(),
            "octets surnuméraires dans l'entrée d'audit",
        ));
    }
    let mut precedent = [0u8; 32];
    precedent.copy_from_slice(&hashes[..32]);
    let mut empreinte = [0u8; 32];
    empreinte.copy_from_slice(&hashes[32..]);
    let entree = EntreeAudit {
        index,
        evenement: EvenementAudit {
            horodatage,
            acteur: IdentiteActeur {
                utilisateur,
                porte,
                adresse_source,
                session,
            },
            genre,
            transaction,
            trace,
            commit,
            chemins,
            resultat,
            details,
        },
        empreinte_precedente: Empreinte::depuis_octets(precedent),
        empreinte: Empreinte::depuis_octets(empreinte),
    };
    valider_entree_audit(&entree)?;
    Ok(entree)
}

fn encoder_tete_audit(index: u64, empreinte: Empreinte, octets: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(empreinte.octets());
    b.extend_from_slice(&octets.to_le_bytes());
    b
}

fn decoder_tete_audit(b: &[u8]) -> Result<(u64, Empreinte, u64), ErreurStockage> {
    if b.len() != 48 {
        return Err(audit_corrompu(
            CLE_ANNEXE_TETE.to_owned(),
            "tête d'audit illisible",
        ));
    }
    let mut p = 0usize;
    let index = lire_u64_audit(b, &mut p)?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&b[8..40]);
    p = 40;
    let octets = lire_u64_audit(b, &mut p)?;
    Ok((index, Empreinte::depuis_octets(hash), octets))
}

fn cle_index_utilisateur_audit(utilisateur: &str, index: u64) -> String {
    let hash = Sha256::digest(utilisateur.as_bytes());
    let mut hex = String::with_capacity(64);
    for octet in hash {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{octet:02x}");
    }
    format!(
        "audit/index/utilisateur/{hex}/{:020}",
        index.saturating_sub(1) / 16
    )
}

fn decoder_index_audit(
    cle: &str,
    raw: Option<Vec<u8>>,
) -> Result<Vec<(u64, Vec<u8>)>, ErreurStockage> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > LOT_AUDIT_MAX_OCTETS {
        return Err(audit_corrompu(
            cle.to_owned(),
            "index utilisateur d'audit trop volumineux",
        ));
    }
    let mut p = 0usize;
    let n = lire_u32_audit(&raw, &mut p)? as usize;
    if n > 16 || n > raw.len().saturating_sub(p) / 12 {
        return Err(audit_corrompu(
            cle.to_owned(),
            "nombre d'entrées d'index utilisateur invalide",
        ));
    }
    let mut valeurs = Vec::with_capacity(n);
    for _ in 0..n {
        let index = lire_u64_audit(&raw, &mut p)?;
        let len = lire_u32_audit(&raw, &mut p)? as usize;
        if len > TAILLE_EVENEMENT_MAX.saturating_add(1024) || len > raw.len().saturating_sub(p) {
            return Err(audit_corrompu(
                cle.to_owned(),
                "entrée d'index utilisateur tronquée ou trop longue",
            ));
        }
        let fin = p + len;
        valeurs.push((index, raw[p..fin].to_vec()));
        p = fin;
    }
    if p != raw.len() {
        return Err(audit_corrompu(
            cle.to_owned(),
            "octets surnuméraires dans l'index utilisateur d'audit",
        ));
    }
    Ok(valeurs)
}

fn encoder_index_audit(cle: &str, valeurs: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, ErreurStockage> {
    let mut raw = Vec::new();
    let n = u32::try_from(valeurs.len())
        .map_err(|_| audit_corrompu(cle.to_owned(), "index utilisateur d'audit trop long"))?;
    raw.extend_from_slice(&n.to_le_bytes());
    for (index, bytes) in valeurs {
        raw.extend_from_slice(&index.to_le_bytes());
        let len = u32::try_from(bytes.len()).map_err(|_| {
            audit_corrompu(
                cle.to_owned(),
                "entrée d'index utilisateur d'audit trop longue",
            )
        })?;
        raw.extend_from_slice(&len.to_le_bytes());
        raw.extend_from_slice(bytes);
    }
    if raw.len() > LOT_AUDIT_MAX_OCTETS {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "index utilisateur d'audit supérieur au plafond de lot".to_owned(),
        });
    }
    Ok(raw)
}

struct OverlayLot {
    fiches: BTreeMap<IdEquipement, Option<Vec<u8>>>,
    configs: BTreeMap<IdEquipement, Option<ConfigStockee>>,
    annexes: BTreeMap<String, Option<Vec<u8>>>,
    annexes_versions: BTreeMap<String, Option<u64>>,
}

impl OverlayLot {
    fn appliquer(&mut self, prepare: &CommitPrepare) {
        for (eq, fiche) in &prepare.fiches_modifiees {
            self.fiches.insert(eq.clone(), fiche.clone());
        }
        for (eq, config) in &prepare.configs_modifiees {
            self.configs.insert(eq.clone(), config.clone());
        }
        for (cle, octets) in &prepare.annexes_modifiees {
            self.annexes.insert(cle.clone(), octets.clone());
            self.annexes_versions
                .insert(cle.clone(), octets.as_ref().map(|_| prepare.numero.0));
        }
    }
}

struct CommitPrepare {
    numero: NumeroCommit,
    octets_entree: Vec<u8>,
    fiches_modifiees: BTreeMap<IdEquipement, Option<Vec<u8>>>,
    configs_modifiees: BTreeMap<IdEquipement, Option<ConfigStockee>>,
    configs_retirees_puis_recreees: std::collections::BTreeSet<IdEquipement>,
    annexes_modifiees: BTreeMap<String, Option<Vec<u8>>>,
}

impl CommitPrepare {
    fn appliquer_dans_write_tx(
        &self,
        magasin: &Magasin,
        write_tx: &redb::WriteTransaction,
    ) -> Result<(), ErreurStockage> {
        let convertir_erreur_insert = |e: redb::StorageError, operation: &str| -> ErreurStockage {
            magasin.a_rouvrir.store(true, Ordering::SeqCst);
            let msg = format!("{operation} : {e}");
            if est_disque_plein_storage(&e) {
                ErreurStockage::EspaceInsuffisant { message: msg }
            } else {
                ErreurStockage::Moteur { message: msg }
            }
        };

        let convertir_erreur_table = |e: redb::TableError, operation: &str| -> ErreurStockage {
            magasin.a_rouvrir.store(true, Ordering::SeqCst);
            let msg = format!("{operation} : {e}");
            if let redb::TableError::Storage(storage) = &e
                && est_disque_plein_storage(storage)
            {
                return ErreurStockage::EspaceInsuffisant { message: msg };
            }
            ErreurStockage::Moteur { message: msg }
        };

        {
            let mut table_journal = write_tx
                .open_table(TABLE_JOURNAL)
                .map_err(|e| convertir_erreur_table(e, "accès table journal"))?;
            table_journal
                .insert(self.numero.0, self.octets_entree.as_slice())
                .map_err(|e| {
                    convertir_erreur_insert(e, &format!("écriture journal {}", self.numero.0))
                })?;
        }

        {
            let mut table_fiches = write_tx
                .open_table(TABLE_FICHES)
                .map_err(|e| convertir_erreur_table(e, "accès table fiches"))?;
            for (eq, fiche_opt) in &self.fiches_modifiees {
                match fiche_opt {
                    Some(octets) => {
                        table_fiches
                            .insert(eq.as_str(), octets.as_slice())
                            .map_err(|e| {
                                convertir_erreur_insert(e, &format!("insertion fiche {eq}"))
                            })?;
                    }
                    None => {
                        table_fiches.remove(eq.as_str()).map_err(|e| {
                            convertir_erreur_insert(e, &format!("suppression fiche {eq}"))
                        })?;
                    }
                }
            }
        }

        let mut octets_configs_ecrites: HashMap<IdEquipement, Vec<u8>> = HashMap::new();
        {
            let mut table_configs = write_tx
                .open_table(TABLE_CONFIGS)
                .map_err(|e| convertir_erreur_table(e, "accès table configs"))?;
            for (eq, config_opt) in &self.configs_modifiees {
                match config_opt {
                    Some(config) => {
                        let octets = crate::format::encoder_config(
                            config.version,
                            config.empreinte_schema,
                            &config.arbre,
                        )?;
                        table_configs
                            .insert(eq.as_str(), octets.as_slice())
                            .map_err(|e| {
                                convertir_erreur_insert(e, &format!("insertion config {eq}"))
                            })?;
                        octets_configs_ecrites.insert(eq.clone(), octets);
                    }
                    None => {
                        table_configs.remove(eq.as_str()).map_err(|e| {
                            convertir_erreur_insert(e, &format!("suppression config {eq}"))
                        })?;
                    }
                }
            }
        }

        let mut equipements_touches = BTreeMap::new();
        for eq in self.fiches_modifiees.keys() {
            equipements_touches.insert(eq.clone(), ());
        }
        for eq in self.configs_modifiees.keys() {
            equipements_touches.insert(eq.clone(), ());
        }

        let intervalle = magasin.options.intervalle_instantanes.max(1);

        {
            let mut table_versions = write_tx
                .open_table(TABLE_VERSIONS)
                .map_err(|e| convertir_erreur_table(e, "accès table versions"))?;

            for eq in equipements_touches.keys() {
                let range = table_versions
                    .range((eq.as_str(), 0)..=(eq.as_str(), self.numero.0.saturating_sub(1)))
                    .map_err(|e| {
                        convertir_erreur_insert(e, &format!("parcours versions antérieures {eq}"))
                    })?;

                let mut zeros_consecutifs = 0u32;
                let mut est_premier = true;
                let mut avait_config = false;

                for r in range.rev() {
                    let (cle_guard, val) = r.map_err(|e| {
                        convertir_erreur_insert(e, &format!("lecture version {eq}"))
                    })?;
                    let (_, num) = cle_guard.value();
                    let octets = val.value();
                    let balise = if octets.is_empty() {
                        return Err(ErreurStockage::Corrompu {
                            table: "versions".to_owned(),
                            cle: format!("({eq}, {num})"),
                            raison: "enregistrement de version vide".to_owned(),
                        });
                    } else {
                        octets[0]
                    };

                    match balise {
                        0 => {
                            est_premier = false;
                            zeros_consecutifs = zeros_consecutifs.saturating_add(1);
                        }
                        1 => {
                            est_premier = false;
                            avait_config = true;
                            break;
                        }
                        2 => {
                            est_premier = true;
                            avait_config = false;
                            break;
                        }
                        3 => {}
                        inconnue => {
                            return Err(ErreurStockage::Corrompu {
                                table: "versions".to_owned(),
                                cle: format!("({eq}, {num})"),
                                raison: format!(
                                    "balise inconnue {inconnue} dans la table versions"
                                ),
                            });
                        }
                    }
                }

                if zeros_consecutifs > 0 && !avait_config {
                    avait_config = true;
                }

                if let Some(Some(_)) = self.configs_modifiees.get(eq) {
                    let force_instantane = self.configs_retirees_puis_recreees.contains(eq);
                    let est_instantane = force_instantane
                        || est_premier
                        || zeros_consecutifs >= intervalle.saturating_sub(1);

                    let octets_cfg = octets_configs_ecrites
                        .get(eq)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let mut donnee =
                        Vec::with_capacity(1 + if est_instantane { octets_cfg.len() } else { 0 });
                    if est_instantane {
                        donnee.push(1u8);
                        donnee.extend_from_slice(octets_cfg);
                    } else {
                        donnee.push(0u8);
                    }

                    table_versions
                        .insert((eq.as_str(), self.numero.0), donnee.as_slice())
                        .map_err(|e| {
                            convertir_erreur_insert(e, &format!("insertion version {eq}"))
                        })?;
                } else if let Some(None) = self.configs_modifiees.get(eq) {
                    let balise = if avait_config { 2u8 } else { 3u8 };
                    table_versions
                        .insert((eq.as_str(), self.numero.0), &[balise][..])
                        .map_err(|e| {
                            convertir_erreur_insert(e, &format!("insertion version retrait {eq}"))
                        })?;
                } else {
                    table_versions
                        .insert((eq.as_str(), self.numero.0), &[3u8][..])
                        .map_err(|e| {
                            convertir_erreur_insert(e, &format!("insertion version fiche {eq}"))
                        })?;
                }
            }
        }

        if !self.annexes_modifiees.is_empty() {
            let mut table_annexes = write_tx
                .open_table(TABLE_ANNEXES)
                .map_err(|e| convertir_erreur_table(e, "accès table annexes"))?;
            let mut table_annexes_versions = write_tx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| convertir_erreur_table(e, "accès table annexes_versions"))?;
            for (cle, octets) in &self.annexes_modifiees {
                match octets {
                    Some(valeur) => {
                        table_annexes
                            .insert(cle.as_str(), valeur.as_slice())
                            .map_err(|e| {
                                convertir_erreur_insert(e, &format!("écriture annexe {cle:?}"))
                            })?;
                        table_annexes_versions
                            .insert(cle.as_str(), self.numero.0)
                            .map_err(|e| {
                                convertir_erreur_insert(e, &format!("indexation annexe {cle:?}"))
                            })?;
                    }
                    None => {
                        table_annexes.remove(cle.as_str()).map_err(|e| {
                            convertir_erreur_insert(e, &format!("retrait annexe {cle:?}"))
                        })?;
                        table_annexes_versions.remove(cle.as_str()).map_err(|e| {
                            convertir_erreur_insert(e, &format!("retrait index annexe {cle:?}"))
                        })?;
                    }
                }
            }
        }

        {
            let mut table_meta = write_tx
                .open_table(TABLE_META)
                .map_err(|e| convertir_erreur_table(e, "accès table meta"))?;
            table_meta
                .insert("dernier_index", &self.numero.0.to_le_bytes()[..])
                .map_err(|e| convertir_erreur_insert(e, "mise à jour dernier_index"))?;
        }

        Ok(())
    }
}

fn valider_write_tx(
    magasin: &Magasin,
    write_tx: redb::WriteTransaction,
) -> Result<(), ErreurStockage> {
    match write_tx.commit() {
        Ok(()) => Ok(()),
        Err(e) => {
            magasin.a_rouvrir.store(true, Ordering::SeqCst);
            let plein = match &e {
                redb::CommitError::Storage(storage) => est_disque_plein_storage(storage),
                _ => false,
            };
            let msg = e.to_string();
            if plein {
                Err(ErreurStockage::EspaceInsuffisant { message: msg })
            } else {
                Err(ErreurStockage::Moteur { message: msg })
            }
        }
    }
}

/// Transaction d'écriture explicite : plusieurs appels, un seul commit, même garantie que
/// [`Magasin::valider_commit`].
///
/// Rien n'est visible des lecteurs avant `valider`. Une transaction détruite sans `valider` est
/// abandonnée et ne laisse aucune trace (pas de numéro consommé).
///
/// ```no_run
/// # use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin};
/// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let mut tx = magasin.ecriture()?;
/// tx.ajouter(ChangementEquipement::Fiche {
///     equipement: IdEquipement::nouveau("pe1")?,
///     fiche: Some(b"fiche".to_vec()),
/// })?;
/// let numero = tx.valider("alice".to_owned(), "ajoute pe1".to_owned(), Horodatage(1))?;
/// # let _ = numero;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct TransactionEcriture<'a> {
    magasin: &'a Magasin,
    _garde: Option<GardeEcrivain<'a>>,
    numero: NumeroCommit,
    changements: Vec<ChangementEnregistre>,
    fiches_modifiees: BTreeMap<IdEquipement, Option<Vec<u8>>>,
    configs_modifiees: BTreeMap<IdEquipement, Option<ConfigStockee>>,
    fiches_initiales: HashMap<IdEquipement, Option<Vec<u8>>>,
    configs_retirees: std::collections::BTreeSet<IdEquipement>,
    configs_retirees_puis_recreees: std::collections::BTreeSet<IdEquipement>,
    annexes_modifiees: BTreeMap<String, Option<Vec<u8>>>,
    annexes: Vec<crate::format::AnnexeEnregistree>,
    numero_aux: Vec<OperationAux>,
}

impl TransactionEcriture<'_> {
    fn nouvelle_dans_lot(magasin: &Magasin, numero: NumeroCommit) -> TransactionEcriture<'_> {
        TransactionEcriture {
            magasin,
            _garde: None,
            numero,
            changements: Vec::new(),
            fiches_modifiees: BTreeMap::new(),
            configs_modifiees: BTreeMap::new(),
            fiches_initiales: HashMap::new(),
            configs_retirees: std::collections::BTreeSet::new(),
            configs_retirees_puis_recreees: std::collections::BTreeSet::new(),
            annexes_modifiees: BTreeMap::new(),
            annexes: Vec::new(),
            numero_aux: Vec::new(),
        }
    }

    fn ajouter_aux(&mut self, operation: OperationAux) -> Result<(), ErreurStockage> {
        self.ajouter_aux_avec_overlay(operation, None)
    }

    fn ajouter_aux_avec_overlay(
        &mut self,
        operation: OperationAux,
        overlay: Option<&OverlayLot>,
    ) -> Result<(), ErreurStockage> {
        valider_espace_aux(&operation.espace)?;
        valider_cle_aux(&operation.cle)?;
        let cle_complete = format!("{}/{}", operation.espace, operation.cle);
        let trouvee = if let Some(modif) = self.annexes_modifiees.get(&cle_complete) {
            modif.as_ref().map(|_| self.numero.0)
        } else if let Some(v) = overlay.and_then(|o| o.annexes_versions.get(&cle_complete)) {
            *v
        } else {
            self.magasin
                .numero_commit_annexe(&cle_complete)?
                .map(|n| n.0)
        };
        if operation.version_attendue.is_some() && operation.version_attendue != trouvee {
            return Err(ErreurStockage::AuxConflit {
                espace: operation.espace,
                cle: operation.cle,
                attendue: operation.version_attendue,
                trouvee,
            });
        }
        self.ajouter_avec_overlay(
            ChangementEquipement::Annexe {
                cle: cle_complete,
                octets: operation.valeur.clone(),
            },
            overlay,
        )?;
        self.numero_aux.push(operation);
        Ok(())
    }

    fn lire_annexe_courante(
        &self,
        cle: &str,
        overlay: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<Option<Vec<u8>>, ErreurStockage> {
        if let Some(modif) = self.annexes_modifiees.get(cle) {
            return Ok(modif.clone());
        }
        if let Some(modif) = overlay.get(cle) {
            return Ok(modif.clone());
        }
        self.magasin.lire_annexe(cle)
    }

    fn ajouter_audit(
        &mut self,
        entrees: &[EntreeAudit],
        overlay: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<(), ErreurStockage> {
        if entrees.is_empty() {
            return Ok(());
        }
        if entrees.len() > LOT_MAX {
            return Err(audit_corrompu(
                CLE_ANNEXE_TETE.to_owned(),
                "lot d'audit répliqué au-delà de LOT_MAX",
            ));
        }
        let (mut index, mut precedent, mut octets) =
            match self.lire_annexe_courante(CLE_ANNEXE_TETE, overlay)? {
                Some(b) => decoder_tete_audit(&b)?,
                None => match self.lire_annexe_courante(CLE_ANNEXE_ANCRE, overlay)? {
                    Some(b) => {
                        if b.len() != 48 {
                            return Err(audit_corrompu(
                                CLE_ANNEXE_ANCRE.to_owned(),
                                "ancre d'audit illisible",
                            ));
                        }
                        let mut p = 0usize;
                        let i = lire_u64_audit(&b, &mut p)?;
                        let mut h = [0u8; 32];
                        h.copy_from_slice(&b[16..48]);
                        (i, Empreinte::depuis_octets(h), 0)
                    }
                    None => (0, Empreinte::ZERO, 0),
                },
            };

        let mut total_lot = 0usize;
        let mut index_utilisateurs: BTreeMap<String, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
        for entree in entrees {
            let attendu_idx = index.checked_add(1).ok_or_else(|| {
                audit_corrompu(CLE_ANNEXE_TETE.to_owned(), "index d'audit épuisé")
            })?;
            let cle_entree = cle_annexe_entree(attendu_idx);
            if entree.index != attendu_idx {
                return Err(audit_corrompu(
                    cle_entree,
                    format!(
                        "index d'audit incohérent : attendu {attendu_idx}, reçu {}",
                        entree.index
                    ),
                ));
            }
            if entree.empreinte_precedente != precedent {
                return Err(audit_corrompu(
                    cle_entree,
                    "empreinte précédente d'audit divergente",
                ));
            }
            let attendue = entree
                .empreinte_attendue(&precedent)
                .map_err(|e| audit_corrompu(cle_entree.clone(), e.to_string()))?;
            if entree.empreinte != attendue {
                return Err(audit_corrompu(
                    cle_entree,
                    "empreinte d'entrée d'audit invalide",
                ));
            }
            let raw = encoder_entree_audit(entree)?;
            total_lot = total_lot.checked_add(raw.len()).ok_or_else(|| {
                audit_corrompu(cle_entree.clone(), "taille de lot d'audit débordée")
            })?;
            if total_lot > LOT_AUDIT_MAX_OCTETS {
                return Err(audit_corrompu(
                    cle_entree,
                    "lot d'audit supérieur à LOT_AUDIT_MAX_OCTETS",
                ));
            }
            octets = octets.saturating_add(raw.len() as u64);
            index = attendu_idx;
            precedent = entree.empreinte;

            let cle_index =
                cle_index_utilisateur_audit(&entree.evenement.acteur.utilisateur, index);
            if !index_utilisateurs.contains_key(&cle_index) {
                let existant = decoder_index_audit(
                    &cle_index,
                    self.lire_annexe_courante(&cle_index, overlay)?,
                )?;
                index_utilisateurs.insert(cle_index.clone(), existant);
            }
            if let Some(indices) = index_utilisateurs.get_mut(&cle_index) {
                indices.push((index, raw.clone()));
            }
            self.ajouter(ChangementEquipement::Annexe {
                cle: cle_entree,
                octets: Some(raw),
            })?;
        }
        for (cle, indices) in index_utilisateurs {
            let raw = encoder_index_audit(&cle, &indices)?;
            self.ajouter(ChangementEquipement::Annexe {
                cle,
                octets: Some(raw),
            })?;
        }
        self.ajouter(ChangementEquipement::Annexe {
            cle: CLE_ANNEXE_TETE.to_owned(),
            octets: Some(encoder_tete_audit(index, precedent, octets)),
        })?;
        Ok(())
    }

    /// Numéro que prendra le commit s'il est validé (stable : un seul écrivain à la fois). C'est
    /// aussi la « version » que prend, dans cette transaction, une config écrite plus tôt par
    /// cette même transaction.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let tx = magasin.ecriture()?;
    /// println!("sera le commit {}", tx.numero());
    /// # Ok(()) }
    /// ```
    pub fn numero(&self) -> NumeroCommit {
        self.numero
    }

    /// Ajoute un changement, **en l'appliquant tout de suite** à l'état de la transaction (mêmes
    /// contrôles et mêmes erreurs que `valider_commit`). Une erreur n'ajoute rien et laisse la
    /// transaction utilisable.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{ChangementEquipement, IdEquipement, TransactionEcriture};
    /// # fn exemple(tx: &mut TransactionEcriture<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// tx.ajouter(ChangementEquipement::Fiche { equipement: IdEquipement::nouveau("pe1")?, fiche: None })?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter(&mut self, changement: ChangementEquipement) -> Result<(), ErreurStockage> {
        self.ajouter_avec_overlay(changement, None)
    }

    fn ajouter_avec_overlay(
        &mut self,
        changement: ChangementEquipement,
        overlay: Option<&OverlayLot>,
    ) -> Result<(), ErreurStockage> {
        match changement {
            ChangementEquipement::Annexe { cle, octets } => {
                valider_cle_annexe(&cle)?;
                if octets.as_ref().is_some_and(|o| o.len() > u32::MAX as usize) {
                    return Err(ErreurStockage::EspaceInsuffisant {
                        message: format!("annexe {cle:?} dépasse u32::MAX octets"),
                    });
                }
                self.annexes_modifiees.insert(cle.clone(), octets.clone());
                self.annexes
                    .push(crate::format::AnnexeEnregistree { cle, octets });
                Ok(())
            }
            ChangementEquipement::Fiche { equipement, fiche } => {
                if fiche.is_none() {
                    let avait_config = match self.configs_modifiees.get(&equipement) {
                        Some(c_opt) => c_opt.is_some(),
                        None => match overlay.and_then(|o| o.configs.get(&equipement)) {
                            Some(c_opt) => c_opt.is_some(),
                            None => {
                                let rx = self.magasin.db.begin_read().map_err(|e| {
                                    ErreurStockage::Moteur {
                                        message: format!(
                                            "lecture vérification config {equipement} : {e}"
                                        ),
                                    }
                                })?;
                                let table = rx.open_table(TABLE_CONFIGS).map_err(|e| {
                                    ErreurStockage::Corrompu {
                                        table: "configs".to_owned(),
                                        cle: equipement.to_string(),
                                        raison: e.to_string(),
                                    }
                                })?;
                                table
                                    .get(equipement.as_str())
                                    .map_err(|e| ErreurStockage::Corrompu {
                                        table: "configs".to_owned(),
                                        cle: equipement.to_string(),
                                        raison: e.to_string(),
                                    })?
                                    .is_some()
                            }
                        },
                    };
                    if avait_config {
                        self.configs_retirees.insert(equipement.clone());
                    }
                    self.configs_modifiees.insert(equipement.clone(), None);
                }
                self.fiches_modifiees
                    .insert(equipement.clone(), fiche.clone());
                self.changements
                    .push(ChangementEnregistre::Fiche { equipement, fiche });
                Ok(())
            }
            ChangementEquipement::Config {
                equipement,
                base,
                difference,
            } => {
                let a_fiche = if let Some(f_opt) = self.fiches_modifiees.get(&equipement) {
                    f_opt.is_some()
                } else if let Some(f_opt) = overlay.and_then(|o| o.fiches.get(&equipement)) {
                    f_opt.is_some()
                } else {
                    if !self.fiches_initiales.contains_key(&equipement) {
                        let f = self.magasin.lire_fiche(&equipement)?;
                        self.fiches_initiales.insert(equipement.clone(), f);
                    }
                    self.fiches_initiales
                        .get(&equipement)
                        .and_then(|f| f.as_ref())
                        .is_some()
                };

                if !a_fiche {
                    return Err(ErreurStockage::EquipementInconnu {
                        equipement: equipement.clone(),
                    });
                }

                let config_actuelle = if let Some(c_opt) = self.configs_modifiees.get(&equipement) {
                    c_opt.clone()
                } else if let Some(c_opt) = overlay.and_then(|o| o.configs.get(&equipement)) {
                    c_opt.clone()
                } else {
                    self.magasin.lire_config(&equipement, difference.schema())?
                };

                let version_actuelle = config_actuelle.as_ref().map(|c| c.version);
                if base != version_actuelle {
                    return Err(ErreurStockage::BaseObsolete {
                        equipement: equipement.clone(),
                        attendue: base,
                        actuelle: version_actuelle,
                    });
                }

                let nouvelle_config = match config_actuelle {
                    Some(mut c) => {
                        if c.empreinte_schema != difference.empreinte_schema() {
                            return Err(ErreurStockage::SchemaIncompatible {
                                equipement: equipement.clone(),
                                enregistree: c.empreinte_schema,
                                demandee: difference.empreinte_schema(),
                            });
                        }
                        if !difference.est_vide() {
                            nos_data::diff::appliquer(&mut c.arbre, &difference)
                                .map_err(ErreurStockage::Donnees)?;
                        }
                        c.version = self.numero;
                        c
                    }
                    None => {
                        let mut arbre = ArbreDonnees::nouveau(difference.schema().clone());
                        if !difference.est_vide() {
                            nos_data::diff::appliquer(&mut arbre, &difference)
                                .map_err(ErreurStockage::Donnees)?;
                        }
                        ConfigStockee {
                            arbre,
                            version: self.numero,
                            empreinte_schema: difference.empreinte_schema(),
                        }
                    }
                };

                if self.configs_retirees.contains(&equipement) {
                    self.configs_retirees_puis_recreees
                        .insert(equipement.clone());
                }

                self.configs_modifiees
                    .insert(equipement.clone(), Some(nouvelle_config));
                let empreinte = difference.empreinte_schema();
                self.changements.push(ChangementEnregistre::Config {
                    equipement,
                    base,
                    empreinte_schema: empreinte,
                    difference,
                });
                Ok(())
            }
        }
    }

    /// Écrit le commit (entrée de journal et état, dans la même transaction `redb`) et rend son
    /// numéro. Mêmes erreurs que `valider_commit` pour l'auteur et le disque.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, TransactionEcriture};
    /// # fn exemple(tx: TransactionEcriture<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let numero = tx.valider("alice".to_owned(), "message".to_owned(), Horodatage(1))?;
    /// # let _ = numero;
    /// # Ok(()) }
    /// ```
    pub fn valider(
        self,
        auteur: String,
        message: String,
        horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurStockage> {
        if self.magasin.est_en_lecture_seule() {
            return Err(ErreurStockage::LectureSeule);
        }
        self.valider_interne(auteur, message, horodatage, true)
    }

    fn valider_interne(
        mut self,
        auteur: String,
        message: String,
        horodatage: Horodatage,
        utiliser_passerelle: bool,
    ) -> Result<NumeroCommit, ErreurStockage> {
        if utiliser_passerelle {
            let passerelle = self
                .magasin
                .passerelle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(passerelle) = passerelle {
                if auteur.is_empty() {
                    return Err(ErreurStockage::IdentifiantInvalide {
                        valeur: auteur,
                        raison: "l'auteur du commit ne peut pas être vide".to_owned(),
                    });
                }
                let changements = self
                    .changements
                    .iter()
                    .map(|c| match c {
                        ChangementEnregistre::Fiche { equipement, fiche } => {
                            ChangementEquipement::Fiche {
                                equipement: equipement.clone(),
                                fiche: fiche.clone(),
                            }
                        }
                        ChangementEnregistre::Config {
                            equipement,
                            base,
                            difference,
                            ..
                        } => ChangementEquipement::Config {
                            equipement: equipement.clone(),
                            base: *base,
                            difference: difference.clone(),
                        },
                    })
                    .collect();
                let numero_aux = std::mem::take(&mut self.numero_aux);
                // Libère le verrou d'écrivain avant d'attendre le quorum et l'application répliquée.
                let _ = self._garde.take();
                return passerelle.proposer(EcritureRepliquee {
                    commit: NouveauCommit {
                        auteur,
                        message,
                        horodatage,
                        changements,
                    },
                    auxiliaires: numero_aux,
                    audit: Vec::new(),
                });
            }
        }

        let garde = self._garde.take();
        let magasin = self.magasin;
        let prepare = self.preparer(auteur, message, horodatage)?;
        let write_tx = magasin
            .db
            .begin_write()
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("impossible d'ouvrir la transaction d'écriture : {e}"),
            })?;
        prepare.appliquer_dans_write_tx(magasin, &write_tx)?;
        valider_write_tx(magasin, write_tx)?;
        drop(garde);
        Ok(prepare.numero)
    }

    fn preparer(
        self,
        auteur: String,
        message: String,
        horodatage: Horodatage,
    ) -> Result<CommitPrepare, ErreurStockage> {
        if auteur.is_empty() {
            return Err(ErreurStockage::IdentifiantInvalide {
                valeur: auteur,
                raison: "l'auteur du commit ne peut pas être vide".to_owned(),
            });
        }
        let entree = EntreeJournal {
            index: self.numero.0,
            terme: 0,
            commit: CommitEnregistre {
                auteur,
                message,
                horodatage,
                changements: self.changements,
            },
        };
        let octets_entree = crate::format::encoder_entree_avec_annexes(&entree, &self.annexes)?;
        Ok(CommitPrepare {
            numero: self.numero,
            octets_entree,
            fiches_modifiees: self.fiches_modifiees,
            configs_modifiees: self.configs_modifiees,
            configs_retirees_puis_recreees: self.configs_retirees_puis_recreees,
            annexes_modifiees: self.annexes_modifiees,
        })
    }

    /// Abandonne la transaction (équivaut à la laisser tomber).
    ///
    /// ```no_run
    /// # use nos_store::moteur::TransactionEcriture;
    /// # fn exemple(tx: TransactionEcriture<'_>) {
    /// tx.abandonner();
    /// # }
    /// ```
    pub fn abandonner(self) {}
}

/// Vue figée de l'état du magasin (instantané `redb`).
///
/// Un instantané ouvert avant une écriture voit l'état d'avant, même après la validation de cette
/// écriture. Plusieurs lectures dans un même instantané sont cohérentes entre elles.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::moteur::{IdEquipement, Magasin};
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let vue = magasin.lecture()?;
/// let eq = IdEquipement::nouveau("pe1")?;
/// let config = vue.lire_config(&eq, &schema)?;
/// let fiche = vue.lire_fiche(&eq)?;
/// # let _ = (config, fiche);
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Instantane<'a> {
    rx: redb::ReadTransaction,
    _magasin: PhantomData<&'a Magasin>,
}

impl Instantane<'_> {
    /// Accès interne à la transaction de lecture `redb` pour les modules du crate
    /// (notamment `historique` pour parcourir les tables de versions et de journal).
    pub(crate) fn transaction_lecture(&self) -> &redb::ReadTransaction {
        &self.rx
    }

    /// Comme [`Magasin::lire_config`], sur l'état figé.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{IdEquipement, Instantane};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(vue: &Instantane<'_>, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let config = vue.lire_config(&IdEquipement::nouveau("pe1")?, &schema)?;
    /// # let _ = config;
    /// # Ok(()) }
    /// ```
    pub fn lire_config(
        &self,
        equipement: &IdEquipement,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ConfigStockee>, ErreurStockage> {
        let table_configs = self
            .transaction_lecture()
            .open_table(TABLE_CONFIGS)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;
        let res = table_configs
            .get(equipement.as_str())
            .map_err(|e| ErreurStockage::Corrompu {
                table: "configs".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;
        match res {
            None => Ok(None),
            Some(val) => {
                let config = crate::format::decoder_config(equipement, val.value(), schema)?;
                Ok(Some(config))
            }
        }
    }

    /// Comme [`Magasin::lire_fiche`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{IdEquipement, Instantane};
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let fiche = vue.lire_fiche(&IdEquipement::nouveau("pe1")?)?;
    /// # let _ = fiche;
    /// # Ok(()) }
    /// ```
    pub fn lire_fiche(&self, equipement: &IdEquipement) -> Result<Option<Vec<u8>>, ErreurStockage> {
        let table_fiches =
            self.rx
                .open_table(TABLE_FICHES)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "fiches".to_owned(),
                    cle: equipement.to_string(),
                    raison: e.to_string(),
                })?;
        let res = table_fiches
            .get(equipement.as_str())
            .map_err(|e| ErreurStockage::Corrompu {
                table: "fiches".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;
        Ok(res.map(|v| v.value().to_vec()))
    }

    /// Comme [`Magasin::fiches`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let fiches = vue.fiches()?;
    /// # let _ = fiches;
    /// # Ok(()) }
    /// ```
    pub fn fiches(&self) -> Result<Vec<(IdEquipement, Vec<u8>)>, ErreurStockage> {
        let table_fiches =
            self.rx
                .open_table(TABLE_FICHES)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "fiches".to_owned(),
                    cle: "fiches".to_owned(),
                    raison: e.to_string(),
                })?;
        let mut der_cle = String::from("(debut)");
        let iter = table_fiches.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "fiches".to_owned(),
            cle: der_cle.clone(),
            raison: e.to_string(),
        })?;
        let mut fiches = Vec::new();
        for ligne in iter {
            let (cle, val) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "fiches".to_owned(),
                cle: der_cle.clone(),
                raison: e.to_string(),
            })?;
            der_cle = cle.value().to_string();
            let id_eq =
                IdEquipement::nouveau(cle.value()).map_err(|e| ErreurStockage::Corrompu {
                    table: "fiches".to_owned(),
                    cle: cle.value().to_string(),
                    raison: e.to_string(),
                })?;
            fiches.push((id_eq, val.value().to_vec()));
        }
        fiches.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(fiches)
    }

    /// Comme [`Magasin::lire_annexe`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let octets = vue.lire_annexe("service_memoire/a")?;
    /// # let _ = octets;
    /// # Ok(()) }
    /// ```
    pub fn lire_annexe(&self, cle: &str) -> Result<Option<Vec<u8>>, ErreurStockage> {
        valider_cle_annexe(cle)?;
        let table = self
            .rx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "annexes".to_owned(),
                cle: cle.to_owned(),
                raison: e.to_string(),
            })?;
        table
            .get(cle)
            .map(|v| v.map(|g| g.value().to_vec()))
            .map_err(|e| ErreurStockage::Corrompu {
                table: "annexes".to_owned(),
                cle: cle.to_owned(),
                raison: e.to_string(),
            })
    }

    /// Comme [`Magasin::cles_annexes`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let cles = vue.cles_annexes("")?;
    /// # let _ = cles;
    /// # Ok(()) }
    /// ```
    pub fn cles_annexes(&self, prefixe: &str) -> Result<Vec<String>, ErreurStockage> {
        let table = self
            .rx
            .open_table(TABLE_ANNEXES)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "annexes".to_owned(),
                cle: prefixe.to_owned(),
                raison: e.to_string(),
            })?;
        let mut cles = Vec::new();
        let mut derniere = String::new();
        for ligne in table.iter().map_err(|e| ErreurStockage::Corrompu {
            table: "annexes".to_owned(),
            cle: prefixe.to_owned(),
            raison: e.to_string(),
        })? {
            let (cle, _) = ligne.map_err(|e| ErreurStockage::Corrompu {
                table: "annexes".to_owned(),
                cle: derniere.clone(),
                raison: e.to_string(),
            })?;
            derniere = cle.value().to_owned();
            if derniere.starts_with(prefixe) {
                valider_cle_annexe(&derniere).map_err(|e| ErreurStockage::Corrompu {
                    table: "annexes".to_owned(),
                    cle: derniere.clone(),
                    raison: e.to_string(),
                })?;
                cles.push(derniere.clone());
            }
        }
        Ok(cles)
    }

    /// Comme [`Magasin::numero_commit_annexe`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let vu = vue.numero_commit_annexe("service_memoire/a")?;
    /// # let _ = vu;
    /// # Ok(()) }
    /// ```
    pub fn numero_commit_annexe(&self, cle: &str) -> Result<Option<NumeroCommit>, ErreurStockage> {
        valider_cle_annexe(cle)?;
        let table =
            self.rx
                .open_table(TABLE_ANNEXES_VERSIONS)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "annexes_versions".to_owned(),
                    cle: cle.to_owned(),
                    raison: e.to_string(),
                })?;
        let numero = table
            .get(cle)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "annexes_versions".to_owned(),
                cle: cle.to_owned(),
                raison: e.to_string(),
            })?
            .map(|v| v.value());
        Ok(numero.map(NumeroCommit))
    }

    /// Comme [`Magasin::dernier_commit`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let dernier = vue.dernier_commit()?;
    /// # let _ = dernier;
    /// # Ok(()) }
    /// ```
    pub fn dernier_commit(&self) -> Result<Option<NumeroCommit>, ErreurStockage> {
        let table_meta = self
            .rx
            .open_table(TABLE_META)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "meta".to_owned(),
                cle: "dernier_index".to_owned(),
                raison: e.to_string(),
            })?;
        let res = table_meta
            .get("dernier_index")
            .map_err(|e| ErreurStockage::Corrompu {
                table: "meta".to_owned(),
                cle: "dernier_index".to_owned(),
                raison: e.to_string(),
            })?;
        match res {
            None => Ok(None),
            Some(val) => {
                let b = val.value();
                if b.len() != 8 {
                    return Err(ErreurStockage::Corrompu {
                        table: "meta".to_owned(),
                        cle: "dernier_index".to_owned(),
                        raison: format!("taille invalide {} octets pour dernier_index", b.len()),
                    });
                }
                let idx = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if idx == 0 {
                    Ok(None)
                } else {
                    Ok(Some(NumeroCommit(idx)))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_idequipement_valide_et_invalide() {
        assert!(IdEquipement::nouveau("r1").is_ok());
        assert!(IdEquipement::nouveau("routeur-01.dc_nord").is_ok());
        assert!(IdEquipement::nouveau("").is_err());
        assert!(IdEquipement::nouveau("a b").is_err());
        assert!(IdEquipement::nouveau("r1/2").is_err());
        assert!(IdEquipement::nouveau(&"a".repeat(64)).is_ok());
        assert!(IdEquipement::nouveau(&"a".repeat(65)).is_err());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_numerocommit_suivant() {
        let n = NumeroCommit::PREMIER;
        assert_eq!(n, NumeroCommit(1));
        assert_eq!(n.suivant(), NumeroCommit(2));
        assert_eq!(NumeroCommit(u64::MAX).suivant(), NumeroCommit(u64::MAX));
        assert_eq!(n.to_string(), "1");
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_horodatage_display() {
        let h = Horodatage(123456789);
        assert_eq!(h.to_string(), "123456789");
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_options_magasin_default() {
        let opt = OptionsMagasin::default();
        assert_eq!(opt.intervalle_instantanes, 16);
        assert_eq!(opt.cache_octets, 64 * 1024 * 1024);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_magasin_en_memoire_et_fiches() {
        let m = Magasin::en_memoire().expect("creation magasin memoire");
        assert_eq!(m.dernier_commit().expect("dernier"), None);
        assert!(m.fiches().expect("fiches").is_empty());
        assert!(m.equipements().expect("equipements").is_empty());

        let id1 = IdEquipement::nouveau("r1").expect("id1");
        let id2 = IdEquipement::nouveau("r2").expect("id2");

        let mut tx = m.ecriture().expect("tx");
        assert_eq!(tx.numero(), NumeroCommit(1));
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id2.clone(),
            fiche: Some(b"fiche2".to_vec()),
        })
        .expect("ajout id2");
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id1.clone(),
            fiche: Some(b"fiche1".to_vec()),
        })
        .expect("ajout id1");

        let n = tx
            .valider("alice".to_owned(), "init".to_owned(), Horodatage(100))
            .expect("valider");
        assert_eq!(n, NumeroCommit(1));

        assert_eq!(m.dernier_commit().expect("dernier"), Some(NumeroCommit(1)));
        assert_eq!(
            m.lire_fiche(&id1).expect("fiche r1"),
            Some(b"fiche1".to_vec())
        );
        let fiches = m.fiches().expect("fiches");
        assert_eq!(fiches.len(), 2);
        assert_eq!(fiches[0].0, id1);
        assert_eq!(fiches[1].0, id2);
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_magasin_abandon_transaction() {
        let m = Magasin::en_memoire().expect("creation magasin");
        let id = IdEquipement::nouveau("r1").expect("id");
        let mut tx = m.ecriture().expect("tx");
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: Some(b"temp".to_vec()),
        })
        .expect("ajout");
        tx.abandonner();

        assert_eq!(m.dernier_commit().expect("dernier"), None);
        assert_eq!(m.lire_fiche(&id).expect("fiche"), None);

        // Réouverture d'une tx sans trou
        let mut tx2 = m.ecriture().expect("tx2");
        assert_eq!(tx2.numero(), NumeroCommit(1));
        tx2.ajouter(ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: Some(b"persiste".to_vec()),
        })
        .expect("ajout");
        let num = tx2
            .valider("bob".to_owned(), "msg".to_owned(), Horodatage(200))
            .expect("valider");
        assert_eq!(num, NumeroCommit(1));
        assert_eq!(m.dernier_commit().expect("dernier"), Some(NumeroCommit(1)));
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_magasin_fichier_reel_et_reouverture() {
        let path = std::env::temp_dir().join(format!(
            "store-test-{}-{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);

        {
            let m = Magasin::ouvrir(&path, OptionsMagasin::default()).expect("ouvrir neuf");
            assert_eq!(m.options().intervalle_instantanes, 16);
            assert_eq!(m.dernier_commit().expect("dernier"), None);

            let id = IdEquipement::nouveau("r1").expect("id");
            let mut tx = m.ecriture().expect("tx");
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"fiche-r1".to_vec()),
            })
            .expect("ajout");
            let n = tx
                .valider("alice".to_owned(), "c1".to_owned(), Horodatage(10))
                .expect("valider");
            assert_eq!(n, NumeroCommit(1));
            assert_eq!(
                m.lire_fiche(&id).expect("fiche"),
                Some(b"fiche-r1".to_vec())
            );
        }

        // Réouverture
        {
            let m = Magasin::ouvrir(&path, OptionsMagasin::default()).expect("reouvrir");
            let id = IdEquipement::nouveau("r1").expect("id");
            assert_eq!(m.dernier_commit().expect("dernier"), Some(NumeroCommit(1)));
            assert_eq!(
                m.lire_fiche(&id).expect("fiche"),
                Some(b"fiche-r1".to_vec())
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_magasin_refus_double_ecriture_meme_thread() {
        let m = Magasin::en_memoire().expect("en memoire");
        let _tx = m.ecriture().expect("premiere tx");
        let err = m.ecriture().unwrap_err();
        assert!(matches!(err, ErreurStockage::Moteur { .. }));

        let err2 = m
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: "msg".to_owned(),
                horodatage: Horodatage(10),
                changements: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err2, ErreurStockage::Moteur { .. }));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_magasin_valider_commit_auteur_vide() {
        let m = Magasin::en_memoire().expect("en memoire");
        let err = m
            .valider_commit(NouveauCommit {
                auteur: "".to_owned(),
                message: "vide".to_owned(),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, ErreurStockage::IdentifiantInvalide { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_magasin_reconstruire_journal_avec_fiches() {
        let m = Magasin::en_memoire().expect("en memoire");
        let id1 = IdEquipement::nouveau("r1").expect("id1");
        let id2 = IdEquipement::nouveau("r2").expect("id2");

        let n1 = m
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: "ajout r1".to_owned(),
                horodatage: Horodatage(10),
                changements: vec![ChangementEquipement::Fiche {
                    equipement: id1.clone(),
                    fiche: Some(b"f1".to_vec()),
                }],
            })
            .expect("commit 1");
        assert_eq!(n1, NumeroCommit(1));

        let n2 = m
            .valider_commit(NouveauCommit {
                auteur: "bob".to_owned(),
                message: "ajout r2".to_owned(),
                horodatage: Horodatage(20),
                changements: vec![ChangementEquipement::Fiche {
                    equipement: id2.clone(),
                    fiche: Some(b"f2".to_vec()),
                }],
            })
            .expect("commit 2");
        assert_eq!(n2, NumeroCommit(2));

        struct VideSchemas;
        impl FournisseurSchemas for VideSchemas {
            fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                None
            }
        }

        m.reconstruire_depuis_journal(&VideSchemas)
            .expect("reconstruction reussie");
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_magasin_lecture_instantane() {
        let m = Magasin::en_memoire().expect("en memoire");
        let id = IdEquipement::nouveau("r1").expect("id");

        let vue_avant = m.lecture().expect("vue avant");
        assert_eq!(vue_avant.dernier_commit().expect("dernier"), None);

        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "c1".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"fiche".to_vec()),
            }],
        })
        .expect("commit");

        // vue_avant reste figée sur None
        assert_eq!(vue_avant.dernier_commit().expect("dernier"), None);
        assert_eq!(vue_avant.lire_fiche(&id).expect("fiche"), None);

        let vue_apres = m.lecture().expect("vue apres");
        assert_eq!(
            vue_apres.dernier_commit().expect("dernier"),
            Some(NumeroCommit(1))
        );
        assert_eq!(
            vue_apres.lire_fiche(&id).expect("fiche"),
            Some(b"fiche".to_vec())
        );
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_idequipement_display_fromstr_as_str() {
        let id = IdEquipement::nouveau("r1").expect("id");
        assert_eq!(id.as_str(), "r1");
        assert_eq!(format!("{id}"), "r1");
        let parsed: IdEquipement = "r1".parse().expect("parse");
        assert_eq!(parsed, id);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_magasin_ouvrir_chemin_sans_parent() {
        let nom = format!(
            "store_sans_parent_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let path = Path::new(&nom);
        let m = Magasin::ouvrir(path, OptionsMagasin::default()).expect("ouvrir relatif");
        assert_eq!(m.dernier_commit().expect("dernier"), None);
        drop(m);
        let _ = std::fs::remove_file(path);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_magasin_verifier_base_existante_corrompue_ou_inconnue() {
        let dir = std::env::temp_dir();
        // 1. Table meta sans version_format
        let p1 = dir.join(format!("test_meta_sans_vf_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p1).expect("create");
            let tx = db.begin_write().expect("tx");
            let _ = tx.open_table(TABLE_META).expect("meta");
            tx.commit().expect("commit");
        }
        let err1 = Magasin::ouvrir(&p1, OptionsMagasin::default()).unwrap_err();
        assert!(matches!(
            err1,
            ErreurStockage::FormatInconnu {
                trouvee: 0,
                attendue: 1
            }
        ));
        let _ = std::fs::remove_file(&p1);

        // 2. Table meta avec version_format de mauvaise taille
        let p2 = dir.join(format!("test_meta_bad_len_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p2).expect("create");
            let tx = db.begin_write().expect("tx");
            {
                let mut meta = tx.open_table(TABLE_META).expect("meta");
                meta.insert("version_format", &[1u8, 2, 3, 4][..])
                    .expect("insert");
            }
            tx.commit().expect("commit");
        }
        let err2 = Magasin::ouvrir(&p2, OptionsMagasin::default()).unwrap_err();
        assert!(matches!(err2, ErreurStockage::Corrompu { .. }));
        let _ = std::fs::remove_file(&p2);

        // 3. Table meta avec version_format inconnue
        let p3 = dir.join(format!("test_meta_bad_ver_{}.nos", std::process::id()));
        {
            let db = redb::Database::create(&p3).expect("create");
            let tx = db.begin_write().expect("tx");
            {
                let mut meta = tx.open_table(TABLE_META).expect("meta");
                meta.insert("version_format", &99u16.to_le_bytes()[..])
                    .expect("insert");
            }
            tx.commit().expect("commit");
        }
        let err3 = Magasin::ouvrir(&p3, OptionsMagasin::default()).unwrap_err();
        assert!(matches!(
            err3,
            ErreurStockage::FormatInconnu {
                trouvee: 99,
                attendue: 1
            }
        ));
        let _ = std::fs::remove_file(&p3);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_magasin_etat_a_rouvrir() {
        let m = Magasin::en_memoire().expect("en memoire");
        let tx = m.ecriture().expect("tx");
        tx.abandonner();

        // Test flag a_rouvrir
        m.a_rouvrir.store(true, Ordering::SeqCst);
        let err_rouvrir = m.ecriture().unwrap_err();
        assert!(matches!(err_rouvrir, ErreurStockage::Moteur { .. }));
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_magasin_transaction_concurrente_entre_threads() {
        let m = Arc::new(Magasin::en_memoire().expect("en memoire"));
        let m_clone = Arc::clone(&m);
        let (tx_start, rx_start) = std::sync::mpsc::channel();
        let (tx_done, rx_done) = std::sync::mpsc::channel();

        let handle = std::thread::spawn(move || {
            let mut tx = m_clone.ecriture().expect("tx thread 1");
            tx_start.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau("r1").unwrap(),
                fiche: Some(b"fiche1".to_vec()),
            })
            .expect("ajout");
            tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
                .expect("valider");
            tx_done.send(()).unwrap();
        });

        rx_start.recv().unwrap();
        // Deuxième thread attend que le premier finisse
        let tx2 = m.ecriture().expect("tx thread 2");
        rx_done.recv().unwrap();
        handle.join().unwrap();
        assert_eq!(tx2.numero(), NumeroCommit(2));
        tx2.valider("bob".to_owned(), "c2".to_owned(), Horodatage(2))
            .expect("valider");
        assert_eq!(m.dernier_commit().expect("dernier"), Some(NumeroCommit(2)));
    }

    // exigence: RFC8342-5.1.3-MUST-1
    #[test]
    fn test_magasin_ecriture_echec_au_milieu_ne_laisse_aucun_commit() {
        let m = Magasin::en_memoire().expect("en memoire");
        let id1 = IdEquipement::nouveau("r1").unwrap();
        let id2 = IdEquipement::nouveau("inconnu").unwrap();

        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module t-min { yang-version 1.1; namespace "urn:t"; prefix t; leaf x { type string; } }"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .unwrap()
                .compiler()
                .unwrap(),
        );

        // 1. Transaction avec premier changement valide (fiche), puis un changement invalide (config sur id2 sans fiche)
        let mut tx = m.ecriture().expect("tx");
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id1.clone(),
            fiche: Some(b"f1".to_vec()),
        })
        .expect("ajout fiche valide");

        let err = tx
            .ajouter(ChangementEquipement::Config {
                equipement: id2,
                base: None,
                difference: nos_data::diff::Difference::vide(ctx),
            })
            .unwrap_err();
        assert!(matches!(err, ErreurStockage::EquipementInconnu { .. }));

        // Abandon de la transaction
        tx.abandonner();

        // Le magasin ne contient aucune entrée et aucune fiche
        assert_eq!(m.dernier_commit().expect("dernier"), None);
        assert_eq!(m.lire_fiche(&id1).expect("fiche"), None);

        // 2. Transaction via valider_commit avec auteur vide
        let err2 = m
            .valider_commit(NouveauCommit {
                auteur: "".to_owned(),
                message: "msg".to_owned(),
                horodatage: Horodatage(10),
                changements: vec![ChangementEquipement::Fiche {
                    equipement: id1,
                    fiche: Some(b"f1".to_vec()),
                }],
            })
            .unwrap_err();
        assert!(matches!(err2, ErreurStockage::IdentifiantInvalide { .. }));
        assert_eq!(m.dernier_commit().expect("dernier"), None);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_magasin_configs_multiples_dans_meme_tx_et_fiches_existantes() {
        let yang = r#"module test-cfg {
            yang-version 1.1;
            namespace "urn:test:cfg";
            prefix tc;
            container c { leaf v { type string; } }
        }"#;
        let c = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let ctx = Arc::new(c);

        let m = Magasin::en_memoire().expect("en memoire");
        let id = IdEquipement::nouveau("r1").unwrap();

        // Commit 1 : enregistre fiche
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "fiche".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"fiche".to_vec()),
            }],
        })
        .expect("commit 1");

        // Commit 2 : ouvre tx, applique une première config (charge la fiche depuis le magasin),
        // puis applique une seconde config sur la même tx (utilise configs_modifiees)
        let mut a1 = nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx));
        let chemin = nos_data::chemin::CheminDonnees::analyser("/test-cfg:c/v").unwrap();
        a1.definir_texte(&chemin, "val1").unwrap();
        let diff1 = nos_data::diff::diff(
            &nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx)),
            &a1,
        )
        .unwrap();

        let mut a2 = a1.clone();
        a2.definir_texte(&chemin, "val2").unwrap();
        let diff2 = nos_data::diff::diff(&a1, &a2).unwrap();

        let mut tx = m.ecriture().expect("tx");
        tx.ajouter(ChangementEquipement::Config {
            equipement: id.clone(),
            base: None,
            difference: diff1,
        })
        .expect("ajout diff 1");

        // Deuxième config dans la même transaction : base doit être la version en cours de la transaction
        tx.ajouter(ChangementEquipement::Config {
            equipement: id.clone(),
            base: Some(NumeroCommit(2)),
            difference: diff2,
        })
        .expect("ajout diff 2");

        let n = tx
            .valider("alice".to_owned(), "c2".to_owned(), Horodatage(2))
            .expect("valider");
        assert_eq!(n, NumeroCommit(2));

        let lue = m.lire_config(&id, &ctx).expect("lire").expect("some");
        assert_eq!(lue.version, NumeroCommit(2));
        assert_eq!(lue.arbre, a2);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_magasin_table_versions_instantanes_et_retraits() {
        let opt = OptionsMagasin {
            intervalle_instantanes: 2,
            cache_octets: 1024 * 1024,
        };
        let m = Magasin::en_memoire().expect("en memoire");
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("intervalle_instantanes", &2u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let m = Magasin {
            db: m.db,
            options: opt,
            verrou: m.verrou,
            a_rouvrir: m.a_rouvrir,
            passerelle: Mutex::new(None),
            lecture_seule: AtomicBool::new(false),
        };

        let yang = r#"module test-v {
            yang-version 1.1;
            namespace "urn:test:v";
            prefix tv;
            leaf l { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let id = IdEquipement::nouveau("r1").unwrap();
        let chemin = nos_data::chemin::CheminDonnees::analyser("/test-v:l").unwrap();

        // 1. Fiche seule -> balise 3
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "f".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        // 2. Première config -> balise 1 (instantané)
        let mut a1 = nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx));
        a1.definir_texte(&chemin, "1").unwrap();
        let d1 = nos_data::diff::diff(
            &nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx)),
            &a1,
        )
        .unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "cfg1".to_owned(),
            horodatage: Horodatage(2),
            changements: vec![ChangementEquipement::Config {
                equipement: id.clone(),
                base: None,
                difference: d1,
            }],
        })
        .expect("c2");

        // 3. Deuxième config -> balise 0 (delta)
        let mut a2 = a1.clone();
        a2.definir_texte(&chemin, "2").unwrap();
        let d2 = nos_data::diff::diff(&a1, &a2).unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "cfg2".to_owned(),
            horodatage: Horodatage(3),
            changements: vec![ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(NumeroCommit(2)),
                difference: d2,
            }],
        })
        .expect("c3");

        // 4. Troisième config -> intervalle atteint -> balise 1 (instantané)
        let mut a3 = a2.clone();
        a3.definir_texte(&chemin, "3").unwrap();
        let d3 = nos_data::diff::diff(&a2, &a3).unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "cfg3".to_owned(),
            horodatage: Horodatage(4),
            changements: vec![ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(NumeroCommit(3)),
                difference: d3,
            }],
        })
        .expect("c4");

        // 5. Retrait de fiche -> balise 2
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "retrait".to_owned(),
            horodatage: Horodatage(5),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: None,
            }],
        })
        .expect("c5");

        // 6. Retrait de fiche sur un équipement qui n'avait pas de config -> balise 3
        let id_vide = IdEquipement::nouveau("r2").unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "retrait vide".to_owned(),
            horodatage: Horodatage(6),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_vide,
                fiche: None,
            }],
        })
        .expect("c6");

        // 7. Ré-ajout fiche puis config -> balise 1 après retrait (balise 2 antérieure)
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "re-fiche".to_owned(),
            horodatage: Horodatage(7),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"f1bis".to_vec()),
            }],
        })
        .expect("c7");

        let mut a4 = nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx));
        a4.definir_texte(&chemin, "re").unwrap();
        let d4 = nos_data::diff::diff(
            &nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx)),
            &a4,
        )
        .unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "re-cfg".to_owned(),
            horodatage: Horodatage(8),
            changements: vec![ChangementEquipement::Config {
                equipement: id,
                base: None,
                difference: d4,
            }],
        })
        .expect("c8");

        assert_eq!(m.dernier_commit().expect("dernier"), Some(NumeroCommit(8)));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_magasin_reconstruire_incoherences_detectees() {
        let m = Magasin::en_memoire().expect("en memoire");
        let id = IdEquipement::nouveau("r1").unwrap();
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "c1".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id,
                fiche: Some(b"f".to_vec()),
            }],
        })
        .expect("c1");

        struct SchemaVide;
        impl FournisseurSchemas for SchemaVide {
            fn schema(&self, _emp: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                None
            }
        }

        // Altération directe de meta.dernier_index
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &42u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let err = m.reconstruire_depuis_journal(&SchemaVide).unwrap_err();
        assert!(matches!(err, ErreurStockage::Corrompu { .. }));

        // Restauration dernier_index mais altération fiches
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &1u64.to_le_bytes()[..])
                    .unwrap();
                let mut fiches = wtx.open_table(TABLE_FICHES).unwrap();
                fiches.remove("r1").unwrap();
            }
            wtx.commit().unwrap();
        }
        let err2 = m.reconstruire_depuis_journal(&SchemaVide).unwrap_err();
        assert!(matches!(err2, ErreurStockage::Corrompu { .. }));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_magasin_instantane_dernier_commit_corrompu_ou_zero() {
        let m = Magasin::en_memoire().expect("en memoire");
        // Insertion de dernier_index = 0 dans meta
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &0u64.to_le_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let vue = m.lecture().unwrap();
        assert_eq!(vue.dernier_commit().unwrap(), None);

        // Insertion de dernier_index de taille invalide (ex: 3 octets)
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("dernier_index", &[1u8, 2, 3][..]).unwrap();
            }
            wtx.commit().unwrap();
        }
        let vue2 = m.lecture().unwrap();
        let err = vue2.dernier_commit().unwrap_err();
        assert!(matches!(err, ErreurStockage::Corrompu { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_meta_petits_boutistes() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("test_meta_le_{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&p);

        {
            let m = Magasin::ouvrir(&p, OptionsMagasin::default()).unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau("r1").unwrap(),
                fiche: Some(b"f".to_vec()),
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
                .unwrap();

            // Vérification directe des octets dans redb : tout doit être en petit-boutiste
            let rx = m.db.begin_read().unwrap();
            let table = rx.open_table(TABLE_META).unwrap();
            let vf_octets = table
                .get("version_format")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(vf_octets, VERSION_FORMAT.to_le_bytes().to_vec());
            let di_octets = table
                .get("dernier_index")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(di_octets, 1u64.to_le_bytes().to_vec());
            let ii_octets = table
                .get("intervalle_instantanes")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(ii_octets, 16u64.to_le_bytes().to_vec());
        }

        // Si version_format est écrite en gros-boutiste [0, 1] au lieu de [1, 0],
        // from_le_bytes donne 256, ce qui doit échouer avec FormatInconnu { trouvee: 256, attendue: 1 }
        {
            let db = redb::Database::open(&p).unwrap();
            let wtx = db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(TABLE_META).unwrap();
                meta.insert("version_format", &1u16.to_be_bytes()[..])
                    .unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = Magasin::ouvrir(&p, OptionsMagasin::default()).unwrap_err();
        assert!(matches!(
            err,
            ErreurStockage::FormatInconnu {
                trouvee: 256,
                attendue: 1
            }
        ));
        let _ = std::fs::remove_file(&p);
    }

    // exigence: RFC8342-5.1.3-MUST-2
    #[test]
    fn test_retrait_puis_recreation_meme_commit_force_instantane() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-inst {
            yang-version 1.1;
            namespace "urn:test:inst";
            prefix ti;
            container c {
                presence "oui";
                leaf val { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let m = Magasin::en_memoire().unwrap();
        let eq = IdEquipement::nouveau("pe1").unwrap();

        // Commit 1: Fiche Some et Config
        let chem_c = nos_data::chemin::CheminDonnees::analyser("/test-inst:c").unwrap();
        let mut arbre = ArbreDonnees::nouveau(ctx.clone());
        arbre.creer(&chem_c).unwrap();
        let diff1 = nos_data::diff::diff(&ArbreDonnees::nouveau(ctx.clone()), &arbre).unwrap();

        let mut tx1 = m.ecriture().unwrap();
        tx1.ajouter(ChangementEquipement::Fiche {
            equipement: eq.clone(),
            fiche: Some(b"fiche1".to_vec()),
        })
        .unwrap();
        tx1.ajouter(ChangementEquipement::Config {
            equipement: eq.clone(),
            base: None,
            difference: diff1.clone(),
        })
        .unwrap();
        tx1.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
            .unwrap();

        // Commit 2: Fiche None, Fiche Some, Config base None
        let mut tx2 = m.ecriture().unwrap();
        tx2.ajouter(ChangementEquipement::Fiche {
            equipement: eq.clone(),
            fiche: None,
        })
        .unwrap();
        tx2.ajouter(ChangementEquipement::Fiche {
            equipement: eq.clone(),
            fiche: Some(b"fiche2".to_vec()),
        })
        .unwrap();
        tx2.ajouter(ChangementEquipement::Config {
            equipement: eq.clone(),
            base: None,
            difference: diff1,
        })
        .unwrap();
        let num2 = tx2
            .valider("alice".to_owned(), "migration".to_owned(), Horodatage(2))
            .unwrap();
        assert_eq!(num2, NumeroCommit(2));

        // Vérification dans table_versions : doit être balise 1 (instantané)
        let rx = m.db.begin_read().unwrap();
        let table_ver = rx.open_table(TABLE_VERSIONS).unwrap();
        let octets = table_ver
            .get((eq.as_str(), 2))
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_eq!(octets[0], 1u8); // Balise 1 : instantané forcé
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_reconstruction_detecte_corruption_versions() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-rec {
            yang-version 1.1;
            namespace "urn:test:rec";
            prefix tr;
            leaf dummy { type string; }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let m = Magasin::en_memoire().unwrap();
        let eq = IdEquipement::nouveau("r1").unwrap();
        let mut tx = m.ecriture().unwrap();
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: eq.clone(),
            fiche: Some(b"f1".to_vec()),
        })
        .unwrap();
        tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
            .unwrap();

        // Reconstruction normale : Ok
        m.reconstruire_depuis_journal(&ctx).unwrap();

        // Altération directe de table_versions
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut table_ver = wtx.open_table(TABLE_VERSIONS).unwrap();
                table_ver.remove((eq.as_str(), 1)).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = m.reconstruire_depuis_journal(&ctx).unwrap_err();
        match err {
            ErreurStockage::Corrompu { table, .. } => {
                assert_eq!(table, "versions");
            }
            autre => panic!("attendu Corrompu versions, reçu : {autre:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_id_equipement_invalide_sur_disque_donne_corrompu() {
        let m = Magasin::en_memoire().unwrap();
        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut fiches = wtx.open_table(TABLE_FICHES).unwrap();
                fiches.insert("bad/eq", b"val".as_slice()).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err = m.lecture().unwrap().fiches().unwrap_err();
        match err {
            ErreurStockage::Corrompu { table, cle, .. } => {
                assert_eq!(table, "fiches");
                assert_eq!(cle, "bad/eq");
            }
            autre => panic!("attendu Corrompu fiches, reçu : {autre:?}"),
        }

        {
            let wtx = m.db.begin_write().unwrap();
            {
                let mut configs = wtx.open_table(TABLE_CONFIGS).unwrap();
                configs.insert("bad/eq", b"val".as_slice()).unwrap();
            }
            wtx.commit().unwrap();
        }

        let err2 = m.equipements().unwrap_err();
        match err2 {
            ErreurStockage::Corrompu { table, cle, .. } => {
                assert_eq!(table, "configs");
                assert_eq!(cle, "bad/eq");
            }
            autre => panic!("attendu Corrompu configs, reçu : {autre:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_erreurs_cles_reelles_et_chemins() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("test_err_cle_{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&p);

        {
            let m = Magasin::ouvrir(&p, OptionsMagasin::default()).unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau("r1").unwrap(),
                fiche: Some(b"f1".to_vec()),
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
                .unwrap();

            // Altération de l'entrée 1 dans le journal
            {
                let wtx = m.db.begin_write().unwrap();
                {
                    let mut journal = wtx.open_table(TABLE_JOURNAL).unwrap();
                    let val = journal.get(1).unwrap().unwrap().value().to_vec();
                    let mut bad = val;
                    let last = bad.len() - 1;
                    bad[last] ^= 0xFF;
                    journal.insert(1, bad.as_slice()).unwrap();
                }
                wtx.commit().unwrap();
            }

            struct SchemaVide;
            impl FournisseurSchemas for SchemaVide {
                fn schema(&self, _emp: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                    None
                }
            }

            let err = m.reconstruire_depuis_journal(&SchemaVide).unwrap_err();
            match err {
                ErreurStockage::Corrompu { table, cle, .. } => {
                    assert_eq!(table, "journal");
                    assert_eq!(cle, "1"); // Vraie clé (index 1), pas "entree"
                }
                autre => panic!("attendu Corrompu journal cle 1, reçu : {autre:?}"),
            }
        }

        // Chemin présent dans le message d'erreur
        let chemin_inexistant = Path::new("/dossier_totalement_inexistant/sub/db.nos");
        let err_io = Magasin::ouvrir(chemin_inexistant, OptionsMagasin::default()).unwrap_err();
        let msg = err_io.to_string();
        assert!(msg.contains("dossier_totalement_inexistant"));
        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_est_disque_plein_et_a_rouvrir() {
        let err_pleine =
            redb::StorageError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert!(est_disque_plein_storage(&err_pleine));

        let err_autre =
            redb::StorageError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!est_disque_plein_storage(&err_autre));

        let m = Magasin::en_memoire().unwrap();
        m.a_rouvrir.store(true, Ordering::SeqCst);
        let err = m.ecriture().unwrap_err();
        match err {
            ErreurStockage::Moteur { message } => {
                assert!(message.contains("à rouvrir"));
            }
            autre => panic!("attendu Moteur à rouvrir, reçu : {autre:?}"),
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_reouverture_avec_autre_intervalle_garde_enregistre_et_reconstruction_ok() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-interv {
            yang-version 1.1;
            namespace "urn:test:interv";
            prefix ti;
            leaf val { type string; }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let dir = std::env::temp_dir();
        let p = dir.join(format!(
            "test_interv_reouv_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&p);

        let id = IdEquipement::nouveau("r1").unwrap();
        let chem = nos_data::chemin::CheminDonnees::analyser("/test-interv:val").unwrap();

        // 1. Création avec intervalle_instantanes = 3
        {
            let opt = OptionsMagasin {
                intervalle_instantanes: 3,
                cache_octets: 1024 * 1024,
            };
            let m = Magasin::ouvrir(&p, opt).expect("ouvrir 3");
            assert_eq!(m.options().intervalle_instantanes, 3);

            // Initialise avec fiche
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"f1".to_vec()),
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1))
                .unwrap();

            // Commit 2 (version 1 de config) -> balise 1 (instantané premier)
            let mut a1 = nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx));
            a1.definir_texte(&chem, "1").unwrap();
            let d1 = nos_data::diff::diff(
                &nos_data::arbre::ArbreDonnees::nouveau(Arc::clone(&ctx)),
                &a1,
            )
            .unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Config {
                equipement: id.clone(),
                base: None,
                difference: d1,
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c2".to_owned(), Horodatage(2))
                .unwrap();

            // Commit 3 (version 2 de config) -> balise 0 (delta 1)
            let mut a2 = a1.clone();
            a2.definir_texte(&chem, "2").unwrap();
            let d2 = nos_data::diff::diff(&a1, &a2).unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(NumeroCommit(2)),
                difference: d2,
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c3".to_owned(), Horodatage(3))
                .unwrap();

            // Commit 4 (version 3 de config) -> balise 0 (delta 2)
            let mut a3 = a2.clone();
            a3.definir_texte(&chem, "3").unwrap();
            let d3 = nos_data::diff::diff(&a2, &a3).unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(NumeroCommit(3)),
                difference: d3,
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c4".to_owned(), Horodatage(4))
                .unwrap();

            // Commit 5 (version 4 de config) -> balise 1 (instantané, intervalle 3 atteint !)
            let mut a4 = a3.clone();
            a4.definir_texte(&chem, "4").unwrap();
            let d4 = nos_data::diff::diff(&a3, &a4).unwrap();
            let mut tx = m.ecriture().unwrap();
            tx.ajouter(ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(NumeroCommit(4)),
                difference: d4,
            })
            .unwrap();
            tx.valider("alice".to_owned(), "c5".to_owned(), Horodatage(5))
                .unwrap();
        }

        // 2. Réouverture avec un autre intervalle (ex. 10)
        {
            let opt_autre = OptionsMagasin {
                intervalle_instantanes: 10,
                cache_octets: 1024 * 1024,
            };
            let m = Magasin::ouvrir(&p, opt_autre).expect("reouvrir avec opt 10");
            // La valeur enregistrée (3) fait foi
            assert_eq!(m.options().intervalle_instantanes, 3);

            // Pas de Corrompu, la reconstruction réussit car elle utilise l'intervalle 3 enregistré
            m.reconstruire_depuis_journal(&ctx)
                .expect("reconstruction ok");

            // Vérification des balises inchangées
            let rx = m.db.begin_read().unwrap();
            let tbl = rx.open_table(TABLE_VERSIONS).unwrap();
            assert_eq!(
                tbl.get((id.as_str(), 1)).unwrap().unwrap().value(),
                &[3u8][..]
            ); // Fiche seule
            assert_eq!(tbl.get((id.as_str(), 2)).unwrap().unwrap().value()[0], 1u8); // Instantané 1
            assert_eq!(
                tbl.get((id.as_str(), 3)).unwrap().unwrap().value(),
                &[0u8][..]
            ); // Delta 1
            assert_eq!(
                tbl.get((id.as_str(), 4)).unwrap().unwrap().value(),
                &[0u8][..]
            ); // Delta 2
            assert_eq!(tbl.get((id.as_str(), 5)).unwrap().unwrap().value()[0], 1u8); // Instantané 2 (tous les 3)
        }

        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_meta_intervalle_instantanes_corrompu() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!(
            "test_meta_ii_corrompu_{}_{}.nos",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&p);

        {
            let db = redb::Database::create(&p).unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut meta = tx.open_table(TABLE_META).unwrap();
                meta.insert("version_format", &VERSION_FORMAT.to_le_bytes()[..])
                    .unwrap();
                // 5 octets au lieu de 8
                meta.insert("intervalle_instantanes", &[1u8, 2, 3, 4, 5][..])
                    .unwrap();
            }
            tx.commit().unwrap();
        }

        let err = Magasin::ouvrir(&p, OptionsMagasin::default()).unwrap_err();
        match err {
            ErreurStockage::Corrompu { table, cle, .. } => {
                assert_eq!(table, "meta");
                assert_eq!(cle, "intervalle_instantanes");
            }
            autre => panic!("attendu Corrompu meta intervalle_instantanes, reçu : {autre:?}"),
        }
        let _ = std::fs::remove_file(&p);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_erreur_io_reelle_pendant_valider_met_a_rouvrir() {
        #[derive(Debug)]
        struct BackendPanneIo {
            inner: redb::backends::InMemoryBackend,
            panne: Arc<AtomicBool>,
        }

        impl redb::StorageBackend for BackendPanneIo {
            fn len(&self) -> Result<u64, std::io::Error> {
                self.inner.len()
            }
            fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), std::io::Error> {
                self.inner.read(offset, out)
            }
            fn set_len(&self, len: u64) -> Result<(), std::io::Error> {
                if self.panne.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "panne E/S simulee sur set_len",
                    ));
                }
                self.inner.set_len(len)
            }
            fn sync_data(&self) -> Result<(), std::io::Error> {
                if self.panne.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "panne E/S simulee sur sync_data",
                    ));
                }
                self.inner.sync_data()
            }
            fn write(&self, offset: u64, data: &[u8]) -> Result<(), std::io::Error> {
                if self.panne.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "panne E/S simulee sur write",
                    ));
                }
                self.inner.write(offset, data)
            }
        }

        let panne = Arc::new(AtomicBool::new(false));
        let backend = BackendPanneIo {
            inner: redb::backends::InMemoryBackend::new(),
            panne: Arc::clone(&panne),
        };

        let opt = OptionsMagasin::default();
        let db = redb::Builder::new()
            .set_cache_size(opt.cache_octets)
            .create_with_backend(backend)
            .expect("create db");
        initialiser_base(&db, opt.intervalle_instantanes).expect("init");

        let m = Magasin {
            db: Arc::new(db),
            options: opt,
            verrou: Arc::new(VerrouEcrivain::nouveau()),
            a_rouvrir: Arc::new(AtomicBool::new(false)),
            passerelle: Mutex::new(None),
            lecture_seule: AtomicBool::new(false),
        };

        let id = IdEquipement::nouveau("r1").unwrap();
        let mut tx = m.ecriture().expect("tx");
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id,
            fiche: Some(b"f1".to_vec()),
        })
        .expect("ajout");

        // Déclenche une vraie panne d'E/S au niveau du backend
        panne.store(true, Ordering::SeqCst);

        // La validation échoue suite à l'erreur d'E/S du stockage
        let err_valider = tx.valider("alice".to_owned(), "c1".to_owned(), Horodatage(1));
        assert!(err_valider.is_err());

        // Le magasin est désormais marqué à rouvrir
        assert!(m.a_rouvrir.load(Ordering::SeqCst));

        // Toute nouvelle tentative d'écriture est refusée avec "à rouvrir"
        let err_ecriture = m.ecriture().unwrap_err();
        match err_ecriture {
            ErreurStockage::Moteur { message } => {
                assert!(message.contains("à rouvrir"));
            }
            autre => panic!("attendu ErreurStockage::Moteur avec à rouvrir, reçu : {autre:?}"),
        }
    }

    // exigence: BRIEF-TECH-7
    #[test]
    fn test_acces_transaction_lecture_sur_instantane() {
        let m = Magasin::en_memoire().expect("magasin");
        let vue = m.lecture().expect("lecture");
        let rx = vue.transaction_lecture();
        let table = rx.open_table(TABLE_META);
        assert!(table.is_ok());
    }

    #[test]
    fn annexe_cle_borne_et_remplacement_dans_une_transaction() {
        let cle = "k".repeat(LONGUEUR_MAX_CLE_ANNEXE);
        assert!(valider_cle_annexe(&cle).is_ok());
        assert!(valider_cle_annexe(&(cle.clone() + "x")).is_err());

        let magasin = Magasin::en_memoire().expect("magasin");
        let mut tx = magasin.ecriture().expect("transaction");
        tx.ajouter(ChangementEquipement::Annexe {
            cle: "meme".to_owned(),
            octets: Some(Vec::new()),
        })
        .expect("annexe vide");
        tx.ajouter(ChangementEquipement::Annexe {
            cle: "meme".to_owned(),
            octets: Some(vec![7; 1_048_576]),
        })
        .expect("remplacement volumineux");
        tx.valider("alice".to_owned(), "annexe".to_owned(), Horodatage(1))
            .expect("commit");
        assert_eq!(
            magasin.lire_annexe("meme").expect("lecture"),
            Some(vec![7; 1_048_576])
        );
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn mesure_annexes_sur_disque_reel() {
        use std::io::Write;
        use std::time::Instant;

        let dossier = Path::new("../../target/wp325-mesures-annexes");
        std::fs::create_dir_all(dossier).expect("créer le dossier de mesures");
        let chemin = dossier.join(format!("annexes-{}.nos", std::process::id()));
        let _ = std::fs::remove_file(&chemin);
        let magasin =
            Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("magasin sur disque");

        let mut changement = Vec::with_capacity(10_000);
        for index in 0..10_000_u32 {
            let mut octets = vec![0_u8; 200];
            let mut etat = index.wrapping_add(0x9e37_79b9);
            for octet in &mut octets {
                etat ^= etat << 13;
                etat ^= etat >> 17;
                etat ^= etat << 5;
                *octet = etat as u8;
            }
            changement.push(ChangementEquipement::Annexe {
                cle: format!("service/{index:05}"),
                octets: Some(octets),
            });
        }
        let numero_journal = magasin
            .valider_commit(NouveauCommit {
                auteur: "mesure".to_owned(),
                message: "10 000 annexes de 200 octets".to_owned(),
                horodatage: Horodatage(1),
                changements: changement,
            })
            .expect("commit des annexes de mesure");
        let longueur_journal = {
            let lecture = magasin.db.begin_read().expect("lecture du journal");
            let journal = lecture.open_table(TABLE_JOURNAL).expect("table du journal");
            journal
                .get(numero_journal.0)
                .expect("entrée du journal")
                .expect("entrée présente")
                .value()
                .len()
        };
        assert_eq!(
            magasin.cles_annexes("").expect("clés mesurées").len(),
            10_000
        );

        let mut durees_sans = Vec::new();
        let mut durees_avec = Vec::new();
        for repetition in 0..2_u64 {
            let transaction = magasin.ecriture().expect("transaction sans annexe");
            let debut = Instant::now();
            transaction
                .valider(
                    "mesure".to_owned(),
                    format!("commit sans annexe {repetition}"),
                    Horodatage(2 + repetition * 2),
                )
                .expect("commit sans annexe");
            durees_sans.push(debut.elapsed().as_nanos());

            let mut transaction = magasin.ecriture().expect("transaction avec annexe");
            transaction
                .ajouter(ChangementEquipement::Annexe {
                    cle: format!("mesure/{repetition}"),
                    octets: Some(
                        (0..200)
                            .map(|v| (v * 37 + repetition as usize) as u8)
                            .collect(),
                    ),
                })
                .expect("ajout annexe de mesure");
            let debut = Instant::now();
            transaction
                .valider(
                    "mesure".to_owned(),
                    format!("commit avec annexe {repetition}"),
                    Horodatage(3 + repetition * 2),
                )
                .expect("commit avec annexe");
            durees_avec.push(debut.elapsed().as_nanos());
        }

        let mut sortie = std::fs::File::create("../../target/wp325-mesures-annexes.txt")
            .expect("fichier de mesures");
        writeln!(sortie, "journal_10k_annexes_octets={longueur_journal}")
            .expect("écrire mesure journal");
        writeln!(sortie, "commit_sans_annexe_ns={durees_sans:?}")
            .expect("écrire mesures sans annexe");
        writeln!(sortie, "commit_avec_annexe_ns={durees_avec:?}")
            .expect("écrire mesures avec annexe");
        assert_eq!(durees_sans.len(), 2);
        assert_eq!(durees_avec.len(), 2);
        drop(magasin);
        let _ = std::fs::remove_file(chemin);
    }

    #[derive(Debug)]
    struct PasserelleCompteur {
        appels: std::sync::atomic::AtomicUsize,
    }

    impl PasserelleEcriture for PasserelleCompteur {
        fn proposer(&self, _ecriture: EcritureRepliquee) -> Result<NumeroCommit, ErreurStockage> {
            self.appels.fetch_add(1, Ordering::SeqCst);
            Err(ErreurStockage::Moteur {
                message: "passerelle ne doit pas être rappelée pendant l'application".to_owned(),
            })
        }
    }

    fn entree_audit_chainee(
        index: u64,
        precedente: Empreinte,
        utilisateur: &str,
        horodatage: Horodatage,
    ) -> EntreeAudit {
        let acteur =
            IdentiteActeur::nouvelle(utilisateur, PorteEntree::Cli).expect("acteur valide");
        let evenement = EvenementAudit::nouveau(horodatage, acteur, GenreEvenement::Commit);
        let mut entree = EntreeAudit {
            index,
            evenement,
            empreinte_precedente: precedente,
            empreinte: Empreinte::ZERO,
        };
        entree.empreinte = entree
            .empreinte_attendue(&precedente)
            .expect("hachage audit");
        entree
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn appliquer_entree_repliquee_ignore_passerelle_et_lecture_seule() {
        let magasin = Magasin::en_memoire().expect("magasin memoire");
        let passerelle = Arc::new(PasserelleCompteur {
            appels: std::sync::atomic::AtomicUsize::new(0),
        });
        magasin
            .brancher_replication(Arc::clone(&passerelle) as Arc<dyn PasserelleEcriture>)
            .expect("brancher passerelle");
        magasin.definir_lecture_seule(true);

        let ecriture = EcritureRepliquee {
            commit: NouveauCommit {
                auteur: "raft".to_owned(),
                message: "c1".to_owned(),
                horodatage: Horodatage(10),
                changements: vec![ChangementEquipement::Fiche {
                    equipement: IdEquipement::nouveau("pe1").expect("id"),
                    fiche: Some(b"ok".to_vec()),
                }],
            },
            auxiliaires: vec![OperationAux {
                espace: "file".to_owned(),
                cle: "c1".to_owned(),
                valeur: Some(vec![7]),
                version_attendue: None,
            }],
            audit: vec![entree_audit_chainee(
                1,
                Empreinte::ZERO,
                "alice",
                Horodatage(10),
            )],
        };

        assert_eq!(
            magasin
                .appliquer_entree_repliquee(NumeroCommit(1), &ecriture)
                .expect("application directe"),
            ResultatApplication::Appliquee
        );
        assert_eq!(passerelle.appels.load(Ordering::SeqCst), 0);
        assert_eq!(
            magasin
                .appliquer_entree_repliquee(NumeroCommit(1), &ecriture)
                .expect("idempotence"),
            ResultatApplication::DejaApplicable
        );
        assert!(matches!(
            magasin.appliquer_entree_repliquee(NumeroCommit(0), &ecriture),
            Err(ErreurStockage::Moteur { .. })
        ));
        assert!(matches!(
            magasin.ecriture(),
            Err(ErreurStockage::LectureSeule)
        ));
        assert_eq!(
            magasin.dernier_commit().expect("dernier"),
            Some(NumeroCommit(1))
        );
        assert_eq!(
            magasin
                .lire_aux("file", "c1")
                .expect("aux")
                .map(|v| v.octets),
            Some(vec![7])
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn appliquer_entree_repliquee_audit_atomique_et_rollback_conflit() {
        let magasin = Arc::new(Magasin::en_memoire().expect("magasin"));
        magasin
            .valider_commit_avec_aux(
                NouveauCommit {
                    auteur: "alice".to_owned(),
                    message: "init".to_owned(),
                    horodatage: Horodatage(1),
                    changements: Vec::new(),
                },
                vec![OperationAux {
                    espace: "file".to_owned(),
                    cle: "ver".to_owned(),
                    valeur: Some(vec![1]),
                    version_attendue: None,
                }],
            )
            .expect("commit 1");

        let e1 = entree_audit_chainee(1, Empreinte::ZERO, "alice", Horodatage(2));
        let conflit = EcritureRepliquee {
            commit: NouveauCommit {
                auteur: "alice".to_owned(),
                message: "conflit".to_owned(),
                horodatage: Horodatage(2),
                changements: vec![ChangementEquipement::Fiche {
                    equipement: IdEquipement::nouveau("rollback-eq").expect("id"),
                    fiche: Some(b"non".to_vec()),
                }],
            },
            auxiliaires: vec![OperationAux {
                espace: "file".to_owned(),
                cle: "ver".to_owned(),
                valeur: Some(vec![2]),
                version_attendue: Some(99),
            }],
            audit: vec![e1.clone()],
        };

        assert!(matches!(
            magasin.appliquer_entree_repliquee(NumeroCommit(2), &conflit),
            Err(ErreurStockage::AuxConflit { .. })
        ));
        assert_eq!(
            magasin.dernier_commit().expect("dernier"),
            Some(NumeroCommit(1))
        );
        assert!(
            magasin
                .lire_annexe(CLE_ANNEXE_TETE)
                .expect("lire tete")
                .is_none()
        );
        assert!(
            magasin
                .lire_fiche(&IdEquipement::nouveau("rollback-eq").expect("id"))
                .expect("fiche")
                .is_none()
        );

        let valide = EcritureRepliquee {
            auxiliaires: vec![OperationAux {
                espace: "file".to_owned(),
                cle: "ver".to_owned(),
                valeur: Some(vec![2]),
                version_attendue: Some(1),
            }],
            ..conflit
        };
        assert_eq!(
            magasin
                .appliquer_entree_repliquee(NumeroCommit(2), &valide)
                .expect("appliquer avec audit"),
            ResultatApplication::Appliquee
        );
        let journal_audit = crate::audit::JournalAudit::ouvrir(
            Arc::clone(&magasin),
            crate::audit::ConfigAudit::default(),
        )
        .expect("ouvrir audit");
        let preuve = journal_audit.verifier_chaine(None).expect("chaine valide");
        assert_eq!(preuve.dernier_index, 1);
        assert_eq!(preuve.empreinte_tete, e1.empreinte);
        let par_user = journal_audit
            .lister(&crate::audit::FiltreAudit {
                utilisateur: Some("alice".to_owned()),
                ..crate::audit::FiltreAudit::page(10)
            })
            .expect("lister par utilisateur");
        assert_eq!(par_user.len(), 1);
        assert_eq!(par_user[0].index, 1);
    }
}
