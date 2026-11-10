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

use std::fmt;
use std::marker::PhantomData;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::erreurs::ErreurStockage;

/// Identifiant d'équipement : 1 à 64 caractères parmi `[A-Za-z0-9._-]`.
///
/// Défini ici parce que M3 est le premier module qui en a besoin ; M4, M5 et M8 le réutilisent.
/// L'ordre (`Ord`) est l'ordre des octets du texte. `Display` écrit le texte tel quel.
///
/// ```no_run
/// use nos_store::moteur::IdEquipement;
///
/// let id = IdEquipement::nouveau("pe1.sr-os_01").unwrap();
/// assert_eq!(id.to_string(), "pe1.sr-os_01");
/// assert!(IdEquipement::nouveau("").is_err());
/// assert!(IdEquipement::nouveau("a b").is_err());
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
    pub fn nouveau(_texte: &str) -> Result<IdEquipement, ErreurStockage> {
        unimplemented!("WP116")
    }

    /// Le texte de l'identifiant.
    ///
    /// ```no_run
    /// use nos_store::moteur::IdEquipement;
    /// let id = IdEquipement::nouveau("pe1").unwrap();
    /// assert_eq!(id.as_str(), "pe1");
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
    options: OptionsMagasin,
}

const _: fn() = || {
    fn exige_send_sync<T: Send + Sync>() {}
    exige_send_sync::<Magasin>();
};

impl Magasin {
    /// Ouvre le fichier (le crée s'il n'existe pas ; le dossier parent doit exister) et vérifie
    /// `VERSION_FORMAT`. Deux processus ne peuvent pas ouvrir le même fichier.
    ///
    /// Un fichier absent, de taille 0, ou une base `redb` sans aucune table est **neuve** : les
    /// cinq tables et `meta.version_format` sont créées dans **une seule** transaction (une coupure
    /// laisse donc une base neuve, jamais une base à moitié créée). Une base qui contient d'autres
    /// tables mais pas notre table `meta` avec `version_format` n'est pas à nous : elle est
    /// refusée sans être modifiée, par `FormatInconnu { trouvee: 0, attendue: VERSION_FORMAT }`.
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
    pub fn ouvrir(_chemin: &Path, _options: OptionsMagasin) -> Result<Magasin, ErreurStockage> {
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
        _equipement: &IdEquipement,
        _schema: &Arc<ContexteYang>,
    ) -> Result<Option<ConfigStockee>, ErreurStockage> {
        unimplemented!("WP116")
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
    pub fn valider_commit(&self, _commit: NouveauCommit) -> Result<NumeroCommit, ErreurStockage> {
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
    pub fn lire_fiche(
        &self,
        _equipement: &IdEquipement,
    ) -> Result<Option<Vec<u8>>, ErreurStockage> {
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
    _magasin: PhantomData<&'a Magasin>,
    _changements: Vec<ChangementEquipement>,
}

impl TransactionEcriture<'_> {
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
        unimplemented!("WP116")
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
    pub fn ajouter(&mut self, _changement: ChangementEquipement) -> Result<(), ErreurStockage> {
        unimplemented!("WP116")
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
        _auteur: String,
        _message: String,
        _horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurStockage> {
        unimplemented!("WP116")
    }

    /// Abandonne la transaction (équivaut à la laisser tomber).
    ///
    /// ```no_run
    /// # use nos_store::moteur::TransactionEcriture;
    /// # fn exemple(tx: TransactionEcriture<'_>) {
    /// tx.abandonner();
    /// # }
    /// ```
    pub fn abandonner(self) {
        unimplemented!("WP116")
    }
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
    _magasin: PhantomData<&'a Magasin>,
}

impl Instantane<'_> {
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
        _equipement: &IdEquipement,
        _schema: &Arc<ContexteYang>,
    ) -> Result<Option<ConfigStockee>, ErreurStockage> {
        unimplemented!("WP116")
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
    pub fn lire_fiche(
        &self,
        _equipement: &IdEquipement,
    ) -> Result<Option<Vec<u8>>, ErreurStockage> {
        unimplemented!("WP116")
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
        unimplemented!("WP116")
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
        unimplemented!("WP116")
    }
}
