//! Mémoire de service (FASTMAP) : ce que chaque instance a écrit chez les équipements, pour le défaire
//! exactement (contrat de WP302, corps de WP315).
//!
//! La mémoire note, pour chaque nœud de config d'équipement touché par une instance : s'il existait
//! avant la première instance, sa valeur d'origine, son compteur de références et ses pointeurs
//! arrière. Règles complètes : proposition §4. Tout est déterministe (`BTreeMap` partout).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::Difference;
use nos_data::valeur::Valeur;
use nos_store::moteur::NumeroCommit;
use nos_txn::suivi::IdTransaction;

use crate::cycle::PlanService;
use crate::erreurs::ErreurService;
use crate::template::OperationTemplate;
use crate::template::evaluation::{Effets, PositionInsertion};

/// Config de chaque équipement concerné, par nom d'équipement (ordre alphabétique).
pub type EtatEquipements = BTreeMap<String, ArbreDonnees>;

/// Identifiant d'une instance de service : le texte canonique de son chemin, par exemple
/// `/l3vpn:vpn[name='v1']`. `Ord` = ordre des octets du texte (c'est l'ordre d'évaluation de FASTMAP).
///
/// ```
/// use nos_services::memoire::IdInstance;
/// use nos_data::chemin::CheminDonnees;
///
/// # fn exemple() -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let chemin = CheminDonnees::analyser("/l3vpn:vpn[name='v1']")?;
/// let id = IdInstance::depuis_chemin(&chemin);
/// assert_eq!(id.texte(), "/l3vpn:vpn[name='v1']");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdInstance(String);

impl IdInstance {
    /// Identifiant du chemin donné (son `Display`). Fonction écrite.
    pub fn depuis_chemin(chemin: &CheminDonnees) -> IdInstance {
        IdInstance(chemin.to_string())
    }

    /// Le texte canonique. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(id: &nos_services::memoire::IdInstance) {
    /// assert!(id.texte().starts_with('/'));
    /// # }
    /// ```
    pub fn texte(&self) -> &str {
        &self.0
    }

    /// Relit le chemin. Erreur : `Donnees` si le texte n'est pas un chemin (identifiant fabriqué à
    /// la main).
    ///
    /// ```no_run
    /// # fn exemple(id: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _chemin = id.chemin()?;
    /// # Ok(()) }
    /// ```
    pub fn chemin(&self) -> Result<CheminDonnees, ErreurService> {
        unimplemented!("WP315")
    }
}

impl std::fmt::Display for IdInstance {
    /// Le texte canonique.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Une modification d'une instance (`get-modifications`). `Debug` est manuel : équipement, chemin et
/// opération, jamais les valeurs (`BRIEF-SEC-5`).
///
/// `operation` est `Creation` (nœud créé par l'instance), `Fusion` (nœud ou valeur modifié, nœud
/// préexistant), `Remplacement` ou `Suppression`. `valeur_origine` : valeur de la feuille avant toute
/// instance (`None` si la feuille n'existait pas ou si le nœud n'a pas de valeur).
///
/// ```
/// use nos_services::memoire::ModificationInstance;
/// use nos_services::template::OperationTemplate;
///
/// # fn exemple(chemin: nos_data::chemin::CheminDonnees) {
/// let m = ModificationInstance {
///     equipement: "r1".to_owned(),
///     chemin,
///     operation: OperationTemplate::Creation,
///     valeur: None,
///     valeur_origine: None,
///     position: None,
/// };
/// assert_eq!(m.equipement, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ModificationInstance {
    /// Équipement.
    pub equipement: String,
    /// Chemin relatif à la config de l'équipement.
    pub chemin: CheminDonnees,
    /// Opération.
    pub operation: OperationTemplate,
    /// Valeur écrite (feuilles et entrées de feuille-liste).
    pub valeur: Option<Valeur>,
    /// Valeur d'origine.
    pub valeur_origine: Option<Valeur>,
    /// Liste `ordered-by user` : position demandée par l'instance (vue directe) ou position
    /// d'origine à restituer (vue inverse) ; `None` ailleurs.
    pub position: Option<PositionInsertion>,
}

impl std::fmt::Debug for ModificationInstance {
    /// Équipement, chemin, opération ; valeurs seulement signalées.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModificationInstance")
            .field("equipement", &self.equipement)
            .field("chemin", &self.chemin.to_string())
            .field("operation", &self.operation)
            .field("valeur", &self.valeur.is_some())
            .field("valeur_origine", &self.valeur_origine.is_some())
            .finish()
    }
}

/// Différence nette produite par `enregistrer` ou `inverse`, par équipement.
///
/// ```
/// use nos_services::memoire::ModificationsNettes;
/// use std::collections::BTreeMap;
///
/// let m = ModificationsNettes::nouvelle(BTreeMap::new());
/// assert!(m.differences().is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct ModificationsNettes {
    differences: BTreeMap<String, Difference>,
}

impl ModificationsNettes {
    /// Construit sans contrôle. Fonction écrite.
    pub fn nouvelle(differences: BTreeMap<String, Difference>) -> ModificationsNettes {
        ModificationsNettes { differences }
    }

    /// Différence entre `configs` avant et après, pour les seuls équipements dont elle n'est pas vide.
    /// Fonction écrite.
    pub fn differences(&self) -> &BTreeMap<String, Difference> {
        &self.differences
    }
}

/// Mémoire de toutes les instances de service. `Clone` (le cycle travaille sur une copie),
/// `PartialEq` (deux mémoires égales ont les mêmes instances, compteurs, pointeurs et modifications).
///
/// ```
/// use nos_services::memoire::MemoireService;
///
/// let m = MemoireService::nouvelle();
/// let _copie = m.clone();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct MemoireService {
    _instances: BTreeSet<IdInstance>,
}

impl std::fmt::Debug for MemoireService {
    /// Nombre d'instances seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoireService")
            .field("instances", &self._instances.len())
            .finish()
    }
}

impl MemoireService {
    /// Mémoire vide. Fonction écrite.
    pub fn nouvelle() -> MemoireService {
        MemoireService {
            _instances: BTreeSet::new(),
        }
    }

    /// Applique les effets de `instance` à `configs`, note ce qui est nécessaire pour les défaire, et
    /// rend la différence nette. Erreurs dans l'ordre : `InstanceDejaExistante`, `SchemaEquipementAbsent`
    /// (équipement de l'effet absent de `configs` : `enregistrer` est **strict** ; c'est `CycleServices::calculer` qui ajoute une config vide pour un équipement que `FournisseurSchemas` connaît), `Donnees` (chemin ou valeur refusés). En cas
    /// d'erreur `self` et `configs` sont **inchangés**.
    ///
    /// ```no_run
    /// # use nos_services::memoire::*;
    /// # use nos_services::template::evaluation::Effets;
    /// # fn exemple(m: &mut MemoireService, i: &IdInstance, c: &mut EtatEquipements, e: &Effets) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let nettes = m.enregistrer(i, c, e)?;
    /// println!("{}", nettes.differences().len());
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(
        &mut self,
        _instance: &IdInstance,
        _configs: &mut EtatEquipements,
        _effets: &Effets,
    ) -> Result<ModificationsNettes, ErreurService> {
        unimplemented!("WP315")
    }

    /// Défait l'instance (règles du §4 de la proposition) et l'oublie. Erreurs : `InstanceInconnue`,
    /// `Donnees`. En cas d'erreur, rien n'est changé.
    ///
    /// ```no_run
    /// # use nos_services::memoire::*;
    /// # fn exemple(m: &mut MemoireService, i: &IdInstance, c: &mut EtatEquipements) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _nettes = m.inverse(i, c)?;
    /// # Ok(()) }
    /// ```
    pub fn inverse(
        &mut self,
        _instance: &IdInstance,
        _configs: &mut EtatEquipements,
    ) -> Result<ModificationsNettes, ErreurService> {
        unimplemented!("WP315")
    }

    /// Vue directe de `get-modifications` : ce que l'instance a modifié, « comme si elle était seule »,
    /// triée par (équipement, chemin). Erreur : `InstanceInconnue`.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// for modification in m.modifications(i)? {
    ///     println!("{} {}", modification.equipement, modification.chemin);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn modifications(
        &self,
        _instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ErreurService> {
        unimplemented!("WP315")
    }

    /// Vue inverse de `get-modifications` (`--inverse`) : ce qui défait l'instance « comme si elle
    /// était la dernière » (chaque nœud créé devient une `Suppression`, chaque valeur écrasée revient
    /// à sa valeur d'origine, chaque sous-arbre supprimé est recréé nœud par nœud). Ne change rien.
    /// Erreur : `InstanceInconnue`.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _inverse = m.modifications_inverses(i)?;
    /// # Ok(()) }
    /// ```
    pub fn modifications_inverses(
        &self,
        _instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ErreurService> {
        unimplemented!("WP315")
    }

    /// Instances qui référencent le nœud (vide si aucune ou nœud inconnu).
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, c: &nos_data::chemin::CheminDonnees) {
    /// let _ids = m.pointeurs_arriere("r1", c);
    /// # }
    /// ```
    pub fn pointeurs_arriere(
        &self,
        _equipement: &str,
        _chemin: &CheminDonnees,
    ) -> BTreeSet<IdInstance> {
        unimplemented!("WP315")
    }

    /// Compteur de références du nœud : nombre de pointeurs arrière, plus 1 si le nœud existait avant
    /// la première instance. `None` si la mémoire ne connaît pas le nœud.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, c: &nos_data::chemin::CheminDonnees) {
    /// assert!(m.compteur("r1", c).is_none() || m.compteur("r1", c) >= Some(1));
    /// # }
    /// ```
    pub fn compteur(&self, _equipement: &str, _chemin: &CheminDonnees) -> Option<u32> {
        unimplemented!("WP315")
    }

    /// Les instances connues, triées.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService) {
    /// let _ids = m.instances();
    /// # }
    /// ```
    pub fn instances(&self) -> Vec<IdInstance> {
        unimplemented!("WP315")
    }

    /// `true` si l'instance est connue.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) {
    /// let _connue = m.contient(i);
    /// # }
    /// ```
    pub fn contient(&self, _instance: &IdInstance) -> bool {
        unimplemented!("WP315")
    }

    /// Octets déterministes et versionnés : en-tête de 6 octets (`NOSM` puis la version du format en
    /// `u16` gros-boutiste, 1 aujourd'hui), puis une charge libre. Mêmes données, mêmes octets.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService) {
    /// let octets = m.vers_octets();
    /// assert_eq!(&octets[..4], b"NOSM");
    /// # }
    /// ```
    pub fn vers_octets(&self) -> Vec<u8> {
        unimplemented!("WP315")
    }

    /// Relit des octets de [`MemoireService::vers_octets`]. Erreur : `MemoireCorrompue` pour des octets
    /// vides, tronqués, sans l'en-tête `NOSM`, de version 0 ou supérieure à celle connue (la raison cite
    /// la version lue), ou incohérents. Jamais de panique.
    ///
    /// ```no_run
    /// # fn exemple(octets: &[u8]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _m = nos_services::memoire::MemoireService::depuis_octets(octets)?;
    /// # Ok(()) }
    /// ```
    pub fn depuis_octets(_octets: &[u8]) -> Result<MemoireService, ErreurService> {
        unimplemented!("WP315")
    }
}

impl MemoireService {
    /// Octets de l'annexe **d'une** instance : en-tête `NOSI` + version `u16` gros-boutiste (1), puis
    /// une charge libre qui contient le journal de l'instance et, pour chacun de ses nœuds, ce qu'il faut
    /// pour reconstruire le nœud (`preexistant`, valeur et position d'origine, sous-arbre supprimé).
    /// Chaque annexe est **autonome** : aucune annexe d'une autre instance n'est lue ni réécrite quand
    /// une instance change. Déterministe. Erreurs : `InstanceInconnue`, `LimiteDepassee { TailleMemoire }`
    /// (plus de 16 Mio).
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let octets = m.octets_instance(i)?;
    /// assert_eq!(&octets[..4], b"NOSI");
    /// # Ok(()) }
    /// ```
    pub fn octets_instance(&self, _instance: &IdInstance) -> Result<Vec<u8>, ErreurService> {
        unimplemented!("WP315")
    }

    /// Reconstruit la mémoire à partir des annexes de **toutes** les instances (au démarrage). Les
    /// compteurs et pointeurs arrière sont recalculés : pointeurs d'un nœud = instances dont l'annexe le
    /// cite ; `preexistant` et valeur d'origine = ceux que les annexes donnent (identiques par
    /// construction). Erreur : `MemoireCorrompue` (en-tête, version, troncature, annexes
    /// contradictoires, clé qui n'est pas l'instance de l'annexe). Jamais de panique.
    ///
    /// ```no_run
    /// # fn exemple(annexes: &[(nos_services::memoire::IdInstance, Vec<u8>)]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _m = nos_services::memoire::MemoireService::depuis_annexes(annexes)?;
    /// # Ok(()) }
    /// ```
    pub fn depuis_annexes(
        _annexes: &[(IdInstance, Vec<u8>)],
    ) -> Result<MemoireService, ErreurService> {
        unimplemented!("WP315")
    }
}

impl Default for MemoireService {
    /// Mémoire vide.
    fn default() -> MemoireService {
        MemoireService::nouvelle()
    }
}

/// Préfixe de la clé de l'annexe de **mémoire** d'une instance : la clé est ce préfixe suivi du texte
/// de l'`IdInstance`. La validité de la clé est contrôlée par le magasin (`valider_cle_annexe`, WP325).
pub const PREFIXE_ANNEXE_MEMOIRE: &str = "service_memoire/";

/// Préfixe de la clé de l'annexe de **données de service** d'une instance (le XML de ses données).
pub const PREFIXE_ANNEXE_DONNEES: &str = "service_donnees/";

/// Une annexe de transaction : une clé et des octets opaques (WP325).
///
/// ```
/// use nos_services::memoire::AnnexeMemoire;
///
/// let a = AnnexeMemoire { cle: "service_memoire/x".to_owned(), octets: vec![1, 2] };
/// assert_eq!(a.octets.len(), 2);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct AnnexeMemoire {
    /// Clé de l'annexe.
    pub cle: String,
    /// Octets.
    pub octets: Vec<u8>,
}

impl std::fmt::Debug for AnnexeMemoire {
    /// Clé et taille.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AnnexeMemoire({}, {} octets)",
            self.cle,
            self.octets.len()
        )
    }
}

/// Ce que `CycleServices::appliquer` fait écrire dans le commit final : pour **chaque instance touchée
/// par l'opération** (et elles seules), deux annexes (mémoire, données de service) ; pour chaque
/// instance supprimée, deux retraits. Le coût d'une opération ne dépend donc ni du nombre d'instances
/// ni du nombre d'équipements.
///
/// ```
/// use nos_services::memoire::AnnexesService;
///
/// assert!(AnnexesService::default().est_vide());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnexesService {
    /// Annexes à écrire, triées par clé.
    pub ecritures: Vec<AnnexeMemoire>,
    /// Clés à retirer, triées.
    pub retraits: Vec<String>,
}

impl AnnexesService {
    /// `true` si rien à écrire ni à retirer. Fonction écrite.
    pub fn est_vide(&self) -> bool {
        self.ecritures.is_empty() && self.retraits.is_empty()
    }
}

/// Annexes d'un plan : pour chaque instance `Creer` ou `Modifier` de `plan.operations()` l'annexe de
/// mémoire (`PREFIXE_ANNEXE_MEMOIRE` + instance, `octets_instance`) et l'annexe de données
/// (`PREFIXE_ANNEXE_DONNEES` + instance, le XML de `plan.donnees_instances()`) ; pour chaque
/// `Supprimer`, les deux retraits. Les deux annexes d'une instance sont écrites dans le **même**
/// commit atomique. Erreurs : `LimiteDepassee { TailleMemoire }`, `InstanceInconnue`.
///
/// ```no_run
/// # fn exemple(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
/// let annexes = nos_services::memoire::annexes_du_plan(plan)?;
/// println!("{}", annexes.ecritures.len());
/// # Ok(()) }
/// ```
pub fn annexes_du_plan(_plan: &PlanService) -> Result<AnnexesService, ErreurService> {
    unimplemented!("WP316")
}

/// Versions vues par `calculer` : numéro du commit du magasin qui a écrit la copie de chaque équipement
/// lu, et celui de chaque annexe de mémoire lue (`None` : annexe absente). `appliquer` les fait vérifier
/// sous les verrous (décision B2).
///
/// ```
/// use nos_services::memoire::FraicheurService;
///
/// assert!(FraicheurService::default().copies.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FraicheurService {
    /// Équipement -> numéro du commit de sa copie gardée.
    pub copies: BTreeMap<String, NumeroCommit>,
    /// Clé d'annexe de mémoire -> numéro du commit qui l'a écrite (`None` : absente).
    pub annexes: BTreeMap<String, Option<NumeroCommit>>,
}

/// Ce que `StockageMemoire::charger` rend au démarrage.
///
/// ```
/// use nos_services::memoire::ChargementService;
///
/// let c = ChargementService::default();
/// assert!(c.donnees.is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct ChargementService {
    /// Mémoire reconstruite par `MemoireService::depuis_annexes`.
    pub memoire: MemoireService,
    /// XML des données de chaque instance (annexes de données), pour reconstruire la vue de données
    /// `donnees` après un redémarrage (règle du §5.3).
    pub donnees: BTreeMap<IdInstance, String>,
    /// Versions des annexes lues.
    pub fraicheur: FraicheurService,
}

/// Où vivent la mémoire et les données de service. Réalisé par `nos-server` (WP323) au-dessus du magasin.
///
/// Les futures sont `Send` (même règle que `Moteur`).
///
/// ```no_run
/// use nos_services::memoire::StockageMemoire;
///
/// # async fn exemple<S: StockageMemoire>(s: &S) -> Result<(), nos_services::erreurs::ErreurService> {
/// let chargement = s.charger().await?;
/// println!("{}", chargement.memoire.instances().len());
/// # Ok(()) }
/// ```
pub trait StockageMemoire: Send + Sync {
    /// Charge au démarrage toutes les annexes (`service_memoire/*`, `service_donnees/*`) ; vide si
    /// aucune. Erreurs : `StockageMemoire`, `MemoireCorrompue`.
    fn charger(&self) -> impl Future<Output = Result<ChargementService, ErreurService>> + Send;

    /// Prépare les annexes de la transaction `transaction` pour `plan` (en pratique `annexes_du_plan`).
    /// **N'écrit rien de durable** : l'écriture est celle du commit final de la transaction. Un refus
    /// (`StockageMemoire`) est rendu **avant** toute connexion, donc rien n'est touché.
    fn enregistrer(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> impl Future<Output = Result<AnnexesService, ErreurService>> + Send;
}
