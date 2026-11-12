//! Cycle de vie d'un service : création, modification, suppression en une transaction (contrat de
//! WP302, corps de WP316).
//!
//! - [`CycleServices::calculer`] est **pure** : ni connexion, ni magasin, ni horloge ;
//! - [`CycleServices::planifier`] construit la `Transaction` de `nos-txn` et la planifie, **sans
//!   connexion** ;
//! - [`CycleServices::appliquer`] applique, la mémoire de service entrant dans le même commit final du
//!   magasin que les configs (annexe de transaction, WP325).
//!
//! `nos-services` ne dépend pas de `nos-connect` : `ContexteTransaction<C: Connecteur>` ne peut pas
//! apparaître ici. [`ExecuteurTransaction`] est la petite porte que `nos-server` (WP323) réalise
//! au-dessus d'un `ContexteTransaction`. Déroulé de FASTMAP pas à pas : proposition §5.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_txn::erreurs::ErreurTxn;
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{
    OptionsTransaction, PlanTransaction, RapportTransaction, ResultatTransaction, Transaction,
};

use crate::erreurs::ErreurService;
use crate::memoire::{
    AnnexesService, EtatEquipements, FraicheurService, IdInstance, MemoireService, StockageMemoire,
};
use crate::servicepoint::RegistreServicePoint;
use crate::template::evaluation::FournisseurSchemas;

/// Une opération demandée sur une instance, avec son point de service.
///
/// ```
/// use nos_services::cycle::OperationService;
///
/// # fn exemple(i: nos_services::memoire::IdInstance) {
/// let o = OperationService::Supprimer { instance: i };
/// assert!(matches!(o, OperationService::Supprimer { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationService {
    /// Crée l'instance (elle ne doit pas être dans la mémoire, elle doit être dans les données).
    Creer {
        /// L'instance.
        instance: IdInstance,
        /// Son point de service.
        point: String,
    },
    /// Modifie l'instance (défaire, réévaluer).
    Modifier {
        /// L'instance.
        instance: IdInstance,
        /// Son point de service.
        point: String,
    },
    /// Supprime l'instance (défaire).
    Supprimer {
        /// L'instance.
        instance: IdInstance,
    },
}

impl OperationService {
    /// L'instance visée. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(o: &nos_services::cycle::OperationService) {
    /// let _i = o.instance();
    /// # }
    /// ```
    pub fn instance(&self) -> &IdInstance {
        match self {
            OperationService::Creer { instance, .. }
            | OperationService::Modifier { instance, .. }
            | OperationService::Supprimer { instance } => instance,
        }
    }
}

/// Entrée de `calculer` : tout est emprunté, rien n'est modifié.
///
/// `donnees` : la vue de données de NSO **après** l'opération (instances de service, et
/// `/ncs:devices` projeté par WP311) ; `configs` : les copies gardées des équipements **avant**
/// l'opération (un équipement absent de la table est vu avec une config vide) ; `memoire` : la mémoire
/// avant l'opération.
///
/// ```no_run
/// use nos_services::cycle::EntreeCycle;
///
/// # fn exemple(d: &nos_data::arbre::ArbreDonnees, c: &nos_services::memoire::EtatEquipements, m: &nos_services::memoire::MemoireService) {
/// let entree = EntreeCycle { donnees: d, configs: c, memoire: m, operations: &[] };
/// assert!(entree.operations.is_empty());
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct EntreeCycle<'a> {
    /// Vue de données après l'opération.
    pub donnees: &'a ArbreDonnees,
    /// Configs gardées des équipements avant l'opération.
    pub configs: &'a EtatEquipements,
    /// Mémoire avant l'opération.
    pub memoire: &'a MemoireService,
    /// Opérations demandées.
    pub operations: &'a [OperationService],
}

impl std::fmt::Debug for EntreeCycle<'_> {
    /// Tailles seulement (jamais de valeur de config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntreeCycle")
            .field("noeuds_donnees", &self.donnees.taille())
            .field("equipements", &self.configs.len())
            .field("instances", &self.memoire.instances().len())
            .field("operations", &self.operations.len())
            .finish()
    }
}

/// Avertissement d'un calcul (jamais une erreur).
///
/// ```
/// use nos_services::cycle::AvertissementService;
///
/// # fn exemple(c: nos_data::chemin::CheminDonnees) {
/// let a = AvertissementService::EcritureConcurrente { equipement: "r1".to_owned(), chemin: c, instances: vec![] };
/// assert!(matches!(a, AvertissementService::EcritureConcurrente { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvertissementService {
    /// Deux instances écrivent des valeurs différentes dans la même feuille : la dernière appliquée
    /// (ordre des `IdInstance`) l'emporte (`NSO-SERVICE-MODIFY-04`).
    EcritureConcurrente {
        /// Équipement.
        equipement: String,
        /// Feuille.
        chemin: nos_data::chemin::CheminDonnees,
        /// Instances aux valeurs différentes, triées.
        instances: Vec<IdInstance>,
    },
}

/// Résultat de `calculer` : ce que ferait la demande, sans rien avoir fait.
///
/// ```no_run
/// # fn exemple(p: &nos_services::cycle::PlanService) {
/// assert_eq!(p.est_vide(), p.equipements_touches().is_empty());
/// # }
/// ```
#[derive(Clone)]
pub struct PlanService {
    operations: Vec<OperationService>,
    differences: BTreeMap<String, Difference>,
    cibles: EtatEquipements,
    memoire_apres: MemoireService,
    memoire_modifiee: bool,
    avertissements: Vec<AvertissementService>,
    donnees_instances: BTreeMap<IdInstance, String>,
}

impl PlanService {
    /// Construit un plan à partir de ses parties, sans contrôle (WP316 s'en sert ; les tests de mise en
    /// forme aussi). Invariant que l'appelant respecte : `cibles` et `differences` ont les mêmes clés.
    /// Fonction écrite.
    pub fn depuis_parties(
        operations: Vec<OperationService>,
        differences: BTreeMap<String, Difference>,
        cibles: EtatEquipements,
        memoire_apres: MemoireService,
        memoire_modifiee: bool,
        avertissements: Vec<AvertissementService>,
        donnees_instances: BTreeMap<IdInstance, String>,
    ) -> PlanService {
        PlanService {
            operations,
            differences,
            cibles,
            memoire_apres,
            memoire_modifiee,
            avertissements,
            donnees_instances,
        }
    }

    /// XML des données de chaque instance `Creer` ou `Modifier` du plan (sous-arbre de l'instance dans
    /// `entree.donnees`, encodé compact) : c'est le contenu des annexes de données de service.
    /// Fonction écrite.
    pub fn donnees_instances(&self) -> &BTreeMap<IdInstance, String> {
        &self.donnees_instances
    }

    /// Instances touchées par l'opération (celles de `operations()`) : ce sont les **seules** dont les
    /// annexes sont écrites. Fonction écrite.
    pub fn instances_modifiees(&self) -> BTreeSet<IdInstance> {
        self.operations
            .iter()
            .map(|o| o.instance().clone())
            .collect()
    }

    /// Différences nettes, un équipement seulement s'il a une différence non vide. Fonction écrite.
    pub fn differences(&self) -> &BTreeMap<String, Difference> {
        &self.differences
    }

    /// Config voulue des équipements à différence non vide (mêmes clés que `differences`). Fonction
    /// écrite.
    pub fn cibles(&self) -> &EtatEquipements {
        &self.cibles
    }

    /// Mémoire après la demande. Fonction écrite.
    pub fn memoire_apres(&self) -> &MemoireService {
        &self.memoire_apres
    }

    /// `true` si la mémoire après la demande diffère de celle d'avant (même quand aucun équipement ne
    /// change : création identique à une instance existante). Fonction écrite.
    pub fn memoire_modifiee(&self) -> bool {
        self.memoire_modifiee
    }

    /// Équipements à différence non vide. Fonction écrite.
    pub fn equipements_touches(&self) -> BTreeSet<String> {
        self.differences.keys().cloned().collect()
    }

    /// Opérations traitées, triées par instance. Fonction écrite.
    pub fn operations(&self) -> &[OperationService] {
        &self.operations
    }

    /// Avertissements, triés par (équipement, chemin). Fonction écrite.
    pub fn avertissements(&self) -> &[AvertissementService] {
        &self.avertissements
    }

    /// `true` si aucun équipement n'a de différence (la mémoire peut tout de même changer). Fonction
    /// écrite.
    pub fn est_vide(&self) -> bool {
        self.differences.is_empty()
    }
}

impl std::fmt::Debug for PlanService {
    /// Tailles seulement (jamais de valeur de config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanService")
            .field("operations", &self.operations.len())
            .field("equipements", &self.differences.keys().collect::<Vec<_>>())
            .field("memoire_modifiee", &self.memoire_modifiee)
            .field("avertissements", &self.avertissements.len())
            .finish()
    }
}

/// Résultat de `appliquer`. L'appelant garde `memoire` comme nouvelle mémoire.
///
/// ```no_run
/// # fn exemple(r: &nos_services::cycle::ResultatService) {
/// println!("{}", r.memoire.instances().len());
/// # }
/// ```
#[derive(Clone)]
pub struct ResultatService {
    /// Issue de la transaction : `RienAFaire` (plan vide, mémoire inchangée : aucun appel) ; `Appliquee`
    /// (équipements, ou annexe seule : `version` du commit qui ne contient que les annexes).
    pub transaction: ResultatTransaction,
    /// Rapport de `nos-txn` : `None` pour `RienAFaire` ; `Some(rapport de ecrire_annexe_seule)` pour une
    /// annexe seule (aucun équipement, un identifiant de transaction **neuf** tiré comme pour une
    /// transaction, `IdTransaction::nouveau`, et le même que celui donné à `StockageMemoire::enregistrer`).
    pub rapport: Option<RapportTransaction>,
    /// La mémoire après l'opération (celle qui est dans le commit).
    pub memoire: MemoireService,
}

impl std::fmt::Debug for ResultatService {
    /// Issue et tailles seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatService")
            .field("transaction", &self.transaction)
            .field("rapport", &self.rapport.is_some())
            .field("memoire", &self.memoire)
            .finish()
    }
}

/// Porte vers `nos-txn` : `nos-server` la réalise au-dessus d'un `ContexteTransaction` (WP323). Les
/// futures sont `Send`.
///
/// ```no_run
/// use nos_services::cycle::ExecuteurTransaction;
///
/// # async fn exemple<X: ExecuteurTransaction>(x: &X, t: &nos_txn::transaction::Transaction, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memoire::AnnexesService) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let plan = x.planifier(t, o, a)?;
/// println!("{}", plan.est_vide());
/// # Ok(()) }
/// ```
pub trait ExecuteurTransaction: Send + Sync {
    /// Garde des verrous fins d'instances (relâchés à sa destruction).
    type Garde: Send;

    /// Prend, **dans l'ordre trié**, les verrous fins `service:<point>/<instance>` de
    /// `CycleServices::cles_verrou`, avant `calculer` (deux opérations de service sur la même instance
    /// sont ainsi sérialisées). L'appelant garde la garde jusqu'à la fin de `appliquer`. Erreur :
    /// `Transaction(VerrouNonObtenu | VerrouDejaTenu)`.
    fn verrouiller_instances(
        &self,
        cles: &[String],
    ) -> impl Future<Output = Result<Self::Garde, ErreurService>> + Send;

    /// `Transaction::planifier` : aucune connexion. Les `options` portent **déjà** les `annexes`
    /// (`avec_annexe`, `retirant_annexe`, WP325) : la validation des clés, le refus `AnnexeEtConfirmation`
    /// et `PlanTransaction::annexes()` se font ici, avant toute connexion.
    fn planifier(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ErreurTxn>;

    /// `Transaction::appliquer`. **Sous les verrous, avant d'écrire**, l'exécuteur vérifie la fraîcheur :
    /// la copie de chaque équipement et chaque annexe de mémoire lue par `calculer` doivent avoir le
    /// numéro de commit de `fraicheur` (à la manière de `verifier_fraicheur` de J2) ; sinon
    /// `ConflitService { element }` et **rien n'est écrit**. Les erreurs de `nos-txn` sont rangées en
    /// `Transaction(..)`.
    fn appliquer(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> impl Future<Output = Result<RapportTransaction, ErreurService>> + Send;

    /// Commit qui ne contient que les annexes : aucune connexion, aucun marqueur, un seul commit du
    /// magasin, identifiant de transaction `id` (demande à M4, proposition §12). Même contrôle de
    /// fraîcheur des annexes de mémoire.
    fn ecrire_annexe_seule(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> impl Future<Output = Result<RapportTransaction, ErreurService>> + Send;
}

/// Orchestration des services : FASTMAP, planification, application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::cycle::CycleServices;
/// use nos_services::servicepoint::RegistreServicePoint;
///
/// # fn exemple(s: Arc<dyn nos_services::template::evaluation::FournisseurSchemas>) {
/// let cycle = CycleServices::nouveau(Arc::new(RegistreServicePoint::nouveau()), s);
/// # let _ = cycle;
/// # }
/// ```
pub struct CycleServices {
    _registre: Arc<RegistreServicePoint>,
    _schemas: Arc<dyn FournisseurSchemas>,
}

impl CycleServices {
    /// Construit le cycle. Fonction écrite.
    pub fn nouveau(
        registre: Arc<RegistreServicePoint>,
        schemas: Arc<dyn FournisseurSchemas>,
    ) -> CycleServices {
        CycleServices {
            _registre: registre,
            _schemas: schemas,
        }
    }

    /// Clés des verrous fins `service:<point>/<instance>` à prendre (par
    /// `ExecuteurTransaction::verrouiller_instances`) **avant** `calculer`, triées, sans doublon. Le point
    /// est celui du **schéma** du nœud de l'instance (`point_de_service`, dans `donnees.schema()`), pas
    /// celui donné dans l'opération. Erreurs : `PointServiceInconnu` (le nœud n'a pas de point de
    /// service ; un `point` d'opération différent de celui du schéma est refusé de même).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, d: &nos_data::arbre::ArbreDonnees, o: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let cles = c.cles_verrou(d, o)?;
    /// println!("{}", cles.len());
    /// # Ok(()) }
    /// ```
    pub fn cles_verrou(
        &self,
        _donnees: &ArbreDonnees,
        _operations: &[OperationService],
    ) -> Result<Vec<String>, ErreurService> {
        unimplemented!("WP316")
    }

    /// Calcule la demande (FASTMAP, proposition §5.2). **Pure** : n'écrit rien, ne se connecte à rien,
    /// ne lit pas l'heure ; `entree` n'est pas modifiée. Le plan ne garde que les équipements à
    /// différence non vide.
    ///
    /// # Erreurs
    ///
    /// En trois phases, la **première** erreur de la phase la plus précoce est rendue, rien n'est
    /// gardé :
    /// 1. `LimiteDepassee { Operations }`, puis `ConflitOperations` (une instance nommée plusieurs
    ///    fois ; la plus petite instance fautive) ;
    /// 2. opérations triées par instance : `InstanceDejaExistante` (`Creer` d'une instance déjà dans la
    ///    mémoire), `InstanceInconnue` (`Modifier` ou `Supprimer` hors mémoire ; `Creer` ou `Modifier`
    ///    d'une instance absente de `donnees`), `PointServiceInconnu` ;
    /// 3. opérations triées : `Template(..)` (dont `EquipementInconnu` rendu en
    ///    `SchemaEquipementAbsent`), `RappelEchoue` (ou l'erreur du rappel), `SchemaEquipementAbsent`,
    ///    `Donnees`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn exemple(c: &CycleServices, e: &EntreeCycle<'_>) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let plan = c.calculer(e)?;
    /// println!("{:?}", plan.equipements_touches());
    /// # Ok(()) }
    /// ```
    pub fn calculer(&self, _entree: &EntreeCycle<'_>) -> Result<PlanService, ErreurService> {
        unimplemented!("WP316")
    }

    /// Construit la `Transaction` du plan : une `CibleModification::Voulue` par équipement de
    /// `plan.cibles()`. Erreur : `EquipementInvalide` (nom refusé par `IdEquipement`).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, p: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _t = c.construire_transaction(p)?;
    /// # Ok(()) }
    /// ```
    pub fn construire_transaction(
        &self,
        _plan: &PlanService,
    ) -> Result<Transaction, ErreurService> {
        unimplemented!("WP316")
    }

    /// Planifie le plan avec `nos-txn` : **aucune connexion**. `options` porte **déjà** `annexes`
    /// (`annexes_du_plan`) : clés validées et refus `AnnexeEtConfirmation` avant toute connexion. L'empreinte
    /// du `PlanTransaction` ne dépend ni de l'identifiant de transaction ni des annexes : deux appels sur
    /// le même plan donnent la même empreinte et les mêmes charges.
    ///
    /// # Erreurs
    ///
    /// `EquipementInvalide`, puis `Transaction(..)` : `TransactionVide` quand `plan.est_vide()` (l'appelant
    /// teste `est_vide` d'abord), `ValidationRefuseeEquipement`, `EquipementNonSynchronise`…
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn exemple<X: ExecuteurTransaction>(c: &CycleServices, p: &PlanService, x: &X, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memoire::AnnexesService) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let plan_tx = c.planifier(p, x, o, a)?;
    /// println!("{}", plan_tx.empreinte);
    /// # Ok(()) }
    /// ```
    pub fn planifier<X: ExecuteurTransaction>(
        &self,
        _plan: &PlanService,
        _executeur: &X,
        _options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ErreurService> {
        unimplemented!("WP316")
    }

    /// Prépare les annexes, planifie, applique (proposition §5.3). Les verrous d'instances
    /// (`cles_verrou`) sont déjà pris par l'appelant, avant `calculer`. Ordre : plan vide et mémoire
    /// inchangée : `RienAFaire` ; identifiant de transaction (celui de la `Transaction`, ou un
    /// `IdTransaction::nouveau()` pour une annexe seule) ; `stockage.enregistrer` (refus :
    /// `StockageMemoire`, **avant** toute connexion) ; planification avec les annexes ; application avec
    /// `options` telles que données (l'empreinte attendue par l'utilisateur y est) et `fraicheur` (copies
    /// et annexes lues par `calculer`, vérifiées sous les verrous : `ConflitService`, rien d'écrit). Plan
    /// vide et mémoire changée : `ecrire_annexe_seule`. Un échec n'écrit aucune annexe.
    ///
    /// # Erreurs
    ///
    /// `EquipementInvalide`, `StockageMemoire`, `LimiteDepassee { TailleMemoire }`, `ConflitService`,
    /// `Transaction(..)`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # use nos_services::memoire::{FraicheurService, StockageMemoire};
    /// # async fn exemple<X: ExecuteurTransaction, S: StockageMemoire>(c: &CycleServices, p: &PlanService, x: &X, s: &S, f: &FraicheurService) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let options = nos_txn::transaction::OptionsTransaction::nouvelles("alice", "creation vpn");
    /// let resultat = c.appliquer(p, x, options, s, f).await?;
    /// println!("{:?}", resultat.transaction);
    /// # Ok(()) }
    /// ```
    pub async fn appliquer<X: ExecuteurTransaction, S: StockageMemoire>(
        &self,
        _plan: &PlanService,
        _executeur: &X,
        _options: OptionsTransaction,
        _stockage: &S,
        _fraicheur: &FraicheurService,
    ) -> Result<ResultatService, ErreurService> {
        unimplemented!("WP316")
    }
}

/// Garde de compilation : `Send + Sync`.
const fn verifier_send_sync<T: Send + Sync>() {}
const _: () = {
    verifier_send_sync::<CycleServices>();
    verifier_send_sync::<PlanService>();
    verifier_send_sync::<OperationService>();
};
