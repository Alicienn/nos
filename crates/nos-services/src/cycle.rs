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
use nos_data::codec_xml::{OptionsEncodage, encoder_xml};
use nos_data::diff::Difference;
use nos_data::diff::diff;
use nos_store::moteur::IdEquipement;
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{
    OptionsTransaction, PlanTransaction, RapportTransaction, ResultatTransaction, Transaction,
};

use crate::erreurs::ErreurService;
use crate::memoire::{
    AnnexesService, EtatEquipements, FraicheurService, IdInstance, MemoireService, StockageMemoire,
};
use crate::servicepoint::{Implementation, RegistreServicePoint};
use crate::template::OperationTemplate;
use crate::template::evaluation::{
    ContexteTemplate, EffetEquipement, FournisseurSchemas, LimitesTemplate,
};

/// Limite maximale d'opérations acceptées par un calcul de cycle de service.
pub const LIMITE_OPERATIONS: usize = 1_000_000;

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

    /// Consomme le plan et rend les configs cibles ainsi que la mémoire après le calcul.
    ///
    /// Cette extraction évite de cloner ces structures quand l'appelant doit les reprendre.
    pub fn into_parties(self) -> (EtatEquipements, MemoireService) {
        (self.cibles, self.memoire_apres)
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

    /// Planifie la transaction sans connexion. Les annexes sont ajoutées par
    /// `Transaction::ecrire_annexe` et `Transaction::retirer_annexe` ; `options` conserve les options
    /// ordinaires. La validation des clés et le refus `AnnexeEtConfirmation` se font ici, avant toute
    /// connexion.
    fn planifier(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ErreurTxn>;

    /// Applique la transaction. **Sous les verrous, avant d'écrire**, l'exécuteur vérifie la fraîcheur :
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
    limites: LimitesTemplate,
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
            limites: LimitesTemplate::default(),
        }
    }

    /// Remplace les limites appliquées à chaque évaluation de template par ce cycle.
    /// Les limites par défaut restent celles de [`LimitesTemplate::default`].
    pub fn avec_limites(mut self, limites: LimitesTemplate) -> Self {
        self.limites = limites;
        self
    }

    /// Clés des verrous fins `service:<point>/<instance>` à prendre (par
    /// `ExecuteurTransaction::verrouiller_instances`) **avant** `calculer`, triées, sans doublon. Le point
    /// est celui du **schéma** du nœud de l'instance (`point_de_service`, dans `donnees.schema()`), pas
    /// celui donné dans l'opération. Erreurs : `PointServiceInconnu` (le nœud n'a pas de point de
    /// service ; un `point` d'opération différent de celui du schéma est refusé de même). Pour
    /// `Supprimer`, si le nœud a disparu des données, le repli documenté est
    /// `service:inconnu/<instance>` : le verrou reste fin à l'instance.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, d: &nos_data::arbre::ArbreDonnees, o: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let cles = c.cles_verrou(d, o)?;
    /// println!("{}", cles.len());
    /// # Ok(()) }
    /// ```
    pub fn cles_verrou(
        &self,
        donnees: &ArbreDonnees,
        operations: &[OperationService],
    ) -> Result<Vec<String>, ErreurService> {
        let mut cles = BTreeSet::new();
        for operation in operations {
            let instance = operation.instance();
            let point = match operation {
                OperationService::Supprimer { .. } => self
                    .point_schema(donnees, instance)
                    .unwrap_or_else(|_| "inconnu".to_owned()),
                OperationService::Creer { .. } | OperationService::Modifier { .. } => {
                    self.point_schema(donnees, instance)?
                }
            };
            if let OperationService::Creer { point: demande, .. }
            | OperationService::Modifier { point: demande, .. } = operation
                && demande != &point
            {
                return Err(ErreurService::PointServiceInconnu {
                    point: demande.clone(),
                });
            }
            cles.insert(format!("service:{point}/{}", instance.texte()));
        }
        Ok(cles.into_iter().collect())
    }

    fn point_schema(
        &self,
        donnees: &ArbreDonnees,
        instance: &IdInstance,
    ) -> Result<String, ErreurService> {
        let chemin = instance.chemin()?;
        let Some(premiere) = chemin.etapes().first() else {
            return Err(ErreurService::PointServiceInconnu {
                point: instance.texte().to_owned(),
            });
        };
        let Some(mut module_precedent) = premiere.module.as_deref() else {
            return Err(ErreurService::PointServiceInconnu {
                point: instance.texte().to_owned(),
            });
        };
        let mut chemin_schema = String::new();
        for (index, etape) in chemin.etapes().iter().enumerate() {
            let module = etape.module.as_deref().unwrap_or(module_precedent);
            chemin_schema.push('/');
            if index == 0 || module != module_precedent {
                chemin_schema.push_str(module);
                chemin_schema.push(':');
            }
            chemin_schema.push_str(&etape.nom);
            module_precedent = module;
        }
        let schema = donnees
            .schema()
            .noeud(&chemin_schema)
            .ok()
            .and_then(|noeud| noeud.point_de_service())
            .filter(|point| !point.is_empty())
            .ok_or_else(|| ErreurService::PointServiceInconnu {
                point: instance.texte().to_owned(),
            })?;
        Ok(schema)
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
    pub fn calculer(&self, entree: &EntreeCycle<'_>) -> Result<PlanService, ErreurService> {
        if entree.operations.len() > LIMITE_OPERATIONS {
            return Err(ErreurService::LimiteDepassee {
                limite: crate::erreurs::LimiteTemplate::Operations,
            });
        }
        let mut operations = entree.operations.to_vec();
        operations.sort_by(|a, b| a.instance().cmp(b.instance()));
        for paire in operations.windows(2) {
            if paire[0].instance() == paire[1].instance() {
                return Err(ErreurService::ConflitOperations {
                    instance: paire[0].instance().clone(),
                });
            }
        }

        for operation in &operations {
            let instance = operation.instance();
            match operation {
                OperationService::Creer { .. } => {
                    if entree.memoire.contient(instance) {
                        return Err(ErreurService::InstanceDejaExistante {
                            instance: instance.clone(),
                        });
                    }
                    if entree.donnees.obtenir(&instance.chemin()?).is_none() {
                        return Err(ErreurService::InstanceInconnue {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Modifier { .. } => {
                    if !entree.memoire.contient(instance)
                        || entree.donnees.obtenir(&instance.chemin()?).is_none()
                    {
                        return Err(ErreurService::InstanceInconnue {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Supprimer { .. } => {
                    if !entree.memoire.contient(instance) {
                        return Err(ErreurService::InstanceInconnue {
                            instance: instance.clone(),
                        });
                    }
                }
            }
            if let OperationService::Creer { point, .. }
            | OperationService::Modifier { point, .. } = operation
            {
                let point_schema = self.point_schema(entree.donnees, instance)?;
                self._registre.obtenir(&point_schema)?;
                if point != &point_schema {
                    return Err(ErreurService::PointServiceInconnu {
                        point: point.clone(),
                    });
                }
            }
        }

        let mut configs = EtatEquipements::new();
        let mut memoire = entree.memoire.clone();
        let mut donnees_instances = BTreeMap::new();
        let mut equipements_touches = BTreeSet::new();
        let mut feuilles_ecrites = BTreeSet::new();
        for operation in &operations {
            let instance = operation.instance();
            match operation {
                OperationService::Supprimer { .. } => {
                    preparer_configs_instance(
                        &memoire,
                        instance,
                        entree.configs,
                        &mut configs,
                        &mut equipements_touches,
                        &self._schemas,
                    )?;
                    memoire.inverse(instance, &mut configs)?;
                }
                OperationService::Creer { point, .. }
                | OperationService::Modifier { point, .. } => {
                    if matches!(operation, OperationService::Modifier { .. }) {
                        preparer_configs_instance(
                            &memoire,
                            instance,
                            entree.configs,
                            &mut configs,
                            &mut equipements_touches,
                            &self._schemas,
                        )?;
                        memoire.inverse(instance, &mut configs)?;
                    }
                    let chemin = instance.chemin()?;
                    let implementation = self._registre.obtenir(point)?;
                    let contexte = ContexteTemplate::nouveau(
                        entree.donnees,
                        chemin.clone(),
                        Arc::clone(&self._schemas),
                    )
                    .avec_configs(&configs)
                    .avec_limites(self.limites);
                    let effets = match implementation {
                        Implementation::TemplateSeul(template) => template
                            .appliquer(&contexte)
                            .map_err(|erreur| match erreur {
                                crate::erreurs::ErreurTemplate::EquipementInconnu {
                                    equipement,
                                    ..
                                } => ErreurService::SchemaEquipementAbsent { equipement },
                                autre => ErreurService::Template(Box::new(autre)),
                            })?,
                        Implementation::Rappel(rappel) => rappel.creer(&contexte)?,
                    };
                    for effet in effets.effets_du_plan() {
                        feuilles_ecrites.insert((
                            instance.clone(),
                            effet.equipement.clone(),
                            effet.chemin.clone(),
                        ));
                        equipements_touches.insert(effet.equipement.clone());
                        initialiser_config(
                            &effet.equipement,
                            entree.configs,
                            &mut configs,
                            &self._schemas,
                        )?;
                    }
                    for effet in effets.effets_avant_memoire() {
                        appliquer_effet_hors_memoire(effet, &mut configs)?;
                    }
                    memoire.enregistrer(instance, &mut configs, &effets)?;
                    for effet in effets.effets_apres_memoire() {
                        appliquer_effet_hors_memoire(effet, &mut configs)?;
                    }
                    let donnees = entree.donnees.extraire(&[chemin]);
                    donnees_instances.insert(
                        instance.clone(),
                        encoder_xml(&donnees, &OptionsEncodage::default()),
                    );
                }
            }
        }

        let mut differences = BTreeMap::new();
        let mut cibles = BTreeMap::new();
        for equipement in equipements_touches {
            let Some(apres) = configs.get(&equipement) else {
                continue;
            };
            let config_vide;
            let avant = if let Some(avant) = entree.configs.get(&equipement) {
                avant
            } else {
                let schema = self._schemas.schema(&equipement).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: equipement.clone(),
                    }
                })?;
                config_vide = ArbreDonnees::nouveau(schema);
                &config_vide
            };
            let difference = diff(avant, apres).map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            if !difference.est_vide() {
                differences.insert(equipement.clone(), difference);
                if let Some(cible) = configs.remove(&equipement) {
                    cibles.insert(equipement, cible);
                }
            }
        }
        let avertissements = avertissements_ecriture(&feuilles_ecrites, &memoire)?;
        let mut memoire_modifiee = false;
        for operation in &operations {
            let instance = operation.instance();
            let avant = entree
                .memoire
                .contient(instance)
                .then(|| entree.memoire.octets_instance(instance))
                .transpose()?;
            let apres = memoire
                .contient(instance)
                .then(|| memoire.octets_instance(instance))
                .transpose()?;
            if avant != apres {
                memoire_modifiee = true;
                break;
            }
        }
        Ok(PlanService::depuis_parties(
            operations,
            differences,
            cibles,
            memoire,
            memoire_modifiee,
            avertissements,
            donnees_instances,
        ))
    }

    /// Construit la `Transaction` du plan : une `CibleModification::Voulue` par équipement de
    /// `plan.cibles()`. Erreur : `EquipementInvalide` (nom refusé par `IdEquipement`).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, p: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _t = c.construire_transaction(p)?;
    /// # Ok(()) }
    /// ```
    pub fn construire_transaction(&self, plan: &PlanService) -> Result<Transaction, ErreurService> {
        let mut transaction = Transaction::nouvelle();
        for (nom, cible) in plan.cibles() {
            let equipement =
                IdEquipement::nouveau(nom).map_err(|e| ErreurService::EquipementInvalide {
                    equipement: nom.clone(),
                    raison: e.to_string(),
                })?;
            transaction
                .modifier(equipement, CibleModification::Voulue(cible.clone()))
                .map_err(|e| ErreurService::Transaction(Box::new(e)))?;
        }
        Ok(transaction)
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
        plan: &PlanService,
        executeur: &X,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ErreurService> {
        let mut transaction = self.construire_transaction(plan)?;
        ajouter_annexes(&mut transaction, annexes);
        executeur
            .planifier(&transaction, options, annexes)
            .map_err(|e| ErreurService::Transaction(Box::new(e)))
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
        plan: &PlanService,
        executeur: &X,
        options: OptionsTransaction,
        stockage: &S,
        fraicheur: &FraicheurService,
    ) -> Result<ResultatService, ErreurService> {
        if plan.est_vide() && !plan.memoire_modifiee() {
            return Ok(ResultatService {
                transaction: ResultatTransaction::RienAFaire,
                rapport: None,
                memoire: plan.memoire_apres().clone(),
            });
        }
        let mut transaction = self.construire_transaction(plan)?;
        let id = transaction.id();
        let annexes = stockage.enregistrer(plan, &id).await?;
        ajouter_annexes(&mut transaction, &annexes);
        let resultat = if plan.est_vide() {
            let rapport = executeur
                .ecrire_annexe_seule(id, &options, &annexes, fraicheur)
                .await?;
            (rapport.resultat.clone(), Some(rapport))
        } else {
            let plan_transaction = executeur
                .planifier(&transaction, &options, &annexes)
                .map_err(|e| ErreurService::Transaction(Box::new(e)))?;
            let mut options = options;
            if options.empreinte_attendue.is_none() {
                options.empreinte_attendue = Some(plan_transaction.empreinte);
            }
            let rapport = executeur
                .appliquer(
                    &transaction,
                    &plan_transaction,
                    &options,
                    &annexes,
                    fraicheur,
                )
                .await?;
            (rapport.resultat.clone(), Some(rapport))
        };
        Ok(ResultatService {
            transaction: resultat.0,
            rapport: resultat.1,
            memoire: plan.memoire_apres().clone(),
        })
    }
}

fn appliquer_effet_hors_memoire(
    effet: &EffetEquipement,
    configs: &mut EtatEquipements,
) -> Result<(), ErreurService> {
    let Some(config) = configs.get_mut(&effet.equipement) else {
        return Err(ErreurService::SchemaEquipementAbsent {
            equipement: effet.equipement.clone(),
        });
    };
    match effet.operation {
        OperationTemplate::Suppression => {
            config
                .supprimer(&effet.chemin)
                .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
        }
        OperationTemplate::Creation
        | OperationTemplate::SansCreation
        | OperationTemplate::Fusion
        | OperationTemplate::Remplacement => {
            if let Some(valeur) = &effet.valeur {
                config
                    .definir_feuille(&effet.chemin, valeur.clone())
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            } else {
                config
                    .creer(&effet.chemin)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            }
        }
    }
    Ok(())
}

fn ajouter_annexes(transaction: &mut Transaction, annexes: &AnnexesService) {
    for annexe in &annexes.ecritures {
        transaction.ecrire_annexe(&annexe.cle, annexe.octets.clone());
    }
    for cle in &annexes.retraits {
        transaction.retirer_annexe(cle);
    }
}

fn preparer_configs_instance(
    memoire: &MemoireService,
    instance: &IdInstance,
    configs_source: &EtatEquipements,
    configs: &mut EtatEquipements,
    equipements: &mut BTreeSet<String>,
    schemas: &Arc<dyn FournisseurSchemas>,
) -> Result<(), ErreurService> {
    for equipement in memoire.equipements_instance(instance)? {
        equipements.insert(equipement.clone());
        initialiser_config(&equipement, configs_source, configs, schemas)?;
    }
    Ok(())
}

fn initialiser_config(
    equipement: &str,
    configs_source: &EtatEquipements,
    configs: &mut EtatEquipements,
    schemas: &Arc<dyn FournisseurSchemas>,
) -> Result<(), ErreurService> {
    if configs.contains_key(equipement) {
        return Ok(());
    }
    let copie = if let Some(config) = configs_source.get(equipement) {
        config.clone()
    } else {
        let schema =
            schemas
                .schema(equipement)
                .ok_or_else(|| ErreurService::SchemaEquipementAbsent {
                    equipement: equipement.to_owned(),
                })?;
        ArbreDonnees::nouveau(schema)
    };
    configs.insert(equipement.to_owned(), copie);
    Ok(())
}

fn avertissements_ecriture(
    feuilles_ecrites: &BTreeSet<(IdInstance, String, nos_data::chemin::CheminDonnees)>,
    memoire: &MemoireService,
) -> Result<Vec<AvertissementService>, ErreurService> {
    let mut ecritures = BTreeMap::<
        (String, nos_data::chemin::CheminDonnees),
        BTreeMap<IdInstance, Option<nos_data::valeur::Valeur>>,
    >::new();
    let mut operees = BTreeSet::new();
    for (instance, equipement, chemin) in feuilles_ecrites {
        operees.insert(instance.clone());
        for valeur in memoire.journal_valeurs_ecrites(instance, equipement, chemin)? {
            ecritures
                .entry((equipement.clone(), chemin.clone()))
                .or_default()
                .insert(instance.clone(), valeur);
        }
    }
    let noeuds_ecrits = ecritures.keys().cloned().collect::<Vec<_>>();
    for (equipement, chemin) in noeuds_ecrits {
        for instance in memoire.instances_ecrivaines(&equipement, &chemin) {
            if ecritures
                .get(&(equipement.clone(), chemin.clone()))
                .is_some_and(|valeurs| valeurs.contains_key(&instance))
            {
                continue;
            }
            for valeur in memoire.journal_valeurs_ecrites(&instance, &equipement, &chemin)? {
                ecritures
                    .entry((equipement.clone(), chemin.clone()))
                    .or_default()
                    .insert(instance.clone(), valeur);
            }
        }
    }
    Ok(ecritures
        .into_iter()
        .filter_map(|((equipement, chemin), valeurs)| {
            let distinctes = valeurs.values().collect::<BTreeSet<_>>();
            let contient_operation = valeurs.keys().any(|instance| operees.contains(instance));
            (distinctes.len() > 1 && contient_operation).then(|| {
                AvertissementService::EcritureConcurrente {
                    equipement,
                    chemin,
                    instances: valeurs.keys().cloned().collect(),
                }
            })
        })
        .collect())
}

/// Garde de compilation : `Send + Sync`.
const fn verifier_send_sync<T: Send + Sync>() {}
const _: () = {
    verifier_send_sync::<CycleServices>();
    verifier_send_sync::<PlanService>();
    verifier_send_sync::<OperationService>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memoire::EtatEquipements;
    use crate::servicepoint::RappelService;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::{EffetEquipement, Effets};
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
    use nos_data::valeur::Valeur;

    struct SchemasVides;

    impl FournisseurSchemas for SchemasVides {
        fn schema(&self, _equipement: &str) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
            None
        }

        fn profil(&self, _equipement: &str) -> Option<String> {
            None
        }

        fn equipements(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct SchemasUnEquipement(Arc<nos_yang::contexte::ContexteYang>);

    impl FournisseurSchemas for SchemasUnEquipement {
        fn schema(&self, equipement: &str) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
            (equipement == "r1").then(|| Arc::clone(&self.0))
        }

        fn profil(&self, equipement: &str) -> Option<String> {
            (equipement == "r1").then(|| "test".to_owned())
        }

        fn equipements(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    struct SchemasMesure(Arc<nos_yang::contexte::ContexteYang>);

    impl FournisseurSchemas for SchemasMesure {
        fn schema(&self, equipement: &str) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
            equipement.starts_with('r').then(|| Arc::clone(&self.0))
        }

        fn profil(&self, equipement: &str) -> Option<String> {
            equipement.starts_with('r').then(|| "mesure".to_owned())
        }

        fn equipements(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct RappelMesure;

    impl RappelService for RappelMesure {
        fn creer(&self, _contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
            Ok(Effets::nouveau(vec![EffetEquipement {
                equipement: "r1".to_owned(),
                chemin: chemin("/unit:config/unit:value"),
                operation: OperationTemplate::Fusion,
                valeur: Some(Valeur::Chaine("nouveau".to_owned())),
                insertion: None,
            }]))
        }
    }

    struct RappelAvecLimites(LimitesTemplate);

    impl RappelService for RappelAvecLimites {
        fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
            assert_eq!(contexte.limites(), self.0);
            RappelMesure.creer(contexte)
        }
    }

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).unwrap_or_else(|erreur| panic!("chemin invalide : {erreur}"))
    }

    fn id(texte: &str) -> IdInstance {
        IdInstance::depuis_chemin(&chemin(texte))
    }

    fn schema_config() -> Arc<nos_yang::contexte::ContexteYang> {
        Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                .unwrap_or_else(|erreur| panic!("schéma invalide : {erreur}")),
        )
    }

    #[test]
    fn instance_sous_conteneur_est_resolue_pour_calcul_et_verrou() {
        let schema_service = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(|constructeur| {
                    constructeur.ajouter_module_texte(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } container services { list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } } }",
                        nos_yang::contexte::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                .unwrap_or_else(|erreur| panic!("schéma imbriqué invalide : {erreur}")),
        );
        let donnees = decoder_xml(
            &schema_service,
            b"<services xmlns=\"urn:service\"><vpn><name>v1</name></vpn></services>",
            &OptionsDecodage::default(),
        )
        .unwrap_or_else(|erreur| panic!("données imbriquées invalides : {erreur}"));
        let instance = id("/service:services/service:vpn[name='v1']");
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let limites = LimitesTemplate {
            profondeur: 12,
            iterations: 34,
            effets: 56,
        };
        registre
            .enregistrer(
                "p",
                Implementation::Rappel(Arc::new(RappelAvecLimites(limites))),
            )
            .unwrap_or_else(|erreur| panic!("enregistrement du rappel : {erreur}"));
        let schemas: Arc<dyn FournisseurSchemas> = Arc::new(SchemasUnEquipement(schema_config()));
        let cycle = CycleServices::nouveau(registre, schemas).avec_limites(limites);
        let operations = [OperationService::Creer {
            instance: instance.clone(),
            point: "p".to_owned(),
        }];

        let cles = cycle
            .cles_verrou(&donnees, &operations)
            .unwrap_or_else(|erreur| panic!("clés de verrou : {erreur}"));
        assert_eq!(cles, vec![format!("service:p/{}", instance.texte())]);
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &EtatEquipements::new(),
            memoire: &MemoireService::nouvelle(),
            operations: &operations,
        };
        let plan = cycle
            .calculer(&entree)
            .unwrap_or_else(|erreur| panic!("calcul imbriqué : {erreur}"));
        assert_eq!(
            plan.equipements_touches(),
            BTreeSet::from(["r1".to_owned()])
        );
        assert_eq!(plan.donnees_instances().len(), 1);
    }

    #[test]
    fn calcul_sans_operation_ne_touche_aucun_equipement() {
        let cycle = CycleServices::nouveau(
            Arc::new(RegistreServicePoint::nouveau()),
            Arc::new(SchemasVides),
        );
        let donnees = ArbreDonnees::nouveau(Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .unwrap_or_else(|erreur| panic!("schéma vide invalide : {erreur}")),
        ));
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &EtatEquipements::new(),
            memoire: &MemoireService::nouvelle(),
            operations: &[],
        };

        let plan = cycle
            .calculer(&entree)
            .unwrap_or_else(|erreur| panic!("calcul : {erreur}"));
        assert!(plan.est_vide());
        assert!(plan.cibles().is_empty());
        assert!(plan.memoire_apres().instances().is_empty());
    }

    #[test]
    fn plan_consomme_rend_configs_cibles_et_memoire_apres() {
        let mut cibles = EtatEquipements::new();
        cibles.insert("r1".to_owned(), ArbreDonnees::nouveau(schema_config()));
        let memoire = MemoireService::nouvelle();
        let plan = PlanService::depuis_parties(
            Vec::new(),
            BTreeMap::new(),
            cibles,
            memoire,
            false,
            Vec::new(),
            BTreeMap::new(),
        );

        let (cibles, memoire) = plan.into_parties();

        assert_eq!(
            cibles.keys().map(String::as_str).collect::<Vec<_>>(),
            ["r1"]
        );
        assert!(memoire.instances().is_empty());
    }

    #[test]
    fn calcul_refuse_une_instance_inconnue_avant_le_point_de_service() {
        let cycle = CycleServices::nouveau(
            Arc::new(RegistreServicePoint::nouveau()),
            Arc::new(SchemasVides),
        );
        let donnees = ArbreDonnees::nouveau(Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .unwrap_or_else(|erreur| panic!("schéma vide invalide : {erreur}")),
        ));
        let operation = OperationService::Supprimer {
            instance: id("/unit:service[name='absent']"),
        };
        let configs = EtatEquipements::new();
        let memoire = MemoireService::nouvelle();
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &[operation],
        };

        assert!(matches!(
            cycle.calculer(&entree),
            Err(ErreurService::InstanceInconnue { .. })
        ));
    }

    #[test]
    fn ecritures_de_deux_instances_sur_un_equipement_sont_signalees() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let mut memoire = MemoireService::nouvelle();
        let mut configs = EtatEquipements::new();
        configs.insert("r1".to_owned(), ArbreDonnees::nouveau(schema_config()));
        let effets_a = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin("/unit:config/unit:value"),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("a".to_owned())),
            insertion: None,
        }]);
        let effets_b = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin("/unit:config/unit:value"),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("b".to_owned())),
            insertion: None,
        }]);
        assert!(
            memoire
                .enregistrer(&instance_a, &mut configs, &effets_a)
                .is_ok()
        );
        assert!(
            memoire
                .enregistrer(&instance_b, &mut configs, &effets_b)
                .is_ok()
        );
        let feuilles_ecrites = BTreeSet::from([
            (
                instance_a.clone(),
                "r1".to_owned(),
                chemin("/unit:config/unit:value"),
            ),
            (
                instance_b.clone(),
                "r1".to_owned(),
                chemin("/unit:config/unit:value"),
            ),
        ]);
        let avertissements = avertissements_ecriture(&feuilles_ecrites, &memoire)
            .unwrap_or_else(|erreur| panic!("avertissements : {erreur}"));
        assert_eq!(avertissements.len(), 1);
        assert!(matches!(
            &avertissements[0],
            AvertissementService::EcritureConcurrente { equipement, instances, .. }
                if equipement == "r1" && instances == &[id("/unit:service[name='a']"), id("/unit:service[name='b']")]
        ));
    }

    #[test]
    fn ecriture_egale_a_l_origine_est_journalisee_pour_l_avertissement() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let cible = chemin("/unit:config/unit:value");
        let mut configs = EtatEquipements::new();
        let mut config = ArbreDonnees::nouveau(schema_config());
        config
            .definir_feuille(&cible, Valeur::Chaine("origine".to_owned()))
            .unwrap_or_else(|erreur| panic!("config initiale : {erreur}"));
        configs.insert("r1".to_owned(), config);
        let mut memoire = MemoireService::nouvelle();
        let meme_origine = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: cible.clone(),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("origine".to_owned())),
            insertion: None,
        }]);
        let autre_valeur = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: cible.clone(),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("autre".to_owned())),
            insertion: None,
        }]);
        memoire
            .enregistrer(&instance_a, &mut configs, &meme_origine)
            .unwrap_or_else(|erreur| panic!("écriture origine : {erreur}"));
        memoire
            .enregistrer(&instance_b, &mut configs, &autre_valeur)
            .unwrap_or_else(|erreur| panic!("écriture concurrente : {erreur}"));

        let candidats = BTreeSet::from([(instance_a.clone(), "r1".to_owned(), cible)]);
        let avertissements = avertissements_ecriture(&candidats, &memoire)
            .unwrap_or_else(|erreur| panic!("avertissement : {erreur}"));
        assert_eq!(avertissements.len(), 1);
        assert!(matches!(
            &avertissements[0],
            AvertissementService::EcritureConcurrente { instances, .. }
                if instances == &[instance_a, instance_b]
        ));
    }

    #[test]
    fn diagnostics_plan_et_entree_exposent_les_metadonnees_sans_valeurs() {
        let operations = vec![OperationService::Supprimer {
            instance: id("/unit:service[name='a']"),
        }];
        let entree = EntreeCycle {
            donnees: &ArbreDonnees::nouveau(Arc::new(
                nos_yang::contexte::ConstructeurContexte::nouveau()
                    .compiler()
                    .unwrap_or_else(|erreur| panic!("schéma vide invalide : {erreur}")),
            )),
            configs: &EtatEquipements::new(),
            memoire: &MemoireService::nouvelle(),
            operations: &operations,
        };
        assert!(format!("{entree:?}").contains("operations: 1"));

        let plan = PlanService::depuis_parties(
            operations,
            BTreeMap::new(),
            EtatEquipements::new(),
            MemoireService::nouvelle(),
            false,
            Vec::new(),
            BTreeMap::new(),
        );
        assert!(format!("{plan:?}").contains("operations: 1"));
        assert_eq!(
            plan.instances_modifiees(),
            BTreeSet::from([id("/unit:service[name='a']")])
        );
        assert!(plan.donnees_instances().is_empty());
        assert!(plan.differences().is_empty());
        assert!(plan.cibles().is_empty());
        assert!(!plan.memoire_modifiee());
        assert!(plan.avertissements().is_empty());
        assert!(plan.est_vide());
    }

    #[test]
    fn depassement_du_nombre_d_operations_est_refuse_avant_le_tri() {
        let cycle = CycleServices::nouveau(
            Arc::new(RegistreServicePoint::nouveau()),
            Arc::new(SchemasVides),
        );
        let donnees = ArbreDonnees::nouveau(Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .unwrap_or_else(|erreur| panic!("schéma vide invalide : {erreur}")),
        ));
        let configs = EtatEquipements::new();
        let memoire = MemoireService::nouvelle();
        let operations = vec![
            OperationService::Supprimer {
                instance: id("/unit:service[name='a']"),
            };
            LIMITE_OPERATIONS + 1
        ];
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        };
        assert!(matches!(
            cycle.calculer(&entree),
            Err(ErreurService::LimiteDepassee {
                limite: crate::erreurs::LimiteTemplate::Operations
            })
        ));
    }

    #[test]
    fn restauration_refuse_un_schema_d_equipement_absent() {
        let instance = id("/unit:service[name='a']");
        let mut memoire = MemoireService::nouvelle();
        let mut configs = EtatEquipements::new();
        configs.insert("r1".to_owned(), ArbreDonnees::nouveau(schema_config()));
        let effets = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin("/unit:config/unit:value"),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("persisté".to_owned())),
            insertion: None,
        }]);
        assert!(
            memoire
                .enregistrer(&instance, &mut configs, &effets)
                .is_ok()
        );
        configs.clear();
        let schemas: Arc<dyn FournisseurSchemas> = Arc::new(SchemasVides);
        assert!(matches!(
            preparer_configs_instance(
                &memoire,
                &instance,
                &EtatEquipements::new(),
                &mut configs,
                &mut BTreeSet::new(),
                &schemas,
            ),
            Err(ErreurService::SchemaEquipementAbsent { equipement }) if equipement == "r1"
        ));
    }

    #[test]
    fn mesurer_surcout_cycle_petite_modification_release() {
        let schema_config = schema_config();
        let schema_service = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(|constructeur| {
                    constructeur.ajouter_module_texte(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::contexte::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                .unwrap_or_else(|erreur| panic!("schéma de service invalide : {erreur}")),
        );
        let donnees = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &OptionsDecodage::default(),
        )
        .unwrap_or_else(|erreur| panic!("données de service invalides : {erreur}"));
        let registre = Arc::new(RegistreServicePoint::nouveau());
        registre
            .enregistrer("p", Implementation::Rappel(Arc::new(RappelMesure)))
            .unwrap_or_else(|erreur| panic!("enregistrement du rappel : {erreur}"));
        let schemas: Arc<dyn FournisseurSchemas> = Arc::new(SchemasUnEquipement(schema_config));
        let cycle = CycleServices::nouveau(registre, schemas);
        let mut configs = EtatEquipements::from([(
            "r1".to_owned(),
            ArbreDonnees::nouveau(Arc::new(
                nos_yang::contexte::ConstructeurContexte::nouveau()
                    .ajouter_module_texte(
                        "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                        nos_yang::contexte::FormatSource::Yang,
                    )
                    .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                    .unwrap_or_else(|erreur| panic!("schéma d’équipement invalide : {erreur}")),
            )),
        )]);
        let instance = id("/service:vpn[name='v1']");
        let mut memoire = MemoireService::nouvelle();
        let effets_avant = Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin("/unit:config/unit:value"),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("ancien".to_owned())),
            insertion: None,
        }]);
        memoire
            .enregistrer(&instance, &mut configs, &effets_avant)
            .unwrap_or_else(|erreur| panic!("initialisation de la mémoire de mesure : {erreur}"));
        let operations = [OperationService::Modifier {
            instance,
            point: "p".to_owned(),
        }];
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        };
        let repetitions = 1_000_u32;
        let debut = std::time::Instant::now();
        let mut derniere = None;
        for _ in 0..repetitions {
            derniere = Some(
                cycle
                    .calculer(&entree)
                    .unwrap_or_else(|erreur| panic!("calcul de mesure : {erreur}")),
            );
        }
        let temps_total = debut.elapsed();
        let plan = derniere.unwrap_or_else(|| panic!("aucun plan calculé"));
        assert_eq!(plan.operations().len(), 1);
        assert_eq!(
            plan.equipements_touches(),
            BTreeSet::from(["r1".to_owned()])
        );
        eprintln!(
            "WP316_COST repetitions={repetitions} operations_par_calcul={} equipements_touches={} total_ns={} ns_par_calcul={}",
            plan.operations().len(),
            plan.equipements_touches().len(),
            temps_total.as_nanos(),
            temps_total.as_nanos() / u128::from(repetitions),
        );
    }

    #[test]
    fn mesurer_cout_cycle_a_echelle_release() {
        let schema_config = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } leaf extra1 { type string; } leaf extra2 { type string; } leaf extra3 { type string; } leaf extra4 { type string; } } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                .unwrap_or_else(|erreur| panic!("schéma d’équipement invalide : {erreur}")),
        );
        let schema_service = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(|constructeur| {
                    constructeur.ajouter_module_texte(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::contexte::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::contexte::ConstructeurContexte::compiler)
                .unwrap_or_else(|erreur| panic!("schéma de service invalide : {erreur}")),
        );
        let donnees = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &OptionsDecodage::default(),
        )
        .unwrap_or_else(|erreur| panic!("données de service invalides : {erreur}"));
        let registre = Arc::new(RegistreServicePoint::nouveau());
        registre
            .enregistrer("p", Implementation::Rappel(Arc::new(RappelMesure)))
            .unwrap_or_else(|erreur| panic!("enregistrement du rappel : {erreur}"));
        let cycle = CycleServices::nouveau(
            registre,
            Arc::new(SchemasMesure(Arc::clone(&schema_config))),
        );
        let operation_id = id("/service:vpn[name='v1']");
        let operations = [OperationService::Modifier {
            instance: operation_id.clone(),
            point: "p".to_owned(),
        }];
        let champs = ["value", "extra1", "extra2", "extra3", "extra4"];

        for nombre_equipements in [1_usize, 200] {
            for nombre_instances in [1_000_usize, 20_000] {
                let mut configs = (0..nombre_equipements)
                    .map(|index| {
                        (
                            format!("r{}", index + 1),
                            ArbreDonnees::nouveau(Arc::clone(&schema_config)),
                        )
                    })
                    .collect::<EtatEquipements>();
                let mut memoire = MemoireService::nouvelle();
                for instance_index in 0..nombre_instances {
                    let instance = if instance_index == 0 {
                        operation_id.clone()
                    } else {
                        id(&format!(
                            "/service:vpn[name='instance-{instance_index:05}']"
                        ))
                    };
                    let equipement = if instance_index == 0 {
                        "r1".to_owned()
                    } else {
                        format!("r{}", instance_index % nombre_equipements + 1)
                    };
                    let effets = Effets::nouveau(
                        champs
                            .iter()
                            .enumerate()
                            .map(|(champ_index, champ)| EffetEquipement {
                                equipement: equipement.clone(),
                                chemin: chemin(&format!("/unit:config/unit:{champ}")),
                                operation: OperationTemplate::Fusion,
                                valeur: Some(Valeur::Chaine(format!(
                                    "instance-{instance_index:05}-valeur-{champ_index}"
                                ))),
                                insertion: None,
                            })
                            .collect(),
                    );
                    memoire
                        .enregistrer(&instance, &mut configs, &effets)
                        .unwrap_or_else(|erreur| {
                            panic!("initialisation mémoire de mesure : {erreur}")
                        });
                }

                let entree = EntreeCycle {
                    donnees: &donnees,
                    configs: &configs,
                    memoire: &memoire,
                    operations: &operations,
                };
                let repetitions = if nombre_instances == 20_000 {
                    30_u32
                } else {
                    100_u32
                };
                let mut moyennes = Vec::with_capacity(2);
                for execution in 1..=2 {
                    let debut = std::time::Instant::now();
                    let mut derniere = None;
                    for _ in 0..repetitions {
                        derniere = Some(
                            cycle
                                .calculer(&entree)
                                .unwrap_or_else(|erreur| panic!("calcul de mesure : {erreur}")),
                        );
                    }
                    let temps_total = debut.elapsed();
                    let plan = derniere.unwrap_or_else(|| panic!("aucun plan calculé"));
                    assert_eq!(plan.operations().len(), 1);
                    assert_eq!(
                        plan.equipements_touches(),
                        BTreeSet::from(["r1".to_owned()])
                    );
                    let moyenne_ns = temps_total.as_nanos() / u128::from(repetitions);
                    moyennes.push(moyenne_ns);
                    eprintln!(
                        "WP316_SCALE instances={nombre_instances} entrees_par_instance=5 configs_equipements={nombre_equipements} execution={execution} repetitions={repetitions} total_ns={} ns_par_calcul={moyenne_ns}",
                        temps_total.as_nanos(),
                    );
                }
                eprintln!(
                    "WP316_SCALE_SUMMARY instances={nombre_instances} configs_equipements={nombre_equipements} execution_1_ns_par_calcul={} execution_2_ns_par_calcul={}",
                    moyennes[0], moyennes[1],
                );
            }
        }
    }
}
