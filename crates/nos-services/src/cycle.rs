//! Cycle de vie d'un service : création, modification, suppression en une transaction (contrat de
//! WP302, corps de WP316).
//!
//! - [`CycleServices::compute`] est **pure** : ni connexion, ni magasin, ni horloge ;
//! - [`CycleServices::schedule`] construit la `Transaction` de `nos-txn` et la planifie, **sans
//!   connexion** ;
//! - [`CycleServices::apply`] applique, la mémoire de service entrant dans le même commit final du
//!   magasin que les configs (annexe de transaction, WP325).
//!
//! `nos-services` ne dépend pas de `nos-connect` : `TransactionContext<C: Connector>` ne peut pas
//! apparaître ici. [`TransactionExecutor`] est la petite porte que `nos-server` (WP323) réalise
//! au-dessus d'un `TransactionContext`. Déroulé de FASTMAP pas à pas : proposition §5.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::codec_xml::{EncodingOptions, encoder_xml};
use nos_data::diff::Difference;
use nos_data::diff::diff;
use nos_store::engine::DeviceId;
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    OptionsTransaction, PlanTransaction, TransactionReport, TransactionResult, Transaction,
};

use crate::errors::ServiceError;
use crate::memory::{
    AnnexesService, DevicesState, ServiceFreshness, IdInstance, ServiceMemory, MemoryStorage,
};
use crate::servicepoint::{Implementation, ServicePointRegistry};
use crate::template::OperationTemplate;
use crate::template::evaluation::{
    TemplateContext, DeviceEffect, SchemasProvider, TemplateLimits,
};

/// Limite maximale d'opérations acceptées par un calcul de cycle de service.
pub const OPERATIONS_LIMIT: usize = 1_000_000;

/// Une opération demandée sur une instance, avec son point de service.
///
/// ```
/// use nos_services::cycle::OperationService;
///
/// # fn exemple(i: nos_services::memory::IdInstance) {
/// let o = OperationService::Delete { instance: i };
/// assert!(matches!(o, OperationService::Delete { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationService {
    /// Crée l'instance (elle ne doit pas être dans la mémoire, elle doit être dans les données).
    Create {
        /// L'instance.
        instance: IdInstance,
        /// Son point de service.
        point: String,
    },
    /// Modifie l'instance (défaire, réévaluer).
    Modify {
        /// L'instance.
        instance: IdInstance,
        /// Son point de service.
        point: String,
    },
    /// Supprime l'instance (défaire).
    Delete {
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
            OperationService::Create { instance, .. }
            | OperationService::Modify { instance, .. }
            | OperationService::Delete { instance } => instance,
        }
    }
}

/// Entrée de `compute` : tout est emprunté, rien n'est modifié.
///
/// `data` : la vue de données de NSO **après** l'opération (instances de service, et
/// `/ncs:devices` projeté par WP311) ; `configs` : les copies gardées des équipements **avant**
/// l'opération (un équipement absent de la table est vu avec une config vide) ; `memory` : la mémoire
/// avant l'opération.
///
/// ```no_run
/// use nos_services::cycle::CycleEntry;
///
/// # fn exemple(d: &nos_data::tree::DataTree, c: &nos_services::memory::DevicesState, m: &nos_services::memory::ServiceMemory) {
/// let entry = CycleEntry { data: d, configs: c, memory: m, operations: &[] };
/// assert!(entry.operations.is_empty());
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct CycleEntry<'a> {
    /// Vue de données après l'opération.
    pub data: &'a DataTree,
    /// Configs gardées des équipements avant l'opération.
    pub configs: &'a DevicesState,
    /// Mémoire avant l'opération.
    pub memory: &'a ServiceMemory,
    /// Opérations demandées.
    pub operations: &'a [OperationService],
}

impl std::fmt::Debug for CycleEntry<'_> {
    /// Tailles seulement (jamais de valeur de config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntreeCycle")
            .field("noeuds_donnees", &self.data.size())
            .field("equipements", &self.configs.len())
            .field("instances", &self.memory.instances().len())
            .field("operations", &self.operations.len())
            .finish()
    }
}

/// Avertissement d'un calcul (jamais une erreur).
///
/// ```
/// use nos_services::cycle::ServiceWarning;
///
/// # fn exemple(c: nos_data::path::DataPath) {
/// let a = ServiceWarning::ConcurrentWrite { device: "r1".to_owned(), path: c, instances: vec![] };
/// assert!(matches!(a, ServiceWarning::ConcurrentWrite { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceWarning {
    /// Deux instances écrivent des valeurs différentes dans la même feuille : la dernière appliquée
    /// (ordre des `IdInstance`) l'emporte (`NSO-SERVICE-MODIFY-04`).
    ConcurrentWrite {
        /// Équipement.
        device: String,
        /// Feuille.
        path: nos_data::path::DataPath,
        /// Instances aux valeurs différentes, triées.
        instances: Vec<IdInstance>,
    },
}

/// Résultat de `compute` : ce que ferait la demande, sans rien avoir fait.
///
/// ```no_run
/// # fn exemple(p: &nos_services::cycle::PlanService) {
/// assert_eq!(p.is_empty(), p.touched_devices().is_empty());
/// # }
/// ```
#[derive(Clone)]
pub struct PlanService {
    operations: Vec<OperationService>,
    differences: BTreeMap<String, Difference>,
    targets: DevicesState,
    memory_after: ServiceMemory,
    memory_modified: bool,
    warnings: Vec<ServiceWarning>,
    data_instances: BTreeMap<IdInstance, String>,
}

impl PlanService {
    /// Construit un plan à partir de ses parties, sans contrôle (WP316 s'en sert ; les tests de mise en
    /// forme aussi). Invariant que l'appelant respecte : `targets` et `differences` ont les mêmes clés.
    /// Fonction écrite.
    pub fn from_parts(
        operations: Vec<OperationService>,
        differences: BTreeMap<String, Difference>,
        targets: DevicesState,
        memory_after: ServiceMemory,
        memory_modified: bool,
        warnings: Vec<ServiceWarning>,
        data_instances: BTreeMap<IdInstance, String>,
    ) -> PlanService {
        PlanService {
            operations,
            differences,
            targets,
            memory_after,
            memory_modified,
            warnings,
            data_instances,
        }
    }

    /// XML des données de chaque instance `Create` ou `Modify` du plan (sous-arbre de l'instance dans
    /// `entry.data`, encodé compact) : c'est le contenu des annexes de données de service.
    /// Fonction écrite.
    pub fn data_instances(&self) -> &BTreeMap<IdInstance, String> {
        &self.data_instances
    }

    /// Instances touchées par l'opération (celles de `operations()`) : ce sont les **seules** dont les
    /// annexes sont écrites. Fonction écrite.
    pub fn modified_instances(&self) -> BTreeSet<IdInstance> {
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
    pub fn targets(&self) -> &DevicesState {
        &self.targets
    }

    /// Mémoire après la demande. Fonction écrite.
    pub fn memory_after(&self) -> &ServiceMemory {
        &self.memory_after
    }

    /// `true` si la mémoire après la demande diffère de celle d'avant (même quand aucun équipement ne
    /// change : création identique à une instance existante). Fonction écrite.
    pub fn memory_modified(&self) -> bool {
        self.memory_modified
    }

    /// Équipements à différence non vide. Fonction écrite.
    pub fn touched_devices(&self) -> BTreeSet<String> {
        self.differences.keys().cloned().collect()
    }

    /// Opérations traitées, triées par instance. Fonction écrite.
    pub fn operations(&self) -> &[OperationService] {
        &self.operations
    }

    /// Avertissements, triés par (équipement, chemin). Fonction écrite.
    pub fn warnings(&self) -> &[ServiceWarning] {
        &self.warnings
    }

    /// `true` si aucun équipement n'a de différence (la mémoire peut tout de même changer). Fonction
    /// écrite.
    pub fn is_empty(&self) -> bool {
        self.differences.is_empty()
    }

    /// Consomme le plan et rend les configs cibles ainsi que la mémoire après le calcul.
    ///
    /// Cette extraction évite de cloner ces structures quand l'appelant doit les reprendre.
    pub fn into_parts(self) -> (DevicesState, ServiceMemory) {
        (self.targets, self.memory_after)
    }
}

impl std::fmt::Debug for PlanService {
    /// Tailles seulement (jamais de valeur de config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanService")
            .field("operations", &self.operations.len())
            .field("equipements", &self.differences.keys().collect::<Vec<_>>())
            .field("memoire_modifiee", &self.memory_modified)
            .field("avertissements", &self.warnings.len())
            .finish()
    }
}

/// Résultat de `apply`. L'appelant garde `memory` comme nouvelle mémoire.
///
/// ```no_run
/// # fn exemple(r: &nos_services::cycle::ServiceResult) {
/// println!("{}", r.memory.instances().len());
/// # }
/// ```
#[derive(Clone)]
pub struct ServiceResult {
    /// Issue de la transaction : `NothingToDo` (plan vide, mémoire inchangée : aucun appel) ; `WasApplied`
    /// (équipements, ou annexe seule : `version` du commit qui ne contient que les annexes).
    pub transaction: TransactionResult,
    /// Rapport de `nos-txn` : `None` pour `NothingToDo` ; `Some(report de write_annex_only)` pour une
    /// annexe seule (aucun équipement, un identifiant de transaction **neuf** tiré comme pour une
    /// transaction, `IdTransaction::new`, et le même que celui donné à `MemoryStorage::record`).
    pub report: Option<TransactionReport>,
    /// La mémoire après l'opération (celle qui est dans le commit).
    pub memory: ServiceMemory,
}

impl std::fmt::Debug for ServiceResult {
    /// Issue et tailles seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatService")
            .field("transaction", &self.transaction)
            .field("rapport", &self.report.is_some())
            .field("memoire", &self.memory)
            .finish()
    }
}

/// Porte vers `nos-txn` : `nos-server` la réalise au-dessus d'un `TransactionContext` (WP323). Les
/// futures sont `Send`.
///
/// ```no_run
/// use nos_services::cycle::TransactionExecutor;
///
/// # async fn exemple<X: TransactionExecutor>(x: &X, t: &nos_txn::transaction::Transaction, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memory::AnnexesService) -> Result<(), nos_txn::errors::TxnError> {
/// let plan = x.schedule(t, o, a)?;
/// println!("{}", plan.is_empty());
/// # Ok(()) }
/// ```
pub trait TransactionExecutor: Send + Sync {
    /// Garde des verrous fins d'instances (relâchés à sa destruction).
    type Guard: Send;

    /// Prend, **dans l'ordre trié**, les verrous fins `service:<point>/<instance>` de
    /// `CycleServices::lock_keys`, avant `compute` (deux opérations de service sur la même instance
    /// sont ainsi sérialisées). L'appelant garde la garde jusqu'à la fin de `apply`. Erreur :
    /// `Transaction(LockNotObtained | LockAlreadyHeld)`.
    fn lock_instances(
        &self,
        keys: &[String],
    ) -> impl Future<Output = Result<Self::Guard, ServiceError>> + Send;

    /// Planifie la transaction sans connexion. Les annexes sont ajoutées par
    /// `Transaction::write_annex` et `Transaction::remove_annex` ; `options` conserve les options
    /// ordinaires. La validation des clés et le refus `AnnexeEtConfirmation` se font ici, avant toute
    /// connexion.
    fn schedule(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, TxnError>;

    /// Applique la transaction. **Sous les verrous, avant d'écrire**, l'exécuteur vérifie la fraîcheur :
    /// la copie de chaque équipement et chaque annexe de mémoire lue par `compute` doivent avoir le
    /// numéro de commit de `freshness` (à la manière de `verify_freshness` de J2) ; sinon
    /// `ServiceConflict { element }` et **rien n'est écrit**. Les erreurs de `nos-txn` sont rangées en
    /// `Transaction(..)`.
    fn apply(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> impl Future<Output = Result<TransactionReport, ServiceError>> + Send;

    /// Commit qui ne contient que les annexes : aucune connexion, aucun marqueur, un seul commit du
    /// magasin, identifiant de transaction `id` (demande à M4, proposition §12). Même contrôle de
    /// fraîcheur des annexes de mémoire.
    fn write_annex_only(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> impl Future<Output = Result<TransactionReport, ServiceError>> + Send;
}

/// Orchestration des services : FASTMAP, planification, application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::cycle::CycleServices;
/// use nos_services::servicepoint::ServicePointRegistry;
///
/// # fn exemple(s: Arc<dyn nos_services::template::evaluation::SchemasProvider>) {
/// let cycle = CycleServices::new(Arc::new(ServicePointRegistry::new()), s);
/// # let _ = cycle;
/// # }
/// ```
pub struct CycleServices {
    _registry: Arc<ServicePointRegistry>,
    _schemas: Arc<dyn SchemasProvider>,
    limits: TemplateLimits,
}

impl CycleServices {
    /// Construit le cycle. Fonction écrite.
    pub fn new(
        registry: Arc<ServicePointRegistry>,
        schemas: Arc<dyn SchemasProvider>,
    ) -> CycleServices {
        CycleServices {
            _registry: registry,
            _schemas: schemas,
            limits: TemplateLimits::default(),
        }
    }

    /// Remplace les limites appliquées à chaque évaluation de template par ce cycle.
    /// Les limites par défaut restent celles de [`TemplateLimits::default`].
    pub fn with_limits(mut self, limits: TemplateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Clés des verrous fins `service:<point>/<instance>` à prendre (par
    /// `TransactionExecutor::lock_instances`) **avant** `compute`, triées, sans doublon. Le point
    /// est celui du **schéma** du nœud de l'instance (`service_point`, dans `data.schema()`), pas
    /// celui donné dans l'opération. Erreurs : `UnknownServicePoint` (le nœud n'a pas de point de
    /// service ; un `point` d'opération différent de celui du schéma est refusé de même). Pour
    /// `Delete`, si le nœud a disparu des données, le repli documenté est
    /// `service:unknown/<instance>` : le verrou reste fin à l'instance.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, d: &nos_data::tree::DataTree, o: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::errors::ServiceError> {
    /// let keys = c.lock_keys(d, o)?;
    /// println!("{}", keys.len());
    /// # Ok(()) }
    /// ```
    pub fn lock_keys(
        &self,
        data: &DataTree,
        operations: &[OperationService],
    ) -> Result<Vec<String>, ServiceError> {
        let mut keys = BTreeSet::new();
        for operation in operations {
            let instance = operation.instance();
            let point = match operation {
                OperationService::Delete { .. } => self
                    .point_schema(data, instance)
                    .unwrap_or_else(|_| "inconnu".to_owned()),
                OperationService::Create { .. } | OperationService::Modify { .. } => {
                    self.point_schema(data, instance)?
                }
            };
            if let OperationService::Create { point: request, .. }
            | OperationService::Modify { point: request, .. } = operation
                && request != &point
            {
                return Err(ServiceError::UnknownServicePoint {
                    point: request.clone(),
                });
            }
            keys.insert(format!("service:{point}/{}", instance.text()));
        }
        Ok(keys.into_iter().collect())
    }

    fn point_schema(
        &self,
        data: &DataTree,
        instance: &IdInstance,
    ) -> Result<String, ServiceError> {
        let path = instance.path()?;
        let Some(first_one) = path.steps().first() else {
            return Err(ServiceError::UnknownServicePoint {
                point: instance.text().to_owned(),
            });
        };
        let Some(mut previous_module) = first_one.module.as_deref() else {
            return Err(ServiceError::UnknownServicePoint {
                point: instance.text().to_owned(),
            });
        };
        let mut schema_path = String::new();
        for (index, step) in path.steps().iter().enumerate() {
            let module = step.module.as_deref().unwrap_or(previous_module);
            schema_path.push('/');
            if index == 0 || module != previous_module {
                schema_path.push_str(module);
                schema_path.push(':');
            }
            schema_path.push_str(&step.name);
            previous_module = module;
        }
        let schema = data
            .schema()
            .node(&schema_path)
            .ok()
            .and_then(|node| node.service_point())
            .filter(|point| !point.is_empty())
            .ok_or_else(|| ServiceError::UnknownServicePoint {
                point: instance.text().to_owned(),
            })?;
        Ok(schema)
    }

    /// Calcule la demande (FASTMAP, proposition §5.2). **Pure** : n'écrit rien, ne se connecte à rien,
    /// ne lit pas l'heure ; `entry` n'est pas modifiée. Le plan ne garde que les équipements à
    /// différence non vide.
    ///
    /// # Erreurs
    ///
    /// En trois phases, la **première** erreur de la phase la plus précoce est rendue, rien n'est
    /// gardé :
    /// 1. `LimitExceeded { Operations }`, puis `OperationsConflict` (une instance nommée plusieurs
    ///    fois ; la plus petite instance fautive) ;
    /// 2. opérations triées par instance : `InstanceAlreadyExisting` (`Create` d'une instance déjà dans la
    ///    mémoire), `InstanceUnknown` (`Modify` ou `Delete` hors mémoire ; `Create` ou `Modify`
    ///    d'une instance absente de `data`), `UnknownServicePoint` ;
    /// 3. opérations triées : `Template(..)` (dont `UnknownDevice` rendu en
    ///    `AbsentDeviceSchema`), `CallbackFailed` (ou l'erreur du rappel), `AbsentDeviceSchema`,
    ///    `Data`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn exemple(c: &CycleServices, e: &CycleEntry<'_>) -> Result<(), nos_services::errors::ServiceError> {
    /// let plan = c.compute(e)?;
    /// println!("{:?}", plan.touched_devices());
    /// # Ok(()) }
    /// ```
    pub fn compute(&self, entry: &CycleEntry<'_>) -> Result<PlanService, ServiceError> {
        if entry.operations.len() > OPERATIONS_LIMIT {
            return Err(ServiceError::LimitExceeded {
                limit: crate::errors::TemplateLimit::Operations,
            });
        }
        let mut operations = entry.operations.to_vec();
        operations.sort_by(|a, b| a.instance().cmp(b.instance()));
        for pair in operations.windows(2) {
            if pair[0].instance() == pair[1].instance() {
                return Err(ServiceError::OperationsConflict {
                    instance: pair[0].instance().clone(),
                });
            }
        }

        for operation in &operations {
            let instance = operation.instance();
            match operation {
                OperationService::Create { .. } => {
                    if entry.memory.contains(instance) {
                        return Err(ServiceError::InstanceAlreadyExisting {
                            instance: instance.clone(),
                        });
                    }
                    if entry.data.obtain(&instance.path()?).is_none() {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Modify { .. } => {
                    if !entry.memory.contains(instance)
                        || entry.data.obtain(&instance.path()?).is_none()
                    {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
                OperationService::Delete { .. } => {
                    if !entry.memory.contains(instance) {
                        return Err(ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        });
                    }
                }
            }
            if let OperationService::Create { point, .. }
            | OperationService::Modify { point, .. } = operation
            {
                let point_schema = self.point_schema(entry.data, instance)?;
                self._registry.obtain(&point_schema)?;
                if point != &point_schema {
                    return Err(ServiceError::UnknownServicePoint {
                        point: point.clone(),
                    });
                }
            }
        }

        let mut configs = DevicesState::new();
        let mut memory = entry.memory.clone();
        let mut data_instances = BTreeMap::new();
        let mut touched_devices = BTreeSet::new();
        let mut leaves_written = BTreeSet::new();
        for operation in &operations {
            let instance = operation.instance();
            match operation {
                OperationService::Delete { .. } => {
                    prepare_instance_configs(
                        &memory,
                        instance,
                        entry.configs,
                        &mut configs,
                        &mut touched_devices,
                        &self._schemas,
                    )?;
                    memory.inverse(instance, &mut configs)?;
                }
                OperationService::Create { point, .. }
                | OperationService::Modify { point, .. } => {
                    if matches!(operation, OperationService::Modify { .. }) {
                        prepare_instance_configs(
                            &memory,
                            instance,
                            entry.configs,
                            &mut configs,
                            &mut touched_devices,
                            &self._schemas,
                        )?;
                        memory.inverse(instance, &mut configs)?;
                    }
                    let path = instance.path()?;
                    let implementation = self._registry.obtain(point)?;
                    let context = TemplateContext::new(
                        entry.data,
                        path.clone(),
                        Arc::clone(&self._schemas),
                    )
                    .with_configs(&configs)
                    .with_limits(self.limits);
                    let effects = match implementation {
                        Implementation::OnlyTemplate(template) => template
                            .apply(&context)
                            .map_err(|error| match error {
                                crate::errors::TemplateError::UnknownDevice {
                                    device,
                                    ..
                                } => ServiceError::AbsentDeviceSchema { device },
                                other => ServiceError::Template(Box::new(other)),
                            })?,
                        Implementation::Callback(callback) => callback.create(&context)?,
                    };
                    for effect in effects.effects_of_plan() {
                        leaves_written.insert((
                            instance.clone(),
                            effect.device.clone(),
                            effect.path.clone(),
                        ));
                        touched_devices.insert(effect.device.clone());
                        initialize_config(
                            &effect.device,
                            entry.configs,
                            &mut configs,
                            &self._schemas,
                        )?;
                    }
                    for effect in effects.effects_before_memory() {
                        apply_effect_out_of_memory(effect, &mut configs)?;
                    }
                    memory.record(instance, &mut configs, &effects)?;
                    for effect in effects.effects_after_memory() {
                        apply_effect_out_of_memory(effect, &mut configs)?;
                    }
                    let data = entry.data.extract(&[path]);
                    data_instances.insert(
                        instance.clone(),
                        encoder_xml(&data, &EncodingOptions::default()),
                    );
                }
            }
        }

        let mut differences = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for device in touched_devices {
            let Some(after) = configs.get(&device) else {
                continue;
            };
            let empty_config;
            let prior = if let Some(prior) = entry.configs.get(&device) {
                prior
            } else {
                let schema = self._schemas.schema(&device).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: device.clone(),
                    }
                })?;
                empty_config = DataTree::new(schema);
                &empty_config
            };
            let difference = diff(prior, after).map_err(|e| ServiceError::Data(Box::new(e)))?;
            if !difference.is_empty() {
                differences.insert(device.clone(), difference);
                if let Some(target) = configs.remove(&device) {
                    targets.insert(device, target);
                }
            }
        }
        let warnings = warnings_write(&leaves_written, &memory)?;
        let mut memory_modified = false;
        for operation in &operations {
            let instance = operation.instance();
            let prior = entry
                .memory
                .contains(instance)
                .then(|| entry.memory.instance_bytes(instance))
                .transpose()?;
            let after = memory
                .contains(instance)
                .then(|| memory.instance_bytes(instance))
                .transpose()?;
            if prior != after {
                memory_modified = true;
                break;
            }
        }
        Ok(PlanService::from_parts(
            operations,
            differences,
            targets,
            memory,
            memory_modified,
            warnings,
            data_instances,
        ))
    }

    /// Construit la `Transaction` du plan : une `ModificationTarget::Wanted` par équipement de
    /// `plan.targets()`. Erreur : `InvalidDevice` (nom refusé par `DeviceId`).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_services::cycle::CycleServices, p: &nos_services::cycle::PlanService) -> Result<(), nos_services::errors::ServiceError> {
    /// let _t = c.build_transaction(p)?;
    /// # Ok(()) }
    /// ```
    pub fn build_transaction(&self, plan: &PlanService) -> Result<Transaction, ServiceError> {
        let mut transaction = Transaction::new_value();
        for (name, target) in plan.targets() {
            let device =
                DeviceId::new(name).map_err(|e| ServiceError::InvalidDevice {
                    device: name.clone(),
                    reason: e.to_string(),
                })?;
            transaction
                .modify(device, ModificationTarget::Wanted(target.clone()))
                .map_err(|e| ServiceError::Transaction(Box::new(e)))?;
        }
        Ok(transaction)
    }

    /// Planifie le plan avec `nos-txn` : **aucune connexion**. `options` porte **déjà** `annexes`
    /// (`plan_annexes`) : clés validées et refus `AnnexeEtConfirmation` avant toute connexion. L'empreinte
    /// du `PlanTransaction` ne dépend ni de l'identifiant de transaction ni des annexes : deux appels sur
    /// le même plan donnent la même empreinte et les mêmes charges.
    ///
    /// # Erreurs
    ///
    /// `InvalidDevice`, puis `Transaction(..)` : `EmptyTransaction` quand `plan.is_empty()` (l'appelant
    /// teste `is_empty` d'abord), `DeviceValidationDenied`, `DeviceNotSynchronized`…
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # fn exemple<X: TransactionExecutor>(c: &CycleServices, p: &PlanService, x: &X, o: &nos_txn::transaction::OptionsTransaction, a: &nos_services::memory::AnnexesService) -> Result<(), nos_services::errors::ServiceError> {
    /// let plan_tx = c.schedule(p, x, o, a)?;
    /// println!("{}", plan_tx.fingerprint);
    /// # Ok(()) }
    /// ```
    pub fn schedule<X: TransactionExecutor>(
        &self,
        plan: &PlanService,
        executor: &X,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ServiceError> {
        let mut transaction = self.build_transaction(plan)?;
        add_annexes(&mut transaction, annexes);
        executor
            .schedule(&transaction, options, annexes)
            .map_err(|e| ServiceError::Transaction(Box::new(e)))
    }

    /// Prépare les annexes, planifie, applique (proposition §5.3). Les verrous d'instances
    /// (`lock_keys`) sont déjà pris par l'appelant, avant `compute`. Ordre : plan vide et mémoire
    /// inchangée : `NothingToDo` ; identifiant de transaction (celui de la `Transaction`, ou un
    /// `IdTransaction::new()` pour une annexe seule) ; `storage.record` (refus :
    /// `MemoryStorage`, **avant** toute connexion) ; planification avec les annexes ; application avec
    /// `options` telles que données (l'empreinte attendue par l'utilisateur y est) et `freshness` (copies
    /// et annexes lues par `compute`, vérifiées sous les verrous : `ServiceConflict`, rien d'écrit). Plan
    /// vide et mémoire changée : `write_annex_only`. Un échec n'écrit aucune annexe.
    ///
    /// # Erreurs
    ///
    /// `InvalidDevice`, `MemoryStorage`, `LimitExceeded { MemorySize }`, `ServiceConflict`,
    /// `Transaction(..)`.
    ///
    /// ```no_run
    /// # use nos_services::cycle::*;
    /// # use nos_services::memory::{ServiceFreshness, MemoryStorage};
    /// # async fn exemple<X: TransactionExecutor, S: MemoryStorage>(c: &CycleServices, p: &PlanService, x: &X, s: &S, f: &ServiceFreshness) -> Result<(), nos_services::errors::ServiceError> {
    /// let options = nos_txn::transaction::OptionsTransaction::new_items("alice", "creation vpn");
    /// let outcome = c.apply(p, x, options, s, f).await?;
    /// println!("{:?}", outcome.transaction);
    /// # Ok(()) }
    /// ```
    pub async fn apply<X: TransactionExecutor, S: MemoryStorage>(
        &self,
        plan: &PlanService,
        executor: &X,
        options: OptionsTransaction,
        storage: &S,
        freshness: &ServiceFreshness,
    ) -> Result<ServiceResult, ServiceError> {
        if plan.is_empty() && !plan.memory_modified() {
            return Ok(ServiceResult {
                transaction: TransactionResult::NothingToDo,
                report: None,
                memory: plan.memory_after().clone(),
            });
        }
        let mut transaction = self.build_transaction(plan)?;
        let id = transaction.id();
        let annexes = storage.record(plan, &id).await?;
        add_annexes(&mut transaction, &annexes);
        let outcome = if plan.is_empty() {
            let report = executor
                .write_annex_only(id, &options, &annexes, freshness)
                .await?;
            (report.outcome.clone(), Some(report))
        } else {
            let plan_transaction = executor
                .schedule(&transaction, &options, &annexes)
                .map_err(|e| ServiceError::Transaction(Box::new(e)))?;
            let mut options = options;
            if options.fingerprint_expected.is_none() {
                options.fingerprint_expected = Some(plan_transaction.fingerprint);
            }
            let report = executor
                .apply(
                    &transaction,
                    &plan_transaction,
                    &options,
                    &annexes,
                    freshness,
                )
                .await?;
            (report.outcome.clone(), Some(report))
        };
        Ok(ServiceResult {
            transaction: outcome.0,
            report: outcome.1,
            memory: plan.memory_after().clone(),
        })
    }
}

fn apply_effect_out_of_memory(
    effect: &DeviceEffect,
    configs: &mut DevicesState,
) -> Result<(), ServiceError> {
    let Some(config) = configs.get_mut(&effect.device) else {
        return Err(ServiceError::AbsentDeviceSchema {
            device: effect.device.clone(),
        });
    };
    match effect.operation {
        OperationTemplate::Deletion => {
            config
                .delete(&effect.path)
                .map_err(|e| ServiceError::Data(Box::new(e)))?;
        }
        OperationTemplate::Creation
        | OperationTemplate::WithoutCreation
        | OperationTemplate::Merge
        | OperationTemplate::Replacement => {
            if let Some(value) = &effect.value {
                config
                    .define_leaf(&effect.path, value.clone())
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            } else {
                config
                    .create(&effect.path)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
        }
    }
    Ok(())
}

fn add_annexes(transaction: &mut Transaction, annexes: &AnnexesService) {
    for annex in &annexes.writes {
        transaction.write_annex(&annex.key, annex.bytes.clone());
    }
    for key in &annexes.removals {
        transaction.remove_annex(key);
    }
}

fn prepare_instance_configs(
    memory: &ServiceMemory,
    instance: &IdInstance,
    configs_source: &DevicesState,
    configs: &mut DevicesState,
    devices: &mut BTreeSet<String>,
    schemas: &Arc<dyn SchemasProvider>,
) -> Result<(), ServiceError> {
    for device in memory.device_instances(instance)? {
        devices.insert(device.clone());
        initialize_config(&device, configs_source, configs, schemas)?;
    }
    Ok(())
}

fn initialize_config(
    device: &str,
    configs_source: &DevicesState,
    configs: &mut DevicesState,
    schemas: &Arc<dyn SchemasProvider>,
) -> Result<(), ServiceError> {
    if configs.contains_key(device) {
        return Ok(());
    }
    let copy = if let Some(config) = configs_source.get(device) {
        config.clone()
    } else {
        let schema =
            schemas
                .schema(device)
                .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                    device: device.to_owned(),
                })?;
        DataTree::new(schema)
    };
    configs.insert(device.to_owned(), copy);
    Ok(())
}

fn warnings_write(
    leaves_written: &BTreeSet<(IdInstance, String, nos_data::path::DataPath)>,
    memory: &ServiceMemory,
) -> Result<Vec<ServiceWarning>, ServiceError> {
    let mut writes = BTreeMap::<
        (String, nos_data::path::DataPath),
        BTreeMap<IdInstance, Option<nos_data::value::DataValue>>,
    >::new();
    let mut operated = BTreeSet::new();
    for (instance, device, path) in leaves_written {
        operated.insert(instance.clone());
        for value in memory.log_written_values(instance, device, path)? {
            writes
                .entry((device.clone(), path.clone()))
                .or_default()
                .insert(instance.clone(), value);
        }
    }
    let written_nodes = writes.keys().cloned().collect::<Vec<_>>();
    for (device, path) in written_nodes {
        for instance in memory.writer_instances(&device, &path) {
            if writes
                .get(&(device.clone(), path.clone()))
                .is_some_and(|values| values.contains_key(&instance))
            {
                continue;
            }
            for value in memory.log_written_values(&instance, &device, &path)? {
                writes
                    .entry((device.clone(), path.clone()))
                    .or_default()
                    .insert(instance.clone(), value);
            }
        }
    }
    Ok(writes
        .into_iter()
        .filter_map(|((device, path), values)| {
            let distinct = values.values().collect::<BTreeSet<_>>();
            let contains_operation = values.keys().any(|instance| operated.contains(instance));
            (distinct.len() > 1 && contains_operation).then(|| {
                ServiceWarning::ConcurrentWrite {
                    device,
                    path,
                    instances: values.keys().cloned().collect(),
                }
            })
        })
        .collect())
}

/// Garde de compilation : `Send + Sync`.
const fn verify_send_sync<T: Send + Sync>() {}
const _: () = {
    verify_send_sync::<CycleServices>();
    verify_send_sync::<PlanService>();
    verify_send_sync::<OperationService>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::DevicesState;
    use crate::servicepoint::ServiceCallback;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::{DeviceEffect, Effects};
    use nos_data::path::DataPath;
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_data::value::DataValue;

    struct EmptySchemas;

    impl SchemasProvider for EmptySchemas {
        fn schema(&self, _device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            None
        }

        fn profile(&self, _device: &str) -> Option<String> {
            None
        }

        fn devices(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct SingleDeviceSchemas(Arc<nos_yang::context::YangContext>);

    impl SchemasProvider for SingleDeviceSchemas {
        fn schema(&self, device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            (device == "r1").then(|| Arc::clone(&self.0))
        }

        fn profile(&self, device: &str) -> Option<String> {
            (device == "r1").then(|| "test".to_owned())
        }

        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    struct MeasureSchemas(Arc<nos_yang::context::YangContext>);

    impl SchemasProvider for MeasureSchemas {
        fn schema(&self, device: &str) -> Option<Arc<nos_yang::context::YangContext>> {
            device.starts_with('r').then(|| Arc::clone(&self.0))
        }

        fn profile(&self, device: &str) -> Option<String> {
            device.starts_with('r').then(|| "mesure".to_owned())
        }

        fn devices(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct MeasureCallback;

    impl ServiceCallback for MeasureCallback {
        fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
            Ok(Effects::new(vec![DeviceEffect {
                device: "r1".to_owned(),
                path: path("/unit:config/unit:value"),
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain("nouveau".to_owned())),
                insertion: None,
            }]))
        }
    }

    struct CallbackWithLimits(TemplateLimits);

    impl ServiceCallback for CallbackWithLimits {
        fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
            assert_eq!(context.limits(), self.0);
            MeasureCallback.create(context)
        }
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|error| panic!("chemin invalide : {error}"))
    }

    fn id(text: &str) -> IdInstance {
        IdInstance::from_path(&path(text))
    }

    fn schema_config() -> Arc<nos_yang::context::YangContext> {
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("schéma invalide : {error}")),
        )
    }

    #[test]
    fn instance_under_container_resolved_for_calculation_and_lock() {
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } container services { list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("schéma imbriqué invalide : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<services xmlns=\"urn:service\"><vpn><name>v1</name></vpn></services>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("données imbriquées invalides : {error}"));
        let instance = id("/service:services/service:vpn[name='v1']");
        let registry = Arc::new(ServicePointRegistry::new());
        let limits = TemplateLimits {
            depth: 12,
            iterations: 34,
            effects: 56,
        };
        registry
            .record(
                "p",
                Implementation::Callback(Arc::new(CallbackWithLimits(limits))),
            )
            .unwrap_or_else(|error| panic!("enregistrement du rappel : {error}"));
        let schemas: Arc<dyn SchemasProvider> = Arc::new(SingleDeviceSchemas(schema_config()));
        let cycle = CycleServices::new(registry, schemas).with_limits(limits);
        let operations = [OperationService::Create {
            instance: instance.clone(),
            point: "p".to_owned(),
        }];

        let keys = cycle
            .lock_keys(&data, &operations)
            .unwrap_or_else(|error| panic!("clés de verrou : {error}"));
        assert_eq!(keys, vec![format!("service:p/{}", instance.text())]);
        let entry = CycleEntry {
            data: &data,
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &operations,
        };
        let plan = cycle
            .compute(&entry)
            .unwrap_or_else(|error| panic!("calcul imbriqué : {error}"));
        assert_eq!(
            plan.touched_devices(),
            BTreeSet::from(["r1".to_owned()])
        );
        assert_eq!(plan.data_instances().len(), 1);
    }

    #[test]
    fn computation_without_operation_touches_no_device() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("schéma vide invalide : {error}")),
        ));
        let entry = CycleEntry {
            data: &data,
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &[],
        };

        let plan = cycle
            .compute(&entry)
            .unwrap_or_else(|error| panic!("calcul : {error}"));
        assert!(plan.is_empty());
        assert!(plan.targets().is_empty());
        assert!(plan.memory_after().instances().is_empty());
    }

    #[test]
    fn plan_consumed_returns_target_configs_and_memory_after() {
        let mut targets = DevicesState::new();
        targets.insert("r1".to_owned(), DataTree::new(schema_config()));
        let memory = ServiceMemory::new_value();
        let plan = PlanService::from_parts(
            Vec::new(),
            BTreeMap::new(),
            targets,
            memory,
            false,
            Vec::new(),
            BTreeMap::new(),
        );

        let (targets, memory) = plan.into_parts();

        assert_eq!(
            targets.keys().map(String::as_str).collect::<Vec<_>>(),
            ["r1"]
        );
        assert!(memory.instances().is_empty());
    }

    #[test]
    fn computation_refuses_unknown_instance_before_service_point() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("schéma vide invalide : {error}")),
        ));
        let operation = OperationService::Delete {
            instance: id("/unit:service[name='absent']"),
        };
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[operation],
        };

        assert!(matches!(
            cycle.compute(&entry),
            Err(ServiceError::InstanceUnknown { .. })
        ));
    }

    #[test]
    fn writes_of_two_instances_on_device_are_signaled() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let mut memory = ServiceMemory::new_value();
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), DataTree::new(schema_config()));
        let effects_a = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("a".to_owned())),
            insertion: None,
        }]);
        let effects_b = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("b".to_owned())),
            insertion: None,
        }]);
        assert!(
            memory
                .record(&instance_a, &mut configs, &effects_a)
                .is_ok()
        );
        assert!(
            memory
                .record(&instance_b, &mut configs, &effects_b)
                .is_ok()
        );
        let leaves_written = BTreeSet::from([
            (
                instance_a.clone(),
                "r1".to_owned(),
                path("/unit:config/unit:value"),
            ),
            (
                instance_b.clone(),
                "r1".to_owned(),
                path("/unit:config/unit:value"),
            ),
        ]);
        let warnings = warnings_write(&leaves_written, &memory)
            .unwrap_or_else(|error| panic!("avertissements : {error}"));
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            &warnings[0],
            ServiceWarning::ConcurrentWrite { device, instances, .. }
                if device == "r1" && instances == &[id("/unit:service[name='a']"), id("/unit:service[name='b']")]
        ));
    }

    #[test]
    fn writing_equal_to_origin_is_logged_for_warning() {
        let instance_a = id("/unit:service[name='a']");
        let instance_b = id("/unit:service[name='b']");
        let target = path("/unit:config/unit:value");
        let mut configs = DevicesState::new();
        let mut config = DataTree::new(schema_config());
        config
            .define_leaf(&target, DataValue::Chain("origine".to_owned()))
            .unwrap_or_else(|error| panic!("config initiale : {error}"));
        configs.insert("r1".to_owned(), config);
        let mut memory = ServiceMemory::new_value();
        let same_origin = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: target.clone(),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("origine".to_owned())),
            insertion: None,
        }]);
        let other_value = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: target.clone(),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("autre".to_owned())),
            insertion: None,
        }]);
        memory
            .record(&instance_a, &mut configs, &same_origin)
            .unwrap_or_else(|error| panic!("écriture origine : {error}"));
        memory
            .record(&instance_b, &mut configs, &other_value)
            .unwrap_or_else(|error| panic!("écriture concurrente : {error}"));

        let candidates = BTreeSet::from([(instance_a.clone(), "r1".to_owned(), target)]);
        let warnings = warnings_write(&candidates, &memory)
            .unwrap_or_else(|error| panic!("avertissement : {error}"));
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            &warnings[0],
            ServiceWarning::ConcurrentWrite { instances, .. }
                if instances == &[instance_a, instance_b]
        ));
    }

    #[test]
    fn diagnostics_plan_and_entry_expose_metadata_without_values() {
        let operations = vec![OperationService::Delete {
            instance: id("/unit:service[name='a']"),
        }];
        let entry = CycleEntry {
            data: &DataTree::new(Arc::new(
                nos_yang::context::ContextBuilder::new()
                    .compile()
                    .unwrap_or_else(|error| panic!("schéma vide invalide : {error}")),
            )),
            configs: &DevicesState::new(),
            memory: &ServiceMemory::new_value(),
            operations: &operations,
        };
        assert!(format!("{entry:?}").contains("operations: 1"));

        let plan = PlanService::from_parts(
            operations,
            BTreeMap::new(),
            DevicesState::new(),
            ServiceMemory::new_value(),
            false,
            Vec::new(),
            BTreeMap::new(),
        );
        assert!(format!("{plan:?}").contains("operations: 1"));
        assert_eq!(
            plan.modified_instances(),
            BTreeSet::from([id("/unit:service[name='a']")])
        );
        assert!(plan.data_instances().is_empty());
        assert!(plan.differences().is_empty());
        assert!(plan.targets().is_empty());
        assert!(!plan.memory_modified());
        assert!(plan.warnings().is_empty());
        assert!(plan.is_empty());
    }

    #[test]
    fn excess_operation_count_refused_before_sort() {
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(EmptySchemas),
        );
        let data = DataTree::new(Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .unwrap_or_else(|error| panic!("schéma vide invalide : {error}")),
        ));
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let operations = vec![
            OperationService::Delete {
                instance: id("/unit:service[name='a']"),
            };
            OPERATIONS_LIMIT + 1
        ];
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        };
        assert!(matches!(
            cycle.compute(&entry),
            Err(ServiceError::LimitExceeded {
                limit: crate::errors::TemplateLimit::Operations
            })
        ));
    }

    #[test]
    fn restoration_refuses_absent_device_schema() {
        let instance = id("/unit:service[name='a']");
        let mut memory = ServiceMemory::new_value();
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), DataTree::new(schema_config()));
        let effects = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("persisté".to_owned())),
            insertion: None,
        }]);
        assert!(
            memory
                .record(&instance, &mut configs, &effects)
                .is_ok()
        );
        configs.clear();
        let schemas: Arc<dyn SchemasProvider> = Arc::new(EmptySchemas);
        assert!(matches!(
            prepare_instance_configs(
                &memory,
                &instance,
                &DevicesState::new(),
                &mut configs,
                &mut BTreeSet::new(),
                &schemas,
            ),
            Err(ServiceError::AbsentDeviceSchema { device }) if device == "r1"
        ));
    }

    #[test]
    fn measure_cycle_overhead_small_change_release() {
        let schema_config = schema_config();
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("schéma de service invalide : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("données de service invalides : {error}"));
        let registry = Arc::new(ServicePointRegistry::new());
        registry
            .record("p", Implementation::Callback(Arc::new(MeasureCallback)))
            .unwrap_or_else(|error| panic!("enregistrement du rappel : {error}"));
        let schemas: Arc<dyn SchemasProvider> = Arc::new(SingleDeviceSchemas(schema_config));
        let cycle = CycleServices::new(registry, schemas);
        let mut configs = DevicesState::from([(
            "r1".to_owned(),
            DataTree::new(Arc::new(
                nos_yang::context::ContextBuilder::new()
                    .add_module_text(
                        "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                    .and_then(nos_yang::context::ContextBuilder::compile)
                    .unwrap_or_else(|error| panic!("schéma d’équipement invalide : {error}")),
            )),
        )]);
        let instance = id("/service:vpn[name='v1']");
        let mut memory = ServiceMemory::new_value();
        let effects_before = Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/unit:config/unit:value"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("ancien".to_owned())),
            insertion: None,
        }]);
        memory
            .record(&instance, &mut configs, &effects_before)
            .unwrap_or_else(|error| panic!("initialisation de la mémoire de mesure : {error}"));
        let operations = [OperationService::Modify {
            instance,
            point: "p".to_owned(),
        }];
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        };
        let repetitions = 1_000_u32;
        let start = std::time::Instant::now();
        let mut latest = None;
        for _ in 0..repetitions {
            latest = Some(
                cycle
                    .compute(&entry)
                    .unwrap_or_else(|error| panic!("calcul de mesure : {error}")),
            );
        }
        let total_time = start.elapsed();
        let plan = latest.unwrap_or_else(|| panic!("aucun plan calculé"));
        assert_eq!(plan.operations().len(), 1);
        assert_eq!(
            plan.touched_devices(),
            BTreeSet::from(["r1".to_owned()])
        );
        eprintln!(
            "WP316_COST repetitions={repetitions} operations_par_calcul={} equipements_touches={} total_ns={} ns_par_calcul={}",
            plan.operations().len(),
            plan.touched_devices().len(),
            total_time.as_nanos(),
            total_time.as_nanos() / u128::from(repetitions),
        );
    }

    #[test]
    fn measure_cycle_cost_at_release_scale() {
        let schema_config = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module unit { yang-version 1.1; namespace \"urn:unit\"; prefix unit; container config { leaf value { type string; } leaf extra1 { type string; } leaf extra2 { type string; } leaf extra3 { type string; } leaf extra4 { type string; } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("schéma d’équipement invalide : {error}")),
        );
        let schema_service = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module tailf-ncs { yang-version 1.1; namespace \"urn:tailf\"; prefix ncs; extension servicepoint { argument name; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module service { yang-version 1.1; namespace \"urn:service\"; prefix s; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }",
                        nos_yang::context::FormatSource::Yang,
                    )
                })
                .and_then(nos_yang::context::ContextBuilder::compile)
                .unwrap_or_else(|error| panic!("schéma de service invalide : {error}")),
        );
        let data = decoder_xml(
            &schema_service,
            b"<vpn xmlns=\"urn:service\"><name>v1</name></vpn>",
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|error| panic!("données de service invalides : {error}"));
        let registry = Arc::new(ServicePointRegistry::new());
        registry
            .record("p", Implementation::Callback(Arc::new(MeasureCallback)))
            .unwrap_or_else(|error| panic!("enregistrement du rappel : {error}"));
        let cycle = CycleServices::new(
            registry,
            Arc::new(MeasureSchemas(Arc::clone(&schema_config))),
        );
        let operation_id = id("/service:vpn[name='v1']");
        let operations = [OperationService::Modify {
            instance: operation_id.clone(),
            point: "p".to_owned(),
        }];
        let fields = ["value", "extra1", "extra2", "extra3", "extra4"];

        for device_count in [1_usize, 200] {
            for instance_count in [1_000_usize, 20_000] {
                let mut configs = (0..device_count)
                    .map(|index| {
                        (
                            format!("r{}", index + 1),
                            DataTree::new(Arc::clone(&schema_config)),
                        )
                    })
                    .collect::<DevicesState>();
                let mut memory = ServiceMemory::new_value();
                for instance_index in 0..instance_count {
                    let instance = if instance_index == 0 {
                        operation_id.clone()
                    } else {
                        id(&format!(
                            "/service:vpn[name='instance-{instance_index:05}']"
                        ))
                    };
                    let device = if instance_index == 0 {
                        "r1".to_owned()
                    } else {
                        format!("r{}", instance_index % device_count + 1)
                    };
                    let effects = Effects::new(
                        fields
                            .iter()
                            .enumerate()
                            .map(|(champ_index, field)| DeviceEffect {
                                device: device.clone(),
                                path: path(&format!("/unit:config/unit:{field}")),
                                operation: OperationTemplate::Merge,
                                value: Some(DataValue::Chain(format!(
                                    "instance-{instance_index:05}-valeur-{champ_index}"
                                ))),
                                insertion: None,
                            })
                            .collect(),
                    );
                    memory
                        .record(&instance, &mut configs, &effects)
                        .unwrap_or_else(|error| {
                            panic!("initialisation mémoire de mesure : {error}")
                        });
                }

                let entry = CycleEntry {
                    data: &data,
                    configs: &configs,
                    memory: &memory,
                    operations: &operations,
                };
                let repetitions = if instance_count == 20_000 {
                    30_u32
                } else {
                    100_u32
                };
                let mut means = Vec::with_capacity(2);
                for execution in 1..=2 {
                    let start = std::time::Instant::now();
                    let mut latest = None;
                    for _ in 0..repetitions {
                        latest = Some(
                            cycle
                                .compute(&entry)
                                .unwrap_or_else(|error| panic!("calcul de mesure : {error}")),
                        );
                    }
                    let total_time = start.elapsed();
                    let plan = latest.unwrap_or_else(|| panic!("aucun plan calculé"));
                    assert_eq!(plan.operations().len(), 1);
                    assert_eq!(
                        plan.touched_devices(),
                        BTreeSet::from(["r1".to_owned()])
                    );
                    let mean_ns = total_time.as_nanos() / u128::from(repetitions);
                    means.push(mean_ns);
                    eprintln!(
                        "WP316_SCALE instances={instance_count} entrees_par_instance=5 configs_equipements={device_count} execution={execution} repetitions={repetitions} total_ns={} ns_par_calcul={mean_ns}",
                        total_time.as_nanos(),
                    );
                }
                eprintln!(
                    "WP316_SCALE_SUMMARY instances={instance_count} configs_equipements={device_count} execution_1_ns_par_calcul={} execution_2_ns_par_calcul={}",
                    means[0], means[1],
                );
            }
        }
    }
}
