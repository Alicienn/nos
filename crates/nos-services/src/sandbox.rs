//! Bac à sable : exécuter des services sans réseau, sans magasin, sans fichier (contrat de WP302,
//! corps de WP319, `BRIEF-SIG-2`).
//!
//! Aucune `async`, aucune socket, aucune dépendance de connexion dans ce fichier : le bac à sable
//! appelle **le même** `CycleServices::compute` que la production. Le bac lui-même n'a aucun effet
//! réseau, disque ou magasin. Les [`ServiceCallback`](crate::servicepoint::RappelService) enregistrés
//! s'exécutent cependant sans confinement : ils peuvent effectuer des effets externes et conserver
//! leur propre état. Utilisez de préférence un registre dédié au bac à sable.
//!
//! Le cycle applique par défaut les limites de template de
//! [`crate::template::evaluation::TemplateLimits`], configurables avec [`Sandbox::with_limits`].
//! Le nombre d'opérations est limité par [`crate::cycle::OPERATIONS_LIMIT`]. La mémoire consommée
//! et le temps de `validate_complete` ne sont pas bornés ici. `execute` copie les configs cibles et la
//! mémoire du plan pour conserver le plan dans [`SandboxResult`] tout en mettant à jour le bac ; ce
//! coût de copie complet est connu et reporté à J8. Un rappel Rust qui panique fait tomber le fil
//! appelant ; comme le bac n'est modifié qu'après le calcul et la validation, son état reste intact.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::validation::{OptionsValidationComplete, validate_complete};
use nos_yang::context::YangContext;

use crate::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use crate::errors::ServiceError;
use crate::memory::{DevicesState, ServiceMemory};
use crate::servicepoint::ServicePointRegistry;
use crate::template::evaluation::{SchemasProvider, TemplateLimits};

#[derive(Clone)]
struct SandboxSchemas {
    devices: BTreeMap<String, (String, Arc<YangContext>)>,
}

impl SchemasProvider for SandboxSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.devices
            .get(device)
            .map(|(_, schema)| Arc::clone(schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.devices
            .get(device)
            .map(|(profile, _)| profile.clone())
    }

    fn devices(&self) -> Vec<String> {
        self.devices.keys().cloned().collect()
    }
}

/// Résultat d'une exécution du bac à sable.
///
/// ```no_run
/// # fn exemple(r: &nos_services::sandbox::SandboxResult) {
/// println!("{}", r.plan.is_empty());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SandboxResult {
    /// Le plan calculé (celui qui a servi à mettre le bac à jour).
    pub plan: PlanService,
}

/// Équipements virtuels, données de service et mémoire, en mémoire vive.
///
/// Le bac garantit qu'il ne fait lui-même aucun effet réseau, disque ou magasin. Les rappels Rust
/// du registre ne sont pas confinés : ils peuvent effectuer ces effets et garder leur propre état.
/// Pour isoler les tests, créez un registre dédié au bac. `execute` requiert une vue de données déjà
/// chargée ou un schéma de service fourni à [`Sandbox::with_data_schema`]. La limite
/// d'opérations est [`crate::cycle::OPERATIONS_LIMIT`]. Les limites de template sont configurables
/// avec [`Sandbox::with_limits`]. La mémoire consommée et le temps de `validate_complete` ne sont
/// pas bornés ici. Le bac copie les configs cibles et la mémoire du plan pour retourner le plan
/// complet ; ce coût connu est renvoyé à J8. Un rappel qui panique fait tomber le fil appelant et
/// laisse le bac intact.
///
/// ```
/// use std::sync::Arc;
/// use nos_services::sandbox::Sandbox;
/// use nos_services::servicepoint::ServicePointRegistry;
///
/// let sandbox = Sandbox::new(Arc::new(ServicePointRegistry::new()));
/// let _m = sandbox.memory();
/// ```
pub struct Sandbox {
    registry: Arc<ServicePointRegistry>,
    devices: Arc<SandboxSchemas>,
    schema_data: Option<Arc<YangContext>>,
    limits: TemplateLimits,
    configs: DevicesState,
    data: Option<DataTree>,
    memory: ServiceMemory,
}

impl Sandbox {
    /// Bac vide. Fonction écrite.
    pub fn new(registry: Arc<ServicePointRegistry>) -> Sandbox {
        Sandbox {
            registry,
            devices: Arc::new(SandboxSchemas {
                devices: BTreeMap::new(),
            }),
            schema_data: None,
            limits: TemplateLimits::default(),
            configs: BTreeMap::new(),
            data: None,
            memory: ServiceMemory::new_value(),
        }
    }

    /// Construit un bac avec le schéma de la vue de données de service. Ce schéma est utilisé pour
    /// l'arbre vide lorsque `execute` est appelé avant [`Sandbox::load_data`].
    pub fn with_data_schema(
        registry: Arc<ServicePointRegistry>,
        schema_data: Arc<YangContext>,
    ) -> Sandbox {
        let mut sandbox = Sandbox::new(registry);
        sandbox.schema_data = Some(schema_data);
        sandbox
    }

    /// Remplace les limites de template utilisées par le cycle de service.
    pub fn with_limits(mut self, limits: TemplateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Ajoute un équipement virtuel. Erreurs, dans l'ordre : `InvalidDevice` si l'identifiant est
    /// vide ou déjà ajouté, si le profil est vide, ou si `config` n'est pas bâtie sur `schema` (`Arc::ptr_eq` entre `config.schema()` et `schema`). Le bac
    /// n'est pas modifié en cas d'erreur.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::sandbox::Sandbox, s: std::sync::Arc<nos_yang::context::YangContext>, c: nos_data::tree::DataTree) -> Result<(), nos_services::errors::ServiceError> {
    /// b.add_device("r1", "nokia-sros", s, c)?;
    /// # Ok(()) }
    /// ```
    pub fn add_device(
        &mut self,
        id: &str,
        profile: &str,
        schema: Arc<YangContext>,
        config: DataTree,
    ) -> Result<(), ServiceError> {
        let reason = if id.is_empty() {
            Some("l'identifiant est vide")
        } else if self.devices.devices.contains_key(id) {
            Some("l'identifiant est déjà utilisé")
        } else if profile.is_empty() {
            Some("le profil est vide")
        } else if !Arc::ptr_eq(config.schema(), &schema) {
            Some("la configuration n'utilise pas le schéma fourni")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(ServiceError::InvalidDevice {
                device: id.to_owned(),
                reason: reason.to_owned(),
            });
        }

        Arc::make_mut(&mut self.devices)
            .devices
            .insert(id.to_owned(), (profile.to_owned(), schema));
        self.configs.insert(id.to_owned(), config);
        Ok(())
    }

    /// Remplace la vue de données (instances de service et `/ncs:devices`). Sans elle, le schéma
    /// fourni à `with_data_schema` est requis pour que le cycle valide les opérations. Si une
    /// instance conservée en mémoire n'a plus son nœud
    /// dans la nouvelle vue, une modification la traite également comme inconnue et rend
    /// `InstanceUnknown` ; une suppression reste possible tant que l'instance est en mémoire.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::sandbox::Sandbox, d: nos_data::tree::DataTree) {
    /// b.load_data(d);
    /// # }
    /// ```
    pub fn load_data(&mut self, data: DataTree) {
        self.data = Some(data);
    }

    /// Exécute des opérations : `compute`, puis validation complète (`validate_complete`, portée config)
    /// de chaque config à différence non vide, puis mise à jour des configs et de la mémoire.
    /// **Synchrone**, sans entrée-sortie. En cas d'erreur le bac est inchangé. La demande est limitée
    /// à [`crate::cycle::OPERATIONS_LIMIT`]. `validate_complete`, la mémoire et le temps d'un rappel
    /// Rust ne sont pas bornés ici. Les configs cibles et la mémoire sont copiées afin de garder le
    /// plan complet dans le résultat ; ce coût est connu et renvoyé à J8. Un rappel Rust qui panique
    /// fait tomber le fil appelant, sans modifier le bac.
    ///
    /// # Erreurs
    ///
    /// Sans donnée chargée ni schéma de service : `InstanceUnknown` pour la première création ou
    /// modification (aucune instance n'existe), sinon
    /// `InvalidDevice` si aucune donnée n'a été chargée et qu'aucun schéma de service n'a été
    /// fourni avec `with_data_schema`. Puis celles de `CycleServices::compute`
    /// (`AbsentDeviceSchema` pour un équipement jamais ajouté,
    /// `InstanceUnknown` si une instance mémorisée n'a plus de nœud dans les données rechargées),
    /// puis `Data(Validation(..))`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::sandbox::Sandbox, ops: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::errors::ServiceError> {
    /// let outcome = b.execute(ops)?;
    /// println!("{:?}", outcome.plan.touched_devices());
    /// # Ok(()) }
    /// ```
    pub fn execute(
        &mut self,
        operations: &[OperationService],
    ) -> Result<SandboxResult, ServiceError> {
        let data_empty;
        let data = if let Some(data) = self.data.as_ref() {
            data
        } else if let Some(schema) = self.schema_data.as_ref() {
            data_empty = DataTree::new(Arc::clone(schema));
            &data_empty
        } else {
            // Sans données, aucune instance n'existe : une création ou une modification vise une
            // instance inconnue (même réponse que le cycle sur une vue de données vide).
            if let Some(instance) = operations.iter().find_map(|op| match op {
                OperationService::Create { instance, .. }
                | OperationService::Modify { instance, .. } => Some(instance.clone()),
                _ => None,
            }) {
                return Err(ServiceError::InstanceUnknown { instance });
            }
            return Err(ServiceError::InvalidDevice {
                device: "vue de données de service".to_owned(),
                reason:
                    "charger_donnees ou fournir un schéma avec avec_schema_donnees avant executer"
                        .to_owned(),
            });
        };
        let provider = Arc::clone(&self.devices);
        let cycle = CycleServices::new(Arc::clone(&self.registry), provider)
            .with_limits(self.limits);
        let plan = cycle.compute(&CycleEntry {
            data,
            configs: &self.configs,
            memory: &self.memory,
            operations,
        })?;

        for target in plan.targets().values() {
            let options = OptionsValidationComplete::default();
            validate_complete(target, &options).map_err(|report| {
                ServiceError::Data(Box::new(nos_data::errors::DataError::Validation(
                    report,
                )))
            })?;
        }

        for (id, target) in plan.targets() {
            self.configs.insert(id.clone(), target.clone());
        }
        self.memory = plan.memory_after().clone();
        Ok(SandboxResult { plan })
    }

    /// Config courante d'un équipement.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_services::sandbox::Sandbox) {
    /// let _c = b.config("r1");
    /// # }
    /// ```
    pub fn config(&self, id: &str) -> Option<&DataTree> {
        self.configs.get(id)
    }

    /// Mémoire de service courante. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(b: &nos_services::sandbox::Sandbox) {
    /// let _m = b.memory();
    /// # }
    /// ```
    pub fn memory(&self) -> &ServiceMemory {
        &self.memory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::OperationService;
    use crate::memory::IdInstance;
    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, FormatSource};

    fn compile_schema(namespace: &str) -> Arc<YangContext> {
        let source = format!(
            "module bac-test {{ yang-version 1.1; namespace \"{namespace}\"; prefix bt; leaf valeur {{ type string; }} }}"
        );
        Arc::new(
            ContextBuilder::new()
                .add_module_text(&source, FormatSource::Yang)
                .expect("module de test valide")
                .compile()
                .expect("contexte de test compilable"),
        )
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn add_device_rejects_invalid_entries_without_mutation() {
        let schema = compile_schema("urn:nos:test:bac-a");
        let other_schema = compile_schema("urn:nos:test:bac-b");
        let config = DataTree::new(Arc::clone(&schema));
        let mut sandbox = Sandbox::new(Arc::new(ServicePointRegistry::new()));

        assert!(matches!(
            sandbox.add_device("", "profil", Arc::clone(&schema), config.clone()),
            Err(ServiceError::InvalidDevice { .. })
        ));
        assert!(matches!(
            sandbox.add_device("r1", "", Arc::clone(&schema), config.clone()),
            Err(ServiceError::InvalidDevice { .. })
        ));
        assert!(matches!(
            sandbox.add_device("r1", "profil", other_schema, config.clone()),
            Err(ServiceError::InvalidDevice { .. })
        ));
        assert!(sandbox.config("r1").is_none());

        sandbox.add_device("r1", "profil", Arc::clone(&schema), config.clone())
            .expect("premier ajout valide");
        assert!(matches!(
            sandbox.add_device("r1", "profil", schema, config),
            Err(ServiceError::InvalidDevice { .. })
        ));
        assert!(sandbox.config("r1").is_some());

        let provider = Arc::clone(&sandbox.devices);
        assert!(provider.schema("r1").is_some());
        assert_eq!(provider.profile("r1").as_deref(), Some("profil"));
        assert_eq!(provider.profile("absent"), None);
        assert_eq!(provider.devices(), vec!["r1"]);
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn execution_without_data_refuses_instance_and_accepts_noop() {
        let mut sandbox = Sandbox::with_data_schema(
            Arc::new(ServicePointRegistry::new()),
            compile_schema("urn:nos:test:bac-test"),
        );
        let path = DataPath::parse("/bac-test:valeur").expect("chemin de test valide");
        let operation = OperationService::Create {
            instance: IdInstance::from_path(&path),
            point: "p".to_owned(),
        };

        let denial = sandbox.execute(std::slice::from_ref(&operation));
        assert!(
            matches!(&denial, Err(ServiceError::InstanceUnknown { .. })),
            "{denial:?}"
        );
        assert!(matches!(
            sandbox.execute(&[operation.clone(), operation]),
            Err(ServiceError::OperationsConflict { .. })
        ));
        let outcome = sandbox
            .execute(&[])
            .expect("un no-op ne requiert pas de données");
        assert!(outcome.plan.is_empty());
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn execute_without_data_nor_schema_requires_service_schema() {
        let mut sandbox = Sandbox::new(Arc::new(ServicePointRegistry::new()));
        let denial = sandbox.execute(&[]);
        assert!(matches!(
            denial,
            Err(ServiceError::InvalidDevice { reason, .. })
                if reason.contains("schéma")
        ));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn with_limits_transmits_custom_limits_to_callback() {
        use crate::servicepoint::{Implementation, ServiceCallback};
        use crate::template::evaluation::TemplateLimits;
        use crate::template::evaluation::{TemplateContext, Effects};

        struct VerifyLimits(TemplateLimits);
        impl ServiceCallback for VerifyLimits {
            fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
                if context.limits() == self.0 {
                    Err(ServiceError::CallbackFailed {
                        point: "p".to_owned(),
                        reason: "limites transmises".to_owned(),
                    })
                } else {
                    Ok(Effects::new(Vec::new()))
                }
            }
        }

        let source_ncs = "module tailf-ncs { yang-version 1.1; namespace \"urn:nos:test:ncs\"; prefix ncs; extension servicepoint { argument name; } }";
        let source_service = "module bac-svc { yang-version 1.1; namespace \"urn:nos:test:svc\"; prefix bs; import tailf-ncs { prefix ncs; } list service { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }";
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(source_ncs, FormatSource::Yang)
                .expect("extension de test valide")
                .add_module_text(source_service, FormatSource::Yang)
                .expect("module service valide")
                .compile()
                .expect("schéma service compilable"),
        );
        let limits = TemplateLimits {
            depth: 2,
            iterations: 3,
            effects: 4,
        };
        let registry = Arc::new(ServicePointRegistry::new());
        registry
            .record(
                "p",
                Implementation::Callback(Arc::new(VerifyLimits(limits))),
            )
            .expect("rappel enregistré");
        let mut data = DataTree::new(Arc::clone(&schema));
        let path = DataPath::parse("/bac-svc:service[name='s1']")
            .expect("chemin d'instance valide");
        data
            .define_text(
                &DataPath::parse("/bac-svc:service[name='s1']/name")
                    .expect("chemin de clé valide"),
                "s1",
            )
            .expect("instance créée");
        let mut sandbox = Sandbox::with_data_schema(registry, schema).with_limits(limits);
        sandbox.load_data(data);
        let operation = OperationService::Create {
            instance: IdInstance::from_path(&path),
            point: "p".to_owned(),
        };

        assert!(matches!(
            sandbox.execute(&[operation]),
            Err(ServiceError::CallbackFailed { reason, .. }) if reason == "limites transmises"
        ));
    }
}
