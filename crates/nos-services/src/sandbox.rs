//! Sandbox: run services without network, without store, without file (contract of WP302,
//! body of WP319, `BRIEF-SIG-2`).
//!
//! No `async`, no socket, no connection dependency in this file: the sandbox
//! calls **the same** `CycleServices::compute` as production. The sandbox itself has no
//! network, disk or store effect. The registered [`ServiceCallback`](crate::servicepoint::RappelService) callbacks
//! do however run without confinement: they may perform external effects and keep
//! their own state. Preferably use a registry dedicated to the sandbox.
//!
//! The cycle applies by default the template limits of
//! [`crate::template::evaluation::TemplateLimits`], configurable with [`Sandbox::with_limits`].
//! The number of operations is limited by [`crate::cycle::OPERATIONS_LIMIT`]. The memory consumed
//! and the time of `validate_complete` are not bounded here. `execute` copies the target configs and the
//! plan memory to keep the plan in [`SandboxResult`] while updating the sandbox; this
//! full copy cost is known and deferred to J8. A Rust callback that panics brings down the calling thread;
//! since the sandbox is only modified after computation and validation, its state remains intact.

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

/// Result of a sandbox run.
///
/// ```no_run
/// # fn exemple(r: &nos_services::sandbox::SandboxResult) {
/// println!("{}", r.plan.is_empty());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SandboxResult {
    /// The computed plan (the one used to update the sandbox).
    pub plan: PlanService,
}

/// Virtual devices, service data and memory, in RAM.
///
/// The sandbox guarantees that it does not itself produce any network, disk or store effect. The Rust callbacks
/// of the registry are not confined: they may perform these effects and keep their own state.
/// To isolate tests, create a registry dedicated to the sandbox. `execute` requires a data view
/// already loaded or a service schema provided to [`Sandbox::with_data_schema`]. The operation
/// limit is [`crate::cycle::OPERATIONS_LIMIT`]. The template limits are configurable
/// with [`Sandbox::with_limits`]. The memory consumed and the time of `validate_complete` are
/// not bounded here. The sandbox copies the target configs and the plan memory to return the
/// full plan; this known cost is deferred to J8. A callback that panics brings down the calling thread and
/// leaves the sandbox intact.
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
    /// Empty sandbox. Function written.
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

    /// Builds a sandbox with the schema of the service data view. This schema is used for the
    /// empty tree when `execute` is called before [`Sandbox::load_data`].
    pub fn with_data_schema(
        registry: Arc<ServicePointRegistry>,
        schema_data: Arc<YangContext>,
    ) -> Sandbox {
        let mut sandbox = Sandbox::new(registry);
        sandbox.schema_data = Some(schema_data);
        sandbox
    }

    /// Replaces the template limits used by the service cycle.
    pub fn with_limits(mut self, limits: TemplateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Adds a virtual device. Errors, in order: `InvalidDevice` if the identifier is
    /// empty or already added, if the profile is empty, or if `config` is not built on `schema` (`Arc::ptr_eq` between `config.schema()` and `schema`). The sandbox
    /// is not modified in case of error.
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

    /// Replaces the data view (service instances and `/ncs:devices`). Without it, the schema
    /// provided to `with_data_schema` is required for the cycle to validate the operations. If a
    /// kept-in-memory instance no longer has its node
    /// in the new view, a modification also treats it as unknown and returns
    /// `InstanceUnknown`; a deletion remains possible as long as the instance is in memory.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::sandbox::Sandbox, d: nos_data::tree::DataTree) {
    /// b.load_data(d);
    /// # }
    /// ```
    pub fn load_data(&mut self, data: DataTree) {
        self.data = Some(data);
    }

    /// Executes operations: `compute`, then full validation (`validate_complete`, config scope)
    /// of each config with a non-empty diff, then update of the configs and memory.
    /// **Synchronous**, without input-output. On error the sandbox is unchanged. The request is limited
    /// to [`crate::cycle::OPERATIONS_LIMIT`]. `validate_complete`, the memory and the time of a Rust callback
    /// are not bounded here. The target configs and memory are copied so as to keep the
    /// full plan in the result; this cost is known and deferred to J8. A Rust callback that panics
    /// brings down the calling thread, without modifying the sandbox.
    ///
    /// # Errors
    ///
    /// Without loaded data or service schema: `InstanceUnknown` for the first creation or
    /// modification (no instance exists), otherwise
    /// `InvalidDevice` if no data was loaded and no service schema was
    /// provided with `with_data_schema`. Then those of `CycleServices::compute`
    /// (`AbsentDeviceSchema` for a device never added,
    /// `InstanceUnknown` if a stored instance no longer has a node in the reloaded data),
    /// then `Data(Validation(..))`.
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
            // Without data, no instance exists: a creation or a modification targets an
            // unknown instance (same answer as the cycle on an empty data view).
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

    /// Current config of a device.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_services::sandbox::Sandbox) {
    /// let _c = b.config("r1");
    /// # }
    /// ```
    pub fn config(&self, id: &str) -> Option<&DataTree> {
        self.configs.get(id)
    }

    /// Current service memory. Function written.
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
