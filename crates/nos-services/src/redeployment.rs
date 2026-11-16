//! Redéploiement et contrôle de synchronisation d'une instance (contrat de WP302, corps de WP317).
//!
//! - [`redeploy`] : `re-deploy` — le plan qui réécrit ce que le service doit produire, vide si rien à
//!   faire (`NSO-SERVICE-REDEPLOY-05`) ;
//! - [`verify_sync`] : `deep-check-sync` — compare ce que l'instance a écrit (sa mémoire) à la
//!   config **relue** des équipements.

//!
//! Les valeurs sont rendues telles quelles ; le masquage des types sensibles est du ressort de J6.

use crate::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use crate::errors::ServiceError;
use crate::memory::{DevicesState, IdInstance, ModificationInstance};

use nos_data::path::DataPath;
use nos_yang::context::YangContext;

/// Un écart entre ce que l'instance a écrit et ce qui est sur l'équipement.
///
/// `expected` / `found` : valeur canonique d'une feuille ; `Some("")` pour un nœud sans valeur propre
/// (conteneur de présence, entrée de liste) qui doit exister / qui existe ; `None` pour un nœud qui
/// doit être absent / qui est absent.
///
/// ```
/// use nos_services::redeployment::ServiceDrift;
///
/// # fn exemple(path: nos_data::path::DataPath) {
/// let e = ServiceDrift { device: "r1".to_owned(), path, expected: Some("9000".to_owned()), found: None };
/// assert_eq!(e.device, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceDrift {
    /// Équipement.
    pub device: String,
    /// Nœud, relatif à la config de l'équipement.
    pub path: DataPath,
    /// Ce que l'instance a écrit.
    pub expected: Option<String>,
    /// Ce que l'équipement a.
    pub found: Option<String>,
}

impl std::fmt::Debug for ServiceDrift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcartService")
            .field("equipement", &self.device)
            .field("chemin", &self.path)
            .field("attendu", &self.expected.is_some())
            .field("trouve", &self.found.is_some())
            .finish()
    }
}

/// Résultat de `verify_sync`.
///
/// ```
/// use nos_services::redeployment::ServiceSyncState;
///
/// let e = ServiceSyncState::NotSynced { drifts: Vec::new() };
/// assert!(matches!(e, ServiceSyncState::NotSynced { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceSyncState {
    /// Tout ce que l'instance a écrit est sur les équipements.
    Synced,
    /// Au moins un écart, triés par (équipement, chemin).
    NotSynced {
        /// Les écarts (jamais vide).
        drifts: Vec<ServiceDrift>,
    },
}

/// Calcule un `re-deploy` : une opération `Modify` de l'instance, sur les données et les configs de
/// `entry` (`entry.operations` est ignoré et doit être vide). Le point de service est lu dans le
/// schéma de l'instance (`service_point`). Rend le plan, vide si rien à faire ; ne change rien.
///
/// # Erreurs
///
/// `InstanceUnknown` (hors mémoire ou hors données), `UnknownServicePoint` (le nœud n'a pas de point
/// de service ou le point n'est pas enregistré), puis celles de `CycleServices::compute`.
///
/// ```no_run
/// use nos_services::redeployment::redeploy;
///
/// # fn exemple(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::CycleEntry<'_>, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
/// let plan = redeploy(c, e, i)?;
/// println!("{}", plan.is_empty());
/// # Ok(()) }
/// ```
pub fn redeploy(
    cycle: &CycleServices,
    entry: &CycleEntry<'_>,
    instance: &IdInstance,
) -> Result<PlanService, ServiceError> {
    if !entry.memory.contains(instance) || entry.data.obtain(&instance.path()?).is_none() {
        return Err(ServiceError::InstanceUnknown {
            instance: instance.clone(),
        });
    }
    let path = instance.path()?;
    let Some(_) = path.steps().last() else {
        return Err(ServiceError::UnknownServicePoint {
            point: instance.text().to_owned(),
        });
    };
    let point = resolve_service_point(entry.data.schema(), &path).ok_or_else(|| {
        ServiceError::UnknownServicePoint {
            point: instance.text().to_owned(),
        }
    })?;
    let operations = [OperationService::Modify {
        instance: instance.clone(),
        point,
    }];
    let new_entry = CycleEntry {
        data: entry.data,
        configs: entry.configs,
        memory: entry.memory,
        operations: &operations,
    };
    cycle.compute(&new_entry)
}

fn resolve_service_point(schema: &YangContext, path: &DataPath) -> Option<String> {
    let schema_path = DataPath::from_steps(
        path
            .steps()
            .iter()
            .map(|step| {
                let mut without_predicate = step.clone();
                without_predicate.predicate = nos_data::path::Predicate::NoneValue;
                without_predicate
            })
            .collect(),
    );
    schema
        .node(&schema_path.to_string())
        .ok()?
        .service_point()
        .filter(|p| !p.is_empty())
}

/// `deep-check-sync` : compare ce que l'instance a écrit (`ServiceMemory::modifications`, vue
/// « comme si seule ») à `real_values`, les configs **relues** des équipements. La comparaison est brute,
/// sans normalisation des valeurs par défaut. Un équipement absent de
/// `real_values` est vu vide (un écart par nœud, `found: None`). Ne change rien. Pour un contrôle local
/// (sans relecture), passer `entry.configs` comme `real_values`.
///
/// # Erreurs
///
/// `InstanceUnknown`.
///
/// ```no_run
/// use nos_services::redeployment::{verify_sync, ServiceSyncState};
///
/// # fn exemple(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::CycleEntry<'_>, r: &nos_services::memory::DevicesState, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
/// if let ServiceSyncState::NotSynced { drifts } = verify_sync(c, e, r, i)? {
///     println!("{} écart(s)", drifts.len());
/// }
/// # Ok(()) }
/// ```
pub fn verify_sync(
    _cycle: &CycleServices,
    entry: &CycleEntry<'_>,
    real_values: &DevicesState,
    instance: &IdInstance,
) -> Result<ServiceSyncState, ServiceError> {
    let modifications = entry.memory.modifications(instance)?;
    Ok(compare_changes(&modifications, real_values))
}

fn compare_changes(
    modifications: &[ModificationInstance],
    real_values: &DevicesState,
) -> ServiceSyncState {
    let mut drifts = Vec::new();
    for modification in modifications {
        let expected = if modification.operation == crate::template::OperationTemplate::Deletion {
            None
        } else {
            Some(
                modification
                    .value
                    .as_ref()
                    .map_or_else(String::new, |v| v.canonical_form()),
            )
        };
        let view = real_values
            .get(&modification.device)
            .and_then(|tree| tree.obtain(&modification.path));
        let found = view.map(|view| {
            view.value()
                .map_or_else(String::new, |value| value.canonical_form())
        });
        if expected != found {
            drifts.push(ServiceDrift {
                device: modification.device.clone(),
                path: modification.path.clone(),
                expected,
                found,
            });
        }
    }
    drifts.sort_by(|a, b| (&a.device, &a.path).cmp(&(&b.device, &b.path)));
    if drifts.is_empty() {
        ServiceSyncState::Synced
    } else {
        ServiceSyncState::NotSynced { drifts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::CycleServices;
    use crate::memory::ServiceMemory;
    use crate::servicepoint::ServicePointRegistry;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::SchemasProvider;
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, YangContext};
    use std::sync::Arc;

    struct NoSchema;
    impl SchemasProvider for NoSchema {
        fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
            None
        }
        fn profile(&self, _device: &str) -> Option<String> {
            None
        }
        fn devices(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[test]
    fn instance_absent_is_signaled_by_redeploy() {
        let context = ContextBuilder::new()
            .compile()
            .unwrap_or_else(|e| panic!("schéma vide : {e}"));
        let data = DataTree::new(Arc::new(context));
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let path = DataPath::parse("/svc:item[name='absent']")
            .unwrap_or_else(|e| panic!("chemin invalide : {e}"));
        let instance = IdInstance::from_path(&path);
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[],
        };
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(NoSchema),
        );
        assert!(matches!(
            redeploy(&cycle, &entry, &instance),
            Err(ServiceError::InstanceUnknown { .. })
        ));
    }

    #[test]
    fn device_absent_from_rereads_is_empty() {
        let path = DataPath::parse("/unit:config/unit:value")
            .unwrap_or_else(|e| panic!("chemin invalide : {e}"));
        let modification = ModificationInstance {
            device: "r1".to_owned(),
            path: path.clone(),
            operation: OperationTemplate::Creation,
            value: Some(nos_data::value::DataValue::Chain("x".to_owned())),
            value_origin: None,
            position: None,
        };
        let state = compare_changes(&[modification], &DevicesState::new());
        assert_eq!(
            state,
            ServiceSyncState::NotSynced {
                drifts: vec![ServiceDrift {
                    device: "r1".to_owned(),
                    path,
                    expected: Some("x".to_owned()),
                    found: None,
                }]
            }
        );
    }

    #[test]
    fn debug_drift_masked_values() {
        let drift = ServiceDrift {
            device: "r1".to_owned(),
            path: DataPath::parse("/unit:config/unit:value")
                .unwrap_or_else(|e| panic!("chemin invalide: {e}")),
            expected: Some("secret-expected".to_owned()),
            found: Some("secret-found".to_owned()),
        };
        let rendered = format!("{drift:?}");
        assert!(!rendered.contains("secret-expected"));
        assert!(!rendered.contains("secret-found"));
        assert!(rendered.contains("expected: true") && rendered.contains("trouve: true"));
    }

    #[test]
    fn service_point_resolved_on_full_subcontainer_path() {
        let schema = ContextBuilder::new()
            .add_module_text(
                "module tailf-ncs { yang-version 1.1; namespace \"urn:ncs\"; prefix ncs; extension servicepoint { argument name; } }",
                nos_yang::context::FormatSource::Yang,
            )
            .and_then(|c| c.add_module_text(
                "module svc { yang-version 1.1; namespace \"urn:svc\"; prefix s; import tailf-ncs { prefix ncs; } container services { list vpn { key name; ncs:servicepoint \"vpn-p1\"; leaf name { type string; } } } }",
                nos_yang::context::FormatSource::Yang,
            ))
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("schéma de service invalide : {e}"));
        let path = DataPath::parse("/svc:services/vpn[name='v1']")
            .unwrap_or_else(|e| panic!("chemin d'instance invalide : {e}"));
        assert_eq!(
            resolve_service_point(&schema, &path).as_deref(),
            Some("vpn-p1")
        );
    }

    #[test]
    fn measure_verify_sync_with_instance_of_twenty_thousand_leaves() {
        use crate::template::evaluation::{DeviceEffect, Effects};
        use nos_data::codec_xml::{DecodingOptions, decoder_xml};
        use nos_data::value::DataValue;
        use std::time::Instant;

        let schema_config = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module perf { yang-version 1.1; namespace \"urn:perf\"; prefix p; container config { list item { key name; leaf name { type string; } leaf value { type string; } } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("schéma de mesure invalide : {e}")),
        );
        let xml = "<config xmlns=\"urn:perf\"/>";
        let config = decoder_xml(&schema_config, xml.as_bytes(), &DecodingOptions::default())
            .unwrap_or_else(|e| panic!("config de mesure invalide : {e}"));
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let effects = (0..20_000)
            .map(|i| {
                let path =
                    DataPath::parse(&format!("/perf:config/item[name='n{i}']/value"))
                        .unwrap_or_else(|e| panic!("chemin de mesure invalide : {e}"));
                DeviceEffect {
                    device: "r1".to_owned(),
                    path,
                    operation: OperationTemplate::Creation,
                    value: Some(DataValue::Chain(format!("payload-{i}"))),
                    insertion: None,
                }
            })
            .collect::<Vec<_>>();
        let mut memory = ServiceMemory::new_value();
        let instance = IdInstance::from_path(
            &DataPath::parse("/svc:item[name='perf']")
                .unwrap_or_else(|e| panic!("instance de mesure invalide : {e}")),
        );
        memory
            .record(&instance, &mut configs, &Effects::new(effects))
            .unwrap_or_else(|e| panic!("mémoire de mesure invalide : {e}"));
        let data = DataTree::new(Arc::new(
            ContextBuilder::new()
                .compile()
                .unwrap_or_else(|e| panic!("schéma vide invalide : {e}")),
        ));
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[],
        };
        let cycle = CycleServices::new(
            Arc::new(ServicePointRegistry::new()),
            Arc::new(NoSchema),
        );
        for attempt in 1..=2 {
            let start = Instant::now();
            let sync = verify_sync(&cycle, &entry, &configs, &instance)
                .unwrap_or_else(|e| panic!("vérification de mesure : {e}"));
            let duration = start.elapsed();
            eprintln!(
                "verifier_synchro 20 000 feuilles, essai {attempt} : {} ns",
                duration.as_nanos()
            );
            assert_eq!(sync, ServiceSyncState::Synced);
        }
    }
}
