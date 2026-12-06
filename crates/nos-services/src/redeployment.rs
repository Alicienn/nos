//! Redeployment and sync check of an instance (contract of WP302, body of WP317).
//!
//! - [`redeploy`]: `re-deploy` — the plan that rewrites what the service must produce, empty if nothing to
//!   do (`NSO-SERVICE-REDEPLOY-05`);
//! - [`verify_sync`]: `deep-check-sync` — compares what the instance has written (its memory) with the
//!   **re-read** configuration of the devices.

//!
//! Values are rendered as-is; masking of sensitive types is the responsibility of J6.

use crate::cycle::{CycleEntry, CycleServices, OperationService, PlanService};
use crate::errors::ServiceError;
use crate::memory::{DevicesState, IdInstance, ModificationInstance};

use nos_data::path::DataPath;
use nos_yang::context::YangContext;

/// A difference between what the instance has written and what is on the device.
///
/// `expected` / `found`: canonical value of a leaf; `Some("")` for a node without its own value
/// (presence container, list entry) that must exist / that exists; `None` for a node that
/// must be absent / that is absent.
///
/// ```
/// use nos_services::redeployment::ServiceDrift;
///
/// # fn example(path: nos_data::path::DataPath) {
/// let e = ServiceDrift { device: "r1".to_owned(), path, expected: Some("9000".to_owned()), found: None };
/// assert_eq!(e.device, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceDrift {
    /// Device.
    pub device: String,
    /// Node, relative to the device configuration.
    pub path: DataPath,
    /// What the instance has written.
    pub expected: Option<String>,
    /// What the device has.
    pub found: Option<String>,
}

impl std::fmt::Debug for ServiceDrift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcartService")
            .field("device", &self.device)
            .field("path", &self.path)
            .field("expected", &self.expected.is_some())
            .field("found", &self.found.is_some())
            .finish()
    }
}

/// Result of `verify_sync`.
///
/// ```
/// use nos_services::redeployment::ServiceSyncState;
///
/// let e = ServiceSyncState::NotSynced { drifts: Vec::new() };
/// assert!(matches!(e, ServiceSyncState::NotSynced { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceSyncState {
    /// Everything the instance has written is on the devices.
    Synced,
    /// At least one difference, sorted by (device, path).
    NotSynced {
        /// The differences (never empty).
        drifts: Vec<ServiceDrift>,
    },
}

/// Computes a `re-deploy`: one `Modify` operation of the instance, on the data and configurations of
/// `entry` (`entry.operations` is ignored and must be empty). The service point is read from the
/// schema of the instance (`service_point`). Returns the plan, empty if nothing to do; changes nothing.
///
/// # Errors
///
/// `InstanceUnknown` (out of memory or out of data), `UnknownServicePoint` (the node has no service
/// point or the point is not registered), then those of `CycleServices::compute`.
///
/// ```no_run
/// use nos_services::redeployment::redeploy;
///
/// # fn example(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::CycleEntry<'_>, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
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
        path.steps()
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

/// `deep-check-sync`: compares what the instance has written (`ServiceMemory::modifications`, seen
/// "as if alone") with `real_values`, the **re-read** configurations of the devices. The comparison is raw,
/// without normalization of default values. A device absent from
/// `real_values` is seen as empty (one difference per node, `found: None`). Changes nothing. For a local check
/// (without re-reading), pass `entry.configs` as `real_values`.
///
/// # Errors
///
/// `InstanceUnknown`.
///
/// ```no_run
/// use nos_services::redeployment::{verify_sync, ServiceSyncState};
///
/// # fn example(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::CycleEntry<'_>, r: &nos_services::memory::DevicesState, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
/// if let ServiceSyncState::NotSynced { drifts } = verify_sync(c, e, r, i)? {
///     println!("{} drift(s)", drifts.len());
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
    let mut seen_drifts = std::collections::BTreeSet::new();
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
            seen_drifts.insert((modification.device.clone(), modification.path.clone()));
            drifts.push(ServiceDrift {
                device: modification.device.clone(),
                path: modification.path.clone(),
                expected,
                found,
            });
        }
    }
    for modification in modifications {
        if modification.operation != crate::template::OperationTemplate::Replacement {
            continue;
        }
        let Some(root_view) = real_values
            .get(&modification.device)
            .and_then(|tree| tree.obtain(&modification.path))
        else {
            continue;
        };
        let mut allowed_paths = std::collections::BTreeSet::new();
        allowed_paths.insert(modification.path.clone());
        for other in modifications {
            if other.device == modification.device
                && other.operation != crate::template::OperationTemplate::Deletion
                && other.path.steps().starts_with(modification.path.steps())
            {
                for depth in modification.path.depth()..=other.path.depth() {
                    allowed_paths
                        .insert(DataPath::from_steps(other.path.steps()[..depth].to_vec()));
                }
            }
        }
        collect_unexpected_replacement_children(
            &modification.device,
            root_view,
            &allowed_paths,
            &mut seen_drifts,
            &mut drifts,
        );
    }
    drifts.sort_by(|a, b| (&a.device, &a.path).cmp(&(&b.device, &b.path)));
    if drifts.is_empty() {
        ServiceSyncState::Synced
    } else {
        ServiceSyncState::NotSynced { drifts }
    }
}

fn collect_unexpected_replacement_children(
    device: &str,
    view: nos_data::tree::NodeView<'_>,
    allowed_paths: &std::collections::BTreeSet<DataPath>,
    seen_drifts: &mut std::collections::BTreeSet<(String, DataPath)>,
    drifts: &mut Vec<ServiceDrift>,
) {
    for child in view.children() {
        let child_path = child.path();
        if child.schema().is_key()
            && child_path
                .parent()
                .is_some_and(|parent| allowed_paths.contains(&parent))
        {
            continue;
        }
        if allowed_paths.contains(&child_path) {
            collect_unexpected_replacement_children(
                device,
                child,
                allowed_paths,
                seen_drifts,
                drifts,
            );
        } else if seen_drifts.insert((device.to_owned(), child_path.clone())) {
            let found = Some(
                child
                    .value()
                    .map_or_else(String::new, |value| value.canonical_form()),
            );
            drifts.push(ServiceDrift {
                device: device.to_owned(),
                path: child_path,
                expected: None,
                found,
            });
        }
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
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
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
            .unwrap_or_else(|e| panic!("empty schema : {e}"));
        let data = DataTree::new(Arc::new(context));
        let configs = DevicesState::new();
        let memory = ServiceMemory::new_value();
        let path = DataPath::parse("/svc:item[name='absent']")
            .unwrap_or_else(|e| panic!("invalid path : {e}"));
        let instance = IdInstance::from_path(&path);
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[],
        };
        let cycle = CycleServices::new(Arc::new(ServicePointRegistry::new()), Arc::new(NoSchema));
        assert!(matches!(
            redeploy(&cycle, &entry, &instance),
            Err(ServiceError::InstanceUnknown { .. })
        ));
    }

    #[test]
    fn device_absent_from_rereads_is_empty() {
        let path = DataPath::parse("/unit:config/unit:value")
            .unwrap_or_else(|e| panic!("invalid path : {e}"));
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
                .unwrap_or_else(|e| panic!("invalid path: {e}")),
            expected: Some("secret-expected".to_owned()),
            found: Some("secret-found".to_owned()),
        };
        let rendered = format!("{drift:?}");
        assert!(!rendered.contains("secret-expected"));
        assert!(!rendered.contains("secret-found"));
        assert!(rendered.contains("expected: true") && rendered.contains("found: true"));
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
            .unwrap_or_else(|e| panic!("invalid service schema : {e}"));
        let path = DataPath::parse("/svc:services/vpn[name='v1']")
            .unwrap_or_else(|e| panic!("invalid instance path : {e}"));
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
                .unwrap_or_else(|e| panic!("invalid measurement schema : {e}")),
        );
        let xml = "<config xmlns=\"urn:perf\"/>";
        let config = decoder_xml(&schema_config, xml.as_bytes(), &DecodingOptions::default())
            .unwrap_or_else(|e| panic!("invalid measurement config: {e}"));
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let effects = (0..20_000)
            .map(|i| {
                let path = DataPath::parse(&format!("/perf:config/item[name='n{i}']/value"))
                    .unwrap_or_else(|e| panic!("invalid measurement path : {e}"));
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
                .unwrap_or_else(|e| panic!("invalid measurement instance: {e}")),
        );
        memory
            .record(&instance, &mut configs, &Effects::new(effects))
            .unwrap_or_else(|e| panic!("invalid measurement memory : {e}"));
        let data = DataTree::new(Arc::new(
            ContextBuilder::new()
                .compile()
                .unwrap_or_else(|e| panic!("invalid empty schema : {e}")),
        ));
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[],
        };
        let cycle = CycleServices::new(Arc::new(ServicePointRegistry::new()), Arc::new(NoSchema));
        for attempt in 1..=2 {
            let start = Instant::now();
            let sync = verify_sync(&cycle, &entry, &configs, &instance)
                .unwrap_or_else(|e| panic!("measurement check : {e}"));
            let duration = start.elapsed();
            eprintln!(
                "verifier_synchro 20 000 leaves, attempt {attempt}: {} ns",
                duration.as_nanos()
            );
            assert_eq!(sync, ServiceSyncState::Synced);
        }
    }

    #[test]
    fn verify_sync_detects_out_of_band_child_under_replacement() {
        use crate::template::evaluation::{DeviceEffect, Effects};
        use nos_data::codec_xml::{DecodingOptions, decoder_xml};
        use nos_data::value::DataValue;

        let Ok(compiled) = ContextBuilder::new()
            .add_module_text(
                "module rep { yang-version 1.1; namespace \"urn:rep\"; prefix r; container box { presence \"p\"; leaf a { type string; } leaf extra { type string; } } }",
                nos_yang::context::FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
        else {
            panic!("rep schema must compile");
        };
        let schema = Arc::new(compiled);
        let Ok(config) = decoder_xml(
            &schema,
            b"<box xmlns=\"urn:rep\"/>",
            &DecodingOptions::default(),
        ) else {
            panic!("config xml must decode");
        };
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let (Ok(box_path), Ok(a_path), Ok(extra_path), Ok(inst_path)) = (
            DataPath::parse("/rep:box"),
            DataPath::parse("/rep:box/a"),
            DataPath::parse("/rep:box/extra"),
            DataPath::parse("/svc:item[name='s1']"),
        ) else {
            panic!("paths must parse");
        };
        let instance = IdInstance::from_path(&inst_path);
        let mut memory = ServiceMemory::new_value();
        let effects = Effects::new(vec![
            DeviceEffect {
                device: "r1".to_owned(),
                path: box_path,
                operation: OperationTemplate::Replacement,
                value: None,
                insertion: None,
            },
            DeviceEffect {
                device: "r1".to_owned(),
                path: a_path,
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain("v1".to_owned())),
                insertion: None,
            },
        ]);
        let recorded = memory.record(&instance, &mut configs, &effects);
        assert!(recorded.is_ok(), "record failed: {recorded:?}");

        let mut drifted = configs.clone();
        if let Some(tree) = drifted.get_mut("r1") {
            assert!(tree.define_text(&extra_path, "oob").is_ok());
        }
        let Ok(empty_ctx) = ContextBuilder::new().compile() else {
            panic!("empty context must compile");
        };
        let data = DataTree::new(Arc::new(empty_ctx));
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &[],
        };
        let cycle = CycleServices::new(Arc::new(ServicePointRegistry::new()), Arc::new(NoSchema));
        let res = verify_sync(&cycle, &entry, &drifted, &instance);
        assert!(matches!(res, Ok(ServiceSyncState::NotSynced { .. })));
    }
}
