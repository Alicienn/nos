//! Top-node CFS service dispatching across lower RFS nodes for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §4. Implementation: `WP1013`. Tests: `WP1012T` (`tests/lsa_dispatch.rs`).
//!
//! [`LsaDispatcher`] groups a top service's target devices by lower node using [`LowerNodeMap`],
//! binds `LOWER_NODE`, `LOWER_DEVICES`, and `LOWER_INSTANCE_KEY` template variables, and evaluates
//! the existing `nos-services` template engine under `/devices/device[name=LOWER_NODE]/config`
//! against each lower node's imported YANG service models.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use nos_data::path::Predicate;
use nos_data::tree::DataTree;
use nos_devices::lsa::{LowerNodeId, LowerNodeMap, LsaError, NOS_LOWER_PROFILE, Placement};
use nos_store::engine::DeviceId;
use nos_txn::plan::ModificationTarget;
use nos_yang::context::YangContext;
use thiserror::Error;

use crate::cycle::{CycleEntry, CycleServices, OperationService, PlanService, ServiceWarning};
use crate::errors::{ServiceError, TemplateError};
use crate::memory::{DevicesState, IdInstance};
use crate::preview::{PreviewFormat, PreviewOptions, make_preview};
use crate::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use crate::template::Template;
use crate::template::evaluation::{Effects, SchemasProvider, TemplateContext, TemplateLimits};

/// Template variable bound to the target lower node identifier.
pub const VAR_LOWER_NODE: &str = "LOWER_NODE";

/// Template variable bound to the comma-separated original device names on that lower node.
pub const VAR_LOWER_DEVICES: &str = "LOWER_DEVICES";

/// Template variable bound to the deterministic lower service instance key derived from the top key.
pub const VAR_LOWER_INSTANCE_KEY: &str = "LOWER_INSTANCE_KEY";

/// Maximum number of characters kept from the top key values in a lower instance key.
const KEY_PREFIX_MAX: usize = 47;

/// Rendered template effects and metadata for a single lower node.
#[derive(Clone, PartialEq, Eq)]
pub struct LowerNodeEffects {
    /// Target lower node identifier.
    pub lower_node: LowerNodeId,
    /// Original device identifiers placed on this lower node, in order of first appearance.
    pub target_devices: Vec<DeviceId>,
    /// Deterministic instance key derived from the top service instance key.
    pub lower_instance_key: String,
    /// Effects produced by evaluating the service template under this lower node's schema.
    pub effects: Effects,
}

impl fmt::Debug for LowerNodeEffects {
    /// Shows lower node, device count, and effect count without leaking config values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerNodeEffects")
            .field("lower_node", &self.lower_node)
            .field("target_devices", &self.target_devices.len())
            .field("lower_instance_key", &self.lower_instance_key)
            .field("effects", &self.effects)
            .finish()
    }
}

/// Complete deterministic dispatch output for one top-node service instance.
#[derive(Clone, PartialEq, Eq)]
pub struct DispatchReport {
    /// Originating top CFS service instance identifier.
    pub top_instance: IdInstance,
    /// Per-lower-node effects in deterministic placement order.
    pub per_node: Vec<LowerNodeEffects>,
}

impl DispatchReport {
    /// Returns `true` if no lower node received any effect.
    pub fn is_empty(&self) -> bool {
        self.per_node.iter().all(|n| n.effects.is_empty())
    }

    /// Merges all per-lower-node effects into a single [`Effects`] value in deterministic order.
    ///
    /// The trace of the individual evaluations is not carried over.
    pub fn into_combined_effects(self) -> Effects {
        let mut ordinary = Vec::new();
        let mut before = Vec::new();
        let mut after = Vec::new();
        for node in &self.per_node {
            ordinary.extend(node.effects.effects().iter().cloned());
            before.extend(node.effects.effects_before_memory().iter().cloned());
            after.extend(node.effects.effects_after_memory().iter().cloned());
        }
        Effects::new(ordinary).with_out_of_memory_effects(before, after)
    }
}

impl fmt::Debug for DispatchReport {
    /// Shows top instance and lower node count without leaking config values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchReport")
            .field("top_instance", &self.top_instance)
            .field("lower_nodes", &self.per_node.len())
            .finish()
    }
}

/// Inputs required to evaluate a top CFS service template across lower nodes.
pub struct DispatchRequest<'a> {
    /// Top service instance path identifier.
    pub top_instance: &'a IdInstance,
    /// Target network device identifiers requested by the top service.
    pub target_devices: &'a [DeviceId],
    /// Service template targeting `/devices/device[name={$LOWER_NODE}]/config/...`.
    pub template: &'a Template,
    /// Top datastore view containing the service instance data.
    pub data: &'a DataTree,
    /// Schema provider supplying the imported lower-node YANG contexts keyed by lower node name.
    pub schemas: Arc<dyn SchemasProvider>,
    /// Existing lower-node configurations before the service operation, when available.
    pub configs: Option<&'a DevicesState>,
    /// Additional template variables supplied by the caller.
    pub extra_variables: BTreeMap<String, String>,
}

/// Dispatches top-node CFS services onto lower RFS nodes via [`LowerNodeMap`] and `nos-services`.
///
/// ```no_run
/// use nos_devices::lsa::LowerNodeMap;
/// use nos_services::lsa_dispatch::LsaDispatcher;
///
/// let dispatcher = LsaDispatcher::new(LowerNodeMap::default());
/// assert!(dispatcher.map().nodes().is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct LsaDispatcher {
    map: LowerNodeMap,
}

/// Everything the per-node template evaluation needs, independent of where it is called from.
struct Evaluation<'a> {
    instance: &'a IdInstance,
    template: &'a Template,
    data: &'a DataTree,
    schemas: &'a Arc<dyn SchemasProvider>,
    configs: Option<&'a DevicesState>,
    limits: TemplateLimits,
    extra_variables: &'a BTreeMap<String, String>,
}

impl LsaDispatcher {
    /// Creates an [`LsaDispatcher`] backed by `map`.
    pub fn new(map: LowerNodeMap) -> Self {
        Self { map }
    }

    /// Returns a reference to the placement map.
    pub fn map(&self) -> &LowerNodeMap {
        &self.map
    }

    /// Deterministically derives the lower service instance key from `top_instance` and
    /// `lower_node` (`NSO-SERVICE-FASTMAP-03`).
    ///
    /// Identical inputs always yield the exact same key across recalculations and processes.
    ///
    /// The key is made of the predicate key values of the top instance path, joined with `-`,
    /// every byte outside `[A-Za-z0-9._-]` replaced by `_`, cut to 47 characters, then `-` and the
    /// first 16 hexadecimal digits of the SHA-256 of the canonical instance text (`lsa-<16 hex>`
    /// when the path has no key). It does not depend on the lower node: each lower node owns a
    /// separate configuration, so the same key is unambiguous there.
    pub fn derive_lower_instance_key(
        top_instance: &IdInstance,
        _lower_node: &LowerNodeId,
    ) -> String {
        let mut values: Vec<String> = Vec::new();
        if let Ok(path) = top_instance.path() {
            for step in path.steps() {
                if let Predicate::Keys(keys) = &step.predicate {
                    values.extend(keys.iter().map(|(_, value)| value.clone()));
                }
            }
        }
        let joined = values.join("-");
        let mut prefix = String::new();
        for byte in joined.bytes() {
            if prefix.len() >= KEY_PREFIX_MAX {
                break;
            }
            let c = char::from(byte);
            prefix.push(
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                },
            );
        }
        if prefix.is_empty() {
            prefix.push_str("lsa");
        }
        let digest = sha256(top_instance.text().as_bytes());
        let mut key = prefix;
        key.push('-');
        for byte in digest.iter().take(8) {
            key.push_str(&format!("{byte:02x}"));
        }
        key
    }

    /// Evaluates `request` across every lower node hosting at least one device in
    /// `request.target_devices`.
    ///
    /// Placement is checked atomically before any template evaluation: if any target device has
    /// no lower node or matches multiple lower nodes, fails with [`LsaDispatchError::Placement`]
    /// and produces zero effects.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`], [`LsaDispatchError::Template`], or
    /// [`LsaDispatchError::Service`].
    pub fn dispatch(
        &self,
        request: &DispatchRequest<'_>,
    ) -> Result<DispatchReport, LsaDispatchError> {
        let placements = self.map.group_by_lower_node(request.target_devices)?;
        let per_node = evaluate_placements(
            &placements,
            &Evaluation {
                instance: request.top_instance,
                template: request.template,
                data: request.data,
                schemas: &request.schemas,
                configs: request.configs,
                limits: TemplateLimits::default(),
                extra_variables: &request.extra_variables,
            },
        )?;
        Ok(DispatchReport {
            top_instance: request.top_instance.clone(),
            per_node,
        })
    }

    /// Plans a full FASTMAP service cycle (`Create`, `Modify`, `Delete`) for top instances
    /// targeting lower nodes, reusing [`crate::cycle::CycleServices`] and
    /// [`crate::memory::ServiceMemory`].
    ///
    /// The schemas of the lower nodes are those of the trees in `entry.configs`: every lower node
    /// that a `Create` or `Modify` writes to must have a configuration tree there. Service points
    /// implemented by a template are dispatched per lower node; any other implementation is
    /// left unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`] (a template
    /// failure is reported as [`LsaDispatchError::Template`]).
    pub fn plan_cycle(
        &self,
        registry: &ServicePointRegistry,
        entry: &CycleEntry<'_>,
        targets_by_instance: &BTreeMap<IdInstance, Vec<DeviceId>>,
    ) -> Result<PlanService, LsaDispatchError> {
        let schemas: Arc<dyn SchemasProvider> = Arc::new(ConfigSchemas::new(entry.configs));
        self.plan_cycle_with_schemas(registry, schemas, entry, targets_by_instance)
    }

    /// Plans a full FASTMAP service cycle (`Create`, `Modify`, `Delete`) for top instances
    /// targeting lower nodes, giving callbacks and templates the caller's [`SchemasProvider`]
    /// (such as server-wide device schemas, profiles and NED IDs) with `entry.configs` as
    /// fallback, and sharing the template catalog and properties source of `registry`.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`] (a template
    /// failure is reported as [`LsaDispatchError::Template`]).
    pub fn plan_cycle_with_schemas(
        &self,
        registry: &ServicePointRegistry,
        schemas: Arc<dyn SchemasProvider>,
        entry: &CycleEntry<'_>,
        targets_by_instance: &BTreeMap<IdInstance, Vec<DeviceId>>,
    ) -> Result<PlanService, LsaDispatchError> {
        for operation in entry.operations {
            if let OperationService::Create { instance, .. }
            | OperationService::Modify { instance, .. } = operation
            {
                let devices = targets_by_instance.get(instance).ok_or_else(|| {
                    ServiceError::InstanceUnknown {
                        instance: instance.clone(),
                    }
                })?;
                self.map.group_by_lower_node(devices)?;
            }
        }
        let targets = Arc::new(targets_by_instance.clone());
        let dispatching = ServicePointRegistry::with_shared_state_from(registry);
        for point in registry.points() {
            let implementation = match registry.obtain(&point)? {
                Implementation::OnlyTemplate(template) => {
                    Implementation::Callback(Arc::new(LowerNodeCallback {
                        map: self.map.clone(),
                        template,
                        targets: Arc::clone(&targets),
                        point: point.clone(),
                    }))
                }
                other => other,
            };
            dispatching.record(&point, implementation)?;
        }
        let combined: Arc<dyn SchemasProvider> = Arc::new(CombinedSchemas {
            primary: schemas,
            fallback: ConfigSchemas::new(entry.configs),
        });
        let cycle = CycleServices::new(Arc::new(dispatching), combined);
        cycle.compute(entry).map_err(|error| match error {
            ServiceError::Template(template) => LsaDispatchError::Template(*template),
            other => LsaDispatchError::Service(other),
        })
    }

    /// Converts a [`PlanService`] into per-lower-node [`ModificationTarget`] targets suitable for
    /// `LsaQueue` or synchronous J2 transactions.
    ///
    /// Only the lower nodes touched by the plan appear in the result.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`].
    pub fn to_lower_modifications(
        &self,
        plan: &PlanService,
    ) -> Result<BTreeMap<LowerNodeId, ModificationTarget>, LsaDispatchError> {
        let mut modifications = BTreeMap::new();
        for name in plan.touched_devices() {
            let node = self.declared_node(&name)?;
            let target =
                plan.targets()
                    .get(&name)
                    .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                        device: name.clone(),
                    })?;
            modifications.insert(node, ModificationTarget::Wanted(target.clone()));
        }
        Ok(modifications)
    }

    /// Produces a dry-run preview grouped by [`LowerNodeId`] without modifying configs or store.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`].
    pub fn preview_by_lower_node(
        &self,
        plan: &PlanService,
        schemas: &dyn SchemasProvider,
        format: PreviewFormat,
    ) -> Result<BTreeMap<LowerNodeId, String>, LsaDispatchError> {
        let mut previews = BTreeMap::new();
        for (name, difference) in plan.differences() {
            let node = self.declared_node(name)?;
            if schemas.schema(name).is_none() {
                return Err(ServiceError::AbsentDeviceSchema {
                    device: name.clone(),
                }
                .into());
            }
            let targets: DevicesState = plan
                .targets()
                .iter()
                .filter(|(device, _)| *device == name)
                .map(|(device, tree)| (device.clone(), tree.clone()))
                .collect();
            let warnings: Vec<ServiceWarning> = plan
                .warnings()
                .iter()
                .filter(|warning| match warning {
                    ServiceWarning::ConcurrentWrite { device, .. } => device == name,
                })
                .cloned()
                .collect();
            let single = PlanService::from_parts(
                plan.operations().to_vec(),
                BTreeMap::from([(name.clone(), difference.clone())]),
                targets,
                plan.memory_after().clone(),
                plan.memory_modified(),
                warnings,
                plan.data_instances().clone(),
            );
            let text = make_preview(&single, None, format, &PreviewOptions::default())?;
            previews.insert(node, text);
        }
        Ok(previews)
    }

    /// Validates `device` as a lower node name declared in the placement map.
    fn declared_node(&self, device: &str) -> Result<LowerNodeId, LsaDispatchError> {
        let node = LowerNodeId::new(device)?;
        if self.map.node(&node).is_none() {
            return Err(LsaError::InvalidMap {
                field: "lower_node".to_owned(),
                reason: format!("'{device}' is not declared in the placement map"),
            }
            .into());
        }
        Ok(node)
    }
}

/// Evaluates the template once per placement, in placement order.
fn evaluate_placements(
    placements: &[Placement],
    evaluation: &Evaluation<'_>,
) -> Result<Vec<LowerNodeEffects>, LsaDispatchError> {
    let path = evaluation.instance.path()?;
    let mut per_node = Vec::with_capacity(placements.len());
    for placement in placements {
        let key =
            LsaDispatcher::derive_lower_instance_key(evaluation.instance, &placement.lower_node);
        let devices = placement
            .devices
            .iter()
            .map(DeviceId::as_str)
            .collect::<Vec<_>>()
            .join(",");
        let mut context = TemplateContext::new(
            evaluation.data,
            path.clone(),
            Arc::clone(evaluation.schemas),
        )
        .with_limits(evaluation.limits);
        for (name, value) in evaluation.extra_variables {
            context = context.with_variable(name, value);
        }
        context = context
            .with_variable(VAR_LOWER_NODE, placement.lower_node.as_str())
            .with_variable(VAR_LOWER_DEVICES, &devices)
            .with_variable(VAR_LOWER_INSTANCE_KEY, &key);
        if let Some(configs) = evaluation.configs {
            context = context.with_configs(configs);
        }
        let effects = evaluation.template.apply(&context)?;
        per_node.push(LowerNodeEffects {
            lower_node: placement.lower_node.clone(),
            target_devices: placement.devices.clone(),
            lower_instance_key: key,
            effects,
        });
    }
    Ok(per_node)
}

/// Service callback standing in for a template point during [`LsaDispatcher::plan_cycle`]: it
/// dispatches the template over the lower nodes of the instance and merges the effects.
struct LowerNodeCallback {
    map: LowerNodeMap,
    template: Arc<Template>,
    targets: Arc<BTreeMap<IdInstance, Vec<DeviceId>>>,
    point: String,
}

impl ServiceCallback for LowerNodeCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let instance = IdInstance::from_path(context.instance());
        let devices = self
            .targets
            .get(&instance)
            .ok_or_else(|| ServiceError::InstanceUnknown {
                instance: instance.clone(),
            })?;
        let placements = self.map.group_by_lower_node(devices).map_err(|error| {
            ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: error.to_string(),
            }
        })?;
        let no_variables = BTreeMap::new();
        let schemas = context.schemas();
        let per_node = evaluate_placements(
            &placements,
            &Evaluation {
                instance: &instance,
                template: &self.template,
                data: context.data(),
                schemas,
                configs: context.configs(),
                limits: context.limits(),
                extra_variables: &no_variables,
            },
        )
        .map_err(|error| match error {
            LsaDispatchError::Template(TemplateError::UnknownDevice { device, .. }) => {
                ServiceError::AbsentDeviceSchema { device }
            }
            LsaDispatchError::Template(other) => ServiceError::Template(Box::new(other)),
            LsaDispatchError::Service(service) => service,
            LsaDispatchError::Placement(other) => ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: other.to_string(),
            },
        })?;
        Ok(DispatchReport {
            top_instance: instance,
            per_node,
        }
        .into_combined_effects())
    }
}

/// Schemas of the lower nodes taken from the configuration trees of a cycle entry.
struct ConfigSchemas {
    schemas: BTreeMap<String, Arc<YangContext>>,
}

impl ConfigSchemas {
    fn new(configs: &DevicesState) -> Self {
        Self {
            schemas: configs
                .iter()
                .map(|(name, tree)| (name.clone(), Arc::clone(tree.schema())))
                .collect(),
        }
    }
}

impl SchemasProvider for ConfigSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.schemas.get(device).cloned()
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.schemas
            .contains_key(device)
            .then(|| NOS_LOWER_PROFILE.to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.schemas.keys().cloned().collect()
    }
}

/// Primary schemas provider backed by `ConfigSchemas` for any lower node present only in `configs`.
struct CombinedSchemas {
    primary: Arc<dyn SchemasProvider>,
    fallback: ConfigSchemas,
}

impl SchemasProvider for CombinedSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.primary
            .schema(device)
            .or_else(|| self.fallback.schema(device))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.primary
            .profile(device)
            .or_else(|| self.fallback.profile(device))
    }

    fn ned_id(&self, device: &str) -> Option<String> {
        self.primary
            .ned_id(device)
            .or_else(|| self.fallback.ned_id(device))
    }

    fn devices(&self) -> Vec<String> {
        let mut all: BTreeSet<String> = self.primary.devices().into_iter().collect();
        all.extend(self.fallback.devices());
        all.into_iter().collect()
    }
}

/// SHA-256 digest (FIPS 180-4) of `data`.
fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Typed errors for top-to-lower service dispatching.
#[derive(Debug, Error)]
pub enum LsaDispatchError {
    /// Device placement failed (`NoLowerNode` or `AmbiguousPlacement`); no effects were emitted.
    #[error("LSA placement failed: {0}")]
    Placement(#[from] LsaError),

    /// Template evaluation or lower-model schema validation failed.
    #[error("LSA template evaluation failed: {0}")]
    Template(#[from] TemplateError),

    /// Service lifecycle or FASTMAP memory error.
    #[error("LSA service cycle error: {0}")]
    Service(#[from] ServiceError),
}

#[cfg(test)]
mod tests {
    use nos_data::path::DataPath;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn id(text: &str) -> Result<IdInstance, nos_data::errors::DataError> {
        Ok(IdInstance::from_path(&DataPath::parse(text)?))
    }

    #[test]
    fn lsa_dispatch_sha256_matches_published_vectors() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn lsa_dispatch_key_has_shape_and_is_stable() -> Result<(), Box<dyn std::error::Error>> {
        let top = id("/example-cfs-vlan:vlan-cfs[name='a b/c']")?;
        let node = LowerNodeId::new("lower-1")?;
        let key = LsaDispatcher::derive_lower_instance_key(&top, &node);
        assert_eq!(key, LsaDispatcher::derive_lower_instance_key(&top, &node));
        assert!(key.starts_with("a_b_c-"), "{key}");
        assert_eq!(key.len(), "a_b_c-".len() + 16);
        assert!(LowerNodeId::new(&key).is_ok());
        Ok(())
    }

    #[test]
    fn lsa_dispatch_key_is_truncated_to_64_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let long = "k".repeat(200);
        let top = id(&format!("/m:l[name='{long}']"))?;
        let key = LsaDispatcher::derive_lower_instance_key(&top, &LowerNodeId::new("n")?);
        assert_eq!(key.len(), 64);
        Ok(())
    }

    #[test]
    fn lsa_dispatch_key_without_predicate_uses_lsa_prefix() -> Result<(), Box<dyn std::error::Error>>
    {
        let top = id("/m:service")?;
        let key = LsaDispatcher::derive_lower_instance_key(&top, &LowerNodeId::new("n")?);
        assert!(key.starts_with("lsa-"), "{key}");
        assert_eq!(key.len(), 20);
        Ok(())
    }

    #[test]
    fn lsa_dispatch_empty_report_combines_to_empty_effects() {
        let report = DispatchReport {
            top_instance: IdInstance::from_path(&DataPath::root()),
            per_node: Vec::new(),
        };
        assert!(report.is_empty());
        assert!(report.into_combined_effects().is_empty());
    }

    #[test]
    fn lsa_dispatch_combined_schemas_preserves_primary_metadata_and_falls_back_to_configs() {
        let yang = r#"module lsa-comb-test {
          yang-version 1.1;
          namespace "urn:lsa-comb-test";
          prefix lc;
          container box { leaf v { type string; } }
        }"#;
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .unwrap_or_else(|e| panic!("add yang: {e}"))
                .compile()
                .unwrap_or_else(|e| panic!("compile yang: {e}")),
        );
        let empty = nos_data::codec_xml::decoder_xml(
            &schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>",
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .unwrap_or_else(|e| panic!("decode: {e}"));

        struct PrimarySchemas(Arc<YangContext>);
        impl SchemasProvider for PrimarySchemas {
            fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
                (device == "low-primary").then(|| Arc::clone(&self.0))
            }
            fn profile(&self, device: &str) -> Option<String> {
                (device == "low-primary").then(|| "custom-profile".to_owned())
            }
            fn ned_id(&self, device: &str) -> Option<String> {
                (device == "low-primary").then(|| "urn:example:ned:netconf-1.0".to_owned())
            }
            fn devices(&self) -> Vec<String> {
                vec!["low-primary".to_owned()]
            }
        }

        let mut configs = DevicesState::new();
        configs.insert("low-fallback".to_owned(), empty);
        let combined = CombinedSchemas {
            primary: Arc::new(PrimarySchemas(Arc::clone(&schema))),
            fallback: ConfigSchemas::new(&configs),
        };
        assert!(combined.schema("low-primary").is_some());
        assert_eq!(
            combined.profile("low-primary").as_deref(),
            Some("custom-profile")
        );
        assert_eq!(
            combined.ned_id("low-primary").as_deref(),
            Some("urn:example:ned:netconf-1.0")
        );
        assert!(combined.schema("low-fallback").is_some());
        assert_eq!(
            combined.profile("low-fallback").as_deref(),
            Some(NOS_LOWER_PROFILE)
        );
        assert!(combined.ned_id("low-fallback").is_none());
        assert_eq!(
            combined.devices(),
            vec!["low-fallback".to_owned(), "low-primary".to_owned()]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lsa_plan_cycle_shares_package_templates_with_external_callbacks() {
        use crate::memory::ServiceMemory;
        use crate::servicepoint::{
            CallbackContext, CallbackResult, ExternalCallbackError, ExternalServiceCallback,
            FutureCallback, TemplateParameters,
        };
        use crate::template::Template;

        let stub_yang = r#"module nos-services-stub {
          yang-version 1.1;
          namespace "urn:nos:params:xml:ns:yang:nos-services-stub";
          prefix nss;
          extension servicepoint { argument name; }
        }"#;
        let cfs_yang = r#"module cfs-cb-test {
          yang-version 1.1;
          namespace "urn:cfs-cb-test";
          prefix c;
          import nos-services-stub { prefix nss; }
          list svc {
            key name;
            nss:servicepoint "cb-sp";
            leaf name { type string; }
            leaf target { type string; }
            leaf tpl { type string; }
          }
        }"#;
        let rfs_yang = r#"module rfs-cb-test {
          yang-version 1.1;
          namespace "urn:rfs-cb-test";
          prefix r;
          list item {
            key name;
            leaf name { type string; }
            leaf val { type string; }
          }
        }"#;
        let cfs_schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(stub_yang, nos_yang::context::FormatSource::Yang)
                .unwrap_or_else(|e| panic!("stub yang: {e}"))
                .add_module_text(cfs_yang, nos_yang::context::FormatSource::Yang)
                .unwrap_or_else(|e| panic!("cfs yang: {e}"))
                .compile()
                .unwrap_or_else(|e| panic!("cfs compile: {e}")),
        );
        let rfs_schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(rfs_yang, nos_yang::context::FormatSource::Yang)
                .unwrap_or_else(|e| panic!("rfs yang: {e}"))
                .compile()
                .unwrap_or_else(|e| panic!("rfs compile: {e}")),
        );

        struct ApplyTemplateCb;
        impl ExternalServiceCallback for ApplyTemplateCb {
            fn create<'a>(
                &'a self,
                ctx: CallbackContext,
            ) -> FutureCallback<'a, Result<CallbackResult, ExternalCallbackError>> {
                Box::pin(async move {
                    let tpl_name = ctx
                        .access
                        .read(&format!("{}/tpl", ctx.service_path))
                        .await
                        .map_err(|e| ExternalCallbackError::Service(Box::new(e)))?
                        .unwrap_or_default();
                    let params = TemplateParameters {
                        name: tpl_name,
                        variables: vec![("LOWER".to_owned(), "'low-1'".to_owned())],
                        context_path: None,
                        flags: 0,
                    };
                    ctx.access
                        .apply_template(&params)
                        .await
                        .map_err(|e| ExternalCallbackError::Service(Box::new(e)))?;
                    Ok(CallbackResult::default())
                })
            }
        }

        let map = LowerNodeMap::from_yaml(
            "lower_nodes:\n  - name: low-1\n    cluster: c1\n    service_models: ['rfs-*']\n    devices:\n      - prefix: 'pe-'\n",
        )
        .unwrap_or_else(|e| panic!("map: {e}"));
        let dispatcher = LsaDispatcher::new(map);
        let registry = ServicePointRegistry::new();
        let template_xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
          <devices xmlns="http://tail-f.com/ns/ncs">
            <device>
              <name>{$LOWER}</name>
              <config>
                <item xmlns="urn:rfs-cb-test">
                  <name>{name}</name>
                  <val>{target}</val>
                </item>
              </config>
            </device>
          </devices>
        </config-template>"#;
        let parsed = Arc::new(
            Template::parse("my-tpl", template_xml)
                .unwrap_or_else(|e| panic!("parse template: {e}")),
        );
        registry.record_package_template("my-pkg", parsed);
        registry
            .record_external_callback("cb-sp", Arc::new(ApplyTemplateCb))
            .unwrap_or_else(|e| panic!("record callback: {e}"));

        let empty_rfs = nos_data::codec_xml::decoder_xml(
            &rfs_schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>",
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .unwrap_or_else(|e| panic!("rfs empty: {e}"));
        let mut configs = DevicesState::new();
        configs.insert("low-1".to_owned(), empty_rfs);

        let data_ok = nos_data::codec_xml::decoder_xml(
            &cfs_schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><svc xmlns=\"urn:cfs-cb-test\"><name>s1</name><target>pe-1</target><tpl>my-tpl</tpl></svc></data>",
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .unwrap_or_else(|e| panic!("data ok: {e}"));
        let inst = id("/cfs-cb-test:svc[name='s1']").unwrap_or_else(|e| panic!("id: {e}"));
        let memory = ServiceMemory::new_value();
        let ops = vec![OperationService::Create {
            instance: inst.clone(),
            point: "cb-sp".to_owned(),
        }];
        let targets = BTreeMap::from([(
            inst.clone(),
            vec![DeviceId::new("pe-1").unwrap_or_else(|e| panic!("dev: {e}"))],
        )]);
        let entry = CycleEntry {
            data: &data_ok,
            configs: &configs,
            memory: &memory,
            operations: &ops,
        };
        let plan = dispatcher
            .plan_cycle(&registry, &entry, &targets)
            .unwrap_or_else(|e| panic!("plan_cycle failed: {e}"));
        assert!(plan.touched_devices().contains("low-1"));

        let data_missing = nos_data::codec_xml::decoder_xml(
            &cfs_schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><svc xmlns=\"urn:cfs-cb-test\"><name>s1</name><target>pe-1</target><tpl>missing-tpl</tpl></svc></data>",
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .unwrap_or_else(|e| panic!("data missing: {e}"));
        let entry_missing = CycleEntry {
            data: &data_missing,
            configs: &configs,
            memory: &memory,
            operations: &ops,
        };
        let err = dispatcher
            .plan_cycle(&registry, &entry_missing, &targets)
            .expect_err("missing template must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown template 'missing-tpl'") && msg.contains("my-tpl"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("unknown service point"),
            "must not report unknown service point: {msg}"
        );
    }
}
