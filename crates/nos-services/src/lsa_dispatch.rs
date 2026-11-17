//! Top-node CFS service dispatching across lower RFS nodes for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §4. Implementation: `WP1013`. Tests: `WP1012T` (`tests/lsa_dispatch.rs`).
//!
//! [`LsaDispatcher`] groups a top service's target devices by lower node using [`LowerNodeMap`],
//! binds `LOWER_NODE`, `LOWER_DEVICES`, and `LOWER_INSTANCE_KEY` template variables, and evaluates
//! the existing `nos-services` template engine under `/devices/device[name=LOWER_NODE]/config`
//! against each lower node's imported YANG service models.

use std::collections::BTreeMap;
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
        let dispatching = ServicePointRegistry::new();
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
        let schemas: Arc<dyn SchemasProvider> = Arc::new(ConfigSchemas::new(entry.configs));
        let cycle = CycleServices::new(Arc::new(dispatching), schemas);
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

/// SHA-256 digest (FIPS 180-4) of `data`.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_length = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());
    for block in message.as_chunks::<64>().0 {
        let mut schedule: Vec<u32> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_be_bytes(*word))
            .collect();
        for i in 16..64 {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            let next = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
            schedule.push(next);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (constant, word) in K.iter().zip(&schedule) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(*constant)
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut digest = [0_u8; 32];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    digest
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
}
