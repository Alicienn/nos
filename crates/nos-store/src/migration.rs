//! Online migration of configurations between two schema fingerprints.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use nos_data::{defaults::full_form, diff::diff, path::DataPath, tree::DataTree, value::DataValue};
use nos_yang::context::{SchemaFingerprint, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};

use crate::{
    engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Operation, Store, Timestamp},
    errors::StorageError,
};

const SPACE: &str = "migration";
const KEY: &str = "etat";
const AUTHOR: &str = "migration";
const DEVICE_CAP: usize = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRename {
    de: String,
    to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Persistence {
    version: u8,
    old: String,
    new: String,
    ids: Vec<String>,
    cursor: usize,
    done_batches: u64,
    total_batches: u64,
    migrated_devices: u64,
    status: String,
    batch_size: usize,
    #[serde(default)]
    renames: Vec<PersistedRename>,
}

fn error(message: impl Into<String>) -> StorageError {
    StorageError::Engine {
        message: message.into(),
    }
}

fn path(text: &str) -> Result<DataPath, StorageError> {
    DataPath::parse(text).map_err(StorageError::Data)
}

fn label_type(ctx: &YangContext, path: &DataPath) -> String {
    ctx.node(&path.to_string())
        .ok()
        .and_then(|n| n.leaf_type())
        .map(|t| match t.kind() {
            TypeKind::Int8 => "int8",
            TypeKind::Int16 => "int16",
            TypeKind::Int32 => "int32",
            TypeKind::Int64 => "int64",
            TypeKind::Uint8 => "uint8",
            TypeKind::Uint16 => "uint16",
            TypeKind::Uint32 => "uint32",
            TypeKind::Uint64 => "uint64",
            TypeKind::Chain => "string",
            TypeKind::Boolean => "boolean",
            TypeKind::Enumeration => "enumeration",
            TypeKind::Decimal64 { .. } => "decimal64",
            TypeKind::Bits => "bits",
            TypeKind::Binary => "binary",
            TypeKind::Leafref => "leafref",
            TypeKind::Identityref => "identityref",
            TypeKind::Empty => "empty",
            TypeKind::Union => "union",
            TypeKind::InstanceIdentifier => "instance-identifier",
        })
        .unwrap_or("node")
        .to_owned()
}

fn rename_path(text: &str, renames: &[Rename]) -> Result<Option<DataPath>, StorageError> {
    if renames.is_empty() {
        return Ok(None);
    }
    let segments = segments_instance(text);
    let schema_segments = segments
        .iter()
        .map(|segment| segment_schema(segment).to_owned())
        .collect::<Vec<_>>();
    for r in renames {
        let de = segments_instance(&r.de.to_string());
        let to = segments_instance(&r.to.to_string());
        if schema_segments.len() < de.len()
            || !schema_segments
                .iter()
                .zip(&de)
                .all(|(instance, schema)| *instance == segment_schema(schema))
        {
            continue;
        }
        let mut output = to
            .iter()
            .enumerate()
            .map(|(index, segment)| {
                let selectors = segments
                    .get(index)
                    .map(|source| &source[segment_schema(source).len()..])
                    .unwrap_or("");
                format!("{}{selectors}", segment_schema(segment))
            })
            .collect::<Vec<_>>();
        output.extend(segments.iter().skip(de.len()).cloned());
        return Ok(Some(path(&format!("/{}", output.join("/")))?));
    }
    Ok(None)
}

fn segments_instance(text: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut start = usize::from(text.starts_with('/'));
    let mut brackets = 0_u32;
    for (index, character) in text.char_indices().skip(start) {
        match character {
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '/' if brackets == 0 => {
                if start < index {
                    segments.push(text[start..index].to_owned());
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        segments.push(text[start..].to_owned());
    }
    segments
}

fn segment_schema(segment: &str) -> &str {
    segment.split_once('[').map_or(segment, |(name, _)| name)
}

#[derive(Default)]
struct CacheSchema<'a> {
    target: HashMap<String, Option<NodeSchema<'a>>>,
    has_mandatory_leaves: Option<bool>,
}

fn cached_node<'a>(
    cache: &mut HashMap<String, Option<NodeSchema<'a>>>,
    context: &'a YangContext,
    path: &str,
) -> Option<NodeSchema<'a>> {
    *cache
        .entry(path.to_owned())
        .or_insert_with(|| context.node(path).ok())
}

fn schema_instance_path(text: &str) -> String {
    let mut output = String::new();
    let mut brackets = 0_u32;
    for c in text.chars() {
        match c {
            '[' => {
                brackets += 1;
            }
            ']' => {
                brackets = brackets.saturating_sub(1);
            }
            _ if brackets > 0 => {}
            _ => output.push(c),
        }
    }
    output
}

fn convert<'a>(
    tree: &DataTree,
    target: &'a Arc<YangContext>,
    renames: &[Rename],
    device: &DeviceId,
    cache: &mut CacheSchema<'a>,
) -> Result<(DataTree, u64, Vec<MigrationProblem>), StorageError> {
    let complete = full_form(tree);
    let explicit_values = tree
        .browse()
        .map(|(p, _)| p.to_string())
        .collect::<HashSet<_>>();
    let mut output = DataTree::new(Arc::clone(target));
    let mut problems = Vec::new();
    let mut removed_entries = 0_u64;
    for (original, view) in complete.browse() {
        let text = original.to_string();
        let value = view.value().map(DataValue::canonical_form);
        let target_route = rename_path(&text, renames)?.or_else(|| Some(original.clone()));
        let Some(target_route) = target_route else {
            continue;
        };
        let target_schema_path = schema_instance_path(&target_route.to_string());
        let Some(target_node) = cached_node(&mut cache.target, target, &target_schema_path) else {
            removed_entries = removed_entries.saturating_add(1);
            continue;
        };
        match target_node.kind() {
            NodeKind::Container { presence: true } => {
                if explicit_values.contains(&text) {
                    output.create(&target_route)?;
                }
                continue;
            }
            NodeKind::LeavesList => {
                if !explicit_values.contains(&text) {
                    continue;
                }
                let Some(value_text) = value else {
                    continue;
                };
                match DataValue::from_lexical(target_node, &value_text) {
                    Ok(typed_val) => {
                        let canonical = typed_val.canonical_form();
                        let normalized_route = match target_route.parent() {
                            Some(parent_path) => parent_path.join(nos_data::path::Step::new_value(
                                Some(target_node.module()),
                                target_node.name(),
                                nos_data::path::Predicate::DataValue(canonical),
                            )),
                            None => target_route.clone(),
                        };
                        if target_node
                            .leaf_type()
                            .is_some_and(|t| t.kind() == TypeKind::InstanceIdentifier)
                        {
                            output.define_text(&normalized_route, &value_text)?;
                        } else if let Some(orig_val) = view.value()
                            && orig_val.conforms_to(target_node).is_ok()
                        {
                            if output
                                .define_leaf(&normalized_route, orig_val.clone())
                                .is_err()
                            {
                                output.create(&normalized_route)?;
                            }
                        } else {
                            output.create(&normalized_route)?;
                        }
                    }
                    Err(_) => {
                        problems.push(MigrationProblem {
                            device: device.clone(),
                            path: target_route,
                            kind: ProblemKind::ValueOutOfType { value: value_text },
                        });
                    }
                }
                continue;
            }
            NodeKind::Leaf => {}
            _ => continue,
        }
        let Some(value) = value else { continue };
        let source_node = view.schema();
        let default_source = source_node.defaults().first().cloned();
        let default_target = target_node.defaults().first().cloned();
        let is_explicit = explicit_values.contains(&text);
        let value_text = if !is_explicit
            && default_source.as_deref() == Some(value.as_str())
            && default_target.is_some()
        {
            default_target.unwrap_or(value)
        } else {
            value
        };
        match DataValue::from_lexical(target_node, &value_text) {
            Ok(parsed_value) => {
                if target_node
                    .leaf_type()
                    .is_some_and(|leaf_type| leaf_type.kind() == TypeKind::InstanceIdentifier)
                {
                    output.define_text(&target_route, &value_text)?;
                } else if is_explicit
                    && let Some(orig_val) = view.value()
                    && !matches!(orig_val, DataValue::InstanceIdentifier(_))
                    && orig_val.conforms_to(target_node).is_ok()
                {
                    output.define_leaf(&target_route, orig_val.clone())?;
                } else {
                    output.define_leaf(&target_route, parsed_value)?;
                }
            }
            Err(_) => {
                problems.push(MigrationProblem {
                    device: device.clone(),
                    path: target_route,
                    kind: ProblemKind::ValueOutOfType { value: value_text },
                });
            }
        }
    }
    // Any mandatory leaf that is absent in the converted tree and has no default blocks the migration.
    let has_mandatory = *cache.has_mandatory_leaves.get_or_insert_with(|| {
        for root in target.roots() {
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                if n.kind() == NodeKind::Leaf && n.mandatory() && n.defaults().is_empty() {
                    return true;
                }
                stack.extend(n.children_data());
            }
        }
        false
    });
    if has_mandatory {
        let mut instances_by_id: HashMap<nos_yang::context::SchemaNodeId, Vec<DataPath>> =
            HashMap::new();
        for (p_inst, v_inst) in output.browse() {
            instances_by_id
                .entry(v_inst.schema().id())
                .or_default()
                .push(p_inst);
        }
        for root in target.roots() {
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                if n.kind() == NodeKind::Leaf && n.mandatory() && n.defaults().is_empty() {
                    let p = n.schema_path();
                    let mut scope_ancestor = None;
                    let mut inside_optional_case = None;
                    let mut cur = n.parent();
                    while let Some(anc) = cur {
                        match anc.kind() {
                            NodeKind::List | NodeKind::Container { presence: true } => {
                                scope_ancestor = Some(anc);
                                break;
                            }
                            NodeKind::Case
                                if anc.parent().is_none_or(|ch| !ch.mandatory())
                                    && inside_optional_case.is_none() =>
                            {
                                inside_optional_case = Some(anc);
                            }
                            _ => {}
                        }
                        cur = anc.parent();
                    }
                    let leaf_instances = instances_by_id
                        .get(&n.id())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let case_is_active = |prefix_steps: &[nos_data::path::Step]| -> bool {
                        let Some(case_node) = inside_optional_case else {
                            return true;
                        };
                        let mut case_stack = case_node.children_data();
                        while let Some(cn) = case_stack.pop() {
                            if instances_by_id.get(&cn.id()).is_some_and(|paths| {
                                paths.iter().any(|cp| cp.steps().starts_with(prefix_steps))
                            }) {
                                return true;
                            }
                            case_stack.extend(cn.children_data());
                        }
                        false
                    };
                    let missing = match scope_ancestor {
                        None => case_is_active(&[]) && leaf_instances.is_empty(),
                        Some(anc) => instances_by_id
                            .get(&anc.id())
                            .map(Vec::as_slice)
                            .unwrap_or(&[])
                            .iter()
                            .any(|anc_path| {
                                case_is_active(anc_path.steps())
                                    && !leaf_instances
                                        .iter()
                                        .any(|lp| lp.steps().starts_with(anc_path.steps()))
                            }),
                    };
                    if missing {
                        problems.push(MigrationProblem {
                            device: device.clone(),
                            path: path(&p)?,
                            kind: ProblemKind::MandatoryWithoutDefault,
                        });
                    }
                }
                stack.extend(n.children_data());
            }
        }
    }
    let lists: Vec<String> = output
        .browse()
        .filter_map(|(p, view)| (view.schema().kind() == NodeKind::List).then(|| p.to_string()))
        .collect();
    for root in target.roots() {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.kind() == NodeKind::Leaf
                && let Some(default_value) = n.defaults().first()
            {
                let schema_path = n.schema_path();
                if let Some((parent_schema, name)) = schema_path.rsplit_once('/') {
                    for instance in &lists {
                        if schema_instance_path(instance) == parent_schema {
                            let destination = path(&format!("{instance}/{name}"))?;
                            if output.obtain(&destination).is_none() {
                                output.define_text(&destination, default_value)?;
                                output.remove_brand(&destination);
                            }
                        }
                    }
                }
            }
            stack.extend(n.children_data());
        }
    }
    Ok((output, removed_entries, problems))
}

fn do_load(store: &Store) -> Result<Persistence, StorageError> {
    let auxiliary = store
        .read_auxiliary(SPACE, KEY)?
        .ok_or(StorageError::MigrationUnknown)?;
    if auxiliary.bytes.len() > 16 * 1024 * 1024 {
        return Err(StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "migration state too large".into(),
        });
    }
    let state: Persistence =
        serde_json::from_slice(&auxiliary.bytes).map_err(|_| StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "invalid migration state".into(),
        })?;
    if state.version != 1
        || state.ids.len() > DEVICE_CAP
        || state.cursor > state.ids.len()
        || state.batch_size == 0
        || state.batch_size > 1000
    {
        return Err(StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "migration state bounds invalid".into(),
        });
    }
    Ok(state)
}

fn persist(
    store: &Store,
    changes: Vec<DeviceChange>,
    state: &Persistence,
    expected: Option<u64>,
) -> Result<CommitNumber, StorageError> {
    let bytes = serde_json::to_vec(state).map_err(|_| error("migration state encoding failed"))?;
    let timestamp = state.done_batches.saturating_add(state.cursor as u64);
    store.validate_commit_with(
        NewCommit {
            author: AUTHOR.into(),
            message: "schema migration batch".into(),
            timestamp: Timestamp(timestamp),
            changes,
        },
        vec![Operation {
            space: SPACE.into(),
            key: KEY.into(),
            value: Some(bytes),
            expected_version: expected,
        }],
    )
}

/// Scope of the devices converted by a plan.
#[derive(Debug, Clone)]
pub enum MigrationScope {
    /// All devices that have a configuration.
    All,
    /// The exact list of devices concerned.
    Devices(Vec<DeviceId>),
}

/// Explicit rename of a YANG path to another one.
#[derive(Debug, Clone)]
pub struct Rename {
    /// Path present in the old schema.
    pub de: DataPath,
    /// Path present in the new schema.
    pub to: DataPath,
}

/// Immutable description of the conversion to prepare.
#[derive(Debug, Clone)]
pub struct PlanMigration {
    /// Fingerprint of the source schema.
    pub old: SchemaFingerprint,
    /// Fingerprint of the target schema.
    pub new: SchemaFingerprint,
    /// Devices included in the migration.
    pub scope: MigrationScope,
    /// Renames provided by the administrator.
    pub renames: Vec<Rename>,
}

impl PlanMigration {
    /// Creates a plan; a rename to a path absent from the target schema is incompatible.
    pub fn new(
        old: SchemaFingerprint,
        new: SchemaFingerprint,
        scope: MigrationScope,
        renames: Vec<Rename>,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            old,
            new,
            scope,
            renames,
        })
    }
}

/// Nature of a change between the two models.
#[derive(Debug, Clone)]
pub enum ChangeKind {
    /// A new leaf receives its default value.
    AddWithDefault {
        /// Value written to satisfy the new model.
        value: String,
    },
    /// A path has disappeared from the target schema.
    Deletion,
    /// The typed representation of the path has changed.
    ConversionType {
        /// Type source.
        de: String,
        /// Target type.
        to: String,
    },
    /// The path was moved according to the plan.
    Rename {
        /// Target path of the explicit rename.
        to: DataPath,
    },
}

/// Model change that the report presents to the administrator.
#[derive(Debug, Clone)]
pub struct ModelChange {
    /// Path concerned.
    pub path: DataPath,
    /// Proposed conversion.
    pub kind: ChangeKind,
}

/// Cause that prevents the conversion of a configuration.
#[derive(Debug, Clone)]
pub enum ProblemKind {
    /// A mandatory leaf has no default value.
    MandatoryWithoutDefault,
    /// The stored value does not respect the new type.
    ValueOutOfType {
        /// Textual value that fails the target validation.
        value: String,
    },
    /// The new type does not accept the textual form of the old value.
    NonConvertibleType,
    /// A list key has changed and no longer identifies the same entry.
    ChangedKey,
}

/// Compatibility problem identified for a device and a path.
#[derive(Debug, Clone)]
pub struct MigrationProblem {
    /// Device whose configuration is concerned.
    pub device: DeviceId,
    /// Path that cannot be converted.
    pub path: DataPath,
    /// Cause of the incompatibility.
    pub kind: ProblemKind,
}

/// Result without write of the compatibility analysis.
#[derive(Debug, Clone)]
pub struct CompatibilityReport {
    /// True if all the targeted configurations are convertible.
    pub compatible: bool,
    /// Schema changes found.
    pub changes: Vec<ModelChange>,
    /// Problems that block the launch.
    pub problems: Vec<MigrationProblem>,
    /// Number of devices in scope.
    pub affected_devices: u64,
    /// Number of nodes removed.
    pub removed_nodes: u64,
}

/// Limits applied before each conversion batch.
#[derive(Debug, Clone)]
pub struct OptionsMigration {
    /// Maximum number of devices in a batch (default 50, maximum 1000).
    pub devices_per_batch: usize,
    /// Pause between batches to reduce pressure on northbound writes.
    pub pause_between_batches: Duration,
    /// Maximum duration of a batch, default one second.
    pub batch_max_duration: Duration,
}

impl Default for OptionsMigration {
    /// Returns the default limits of the J8 contract.
    fn default() -> Self {
        Self {
            devices_per_batch: 50,
            pause_between_batches: Duration::ZERO,
            batch_max_duration: Duration::from_secs(1),
        }
    }
}

impl OptionsMigration {
    /// Refuses bounds outside the contract, and any deadline that overflows before starting a batch.
    pub fn verify(&self) -> Result<(), StorageError> {
        if self.devices_per_batch == 0
            || self.devices_per_batch > 1000
            || self.batch_max_duration.is_zero()
            || self.pause_between_batches > Duration::from_secs(86_400)
        {
            return Err(error(
                "invalid migration options: batch between 1 and 1000, positive duration and pause of at most 24 hours",
            ));
        }
        Instant::now()
            .checked_add(self.batch_max_duration)
            .ok_or_else(|| error("batch deadline of migration out of bounds"))?;
        Instant::now()
            .checked_add(self.pause_between_batches)
            .ok_or_else(|| error("migration pause deadline out of bounds"))?;
        Ok(())
    }
}

/// Durable or transitional state of the migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationState {
    /// The compatibility check is finished, no batch is written.
    Prepared,
    /// The migration has started and its cursor is persisted.
    InProgress {
        /// Number of batches already applied.
        done_batches: u64,
        /// Total number of planned batches.
        total_batches: u64,
        /// Number of devices converted.
        migrated_devices: u64,
    },
    /// All devices in scope use the new schema.
    Terminated,
    /// Devices already migrated have been converted again.
    WasCancelled,
    /// An interruption prevented continuing; durable counters of the last successful batch.
    Interrupted {
        /// Batches converted and validated before the interruption.
        done_batches: u64,
        /// Total number of planned batches.
        total_batches: u64,
        /// Devices converted and validated before the interruption.
        migrated_devices: u64,
    },
    /// Rollback in progress; the cursor designates the batches durably reversed.
    CancellationInProgress {
        /// Batches reversed and validated.
        cancelled_batches: u64,
        /// Total number of batches to reverse.
        total_batches: u64,
        /// Devices reconverted and validated.
        cancelled_devices: u64,
    },
}

/// Control and execution of a schema migration.
#[derive(Debug)]
pub struct Migration {
    report: CompatibilityReport,
    store: Arc<Store>,
    old: Arc<YangContext>,
    new: Arc<YangContext>,
    plan: PlanMigration,
    ids: Vec<DeviceId>,
    options: OptionsMigration,
    resumption: bool,
}

impl Migration {
    /// Analyzes the scope and prepares a report without writing to the store.
    pub fn prepare(
        store: Arc<Store>,
        old: Arc<YangContext>,
        new: Arc<YangContext>,
        plan: PlanMigration,
    ) -> Result<Self, StorageError> {
        if plan.old != old.fingerprint() || plan.new != new.fingerprint() {
            return Err(error(
                "plan schema fingerprints differ from the provided contexts",
            ));
        }
        for r in &plan.renames {
            if new.node(&r.to.to_string()).is_err() {
                return Err(error(format!(
                    "rename to a path absent from the new schema: {}",
                    r.to
                )));
            }
        }
        let ids = match &plan.scope {
            MigrationScope::All => store.records()?.into_iter().map(|(id, _)| id).collect(),
            MigrationScope::Devices(ids) => ids.clone(),
        };
        if ids.len() > DEVICE_CAP {
            return Err(error("migration scope above one million devices"));
        }
        let mut changes = Vec::new();
        let mut problems = Vec::new();
        let mut removals = 0_u64;
        let mut present = 0_u64;
        let mut cache = CacheSchema::default();
        for id in &ids {
            match store.read_config(id, &old) {
                Ok(Some(c)) => {
                    present += 1;
                    let (_, count, ps) = convert(&c.tree, &new, &plan.renames, id, &mut cache)?;
                    removals = removals.saturating_add(count);
                    problems.extend(ps);
                }
                Ok(None) => {}
                Err(StorageError::SchemaIncompatible { .. }) => {
                    if store.read_config(id, &new).is_err() {
                        problems.push(MigrationProblem {
                            device: id.clone(),
                            path: path("/")?,
                            kind: ProblemKind::NonConvertibleType,
                        });
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Model changes are presented from the leaves declared in the source schema.
        for root in old.roots() {
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                if n.kind() == NodeKind::Leaf {
                    let p = path(&n.schema_path())?;
                    if plan.renames.iter().any(|r| r.de == p) {
                        if let Some(r) = plan.renames.iter().find(|r| r.de == p) {
                            changes.push(ModelChange {
                                path: p,
                                kind: ChangeKind::Rename { to: r.to.clone() },
                            });
                        }
                    } else if new.node(&p.to_string()).is_ok() {
                        let de = label_type(&old, &p);
                        let to = label_type(&new, &p);
                        if de != to {
                            changes.push(ModelChange {
                                path: p,
                                kind: ChangeKind::ConversionType { de, to },
                            });
                        }
                    } else {
                        changes.push(ModelChange {
                            path: p,
                            kind: ChangeKind::Deletion,
                        });
                    }
                }
                stack.extend(n.children_data());
            }
        }
        let report = CompatibilityReport {
            compatible: problems.is_empty(),
            changes,
            problems,
            affected_devices: present,
            removed_nodes: removals,
        };
        Ok(Self {
            report,
            store,
            old,
            new,
            plan,
            ids,
            options: OptionsMigration::default(),
            resumption: false,
        })
    }

    /// Returns the report computed by [`Migration::prepare`].
    pub fn report(&self) -> &CompatibilityReport {
        let _ = (&self.old, &self.new, &self.plan);
        &self.report
    }

    /// Launches the migration if the report is compatible, and persists its initial state.
    pub fn launch(&self, options: OptionsMigration) -> Result<(), StorageError> {
        options.verify()?;
        if !self.report.compatible {
            return Err(StorageError::MigrationIncompatible {
                problems: self.report.problems.clone(),
            });
        }
        if self.store.read_auxiliary(SPACE, KEY)?.is_some_and(|a| {
            serde_json::from_slice::<Persistence>(&a.bytes)
                .is_ok_and(|p| p.status == "cours" || p.status == "annulation")
        }) && !self.resumption
        {
            return Err(StorageError::MigrationInProgress);
        }
        if self.resumption {
            return Ok(());
        }
        let n = self.ids.len();
        let total = n.div_ceil(options.devices_per_batch) as u64;
        let p = Persistence {
            version: 1,
            old: self.old.fingerprint().to_string(),
            new: self.new.fingerprint().to_string(),
            ids: self.ids.iter().map(ToString::to_string).collect(),
            cursor: 0,
            done_batches: 0,
            total_batches: total,
            migrated_devices: 0,
            status: if n == 0 { "terminee" } else { "cours" }.into(),
            batch_size: options.devices_per_batch,
            renames: self
                .plan
                .renames
                .iter()
                .map(|r| PersistedRename {
                    de: r.de.to_string(),
                    to: r.to.to_string(),
                })
                .collect(),
        };
        if n != 0 {
            persist(&self.store, Vec::new(), &p, None)?;
        }
        Ok(())
    }

    fn changes_device<'a>(
        &'a self,
        id: &DeviceId,
        cache: &mut CacheSchema<'a>,
    ) -> Result<Vec<DeviceChange>, StorageError> {
        let config = self.store.read_config(id, &self.old).or_else(|e| {
            if matches!(e, StorageError::SchemaIncompatible { .. }) {
                self.store.read_config(id, &self.new)
            } else {
                Err(e)
            }
        })?;
        let Some(config) = config else {
            return Ok(Vec::new());
        };
        let source_schema = if config.fingerprint_schema == self.new.fingerprint() {
            Arc::clone(&self.new)
        } else {
            Arc::clone(&self.old)
        };
        let expected_base = config.version;
        let tree = if config.fingerprint_schema == self.new.fingerprint() {
            config.tree
        } else {
            convert(&config.tree, &self.new, &self.plan.renames, id, cache)?.0
        };
        let record = self.store.read_record(id)?;
        let empty = DataTree::new(Arc::clone(&self.new));
        Ok(vec![
            DeviceChange::Config {
                device: id.clone(),
                base: Some(expected_base),
                difference: nos_data::diff::Difference::empty(source_schema),
            },
            DeviceChange::Record {
                device: id.clone(),
                record: None,
            },
            DeviceChange::Record {
                device: id.clone(),
                record,
            },
            DeviceChange::Config {
                device: id.clone(),
                base: None,
                difference: diff(&empty, &tree)?,
            },
        ])
    }

    /// Converts and validates the next batch as an atomic commit.
    pub fn execute_batch(&self) -> Result<MigrationState, StorageError> {
        if self.ids.is_empty() {
            return Ok(MigrationState::Terminated);
        }
        let mut p = do_load(&self.store)?;
        if p.status == "terminee" {
            return Ok(MigrationState::Terminated);
        }
        if p.status != "cours" {
            return Err(StorageError::MigrationInterrupted);
        }
        let auxiliary = self.store.read_auxiliary(SPACE, KEY)?;
        let Some(auxiliary) = auxiliary else {
            return Err(StorageError::MigrationUnknown);
        };
        let start = p.cursor;
        let end = start.saturating_add(p.batch_size).min(p.ids.len());
        let deadline = Instant::now()
            .checked_add(self.options.batch_max_duration)
            .ok_or_else(|| error("batch deadline out of bounds"))?;
        let mut changes = Vec::new();
        let mut processed = start;
        let mut cache = CacheSchema::default();
        while processed < end && (processed == start || Instant::now() < deadline) {
            let id = DeviceId::new(&p.ids[processed])?;
            changes.extend(self.changes_device(&id, &mut cache)?);
            processed += 1;
        }
        p.cursor = processed;
        p.migrated_devices = p
            .migrated_devices
            .saturating_add((processed - start) as u64);
        p.done_batches = p.done_batches.saturating_add(1);
        p.status = if processed == p.ids.len() {
            "terminee"
        } else {
            "cours"
        }
        .into();
        match persist(&self.store, changes, &p, Some(auxiliary.version)) {
            Err(StorageError::BaseObsolete { .. }) => {
                let mut replayed_items = Vec::new();
                let mut cache = CacheSchema::default();
                for texte_id in &p.ids[start..processed] {
                    let id = DeviceId::new(texte_id)?;
                    replayed_items.extend(self.changes_device(&id, &mut cache)?);
                }
                if persist(&self.store, replayed_items, &p, Some(auxiliary.version)).is_err() {
                    return Err(StorageError::MigrationInterrupted);
                }
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if p.status == "terminee" {
            Ok(MigrationState::Terminated)
        } else {
            Ok(MigrationState::InProgress {
                done_batches: p.done_batches,
                total_batches: p.total_batches,
                migrated_devices: p.migrated_devices,
            })
        }
    }

    /// Returns the current state of the migration.
    pub fn state(&self) -> Result<MigrationState, StorageError> {
        if self.ids.is_empty() {
            return Ok(MigrationState::Terminated);
        }
        let p = match do_load(&self.store) {
            Ok(p) => p,
            Err(StorageError::MigrationUnknown) if !self.report.compatible => {
                return Ok(MigrationState::Prepared);
            }
            Err(e) => return Err(e),
        };
        match p.status.as_str() {
            "cours" => Ok(MigrationState::InProgress {
                done_batches: p.done_batches,
                total_batches: p.total_batches,
                migrated_devices: p.migrated_devices,
            }),
            "terminee" => Ok(MigrationState::Terminated),
            "annulee" => Ok(MigrationState::WasCancelled),
            "annulation" => Ok(MigrationState::CancellationInProgress {
                cancelled_batches: p.done_batches,
                total_batches: p.total_batches,
                cancelled_devices: p.migrated_devices,
            }),
            _ => Ok(MigrationState::Prepared),
        }
    }

    /// Reloads the durable state and prepares the resumption of the migration.
    pub fn resume(
        store: Arc<Store>,
        old: Arc<YangContext>,
        new: Arc<YangContext>,
    ) -> Result<Self, StorageError> {
        let p = do_load(&store)?;
        if p.old != old.fingerprint().to_string() || p.new != new.fingerprint().to_string() {
            return Err(error(
                "persisted migration schema fingerprints differ from the provided contexts",
            ));
        }
        let ids = p
            .ids
            .iter()
            .map(|s| DeviceId::new(s))
            .collect::<Result<Vec<_>, _>>()?;
        let renames = p
            .renames
            .iter()
            .map(|r| {
                Ok(Rename {
                    de: path(&r.de)?,
                    to: path(&r.to)?,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let plan = PlanMigration::new(
            old.fingerprint(),
            new.fingerprint(),
            MigrationScope::Devices(ids.clone()),
            renames,
        )?;
        let mut migration = Self::prepare(Arc::clone(&store), old, new, plan)?;
        migration.ids = ids;
        migration.options.devices_per_batch = p.batch_size;
        migration.resumption = true;
        Ok(migration)
    }

    /// Replays the batches already written back to the old schema, batch by batch.
    pub fn cancel(&self) -> Result<(), StorageError> {
        loop {
            let mut p = do_load(&self.store)?;
            if p.status == "annulee" {
                return Ok(());
            }
            if p.status != "cours" && p.status != "terminee" && p.status != "annulation" {
                return Err(StorageError::MigrationInterrupted);
            }
            let auxiliary = self
                .store
                .read_auxiliary(SPACE, KEY)?
                .ok_or(StorageError::MigrationUnknown)?;
            if p.status != "annulation" {
                p.status = "annulation".into();
                p.done_batches = 0;
                p.total_batches = p.cursor.div_ceil(p.batch_size) as u64;
                p.migrated_devices = 0;
            }
            if p.cursor == 0 {
                p.status = "annulee".into();
                persist(&self.store, Vec::new(), &p, Some(auxiliary.version))?;
                return Ok(());
            }

            let inverse_renames: Vec<Rename> = if !p.renames.is_empty() {
                p.renames
                    .iter()
                    .map(|r| {
                        Ok(Rename {
                            de: path(&r.to)?,
                            to: path(&r.de)?,
                        })
                    })
                    .collect::<Result<Vec<_>, StorageError>>()?
            } else {
                self.plan
                    .renames
                    .iter()
                    .map(|r| Rename {
                        de: r.to.clone(),
                        to: r.de.clone(),
                    })
                    .collect()
            };

            let start = p.cursor.saturating_sub(p.batch_size);
            let mut changes = Vec::new();
            let mut cache = CacheSchema::default();
            let mut inverse_devices = 0_u64;
            for id_text in p.ids[start..p.cursor].iter().rev() {
                let id = DeviceId::new(id_text)?;
                let Some(c) = self.store.read_config(&id, &self.new)? else {
                    continue;
                };
                let expected_base = c.version;
                let (tree, _, problems) =
                    convert(&c.tree, &self.old, &inverse_renames, &id, &mut cache)?;
                if !problems.is_empty() {
                    return Err(StorageError::MigrationIncompatible { problems });
                }
                let empty = DataTree::new(Arc::clone(&self.old));
                let record = self.store.read_record(&id)?;
                changes.push(DeviceChange::Config {
                    device: id.clone(),
                    base: Some(expected_base),
                    difference: nos_data::diff::Difference::empty(Arc::clone(&self.new)),
                });
                changes.push(DeviceChange::Record {
                    device: id.clone(),
                    record: None,
                });
                changes.push(DeviceChange::Record {
                    device: id.clone(),
                    record,
                });
                changes.push(DeviceChange::Config {
                    device: id,
                    base: None,
                    difference: diff(&empty, &tree)?,
                });
                inverse_devices = inverse_devices.saturating_add(1);
            }
            p.cursor = start;
            p.done_batches = p.done_batches.saturating_add(1);
            p.migrated_devices = p.migrated_devices.saturating_add(inverse_devices);
            if p.cursor == 0 {
                p.status = "annulee".into();
            }
            match persist(&self.store, changes, &p, Some(auxiliary.version)) {
                Ok(_) => {}
                Err(StorageError::BaseObsolete { .. }) => continue,
                Err(e) => return Err(e),
            }
            if p.cursor == 0 {
                return Ok(());
            }
        }
    }

    /// Reads a configuration converted in memory into the target schema.
    pub fn read_config_during(&self, id: &DeviceId) -> Result<Option<DataTree>, StorageError> {
        if let Some(c) = self.store.read_config(id, &self.new).or_else(|e| {
            if matches!(e, StorageError::SchemaIncompatible { .. }) {
                self.store.read_config(id, &self.old)
            } else {
                Err(e)
            }
        })? {
            if c.fingerprint_schema == self.new.fingerprint() {
                Ok(Some(c.tree))
            } else {
                let mut cache = CacheSchema::default();
                Ok(Some(
                    convert(&c.tree, &self.new, &self.plan.renames, id, &mut cache)?.0,
                ))
            }
        } else {
            Ok(None)
        }
    }

    /// Returns the fingerprint to use to write the configuration of this device.
    pub fn schema_of(&self, id: &DeviceId) -> Result<SchemaFingerprint, StorageError> {
        if matches!(self.store.read_config(id, &self.new), Ok(Some(_))) {
            Ok(self.new.fingerprint())
        } else {
            Ok(self.old.fingerprint())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{NewCommit, Timestamp};
    use nos_yang::context::{ContextBuilder, FormatSource};

    #[test]
    fn options_migration_refused_batch_out_of_limits() {
        let options = OptionsMigration {
            devices_per_batch: 1001,
            ..OptionsMigration::default()
        };
        assert!(options.verify().is_err());
    }

    #[test]
    fn core14_migration_preserves_presence_leaflist_renames_on_resume_and_mandatory_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        let y_old = r#"
module mig-c14 {
  yang-version 1.1;
  namespace "urn:nos:test:migc14";
  prefix mc;
  revision 2026-01-01;
  container root {
    container flag {
      presence "enabled";
    }
    leaf-list tags {
      type string;
    }
    leaf old-name {
      type string;
    }
    container other {
      leaf id {
        type string;
      }
    }
  }
}
"#;
        let y_new = r#"
module mig-c14 {
  yang-version 1.1;
  namespace "urn:nos:test:migc14";
  prefix mc;
  revision 2026-02-01;
  container root {
    container flag {
      presence "enabled";
    }
    leaf-list tags {
      type string;
    }
    leaf new-name {
      type string;
    }
    container other {
      leaf id {
        type string;
      }
    }
    container must-box {
      presence "optional box";
      leaf id {
        type string;
        mandatory true;
      }
    }
  }
}
"#;
        let old_ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(y_old, FormatSource::Yang)?
                .compile()?,
        );
        let new_ctx = Arc::new(
            ContextBuilder::new()
                .add_module_text(y_new, FormatSource::Yang)?
                .compile()?,
        );
        let store = Arc::new(Store::in_memory()?);
        let r1 = DeviceId::new("r1")?;
        let r2 = DeviceId::new("r2")?;

        for dev in [&r1, &r2] {
            let mut t = DataTree::new(Arc::clone(&old_ctx));
            t.create(&DataPath::parse("/mig-c14:root/flag")?)?;
            t.create(&DataPath::parse("/mig-c14:root/tags[.='alpha']")?)?;
            t.create(&DataPath::parse("/mig-c14:root/tags[.='beta']")?)?;
            t.define_text(&DataPath::parse("/mig-c14:root/old-name")?, "router")?;
            t.define_text(&DataPath::parse("/mig-c14:root/other/id")?, "other-id")?;
            let d = diff(&DataTree::new(Arc::clone(&old_ctx)), &t)?;
            store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "init".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![
                    DeviceChange::Record {
                        device: dev.clone(),
                        record: Some(b"rec".to_vec()),
                    },
                    DeviceChange::Config {
                        device: dev.clone(),
                        base: None,
                        difference: d,
                    },
                ],
            })?;
        }

        let plan = PlanMigration::new(
            old_ctx.fingerprint(),
            new_ctx.fingerprint(),
            MigrationScope::Devices(vec![r1.clone(), r2.clone()]),
            vec![Rename {
                de: DataPath::parse("/mig-c14:root/old-name")?,
                to: DataPath::parse("/mig-c14:root/new-name")?,
            }],
        )?;
        let mig = Migration::prepare(
            Arc::clone(&store),
            Arc::clone(&old_ctx),
            Arc::clone(&new_ctx),
            plan,
        )?;
        mig.launch(OptionsMigration {
            devices_per_batch: 1,
            ..OptionsMigration::default()
        })?;
        // Migrate first device (r1), then resume with fresh Migration handle to verify persisted renames!
        let st1 = mig.execute_batch()?;
        assert!(matches!(st1, MigrationState::InProgress { .. }));

        // Resume with wrong schema is rejected.
        assert!(matches!(
            Migration::resume(
                Arc::clone(&store),
                Arc::clone(&new_ctx),
                Arc::clone(&old_ctx)
            ),
            Err(StorageError::Engine { .. })
        ));

        let resumed = Migration::resume(
            Arc::clone(&store),
            Arc::clone(&old_ctx),
            Arc::clone(&new_ctx),
        )?;
        let st2 = resumed.execute_batch()?;
        assert_eq!(st2, MigrationState::Terminated);

        // Check empty presence container, leaf-list, and renamed leaf on r2 (migrated AFTER resume!).
        let cfg_r2 = store
            .read_config(&r2, &new_ctx)?
            .ok_or("r2 migrated config missing")?;
        assert!(
            cfg_r2
                .tree
                .obtain(&DataPath::parse("/mig-c14:root/flag")?)
                .is_some()
        );
        assert!(
            cfg_r2
                .tree
                .obtain(&DataPath::parse("/mig-c14:root/tags[.='alpha']")?)
                .is_some()
        );
        assert!(
            cfg_r2
                .tree
                .obtain(&DataPath::parse("/mig-c14:root/tags[.='beta']")?)
                .is_some()
        );
        assert_eq!(
            cfg_r2
                .tree
                .obtain(&DataPath::parse("/mig-c14:root/new-name")?)
                .and_then(|v| v.value()),
            Some(&DataValue::Chain("router".to_owned()))
        );
        Ok(())
    }
}
