//! Northbound and `Server` wiring for the F3 transactional Resource Manager (`nos-resource-manager`).
//!
//! Responsibilities:
//! - Decode declarative `/nos-resource-manager:resource-pools` definitions from `SERVER_CONFIG_ANNEX_KEY`
//!   (or candidate server XML overrides) into [`IdPoolConfig`] and [`IpPoolConfig`].
//! - Load committed `NOSR` pool annexes (`rm_id_pool/<pool>`, `rm_ip_pool/<pool>`) and their
//!   [`CommitNumber`] versions into [`AllocationOverlay`].
//! - Enforce `ShrinkPolicy::{Reject, Drain}` and non-empty pool deletion refusals during
//!   northbound candidate / direct validation and mixed commits.
//! - Project `/nos-resource-manager:resource-pools-state` (`config false`) into
//!   `Server::operational_state_tree` for NETCONF `<get>`, RESTCONF, MAAPI, and SSH CLI.
//! - Execute administrative RPCs (`allocate-id`, `allocate-ip`, `release-allocation`) protected by
//!   NACM `AccessAction::Execution` and `keep_cluster_write()`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
use nos_data::codec_xml::{DecodingOptions, Unknowns};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_services::memory::IdInstance;
use nos_services::resource_manager::id_pool::{IdPoolConfig, IdPoolPersisted, IdRange};
use nos_services::resource_manager::ip_pool::{IpFamily, IpPoolConfig, IpPoolPersisted};
use nos_services::resource_manager::overlay::AllocationOverlay;
use nos_services::resource_manager::store::{
    RM_ID_POOL_ANNEX_PREFIX, RM_IP_POOL_ANNEX_PREFIX, decode_id_pool_state, decode_ip_pool_state,
    parse_pool_annex_key,
};
use nos_services::resource_manager::{
    AllocationStrategy, PoolKind, ResourceManagerError, ResourceManagerState, ShrinkPolicy,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::NodeKind;

use super::{
    AnnexWrite, CommitNumber, PoisonError, SERVER_CONFIG_ANNEX_KEY, Server, ServerCore,
    TransactionsEngine as _, operation_values, unconnected_operation_error,
};

fn rm_protocol_error(label: ErrorLabel, message: String) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: Some("/nos-resource-manager:resource-pools".to_owned()),
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

pub(super) fn rm_error_to_north(err: ResourceManagerError) -> NorthError {
    let label = match &err {
        ResourceManagerError::InvalidPoolName { .. }
        | ResourceManagerError::InvalidAllocationKey { .. }
        | ResourceManagerError::InvalidRange { .. }
        | ResourceManagerError::InvalidPrefix { .. }
        | ResourceManagerError::InvalidPrefixLength { .. } => ErrorLabel::InvalidValue,
        ResourceManagerError::PoolNotFound { .. }
        | ResourceManagerError::AllocationNotFound { .. } => ErrorLabel::DataMissing,
        ResourceManagerError::PoolExhausted { .. }
        | ResourceManagerError::OwnerMismatch { .. }
        | ResourceManagerError::RequestedOutOfRange { .. }
        | ResourceManagerError::RequestedAlreadyAllocated { .. }
        | ResourceManagerError::AllocationOwnedByService { .. }
        | ResourceManagerError::PoolNotEmptyOnDelete { .. }
        | ResourceManagerError::PoolShrinkRejected { .. }
        | ResourceManagerError::CorruptedAnnex { .. }
        | ResourceManagerError::Unavailable { .. } => ErrorLabel::OperationFailed,
    };
    rm_protocol_error(label, err.to_string())
}

fn standalone_rm_schema() -> Result<&'static Arc<YangContext>, NorthError> {
    static SCHEMA: OnceLock<Result<Arc<YangContext>, String>> = OnceLock::new();
    let res = SCHEMA.get_or_init(|| {
        ContextBuilder::new()
            .add_module_text(
                crate::server_schema::NOS_RESOURCE_MANAGER_MODULE,
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    });
    match res {
        Ok(ctx) => Ok(ctx),
        Err(reason) => Err(NorthError::Usage {
            message: format!("cannot compile nos-resource-manager schema: {reason}"),
        }),
    }
}

/// Decodes `xml_bytes` (the inner payload of `SERVER_CONFIG_ANNEX_KEY`) into a [`DataTree`] exposing
/// `/nos-resource-manager:resource-pools`, ignoring unrelated sibling modules.
pub(super) fn decode_resource_pools_xml(
    xml_bytes: Option<&[u8]>,
) -> Result<(Vec<IdPoolConfig>, Vec<IpPoolConfig>), NorthError> {
    let Some(bytes) = xml_bytes else {
        return Ok((Vec::new(), Vec::new()));
    };
    let text = String::from_utf8(bytes.to_vec()).map_err(|e| NorthError::Usage {
        message: format!("invalid UTF-8 in server configuration annex: {e}"),
    })?;
    if text.trim().is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let schema = standalone_rm_schema()?;
    let envelope = format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>");
    let options = DecodingOptions {
        unknown_fields: Unknowns::Ignore,
        ..DecodingOptions::default()
    };
    let tree = nos_data::codec_xml::decoder_xml(schema, envelope.as_bytes(), &options)
        .map_err(|e| NorthError::Data(Box::new(e)))?;
    parse_resource_pools_tree(&tree)
}

/// Parses declarative ID and IP pool configurations from a server configuration [`DataTree`].
pub(super) fn parse_resource_pools_tree(
    tree: &DataTree,
) -> Result<(Vec<IdPoolConfig>, Vec<IpPoolConfig>), NorthError> {
    if tree.schema().module_ref("nos-resource-manager").is_none() {
        return Ok((Vec::new(), Vec::new()));
    }
    let root_path = DataPath::parse("/nos-resource-manager:resource-pools")
        .map_err(|e| NorthError::Data(Box::new(e)))?;
    let Some(pools_node) = tree.obtain(&root_path) else {
        return Ok((Vec::new(), Vec::new()));
    };

    let mut id_configs = Vec::new();
    let mut ip_configs = Vec::new();

    for child in pools_node.children() {
        match child.name() {
            "id-pool" => {
                let mut name = String::new();
                let mut strategy = AllocationStrategy::FirstFit;
                let mut shrink_policy = ShrinkPolicy::Reject;
                let mut ranges = Vec::new();
                let mut exclusions = Vec::new();

                for field in child.children() {
                    match field.name() {
                        "name" => {
                            if let Some(val) = field.value() {
                                name = val.canonical_form();
                            }
                        }
                        "strategy" => {
                            if let Some(val) = field.value() {
                                let text = val.canonical_form();
                                strategy =
                                    AllocationStrategy::from_yang_str(&text).ok_or_else(|| {
                                        rm_protocol_error(
                                            ErrorLabel::InvalidValue,
                                            format!(
                                                "unknown strategy '{text}' in id-pool '{name}'"
                                            ),
                                        )
                                    })?;
                            }
                        }
                        "shrink-policy" => {
                            if let Some(val) = field.value() {
                                let text = val.canonical_form();
                                shrink_policy =
                                    ShrinkPolicy::from_yang_str(&text).ok_or_else(|| {
                                        rm_protocol_error(
                                            ErrorLabel::InvalidValue,
                                            format!(
                                                "unknown shrink-policy '{text}' in id-pool '{name}'"
                                            ),
                                        )
                                    })?;
                            }
                        }
                        "range" => {
                            ranges.push(parse_range_entry(&name, &field)?);
                        }
                        "exclude" => {
                            exclusions.push(parse_range_entry(&name, &field)?);
                        }
                        _ => {}
                    }
                }

                let cfg = IdPoolConfig {
                    name,
                    ranges,
                    exclusions,
                    strategy,
                    shrink_policy,
                };
                cfg.validate().map_err(rm_error_to_north)?;
                id_configs.push(cfg);
            }
            "ip-pool" => {
                let mut name = String::new();
                let mut family_opt: Option<IpFamily> = None;
                let mut shrink_policy = ShrinkPolicy::Reject;
                let mut subnets = Vec::new();
                let mut exclusions = Vec::new();

                for field in child.children() {
                    match field.name() {
                        "name" => {
                            if let Some(val) = field.value() {
                                name = val.canonical_form();
                            }
                        }
                        "family" => {
                            if let Some(val) = field.value() {
                                let text = val.canonical_form();
                                family_opt =
                                    Some(IpFamily::from_yang_str(&text).ok_or_else(|| {
                                        rm_protocol_error(
                                            ErrorLabel::InvalidValue,
                                            format!(
                                                "unknown IP family '{text}' in ip-pool '{name}'"
                                            ),
                                        )
                                    })?);
                            }
                        }
                        "shrink-policy" => {
                            if let Some(val) = field.value() {
                                let text = val.canonical_form();
                                shrink_policy =
                                    ShrinkPolicy::from_yang_str(&text).ok_or_else(|| {
                                        rm_protocol_error(
                                            ErrorLabel::InvalidValue,
                                            format!(
                                                "unknown shrink-policy '{text}' in ip-pool '{name}'"
                                            ),
                                        )
                                    })?;
                            }
                        }
                        "subnet" => {
                            if let Some(val) = field.value() {
                                subnets.push(val.canonical_form());
                            }
                        }
                        "exclude" => {
                            if let Some(val) = field.value() {
                                exclusions.push(val.canonical_form());
                            }
                        }
                        _ => {}
                    }
                }

                let family = family_opt.ok_or_else(|| {
                    rm_protocol_error(
                        ErrorLabel::MissingElement,
                        format!("missing mandatory leaf 'family' in ip-pool '{name}'"),
                    )
                })?;
                let cfg = IpPoolConfig::from_cidr_strings(
                    &name,
                    family,
                    &subnets,
                    &exclusions,
                    shrink_policy,
                )
                .map_err(rm_error_to_north)?;
                ip_configs.push(cfg);
            }
            _ => {}
        }
    }

    id_configs.sort_by(|a, b| a.name.cmp(&b.name));
    ip_configs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((id_configs, ip_configs))
}

fn parse_range_entry(
    pool_name: &str,
    entry: &nos_data::tree::NodeView<'_>,
) -> Result<IdRange, NorthError> {
    let mut start: Option<u64> = None;
    let mut end: Option<u64> = None;
    for leaf in entry.children() {
        match leaf.name() {
            "start" => {
                if let Some(val) = leaf.value() {
                    start = Some(val.canonical_form().parse::<u64>().map_err(|_| {
                        rm_protocol_error(
                            ErrorLabel::InvalidValue,
                            format!("invalid uint64 'start' in id-pool '{pool_name}'"),
                        )
                    })?);
                }
            }
            "end" => {
                if let Some(val) = leaf.value() {
                    end = Some(val.canonical_form().parse::<u64>().map_err(|_| {
                        rm_protocol_error(
                            ErrorLabel::InvalidValue,
                            format!("invalid uint64 'end' in id-pool '{pool_name}'"),
                        )
                    })?);
                }
            }
            _ => {}
        }
    }
    let start = start.ok_or_else(|| {
        rm_protocol_error(
            ErrorLabel::MissingElement,
            format!("missing 'start' in range of id-pool '{pool_name}'"),
        )
    })?;
    let end = end.ok_or_else(|| {
        rm_protocol_error(
            ErrorLabel::MissingElement,
            format!("missing 'end' in range of id-pool '{pool_name}'"),
        )
    })?;
    IdRange::new(start, end).ok_or_else(|| {
        rm_error_to_north(ResourceManagerError::InvalidRange {
            pool: pool_name.to_owned(),
            start,
            end,
            reason: "start must be <= end".to_owned(),
        })
    })
}

/// Loads the committed [`AllocationOverlay`] directly from `store` (`SERVER_CONFIG_ANNEX_KEY`
/// plus every `rm_id_pool/*` and `rm_ip_pool/*` annex and its [`CommitNumber`]).
pub(super) fn load_resource_overlay_from_store(
    store: &nos_store::engine::Store,
) -> Result<AllocationOverlay, NorthError> {
    let server_bytes = store
        .read_annex(SERVER_CONFIG_ANNEX_KEY)
        .map_err(|e| NorthError::Storage(Box::new(e)))?;
    let (id_configs, ip_configs) = decode_resource_pools_xml(server_bytes.as_deref())?;

    let mut id_persisted: BTreeMap<String, IdPoolPersisted> = BTreeMap::new();
    let mut ip_persisted: BTreeMap<String, IpPoolPersisted> = BTreeMap::new();
    let mut versions: BTreeMap<String, Option<CommitNumber>> = BTreeMap::new();

    for cfg in &id_configs {
        let key = nos_services::resource_manager::store::id_pool_annex_key(&cfg.name);
        let ver = store
            .commit_number_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        versions.insert(key, ver);
    }
    for cfg in &ip_configs {
        let key = nos_services::resource_manager::store::ip_pool_annex_key(&cfg.name);
        let ver = store
            .commit_number_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        versions.insert(key, ver);
    }

    for key in store
        .annex_keys(RM_ID_POOL_ANNEX_PREFIX)
        .map_err(|e| NorthError::Storage(Box::new(e)))?
    {
        let Some((PoolKind::Id, name)) = parse_pool_annex_key(&key) else {
            continue;
        };
        let ver = store
            .commit_number_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        versions.insert(key.clone(), ver);
        if let Some(bytes) = store
            .read_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
        {
            let decoded = decode_id_pool_state(&key, &bytes).map_err(rm_error_to_north)?;
            id_persisted.insert(name.to_owned(), decoded);
        }
    }

    for key in store
        .annex_keys(RM_IP_POOL_ANNEX_PREFIX)
        .map_err(|e| NorthError::Storage(Box::new(e)))?
    {
        let Some((PoolKind::Ip, name)) = parse_pool_annex_key(&key) else {
            continue;
        };
        let ver = store
            .commit_number_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        versions.insert(key.clone(), ver);
        if let Some(bytes) = store
            .read_annex(&key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
        {
            let decoded = decode_ip_pool_state(&key, &bytes).map_err(rm_error_to_north)?;
            ip_persisted.insert(name.to_owned(), decoded);
        }
    }

    let state = ResourceManagerState::from_configs_and_persisted(
        id_configs,
        ip_configs,
        id_persisted,
        ip_persisted,
    )
    .map_err(rm_error_to_north)?;

    Ok(AllocationOverlay::new(state).with_pool_versions(versions))
}

impl Server {
    /// Loads the committed [`AllocationOverlay`] directly from `nos-store` (`SERVER_CONFIG_ANNEX_KEY`
    /// plus every `rm_id_pool/*` and `rm_ip_pool/*` annex and its [`CommitNumber`]).
    pub(super) fn load_committed_resource_overlay(&self) -> Result<AllocationOverlay, NorthError> {
        load_resource_overlay_from_store(&self.store)
    }

    /// Resolves the effective server configuration bytes (explicit override, server candidate, or
    /// `None` when the committed store configuration applies).
    fn effective_server_config_override(&self, explicit: Option<&[u8]>) -> Option<Vec<u8>> {
        match explicit {
            Some(bytes) => Some(bytes.to_vec()),
            None => self
                .server_candidate_data
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    /// Prepares an [`AllocationOverlay`] for a service batch evaluation.
    ///
    /// When a candidate/override server configuration is present, new and modified pools are staged
    /// into `working` before service passes run (temporarily keeping pools slated for deletion or
    /// using [`ShrinkPolicy::Drain`] during the pass so a combined service `Delete`/`Modify` + pool
    /// delete/shrink in the same commit can release its allocations first). Call
    /// [`Server::finalize_resource_overlay_for_batch`] right after the service passes to enforce
    /// final [`ShrinkPolicy::Reject`] and non-empty pool deletion rules.
    pub(super) fn prepare_resource_overlay_for_batch(
        &self,
        server_config_override: Option<&[u8]>,
    ) -> Result<AllocationOverlay, NorthError> {
        let mut overlay = self.load_committed_resource_overlay()?;
        let Some(override_bytes) = self.effective_server_config_override(server_config_override)
        else {
            return Ok(overlay);
        };
        let (wanted_id, wanted_ip) = decode_resource_pools_xml(Some(&override_bytes))?;

        // Build permissive pre-pass configs: keep existing pools being deleted so `Delete` service
        // passes can release their allocations, and stage shrinks with `Drain` until post-pass.
        let mut pre_id: BTreeMap<String, IdPoolConfig> = overlay
            .state()
            .id_pools()
            .iter()
            .map(|(k, p)| (k.clone(), p.config().clone()))
            .collect();
        for mut cfg in wanted_id {
            cfg.shrink_policy = ShrinkPolicy::Drain;
            pre_id.insert(cfg.name.clone(), cfg);
        }

        let mut pre_ip: BTreeMap<String, IpPoolConfig> = overlay
            .state()
            .ip_pools()
            .iter()
            .map(|(k, p)| (k.clone(), p.config().clone()))
            .collect();
        for mut cfg in wanted_ip {
            cfg.shrink_policy = ShrinkPolicy::Drain;
            pre_ip.insert(cfg.name.clone(), cfg);
        }

        overlay
            .state_mut()
            .apply_configs(
                pre_id.into_values().collect(),
                pre_ip.into_values().collect(),
            )
            .map_err(rm_error_to_north)?;
        Ok(overlay)
    }

    /// Enforces the exact target pool configurations (including [`ShrinkPolicy::Reject`] and
    /// non-empty pool deletion refusal) after all service passes in a batch have completed.
    pub(super) fn finalize_resource_overlay_for_batch(
        &self,
        overlay: &mut AllocationOverlay,
        server_config_override: Option<&[u8]>,
    ) -> Result<(), NorthError> {
        let Some(override_bytes) = self.effective_server_config_override(server_config_override)
        else {
            return Ok(());
        };
        let (wanted_id, wanted_ip) = decode_resource_pools_xml(Some(&override_bytes))?;
        overlay
            .state_mut()
            .apply_configs(wanted_id, wanted_ip)
            .map_err(rm_error_to_north)?;
        Ok(())
    }

    /// Computes any `rm_id_pool/*` and `rm_ip_pool/*` annex writes/removals produced by a
    /// server-only configuration commit (e.g. `ShrinkPolicy::Drain` marking allocations as
    /// `draining`, or removing the persisted annex of a deleted empty pool).
    pub(super) fn resource_pool_annex_writes_for_server_config(
        &self,
        server_config_bytes: &[u8],
    ) -> Result<Vec<AnnexWrite>, NorthError> {
        let mut overlay = self.load_committed_resource_overlay()?;
        let (wanted_id, wanted_ip) = decode_resource_pools_xml(Some(server_config_bytes))?;
        overlay
            .state_mut()
            .apply_configs(wanted_id, wanted_ip)
            .map_err(rm_error_to_north)?;
        let dirty = overlay.dirty_annexes().map_err(rm_error_to_north)?;
        let mut out = Vec::with_capacity(dirty.writes.len() + dirty.removals.len());
        for w in dirty.writes {
            out.push((w.key, Some(w.bytes)));
        }
        for key in dirty.removals {
            out.push((key, None));
        }
        Ok(out)
    }

    /// Projects `/nos-resource-manager:resource-pools-state` (`config false`) from the committed
    /// store into an operational [`DataTree`] on `schema`.
    pub(super) fn project_resource_pools_state(
        &self,
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, NorthError> {
        let mut tree = DataTree::new(Arc::clone(schema));
        if schema
            .node("/nos-resource-manager:resource-pools-state")
            .is_err()
        {
            return Ok(tree);
        }
        let overlay = self.load_committed_resource_overlay()?;
        let state = overlay.state();
        let root = DataPath::parse("/nos-resource-manager:resource-pools-state")
            .map_err(|e| NorthError::Data(Box::new(e)))?;
        let define =
            |tree: &mut DataTree, path: &DataPath, value: &str| -> Result<(), NorthError> {
                tree.define_text(path, value)
                    .map_err(|e| NorthError::Data(Box::new(e)))
            };

        for (pool_name, pool) in state.id_pools() {
            let entry = root.join(Step::new_value(
                Some("nos-resource-manager"),
                "id-pool",
                Predicate::Keys(vec![("name".to_owned(), pool_name.clone())]),
            ));
            tree.create(&entry)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "strategy")),
                pool.config().strategy.as_yang_str(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "shrink-policy")),
                pool.config().shrink_policy.as_yang_str(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "total-capacity")),
                &pool.total_capacity().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "available-count",
                )),
                &pool.available_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "allocated-count",
                )),
                &pool.active_allocated_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "draining-count")),
                &pool.draining_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "utilization-percent",
                )),
                &pool.utilization_percent().to_string(),
            )?;
            for free in pool.free_ranges() {
                let text = if free.start == free.end {
                    free.start.to_string()
                } else {
                    format!("{}..{}", free.start, free.end)
                };
                let leaf_path = entry.join(Step::new_value(
                    Some("nos-resource-manager"),
                    "free-range",
                    Predicate::DataValue(text.clone()),
                ));
                define(&mut tree, &leaf_path, &text)?;
            }
            for (alloc_key, alloc) in pool.allocations() {
                let alloc_path = entry.join(Step::new_value(
                    Some("nos-resource-manager"),
                    "allocation",
                    Predicate::Keys(vec![("allocation-id".to_owned(), alloc_key.clone())]),
                ));
                define(
                    &mut tree,
                    &alloc_path.join(Step::simple(Some("nos-resource-manager"), "value")),
                    &alloc.value.to_string(),
                )?;
                if let Some(owner) = &alloc.owner {
                    define(
                        &mut tree,
                        &alloc_path
                            .join(Step::simple(Some("nos-resource-manager"), "owner-service")),
                        owner,
                    )?;
                }
                define(
                    &mut tree,
                    &alloc_path.join(Step::simple(Some("nos-resource-manager"), "status")),
                    alloc.status.as_yang_str(),
                )?;
            }
        }

        for (pool_name, pool) in state.ip_pools() {
            let entry = root.join(Step::new_value(
                Some("nos-resource-manager"),
                "ip-pool",
                Predicate::Keys(vec![("name".to_owned(), pool_name.clone())]),
            ));
            tree.create(&entry)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "family")),
                pool.config().family.as_yang_str(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "shrink-policy")),
                pool.config().shrink_policy.as_yang_str(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "total-capacity")),
                &pool.total_capacity().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "available-count",
                )),
                &pool.available_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "allocated-count",
                )),
                &pool.active_allocated_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(Some("nos-resource-manager"), "draining-count")),
                &pool.draining_count().to_string(),
            )?;
            define(
                &mut tree,
                &entry.join(Step::simple(
                    Some("nos-resource-manager"),
                    "utilization-percent",
                )),
                &pool.utilization_percent().to_string(),
            )?;
            for block in pool.free_blocks() {
                let text = block.to_string();
                let leaf_path = entry.join(Step::new_value(
                    Some("nos-resource-manager"),
                    "free-block",
                    Predicate::DataValue(text.clone()),
                ));
                define(&mut tree, &leaf_path, &text)?;
            }
            for (alloc_key, alloc) in pool.allocations() {
                let alloc_path = entry.join(Step::new_value(
                    Some("nos-resource-manager"),
                    "allocation",
                    Predicate::Keys(vec![("allocation-id".to_owned(), alloc_key.clone())]),
                ));
                define(
                    &mut tree,
                    &alloc_path.join(Step::simple(Some("nos-resource-manager"), "prefix")),
                    &alloc.prefix.to_string(),
                )?;
                if let Some(owner) = &alloc.owner {
                    define(
                        &mut tree,
                        &alloc_path
                            .join(Step::simple(Some("nos-resource-manager"), "owner-service")),
                        owner,
                    )?;
                }
                define(
                    &mut tree,
                    &alloc_path.join(Step::simple(Some("nos-resource-manager"), "status")),
                    alloc.status.as_yang_str(),
                )?;
            }
        }

        Ok(tree)
    }
}

impl ServerCore {
    /// Validates `/nos-resource-manager:resource-pools` inside `tree` against committed pool
    /// allocations.
    ///
    /// When `service_tree` is `None` (a server-only configuration edit with no accompanying
    /// service candidate), enforces `ShrinkPolicy::{Reject, Drain}` and non-empty pool deletion
    /// rules immediately. When `service_tree` is `Some(wanted_services)`, releases allocations of
    /// service instances deleted in `wanted_services` first, and defers modified-instance sweeps to
    /// the subsequent `preview_mixed_commit` / `apply_mixed_commit` evaluation.
    pub(super) fn validate_resource_pools_config(
        &self,
        tree: &DataTree,
        service_tree: Option<&DataTree>,
    ) -> Result<(), NorthError> {
        let (wanted_id, wanted_ip) = parse_resource_pools_tree(tree)?;
        let mut overlay = self.server.load_committed_resource_overlay()?;

        if let Some(wanted_services) = service_tree {
            let running_instances = self.running_service_instance_ids()?;
            let wanted_instances = self.service_instance_ids_of(wanted_services);
            for deleted in running_instances.difference(&wanted_instances) {
                if let Ok(path) = DataPath::parse(deleted) {
                    let id = IdInstance::from_path(&path);
                    overlay.release_all_for_owner(&id);
                }
            }
            // If existing service instances are also modified in the same commit, their FASTMAP
            // sweep runs during `preview_mixed_commit` / `apply_mixed_commit` and enforces final
            // `ShrinkPolicy::Reject` + deletion rules via `finalize_resource_overlay_for_batch`.
            if self.has_modified_service_instances(wanted_services)? {
                return Ok(());
            }
        }

        overlay
            .state_mut()
            .apply_configs(wanted_id, wanted_ip)
            .map_err(rm_error_to_north)?;
        Ok(())
    }

    fn service_instance_ids_of(&self, tree: &DataTree) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for (path, _) in tree.browse() {
            let schema_path = DataPath::from_steps(
                path.steps()
                    .iter()
                    .map(|step| {
                        Step::new_value(step.module.as_deref(), &step.name, Predicate::NoneValue)
                    })
                    .collect(),
            );
            if self
                .schema_server
                .node(&schema_path.to_string())
                .ok()
                .and_then(|n| n.service_point())
                .is_some()
            {
                ids.insert(IdInstance::from_path(&path).text().to_owned());
            }
        }
        ids
    }

    fn running_service_instance_ids(&self) -> Result<BTreeSet<String>, NorthError> {
        let mut ids = BTreeSet::new();
        for key in self
            .server
            .store
            .annex_keys(nos_services::memory::DATA_ANNEX_PREFIX)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
        {
            if let Some(suffix) = key.strip_prefix(nos_services::memory::DATA_ANNEX_PREFIX) {
                ids.insert(suffix.to_owned());
            }
        }
        Ok(ids)
    }

    fn has_modified_service_instances(
        &self,
        wanted_services: &DataTree,
    ) -> Result<bool, NorthError> {
        for (path, _) in wanted_services.browse() {
            let schema_path = DataPath::from_steps(
                path.steps()
                    .iter()
                    .map(|step| {
                        Step::new_value(step.module.as_deref(), &step.name, Predicate::NoneValue)
                    })
                    .collect(),
            );
            if self
                .schema_server
                .node(&schema_path.to_string())
                .ok()
                .and_then(|n| n.service_point())
                .is_none()
            {
                continue;
            }
            let id = IdInstance::from_path(&path);
            let data_key = format!("{}{}", nos_services::memory::DATA_ANNEX_PREFIX, id.text());
            if let Some(old_bytes) = self
                .server
                .store
                .read_annex(&data_key)
                .map_err(|e| NorthError::Storage(Box::new(e)))?
            {
                let new_xml = nos_data::codec_xml::encoder_xml(
                    &wanted_services.extract(std::slice::from_ref(&path)),
                    &nos_data::codec_xml::EncodingOptions::default(),
                );
                if old_bytes != new_xml.as_bytes() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Executes one of the three `nos-resource-manager` administrative RPCs (`allocate-id`,
    /// `allocate-ip`, `release-allocation`).
    ///
    /// NACM `AccessAction::Execution` has already been authorized by `ServerCore::execute_operation`.
    /// Enforces `keep_cluster_write()`, serializes concurrent manual allocations under
    /// `Server::resource_rpc_lock`, refuses manual release of FASTMAP-owned allocations, and
    /// persists the updated `NOSR` annex atomically through `schedule_transaction_with_annexes`
    /// + `apply_transaction`.
    pub(super) async fn execute_resource_manager_rpc(
        &self,
        identity: &nos_north::tls::Identity,
        name: &str,
        entry: &OperationTree,
    ) -> Result<Option<OperationTree>, NorthError> {
        self.keep_cluster_write()?;
        let _rpc_guard = self.server.resource_rpc_lock.lock().await;

        let missing_leaf = |leaf: &str| NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::MissingElement,
            path: None,
            message: format!("missing mandatory input leaf '{leaf}'"),
            app_tag: None,
            info: Vec::new(),
        };
        let invalid_leaf = |leaf: &str, reason: &str| NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::InvalidValue,
            path: None,
            message: format!("invalid input leaf '{leaf}': {reason}"),
            app_tag: None,
            info: Vec::new(),
        };

        let schema_path = DataPath::from_steps(
            entry
                .operation
                .steps()
                .iter()
                .map(|step| {
                    Step::new_value(step.module.as_deref(), &step.name, Predicate::NoneValue)
                })
                .collect(),
        );
        let rpc_node = entry
            .schema
            .node(&schema_path.to_string())
            .map_err(|_| unconnected_operation_error("resource-manager RPC schema unavailable"))?;
        let output_node = rpc_node
            .children()
            .into_iter()
            .find(|node| node.kind() == NodeKind::Output)
            .ok_or_else(|| {
                unconnected_operation_error("resource-manager RPC output unavailable")
            })?;
        let leaf_id = |leaf_name: &str| {
            output_node
                .children()
                .into_iter()
                .find(|node| node.name() == leaf_name && node.kind() == NodeKind::Leaf)
                .map(|node| node.id())
                .ok_or_else(|| {
                    unconnected_operation_error("resource-manager RPC output leaf missing")
                })
        };

        let pool = operation_values(entry, "pool")
            .first()
            .map(DataValue::canonical_form)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing_leaf("pool"))?;
        let allocation_id = operation_values(entry, "allocation-id")
            .first()
            .map(DataValue::canonical_form)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing_leaf("allocation-id"))?;

        let operational_before = self.server.operational_state_tree(&self.schema_server).ok();

        let mut overlay = self.server.load_committed_resource_overlay()?;
        let (nodes, rpc_summary) = match name {
            "allocate-id" => {
                let requested = match operation_values(entry, "requested-id").first() {
                    Some(v) => Some(
                        v.canonical_form()
                            .parse::<u64>()
                            .map_err(|_| invalid_leaf("requested-id", "expected uint64"))?,
                    ),
                    None => None,
                };
                let value = overlay
                    .allocate_id(None, &pool, &allocation_id, requested)
                    .map_err(rm_error_to_north)?;
                (
                    vec![NodeOperation::Leaf {
                        node: leaf_id("value")?,
                        value: DataValue::Uint64(value),
                    }],
                    format!("resource-manager allocate-id {pool}[{allocation_id}]={value}"),
                )
            }
            "allocate-ip" => {
                let prefix_len_raw = operation_values(entry, "prefix-length")
                    .first()
                    .map(DataValue::canonical_form)
                    .ok_or_else(|| missing_leaf("prefix-length"))?;
                let prefix_len = prefix_len_raw
                    .parse::<u8>()
                    .map_err(|_| invalid_leaf("prefix-length", "expected uint8"))?;
                let requested = operation_values(entry, "requested-prefix")
                    .first()
                    .map(DataValue::canonical_form)
                    .filter(|s| !s.is_empty());
                let prefix = overlay
                    .allocate_ip(
                        None,
                        &pool,
                        &allocation_id,
                        prefix_len,
                        requested.as_deref(),
                    )
                    .map_err(rm_error_to_north)?;
                let prefix_text = prefix.to_string();
                (
                    vec![NodeOperation::Leaf {
                        node: leaf_id("prefix")?,
                        value: DataValue::Chain(prefix_text.clone()),
                    }],
                    format!("resource-manager allocate-ip {pool}[{allocation_id}]={prefix_text}"),
                )
            }
            "release-allocation" => {
                let pool_type = operation_values(entry, "pool-type")
                    .first()
                    .map(DataValue::canonical_form)
                    .ok_or_else(|| missing_leaf("pool-type"))?;
                match pool_type.as_str() {
                    "id" => {
                        let id_pool = overlay.state_mut().id_pool_mut(&pool).ok_or_else(|| {
                            rm_error_to_north(ResourceManagerError::PoolNotFound {
                                kind: PoolKind::Id,
                                pool: pool.clone(),
                            })
                        })?;
                        id_pool
                            .release_manual(&allocation_id)
                            .map_err(rm_error_to_north)?;
                    }
                    "ip" => {
                        let ip_pool = overlay.state_mut().ip_pool_mut(&pool).ok_or_else(|| {
                            rm_error_to_north(ResourceManagerError::PoolNotFound {
                                kind: PoolKind::Ip,
                                pool: pool.clone(),
                            })
                        })?;
                        ip_pool
                            .release_manual(&allocation_id)
                            .map_err(rm_error_to_north)?;
                    }
                    other => {
                        return Err(invalid_leaf("pool-type", &format!("unknown '{other}'")));
                    }
                }
                (
                    vec![NodeOperation::Leaf {
                        node: leaf_id("released")?,
                        value: DataValue::Boolean(true),
                    }],
                    format!(
                        "resource-manager release-allocation {pool_type}:{pool}[{allocation_id}]"
                    ),
                )
            }
            _ => return Err(unconnected_operation_error("unknown resource-manager RPC")),
        };

        let dirty = overlay.dirty_annexes().map_err(rm_error_to_north)?;
        if !dirty.is_empty() {
            let mut annex_writes: Vec<AnnexWrite> =
                Vec::with_capacity(dirty.writes.len() + dirty.removals.len());
            for w in dirty.writes {
                annex_writes.push((w.key, Some(w.bytes)));
            }
            for k in dirty.removals {
                annex_writes.push((k, None));
            }
            let tx_plan = self
                .server
                .schedule_transaction_with_annexes(Vec::new(), None, None, &annex_writes)
                .await?;
            let report = self
                .server
                .apply_transaction(
                    &tx_plan,
                    Some(tx_plan.fingerprint),
                    &rpc_summary,
                    &identity.name,
                )
                .await?;
            if let Some(before) = operational_before
                && let Ok(after) = self.server.operational_state_tree(&self.schema_server)
            {
                self.server
                    .publish_operational_changes(&before, &after, report.id.to_string());
            }
        }

        Ok(Some(OperationTree {
            schema: Arc::clone(&entry.schema),
            operation: entry.operation.clone(),
            direction: OperationDirection::Output,
            nodes,
        }))
    }
}
