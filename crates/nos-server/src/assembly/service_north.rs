//! Northbound writes of service data (`edit-config` then `commit`, `commit dry-run`).
//!
//! An edit of the server tree whose roots are service-point lists is not a device edit: it goes to the
//! service engine, like `service create|modify|delete`. The wanted service data is the running one
//! (the data annexes of the service instances) plus the edit; each instance that appears, changes or
//! disappears becomes a [`ServiceRequest`] and is planned and applied by `compute_service` /
//! `apply_service`, so the FASTMAP memory, the LSA dispatch of a top node and the inverse of a delete
//! are the ones of the service commands.
//!
//! The core hands out a [`NorthPlan`] whose M4 plan is an empty plan of an inventory device (the type
//! has no room for a service plan); its identifier keys the side table `service_plans`, which
//! `apply_plan` consults first.
//!
//! All the instances of one commit are planned and applied as one service cycle, so as one
//! transaction: if any of them fails, none is written. The data of a cycle lives in one tree, which has
//! one schema, so requests of service points that belong to different packages cannot share a cycle.
//! They are split by schema; each group is atomic, and when a later group fails the earlier ones are
//! undone with the inverse requests kept in the plan (best effort: the undo is itself a service
//! transaction and is reported if it fails).

use super::*;

use nos_north::commands::ServiceRequest;
use nos_north::tls::{NorthPlan, NorthboundCommitResult};

fn service_plan_for_devices(
    plan: &nos_services::cycle::PlanService,
    devices: &BTreeSet<String>,
) -> nos_services::cycle::PlanService {
    let mut differences = plan.differences().clone();
    differences.retain(|device, _| devices.contains(device));
    let mut targets = plan.targets().clone();
    targets.retain(|device, _| devices.contains(device));
    nos_services::cycle::PlanService::from_parts(
        plan.operations().to_vec(),
        differences,
        targets,
        plan.memory_after().clone(),
        plan.memory_modified(),
        plan.warnings().to_vec(),
        plan.data_instances().clone(),
    )
    .with_properties(plan.properties().clone())
    .with_template_traces(plan.template_traces().to_vec())
    .with_resource_annexes(plan.resource_annexes().clone())
}

fn service_request_reference(request: &ServiceRequest) -> String {
    match request {
        ServiceRequest::Create { point, .. } => point.clone(),
        ServiceRequest::Modify { point, key, .. }
        | ServiceRequest::Delete { point, key }
        | ServiceRequest::Redeploy { point, key } => format!("{point}[{key}]"),
    }
}

/// What a service plan stands for: the requests and the text of their preview.
#[derive(Clone)]
pub(super) struct ServiceCommit {
    pub(super) requests: Vec<ServiceRequest>,
    /// For each request, the request that brings the instance back to what it was before (`None`
    /// when the instance has no key to name it).
    pub(super) undo: Vec<Option<ServiceRequest>>,
    pub(super) text: String,
    /// The plan comes from the service candidate (cleared once applied).
    pub(super) candidate: bool,
    /// Server configuration snapshot committed with the last service group, when present.
    pub(super) server_config: Option<Vec<u8>>,
    /// Device candidate targets folded into the last service transaction.
    pub(super) candidate_targets: Vec<(DeviceId, DataTree)>,
}

/// A confirmed commit of service data that waits for its confirmation. The service data is applied at
/// once; when the delay ends (or the commit is cancelled, or its session ends without a `persist`
/// token) the instances are brought back with the inverse requests. A copy of the record is kept in
/// the store (`lsa_durable::ConfirmationRecord`): after a restart the commit is undone, or, when it
/// has a `persist` token and its delay has not ended, waits again (see `recover_service_confirmations`).
pub(super) struct ServiceConfirmation {
    token: String,
    user: String,
    /// The session that made the commit, when it gave no `persist` token.
    session: Option<u32>,
    until: std::time::Instant,
    /// The requests that undo the commit, one batch per applied group, latest group first.
    undo: Vec<Vec<ServiceRequest>>,
    message: String,
    timer: tokio::task::JoinHandle<()>,
}

pub(super) type ServiceConfirmations = Arc<Mutex<HashMap<String, ServiceConfirmation>>>;

fn take_confirmation(
    confirmations: &ServiceConfirmations,
    token: &str,
) -> Option<ServiceConfirmation> {
    confirmations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(token)
}

/// Brings the instances of a commit back: the undo batches are applied one after the other.
async fn undo_confirmation(
    server: &Server,
    entry: &ServiceConfirmation,
    reason: &str,
) -> Result<(), NorthError> {
    let message = format!("{} ({reason})", entry.message);
    for batch in &entry.undo {
        server
            .apply_plan_service_batch(batch, None, &message, &entry.user)
            .await?;
    }
    // Settled: the stored record goes away only now, so that an undo that failed is tried again by
    // the next start.
    forget_confirmation(server, &entry.token);
    Ok(())
}

fn forget_confirmation(server: &Server, token: &str) {
    if let Err(reason) =
        crate::lsa_durable::ConfirmationStore::new(Arc::clone(&server.store)).remove(token)
    {
        tracing::warn!(%reason, "the record of a settled service commit could not be removed");
    }
}

struct Instance {
    point: String,
    key: Option<String>,
    xml: String,
}

fn operation_failed(message: String) -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationFailed,
        path: None,
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

impl ServerCore {
    /// The service point of the nearest service-point list on `path`, if there is one.
    pub(super) fn root_service_point(&self, path: &nos_data::path::DataPath) -> Option<String> {
        for end in 0..path.steps().len() {
            let prefix = nos_data::path::DataPath::from_steps(
                path.steps()[..=end]
                    .iter()
                    .map(|step| {
                        nos_data::path::Step::new_value(
                            step.module.as_deref(),
                            &step.name,
                            nos_data::path::Predicate::NoneValue,
                        )
                    })
                    .collect(),
            );
            if let Ok(node) = self.schema_server.node(&prefix.to_string())
                && let Some(point) = node.service_point()
            {
                return Some(point);
            }
        }
        None
    }

    fn partition_edition_node(
        &self,
        node: &nos_data::merge::NodeEdition,
        service: &mut Vec<nos_data::merge::NodeEdition>,
        other: &mut Vec<nos_data::merge::NodeEdition>,
    ) {
        if self.root_service_point(&node.path).is_some() {
            service.push(node.clone());
            return;
        }
        let mut service_children = Vec::new();
        let mut other_children = Vec::new();
        for child in &node.children {
            self.partition_edition_node(child, &mut service_children, &mut other_children);
        }
        let leaf_without_service_ancestor =
            service_children.is_empty() && other_children.is_empty();
        if !service_children.is_empty() {
            let mut parent = node.clone();
            parent.children = service_children;
            service.push(parent);
        }
        if !other_children.is_empty() {
            let mut parent = node.clone();
            parent.children = other_children;
            other.push(parent);
        }
        if leaf_without_service_ancestor {
            other.push(node.clone());
        }
    }

    /// Splits an edit of the server tree into `(service roots, other roots)`.
    pub(super) fn split_service_edition(
        &self,
        edition: &nos_data::merge::Edition,
    ) -> (
        Option<nos_data::merge::Edition>,
        Option<nos_data::merge::Edition>,
    ) {
        let mut service = Vec::new();
        let mut other = Vec::new();
        for root in &edition.roots {
            self.partition_edition_node(root, &mut service, &mut other);
        }
        let part = |roots: Vec<nos_data::merge::NodeEdition>| {
            (!roots.is_empty()).then(|| nos_data::merge::Edition {
                schema: Arc::clone(&edition.schema),
                roots,
            })
        };
        (part(service), part(other))
    }

    /// The service data of the running configuration, on the schema of the server.
    pub(super) fn running_service_tree(&self) -> Result<DataTree, NorthError> {
        let store = &self.server.store;
        let mut tree = DataTree::new(Arc::clone(&self.schema_server));
        for key in store
            .annex_keys(DATA_ANNEX_PREFIX)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
        {
            let Some(text) = key.strip_prefix(DATA_ANNEX_PREFIX) else {
                continue;
            };
            let known = nos_data::path::DataPath::parse(text)
                .ok()
                .and_then(|path| self.root_service_point(&path))
                .is_some();
            if !known {
                continue;
            }
            if let Some(bytes) = store
                .read_annex(&key)
                .map_err(|e| NorthError::Storage(Box::new(e)))?
                && let Ok(text) = String::from_utf8(bytes)
            {
                let envelope = format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>"
                );
                let instance = nos_data::codec_xml::decoder_xml(
                    &self.schema_server,
                    envelope.as_bytes(),
                    &nos_data::codec_xml::DecodingOptions::default(),
                )
                .map_err(|e| NorthError::Data(Box::new(e)))?;
                super::merge_tree_contents(&mut tree, &instance)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }
        Ok(tree)
    }

    /// Adds the service instances (running, or the service candidate when `candidate` is set and
    /// one exists) to a read of the server tree, so that `get-config` and `get` serve them with their
    /// keys and leaves, as the commit of a service wrote them.
    pub(super) fn add_service_data(
        &self,
        tree: &mut DataTree,
        candidate: bool,
    ) -> Result<(), NorthError> {
        let pending = if candidate {
            self.service_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        } else {
            None
        };
        let services = match pending {
            Some(tree) => tree,
            None => self.running_service_tree()?,
        };
        super::merge_tree_contents(tree, &services).map_err(|e| NorthError::Data(Box::new(e)))?;
        Ok(())
    }

    /// Records an edit of service roots in the service candidate (started from the running data).
    pub(super) fn edit_service_candidate(
        &self,
        edition: &nos_data::merge::Edition,
    ) -> Result<(), NorthError> {
        let mut guard = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut tree = match guard.take() {
            Some(tree) => tree,
            None => self.running_service_tree()?,
        };
        let outcome = nos_data::merge::apply_edition(
            &mut tree,
            edition,
            nos_data::merge::DefaultOperation::Merge,
        );
        match outcome {
            Ok(()) => {
                *guard = Some(tree);
                Ok(())
            }
            Err(error) => Err(NorthError::Data(Box::new(error))),
        }
    }

    /// Forgets the service candidate (`discard-changes`).
    pub(super) fn clear_service_candidate(&self) {
        *self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn instances_of(&self, tree: &DataTree) -> BTreeMap<String, Instance> {
        let mut found = BTreeMap::new();
        for (path, _) in tree.browse() {
            let schema_path = nos_data::path::DataPath::from_steps(
                path.steps()
                    .iter()
                    .map(|step| {
                        nos_data::path::Step::new_value(
                            step.module.as_deref(),
                            &step.name,
                            nos_data::path::Predicate::NoneValue,
                        )
                    })
                    .collect(),
            );
            let Some(point) = self
                .schema_server
                .node(&schema_path.to_string())
                .ok()
                .and_then(|schema| schema.service_point())
            else {
                continue;
            };
            let xml = nos_data::codec_xml::encoder_xml(
                &tree.extract(std::slice::from_ref(&path)),
                &nos_data::codec_xml::EncodingOptions::default(),
            );
            found.insert(
                IdInstance::from_path(&path).text().to_owned(),
                Instance {
                    point,
                    key: instance_key(&path),
                    xml,
                },
            );
        }
        found
    }

    /// The service requests that bring the running service data to `wanted`: deletes, then
    /// modifications, then creations. Each one comes with the request that undoes it.
    pub(super) fn requests_towards(
        &self,
        wanted: &DataTree,
    ) -> Result<Vec<(ServiceRequest, Option<ServiceRequest>)>, NorthError> {
        let running = self.instances_of(&self.running_service_tree()?);
        let wanted = self.instances_of(wanted);
        let mut deletes = Vec::new();
        let mut modifies = Vec::new();
        let mut creates = Vec::new();
        for (id, old) in &running {
            let key = |instance: &Instance| {
                instance
                    .key
                    .clone()
                    .ok_or_else(|| operation_failed(format!("service instance without key: {id}")))
            };
            match wanted.get(id) {
                None => deletes.push((
                    ServiceRequest::Delete {
                        point: old.point.clone(),
                        key: key(old)?,
                    },
                    Some(ServiceRequest::Create {
                        point: old.point.clone(),
                        data_xml: old.xml.clone(),
                    }),
                )),
                Some(new) if new.xml != old.xml => modifies.push((
                    ServiceRequest::Modify {
                        point: new.point.clone(),
                        key: key(new)?,
                        data_xml: new.xml.clone(),
                    },
                    Some(ServiceRequest::Modify {
                        point: old.point.clone(),
                        key: key(old)?,
                        data_xml: old.xml.clone(),
                    }),
                )),
                Some(_) => {}
            }
        }
        for (id, new) in &wanted {
            if !running.contains_key(id) {
                creates.push((
                    ServiceRequest::Create {
                        point: new.point.clone(),
                        data_xml: new.xml.clone(),
                    },
                    new.key.clone().map(|key| ServiceRequest::Delete {
                        point: new.point.clone(),
                        key,
                    }),
                ));
            }
        }
        deletes.extend(modifies);
        deletes.extend(creates);
        Ok(deletes)
    }

    /// A queued service commit is one queue item with one plan, planned from one data tree, which has
    /// one schema: it cannot carry the services of several packages. (Two packages could touch the
    /// same device, and the second plan would have to start from the result of the first; an item is
    /// also all-or-nothing, which a split into several items would not be.) The error names the
    /// service points so that the caller can queue the packages one by one.
    fn ensure_one_package(&self, requests: &[ServiceRequest]) -> Result<(), NorthError> {
        let groups = self.service_groups(requests)?;
        if groups.len() <= 1 {
            return Ok(());
        }
        let points = |group: &[usize]| {
            let mut names = group
                .iter()
                .filter_map(|index| requests.get(*index))
                .map(|request| match request {
                    ServiceRequest::Create { point, .. }
                    | ServiceRequest::Modify { point, .. }
                    | ServiceRequest::Delete { point, .. }
                    | ServiceRequest::Redeploy { point, .. } => point.clone(),
                })
                .collect::<Vec<_>>();
            names.sort();
            names.dedup();
            names.join(", ")
        };
        let listed = groups
            .iter()
            .map(|group| format!("[{}]", points(group)))
            .collect::<Vec<_>>()
            .join(" and ");
        Err(operation_failed(format!(
            "a queued service commit must stay within one service package, but this one changes service points of {} packages: {listed}. Queue the packages one by one, or use the ordinary commit",
            groups.len()
        )))
    }

    /// Splits request indices by schema: the requests of one group can be planned as one cycle.
    /// Groups keep the order in which their first request appears.
    pub(super) fn service_groups(
        &self,
        requests: &[ServiceRequest],
    ) -> Result<Vec<Vec<usize>>, NorthError> {
        let mut groups: Vec<(nos_yang::context::SchemaFingerprint, Vec<usize>)> = Vec::new();
        for (index, request) in requests.iter().enumerate() {
            let fingerprint = self.server.request_schema(request)?.fingerprint();
            match groups.iter_mut().find(|(known, _)| *known == fingerprint) {
                Some((_, members)) => members.push(index),
                None => groups.push((fingerprint, vec![index])),
            }
        }
        Ok(groups.into_iter().map(|(_, members)| members).collect())
    }

    /// Plans the requests (alongside optional server configuration and direct device edits) and
    /// registers them under a new plan identifier.
    pub(super) async fn register_mixed_service_plan(
        &self,
        pairs: Vec<(ServiceRequest, Option<ServiceRequest>)>,
        candidate: bool,
        server_config: Option<Vec<u8>>,
        candidate_targets: Vec<(DeviceId, DataTree)>,
    ) -> Result<NorthPlan, NorthError> {
        let (requests, undo): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        let (text, empty, touched_devices) = self
            .server
            .preview_mixed_commit(
                &requests,
                server_config.as_deref(),
                Some(&self.schema_server),
                &candidate_targets,
            )
            .await?;
        let device = touched_devices
            .first()
            .cloned()
            .or_else(|| candidate_targets.first().map(|(id, _)| id.clone()));
        let device = match device {
            Some(id) => Some(id),
            None => self
                .server
                .list_devices()
                .await?
                .into_iter()
                .map(|device| device.id)
                .min_by(|a, b| a.as_str().cmp(b.as_str())),
        };
        let (plan, devices) = if let Some(device) = device {
            let schema = self.server.models(&device).await?;
            let plan = self
                .server
                .compute_plan(
                    &device,
                    ModificationTarget::Edition(nos_data::merge::Edition {
                        schema,
                        roots: Vec::new(),
                    }),
                )
                .await?;
            let devices = if touched_devices.is_empty() {
                vec![device]
            } else {
                touched_devices
            };
            (plan, devices)
        } else {
            (self.server_only_north_plan()?.plan, Vec::new())
        };
        let fingerprint = plan.fingerprint;
        self.service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                plan.id,
                ServiceCommit {
                    requests,
                    undo,
                    text,
                    candidate,
                    server_config,
                    candidate_targets,
                },
            );
        Ok(NorthPlan {
            plan,
            fingerprint,
            devices,
            empty,
        })
    }

    /// Plans the requests with the service engine and registers them under a new plan identifier.
    pub(super) async fn register_service_plan(
        &self,
        pairs: Vec<(ServiceRequest, Option<ServiceRequest>)>,
        candidate: bool,
    ) -> Result<NorthPlan, NorthError> {
        self.register_mixed_service_plan(pairs, candidate, None, Vec::new())
            .await
    }

    /// Direct (`running`) edit combining any subset of service data, server configuration, and
    /// direct device modifications (NETCONF `<running/>`, RESTCONF, JSON-RPC).
    pub(super) async fn plan_direct_mixed_edition(
        &self,
        service_edition: Option<&nos_data::merge::Edition>,
        server_config_edition: Option<&nos_data::merge::Edition>,
        device_modifications: Vec<nos_north::tls::NorthboundModification>,
    ) -> Result<NorthPlan, NorthError> {
        let wanted_services = if let Some(edition) = service_edition {
            let mut wanted = self.running_service_tree()?;
            nos_data::merge::apply_edition(
                &mut wanted,
                edition,
                nos_data::merge::DefaultOperation::Merge,
            )
            .map_err(|e| NorthError::Data(Box::new(e)))?;
            Some(wanted)
        } else {
            None
        };
        let pairs = match &wanted_services {
            Some(wanted) => self.requests_towards(wanted)?,
            None => Vec::new(),
        };
        let server_config = if let Some(edition) = server_config_edition {
            let mut tree = self.running_server_config_tree()?;
            let converted = if edition.fingerprint_schema() == tree.fingerprint_schema() {
                edition.clone()
            } else {
                nos_data::merge::Edition {
                    schema: Arc::clone(tree.schema()),
                    roots: edition.roots.clone(),
                }
            };
            nos_data::merge::apply_edition(
                &mut tree,
                &converted,
                nos_data::merge::DefaultOperation::Merge,
            )
            .map_err(|e| NorthError::Data(Box::new(e)))?;
            let bytes = self
                .validate_server_config_tree(&tree, wanted_services.as_ref())
                .await?;
            Some(bytes)
        } else {
            None
        };
        let mut seen = BTreeSet::new();
        let mut device_requests = Vec::with_capacity(device_modifications.len());
        for modification in device_modifications {
            let Some(id) = modification.device else {
                continue;
            };
            if !seen.insert(id.as_str().to_owned()) {
                return Err(NorthError::Usage {
                    message: format!(
                        "device {id} is edited twice in one plan; combine the edits first"
                    ),
                });
            }
            device_requests.push((id, modification.target));
        }
        device_requests.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let mut candidate_targets = Vec::with_capacity(device_requests.len());
        for (id, target) in device_requests {
            let device_plan = self.server.compute_plan(&id, target).await?;
            candidate_targets.push((id, device_plan.desired));
        }
        self.register_mixed_service_plan(pairs, false, server_config, candidate_targets)
            .await
    }

    /// `commit` of the service candidate (optionally combined with server configuration and direct
    /// device candidate edits). `None`: there is no service candidate.
    pub(super) async fn plan_service_candidate(&self) -> Result<Option<NorthPlan>, NorthError> {
        let wanted = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(wanted) = wanted else {
            return Ok(None);
        };
        let requests = self.requests_towards(&wanted)?;
        let server_config = self
            .server_config_candidate_write_with_services(Some(&wanted))
            .await?;
        let mut candidates = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.clone()))
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let mut candidate_targets = Vec::with_capacity(candidates.len());
        for (id, state) in &candidates {
            let schema = self.server.models(id).await?;
            let current = self
                .server
                .store
                .read_config(id, &schema)
                .map_err(|e| NorthError::Storage(Box::new(e)))?
                .map(|config| config.version);
            if current != state.base {
                return Err(candidate_expired_error());
            }
            nos_data::validation::validate_complete(
                &state.tree,
                &nos_data::validation::OptionsValidationComplete::default(),
            )
            .map_err(|report| {
                operation_failed(super::validation_report_message(
                    "candidate configuration validation refused",
                    &report,
                ))
            })?;
            candidate_targets.push((id.clone(), state.tree.clone()));
        }
        let plan = self
            .register_mixed_service_plan(requests, true, server_config, candidate_targets)
            .await?;
        if !candidates.is_empty() {
            let ids = candidates.into_iter().map(|(id, _)| id).collect();
            self.plans_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(plan.plan.id, ids);
        }
        Ok(Some(plan))
    }

    /// Evaluates the candidate service requests and validates their device targets without
    /// registering a transaction plan or mutating candidate state.
    pub(super) async fn validate_service_candidate(&self) -> Result<(), NorthError> {
        let wanted = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(wanted) = wanted else {
            return Ok(());
        };
        let pairs = self.requests_towards(&wanted)?;
        let (requests, _undo): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        let server_config = self
            .server_config_candidate_write_with_services(Some(&wanted))
            .await?;
        let candidates = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.tree.clone()))
            .collect::<Vec<_>>();
        self.server
            .preview_mixed_commit(
                &requests,
                server_config.as_deref(),
                Some(&self.schema_server),
                &candidates,
            )
            .await
            .map(|_| ())
    }

    /// The plan registered for `id`, if it is a service plan.
    pub(super) fn service_commit(
        &self,
        id: &nos_txn::tracked::IdTransaction,
    ) -> Option<ServiceCommit> {
        self.service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Applies a mixed service plan (classic services, nano-services, server configuration, and
    /// direct device candidate edits) as one atomic `nos-txn` transaction.
    pub(super) async fn apply_service_commit(
        &self,
        id: nos_txn::tracked::IdTransaction,
        commit: ServiceCommit,
        identity: &nos_north::tls::Identity,
        options: &nos_north::tls::NorthCommitOptions,
    ) -> Result<NorthboundCommitResult, NorthError> {
        if options.without_effect {
            return Ok(NorthboundCommitResult {
                transaction: id,
                queue_id: None,
                version: None,
                plan_text: Some(commit.text),
            });
        }
        let mut message = options.message.clone();
        if let Some(comment) = &options.comment {
            message.push_str(&format!(" comment {comment}"));
        }
        if let Some(label) = &options.label {
            message.push_str(&format!(" label {label}"));
        }
        let queue_settings = self
            .queue_settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let global_default =
            self.commit_queue_enabled_by_default(&[], queue_settings.activated_by_default)?;
        let per_device_default = if options.commit_queue.is_none() && !global_default {
            let devices = self
                .server
                .list_devices()
                .await?
                .into_iter()
                .map(|device| device.id)
                .collect::<Vec<_>>();
            !self
                .configured_commit_queue_devices(&devices, queue_settings.activated_by_default)?
                .is_empty()
        } else {
            false
        };
        let queue_requested = options
            .commit_queue
            .as_ref()
            .is_some_and(|request| request.dispatch != nos_txn::commit_queue::Dispatch::Bypass)
            || (options.commit_queue.is_none() && global_default);
        if queue_requested {
            let (service_plan, _, _, _, service_lock) = self
                .server
                .compute_service_batch_plan_with_context(
                    &commit.requests,
                    commit.server_config.as_deref(),
                    Some(&self.schema_server),
                    &commit.candidate_targets,
                )
                .await?;
            let mut stored = nos_services::memory::plan_annexes(&service_plan)
                .map_err(|error| NorthError::Service(Box::new(error)))?;
            if let Some(bytes) = &commit.server_config {
                stored.writes.push(nos_services::memory::MemoryAnnex {
                    key: SERVER_CONFIG_ANNEX_KEY.to_owned(),
                    bytes: bytes.clone(),
                });
            }
            let cycle = CycleServices::new(
                Arc::clone(&self.server.services_registry),
                Arc::clone(&self.server.schemas_services) as Arc<dyn FournisseurSchemasService>,
            );
            let transaction = cycle
                .schedule(
                    &service_plan,
                    self.server.as_ref(),
                    &OptionsTransaction::new_items(&identity.name, &message),
                    &stored,
                )
                .map_err(|error| NorthError::Service(Box::new(error)))?;
            let mut queue_request =
                options
                    .commit_queue
                    .clone()
                    .unwrap_or(nos_north::tls::NorthCommitQueueOptions {
                        dispatch: nos_txn::commit_queue::Dispatch::Asynchronous,
                        timeout: None,
                        error_option: None,
                        services: Vec::new(),
                    });
            if !transaction.devices.is_empty() {
                queue_request.services = commit
                    .requests
                    .iter()
                    .map(service_request_reference)
                    .collect();
                let (queue_id, finished) = self
                    .deposit_device_transaction(
                        transaction,
                        &identity.name,
                        &message,
                        queue_request,
                    )
                    .await?;
                if let Some((device, reason)) =
                    finished.as_ref().and_then(|item| item.failed_items.first())
                {
                    return Err(NorthError::CommitQueue(Box::new(
                        nos_txn::errors::CommitQueueError::SendFailed {
                            device: device.clone(),
                            reason: reason.clone(),
                        },
                    )));
                }
                drop(service_lock);
                self.service_plans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                if commit.candidate {
                    self.clear_service_candidate();
                    for (device, _) in &commit.candidate_targets {
                        self.candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(device);
                    }
                    self.invalidate_candidate_plans();
                }
                return Ok(NorthboundCommitResult {
                    transaction: id,
                    queue_id: Some(queue_id),
                    version: None,
                    plan_text: None,
                });
            }
            drop(service_lock);
        } else if per_device_default {
            let (service_plan, _, _, freshness, service_lock) = self
                .server
                .compute_service_batch_plan_with_context(
                    &commit.requests,
                    commit.server_config.as_deref(),
                    Some(&self.schema_server),
                    &commit.candidate_targets,
                )
                .await?;
            let mut stored = nos_services::memory::plan_annexes(&service_plan)
                .map_err(|error| NorthError::Service(Box::new(error)))?;
            if let Some(bytes) = &commit.server_config {
                stored.writes.push(nos_services::memory::MemoryAnnex {
                    key: SERVER_CONFIG_ANNEX_KEY.to_owned(),
                    bytes: bytes.clone(),
                });
            }
            let cycle = CycleServices::new(
                Arc::clone(&self.server.services_registry),
                Arc::clone(&self.server.schemas_services) as Arc<dyn FournisseurSchemasService>,
            );
            let transaction = cycle
                .schedule(
                    &service_plan,
                    self.server.as_ref(),
                    &OptionsTransaction::new_items(&identity.name, &message),
                    &stored,
                )
                .map_err(|error| NorthError::Service(Box::new(error)))?;
            let devices = transaction
                .devices
                .iter()
                .map(|device| device.sequence.device.clone())
                .collect::<Vec<_>>();
            let queue_settings = self
                .queue_settings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let queued_devices = self
                .configured_commit_queue_devices(&devices, queue_settings.activated_by_default)?;
            if !queued_devices.is_empty() {
                let mut queue_transaction = transaction.clone();
                queue_transaction
                    .devices
                    .retain(|device| queued_devices.contains(&device.sequence.device));
                let direct_devices = devices
                    .iter()
                    .filter(|device| !queued_devices.contains(*device))
                    .map(|device| device.as_str().to_owned())
                    .collect::<BTreeSet<_>>();
                let direct_plan = service_plan_for_devices(&service_plan, &direct_devices);
                if !direct_devices.is_empty() {
                    queue_transaction.annexes.clear();
                    cycle
                        .apply_with_annexes(
                            &direct_plan,
                            self.server.as_ref(),
                            OptionsTransaction::new_items(&identity.name, &message),
                            self.server.as_ref(),
                            &freshness,
                            &stored,
                        )
                        .await
                        .map_err(|error| NorthError::Service(Box::new(error)))?;
                }
                let request = nos_north::tls::NorthCommitQueueOptions {
                    dispatch: nos_txn::commit_queue::Dispatch::Asynchronous,
                    timeout: None,
                    error_option: None,
                    services: commit
                        .requests
                        .iter()
                        .map(service_request_reference)
                        .collect(),
                };
                let (queue_id, finished) = self
                    .deposit_device_transaction(
                        queue_transaction,
                        &identity.name,
                        &message,
                        request,
                    )
                    .await?;
                if let Some((device, reason)) =
                    finished.as_ref().and_then(|item| item.failed_items.first())
                {
                    return Err(NorthError::CommitQueue(Box::new(
                        nos_txn::errors::CommitQueueError::SendFailed {
                            device: device.clone(),
                            reason: reason.clone(),
                        },
                    )));
                }
                drop(service_lock);
                self.service_plans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                if commit.candidate {
                    self.clear_service_candidate();
                    for (device, _) in &commit.candidate_targets {
                        self.candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(device);
                    }
                    self.invalidate_candidate_plans();
                }
                return Ok(NorthboundCommitResult {
                    transaction: id,
                    queue_id: Some(queue_id),
                    version: None,
                    plan_text: None,
                });
            }
            drop(service_lock);
        }
        let groups = self.service_groups(&commit.requests)?;
        let report = self
            .server
            .apply_mixed_commit(
                &commit.requests,
                None,
                &message,
                &identity.name,
                commit.server_config.as_deref(),
                Some(&self.schema_server),
                &AnnexesService::default(),
                &commit.candidate_targets,
            )
            .await?;
        let version = report.version;
        self.service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        if commit.candidate {
            self.clear_service_candidate();
            if !commit.candidate_targets.is_empty() {
                let mut candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for (device, _) in &commit.candidate_targets {
                    candidates.remove(device);
                }
                self.plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                self.plans_candidate_expired
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id);
            }
            if commit.server_config.is_some() {
                *self
                    .server_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                *self
                    .server
                    .server_candidate_data
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
            self.rollback_annexes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        if let Some(confirmed) = &options.confirmed {
            self.wait_for_service_confirmation(&commit, &groups, confirmed, id, &message, identity);
        }
        Ok(NorthboundCommitResult {
            transaction: id,
            queue_id: None,
            version,
            plan_text: None,
        })
    }

    /// `commit-queued` of the service candidate on a top node. The service is planned here, with the
    /// LSA dispatcher, exactly as an ordinary commit plans it; the plan toward the lower nodes goes to
    /// the two-stage queue instead of being sent. The memory and the data of the service instances are
    /// kept with the element and written to the top store only when the lower nodes accepted it.
    /// Returns the number of the element.
    pub(super) async fn lsa_top_service_queued(
        &self,
        top: &Arc<crate::lsa_wiring::TopWiring>,
        identity: &nos_north::tls::Identity,
        request: &nos_north::tls::QueuedCommitRequest,
        wanted: &DataTree,
        server_config: Option<&[u8]>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<u64, NorthError> {
        use nos_txn::lsa_queue::{LowerNodePayload, LowerNodePlan, LsaDepositResult};
        let requests = self
            .requests_towards(wanted)?
            .into_iter()
            .map(|(request, _)| request)
            .collect::<Vec<_>>();
        let services = requests.iter().map(service_request_reference).collect();
        self.ensure_one_package(&requests)?;
        let mut nodes = BTreeMap::new();
        let mut transaction = nos_txn::tracked::IdTransaction::new();
        let mut annexes = Vec::new();
        // The instance locks are held until the element is deposited.
        let mut guard = None;
        if !requests.is_empty() {
            let (plan_service, _, _, _freshness, lock) = self
                .server
                .compute_service_batch_plan_with_context(
                    &requests,
                    server_config,
                    Some(&self.schema_server),
                    candidate_targets,
                )
                .await?;
            guard = Some(lock);
            if plan_service.is_empty()
                && (plan_service.memory_modified() || !plan_service.resource_annexes().is_empty())
            {
                return Err(operation_failed(
                    "the service commit changes no device: use the ordinary commit".to_owned(),
                ));
            }
            if !plan_service.is_empty() {
                let mut stored = nos_services::memory::plan_annexes(&plan_service)
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
                if let Some(bytes) = server_config {
                    stored.writes.push(nos_services::memory::MemoryAnnex {
                        key: SERVER_CONFIG_ANNEX_KEY.to_owned(),
                        bytes: bytes.to_vec(),
                    });
                }
                let cycle = CycleServices::new(
                    Arc::clone(&self.server.services_registry),
                    Arc::clone(&self.server.schemas_services) as Arc<dyn FournisseurSchemasService>,
                );
                let options = OptionsTransaction::new_items(&identity.name, "commit-queued");
                let planned = cycle
                    .schedule(&plan_service, self.server.as_ref(), &options, &stored)
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
                transaction = planned.id;
                annexes = planned.annexes.into_iter().collect();
                for device in planned
                    .devices
                    .iter()
                    .filter(|device| !device.plan.is_empty())
                {
                    let Some(entry) = top.lower_node_of(&device.sequence.device) else {
                        return Err(operation_failed(format!(
                            "device {} is not a lower node of the placement map",
                            device.sequence.device
                        )));
                    };
                    let payload_xml =
                        String::from_utf8(device.plan.load.clone()).map_err(|_| {
                            operation_failed("the payload of a lower node is not UTF-8".to_owned())
                        })?;
                    nodes.insert(
                        entry.id,
                        LowerNodePayload {
                            base: Some(device.plan.version_base),
                            encoded_diff: device.plan.load.clone(),
                            payload_xml,
                            plan_fingerprint: device.plan.fingerprint,
                        },
                    );
                }
            }
        }
        let mut message = "commit-queued".to_owned();
        if let Some(label) = request.label.as_deref().filter(|label| !label.is_empty()) {
            message.push_str(&format!(" label {label}"));
        }
        let options = nos_txn::lsa_queue::LsaOptions {
            send: nos_txn::commit_queue::Dispatch::Asynchronous,
            mode: Some(if request.atomic {
                nos_txn::commit_queue::Mode::Atomic
            } else {
                nos_txn::commit_queue::Mode::NotAtomic
            }),
            error_option: Some(queue_error_option(request.error_option)),
            sync_timeout: None,
            author: identity.name.clone(),
            message,
            comment: request.comment.clone().unwrap_or_default(),
            services,
        };
        let touched = nodes.keys().cloned().collect::<Vec<_>>();
        let plan = LowerNodePlan { transaction, nodes };
        let deposited = top.deposit_with_annexes(plan, options, annexes).await;
        drop(guard);
        let id = match deposited {
            Ok(LsaDepositResult::AsyncSubmitted { id, .. }) => id.0,
            Ok(LsaDepositResult::Completed(element)) => element.id.0,
            Err(error) => {
                return Err(lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    &describe_failure(&error),
                ));
            }
        };
        // The memory is read again from the store, which receives the new one with the element.
        *self
            .server
            .memory_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        // The lower nodes change behind the kept copy: it is read again before the next plan.
        let mut dirty = self
            .server
            .lsa_dirty
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for node in touched {
            if let Ok(device) = node.to_device_id() {
                dirty.insert(device, id);
            }
        }
        Ok(id)
    }

    /// The devices a service candidate changes (optionally merged with direct device and server
    /// configuration candidate edits), with their wanted configuration, and the annexes (memory,
    /// service data, and server configuration) that go with them.
    pub(super) async fn lsa_service_targets(
        &self,
        wanted: &DataTree,
        server_config: Option<&[u8]>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<LowerPayload, NorthError> {
        let requests = self
            .requests_towards(wanted)?
            .into_iter()
            .map(|(request, _)| request)
            .collect::<Vec<_>>();
        if requests.is_empty() {
            let mut annexes = Vec::new();
            if let Some(bytes) = server_config {
                annexes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes.to_vec())));
            }
            return Ok(LowerPayload {
                targets: candidate_targets.to_vec(),
                annexes,
            });
        }
        self.ensure_one_package(&requests)?;
        let (plan_service, _, _, _freshness, _guard) = self
            .server
            .compute_service_batch_plan_with_context(
                &requests,
                server_config,
                Some(&self.schema_server),
                candidate_targets,
            )
            .await?;
        if plan_service.is_empty()
            && (plan_service.memory_modified() || !plan_service.resource_annexes().is_empty())
        {
            return Err(operation_failed(
                "the service commit changes no device: use the ordinary commit".to_owned(),
            ));
        }
        let stored = nos_services::memory::plan_annexes(&plan_service)
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let mut targets = Vec::new();
        for (name, tree) in plan_service.targets() {
            let device = DeviceId::new(name).map_err(|e| NorthError::Usage {
                message: e.to_string(),
            })?;
            targets.push((device, tree.clone()));
        }
        let mut annexes = stored
            .writes
            .into_iter()
            .map(|annex| (annex.key, Some(annex.bytes)))
            .collect::<Vec<_>>();
        annexes.extend(stored.removals.into_iter().map(|key| (key, None)));
        if let Some(bytes) = server_config {
            annexes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes.to_vec())));
        }
        Ok(LowerPayload { targets, annexes })
    }

    /// Registers a confirmed commit of services and starts its timer.
    fn wait_for_service_confirmation(
        &self,
        commit: &ServiceCommit,
        applied: &[Vec<usize>],
        confirmed: &nos_north::tls::ConfirmedNorthbound,
        id: nos_txn::tracked::IdTransaction,
        message: &str,
        identity: &nos_north::tls::Identity,
    ) {
        let token = confirmed
            .persist
            .clone()
            .unwrap_or_else(|| format!("nos-svc-{id}"));
        let mut undo = Vec::new();
        for group in applied.iter().rev() {
            let batch = group
                .iter()
                .filter_map(|index| commit.undo.get(*index).cloned().flatten())
                .collect::<Vec<_>>();
            if batch.len() < group.len() {
                tracing::warn!("a confirmed service commit has instances that cannot be undone");
            }
            if !batch.is_empty() {
                undo.push(batch);
            }
        }
        let timeout = confirmed.timeout;
        let record = crate::lsa_durable::ConfirmationRecord {
            token: token.clone(),
            user: identity.name.clone(),
            session_bound: confirmed.persist.is_none(),
            deadline_ms: now()
                .0
                .saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            message: message.to_owned(),
            undo: undo.clone(),
        };
        // Stored first: if the node goes away before the confirmation, the start undoes the commit.
        if let Err(reason) =
            crate::lsa_durable::ConfirmationStore::new(Arc::clone(&self.server.store)).save(&record)
        {
            tracing::warn!(%reason, "the waiting service commit could not be recorded: a restart would keep it");
        }
        self.install_service_confirmation(
            token,
            identity.name.clone(),
            if confirmed.persist.is_none() {
                identity.session
            } else {
                None
            },
            timeout,
            undo,
            message.to_owned(),
        );
    }

    /// Registers the waiting commit in memory and starts the timer that undoes it.
    fn install_service_confirmation(
        &self,
        token: String,
        user: String,
        session: Option<u32>,
        timeout: std::time::Duration,
        undo: Vec<Vec<ServiceRequest>>,
        message: String,
    ) {
        let server = Arc::clone(&self.server);
        let confirmations = Arc::clone(&self.service_confirmations);
        let timer_token = token.clone();
        let timer = tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            if let Some(entry) = take_confirmation(&confirmations, &timer_token)
                && let Err(error) = undo_confirmation(&server, &entry, "confirmation expired").await
            {
                tracing::warn!(error = %describe_failure(&error), "the service commit could not be undone at the end of its delay");
            }
        });
        let entry = ServiceConfirmation {
            token: token.clone(),
            user,
            session,
            until: std::time::Instant::now() + timeout,
            undo,
            message,
            timer,
        };
        self.service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, entry);
    }

    /// At start: settles the confirmed commits of service data that a previous run left waiting. A
    /// commit made without a `persist` token has lost its session and is undone; one with a token
    /// whose delay has not ended waits again for the rest of its delay; one whose delay has ended is
    /// undone. A restart never turns a commit into a confirmed one. Returns the number of commits
    /// found. A commit that cannot be undone keeps its record (the next start tries again).
    ///
    /// # Errors
    ///
    /// The store cannot be listed.
    pub async fn recover_service_confirmations(&self) -> Result<usize, NorthError> {
        let store = crate::lsa_durable::ConfirmationStore::new(Arc::clone(&self.server.store));
        let records = store.load_all().map_err(|reason| NorthError::Usage {
            message: format!("waiting service commits could not be read: {reason}"),
        })?;
        let mut found = 0;
        for record in records {
            let record = match record {
                Ok(record) => record,
                Err(reason) => {
                    tracing::warn!(%reason, "a record of a waiting service commit is unreadable");
                    continue;
                }
            };
            found += 1;
            let remaining = record.deadline_ms.saturating_sub(now().0);
            if record.session_bound || remaining == 0 {
                let entry = ServiceConfirmation {
                    token: record.token.clone(),
                    user: record.user,
                    session: None,
                    until: std::time::Instant::now(),
                    undo: record.undo,
                    message: record.message,
                    timer: tokio::spawn(async {}),
                };
                let reason = if record.session_bound {
                    "node restarted before the confirmation"
                } else {
                    "confirmation expired"
                };
                if let Err(error) = undo_confirmation(&self.server, &entry, reason).await {
                    tracing::warn!(error = %describe_failure(&error), "a waiting service commit could not be undone at start");
                }
            } else {
                self.install_service_confirmation(
                    record.token,
                    record.user,
                    None,
                    std::time::Duration::from_millis(remaining),
                    record.undo,
                    record.message,
                );
            }
        }
        Ok(found)
    }

    /// The confirmed commit of services that waits, as `confirmation_state` reports it.
    pub(super) fn pending_service_confirmation(
        &self,
    ) -> Option<nos_north::tls::NorthConfirmationState> {
        let confirmations = self
            .service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (token, entry) = confirmations.iter().next()?;
        let remaining = entry
            .until
            .saturating_duration_since(std::time::Instant::now());
        Some(nos_north::tls::NorthConfirmationState {
            persist: entry.session.is_none().then(|| token.clone()),
            seconds_remaining: remaining.as_secs().saturating_add(1),
            user: entry.user.clone(),
        })
    }

    pub(super) fn has_service_confirmation(&self) -> bool {
        !self
            .service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Validates `persist_id` / session ownership against any waiting service confirmation and
    /// removes the matching entry when authorized (RFC 6241 §8.4.4.1).
    fn resolve_service_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Result<Option<ServiceConfirmation>, NorthError> {
        let mut confirmations = self
            .service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if confirmations.is_empty() {
            return Ok(None);
        }
        match persist_id {
            Some(given) => {
                if let Some(entry) = confirmations.get(given) {
                    if entry.session.is_some() {
                        return Err(NorthError::Protocol {
                            error_type: nos_north::errors::ErrorType::Protocol,
                            label: nos_north::errors::ErrorLabel::InvalidValue,
                            path: None,
                            message: "the confirmed commit has no persist".to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        });
                    }
                    return Ok(confirmations.remove(given));
                }
                let message = if confirmations.values().all(|entry| entry.session.is_some()) {
                    "the confirmed commit has no persist"
                } else {
                    "persist-id incorrect"
                };
                Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::InvalidValue,
                    path: None,
                    message: message.to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
            None => {
                let token = confirmations
                    .iter()
                    .find(|(_, entry)| {
                        entry.session.is_some()
                            && entry.session == identity.session
                            && entry.user == identity.name
                    })
                    .map(|(token, _)| token.clone());
                if let Some(token) = token {
                    return Ok(confirmations.remove(&token));
                }
                if confirmations.values().any(|entry| entry.session.is_none()) {
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Protocol,
                        label: nos_north::errors::ErrorLabel::InvalidValue,
                        path: None,
                        message:
                            "persist-id required to confirm or cancel a persistent confirmed commit"
                                .to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: None,
                    message: "only the session of the confirmed commit can confirm or cancel it"
                        .to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
        }
    }

    /// `commit` that confirms a confirmed commit of services. `Ok(true)`: it was one.
    pub(super) fn confirm_service(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Result<bool, NorthError> {
        match self.resolve_service_confirmation(identity, persist_id)? {
            Some(entry) => {
                entry.timer.abort();
                forget_confirmation(&self.server, &entry.token);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// `cancel-commit` of a confirmed commit of services: the instances are brought back at once.
    /// `Ok(false)`: there was no such commit.
    pub(super) async fn cancel_service_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Result<bool, NorthError> {
        let Some(entry) = self.resolve_service_confirmation(identity, persist_id)? else {
            return Ok(false);
        };
        entry.timer.abort();
        undo_confirmation(&self.server, &entry, "cancelled").await?;
        Ok(true)
    }

    /// The end of a session cancels the confirmed commits that it made without a `persist` token.
    pub(super) async fn end_service_confirmations(&self, session: u32) -> Result<(), NorthError> {
        let tokens = self
            .service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, entry)| entry.session == Some(session))
            .map(|(token, _)| token.clone())
            .collect::<Vec<_>>();
        for token in tokens {
            if let Some(entry) = take_confirmation(&self.service_confirmations, &token) {
                entry.timer.abort();
                undo_confirmation(&self.server, &entry, "session ended").await?;
            }
        }
        Ok(())
    }

    /// Computes a structured per-device dry-run preview (`?dry-run=native` or `?dry-run=xml`,
    /// or CLI `commit dry-run outformat cli|native|xml`) without consuming any registered plan
    /// from `service_plans`, `multi_plans`, `plans_candidate`, or `private_candidates`.
    pub(super) async fn preview_plan_internal(
        &self,
        identity: &nos_north::tls::Identity,
        plan: &NorthPlan,
        format: nos_north::tls::DryRunPreviewFormat,
    ) -> Result<Option<Vec<nos_north::tls::DeviceDryRun>>, NorthError> {
        let service_commit = self.service_commit(&plan.plan.id);
        let private_device_trees = self.private_plan_device_trees(&plan.plan.id);
        let private_server_preview = self.private_plan_server_preview(&plan.plan.id);
        let multi_targets = self
            .multi_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&plan.plan.id)
            .cloned();
        let candidate_ids = self
            .plans_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&plan.plan.id)
            .cloned();
        let shared_server_plan = self
            .server_config_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&plan.plan.id)
            .cloned();
        let is_non_device_plan = shared_server_plan.is_some()
            || self.is_private_plan(&plan.plan.id)
            || self
                .inventory_ned_plans
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&plan.plan.id);

        // Collect sensitive values defined on service instances themselves so that a service
        // secret templated into an ordinary device leaf is still scrubbed in every format.
        let mut service_secrets = BTreeSet::new();
        if let Some(commit) = &service_commit {
            let collect_from_tree = |tree: &DataTree, out: &mut BTreeSet<String>| {
                for (_, view) in tree.browse() {
                    if let Some(val) = view.value()
                        && nos_north::sensitive::is_sensitive(&view.schema())
                    {
                        out.insert(val.canonical_form());
                    }
                }
            };
            if let Ok(running_svc) = self.running_service_tree() {
                collect_from_tree(&running_svc, &mut service_secrets);
            }
            for req in &commit.requests {
                let xml = match req {
                    ServiceRequest::Create { data_xml, .. }
                    | ServiceRequest::Modify { data_xml, .. } => Some(data_xml.as_str()),
                    ServiceRequest::Delete { .. } | ServiceRequest::Redeploy { .. } => None,
                };
                if let Some(fragment) = xml {
                    let env = format!(
                        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{fragment}</data>"
                    );
                    if let Ok(decoded) = nos_data::codec_xml::decoder_xml(
                        &self.schema_server,
                        env.as_bytes(),
                        &nos_data::codec_xml::DecodingOptions::default(),
                    ) {
                        collect_from_tree(&decoded, &mut service_secrets);
                    }
                }
            }
        }

        let mut device_plans: Vec<Plan> = if let Some(commit) = service_commit {
            self.server
                .preview_mixed_device_plans(
                    &commit.requests,
                    commit.server_config.as_deref(),
                    Some(&self.schema_server),
                    &commit.candidate_targets,
                )
                .await?
        } else if let Some(trees) = private_device_trees {
            let mut computed = Vec::with_capacity(trees.len());
            for (id, tree) in trees {
                let device_plan = self
                    .server
                    .compute_plan(&id, ModificationTarget::Wanted(tree))
                    .await?;
                if !device_plan.is_empty() {
                    computed.push(device_plan);
                }
            }
            computed
        } else if let Some(targets) = multi_targets {
            let mut computed = Vec::with_capacity(targets.len());
            for (id, target) in targets {
                let device_plan = self.server.compute_plan(&id, target).await?;
                if !device_plan.is_empty() {
                    computed.push(device_plan);
                }
            }
            computed
        } else if let Some(ids) = candidate_ids {
            let trees: Vec<(DeviceId, DataTree)> = {
                let candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                ids.into_iter()
                    .filter_map(|id| candidates.get(&id).map(|state| (id, state.tree.clone())))
                    .collect()
            };
            let mut computed = Vec::with_capacity(trees.len());
            for (id, tree) in trees {
                let device_plan = self
                    .server
                    .compute_plan(&id, ModificationTarget::Wanted(tree))
                    .await?;
                if !device_plan.is_empty() {
                    computed.push(device_plan);
                }
            }
            computed
        } else if is_non_device_plan
            || plan.empty
            || plan.devices.is_empty()
            || plan.plan.is_empty()
        {
            Vec::new()
        } else {
            vec![plan.plan.clone()]
        };

        device_plans.sort_by(|a, b| a.device.as_str().cmp(b.device.as_str()));
        let mut entries = Vec::with_capacity(device_plans.len());
        for device_plan in device_plans {
            let mut secrets = service_secrets.clone();
            nos_north::sensitive::plan_secrets(&device_plan, &mut secrets);
            let data = match format {
                nos_north::tls::DryRunPreviewFormat::Native => nos_north::sensitive::mask_values(
                    nos_north::sensitive::native_text(&device_plan),
                    secrets,
                ),
                nos_north::tls::DryRunPreviewFormat::Xml => {
                    let inner = nos_data::codec_xml::encoder_edition_xml(
                        &device_plan.revision_sent,
                        &nos_data::codec_xml::EncodingOptions::default(),
                    )
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                    let xml = format!(
                        "<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{inner}</config>"
                    );
                    nos_north::sensitive::mask_values(xml, secrets)
                }
                nos_north::tls::DryRunPreviewFormat::Cli => {
                    let dev_target = nos_north::tls::NorthboundTarget::Device {
                        id: device_plan.device.clone(),
                        path: nos_data::path::DataPath::root(),
                    };
                    let before_raw = self
                        .server
                        .read_config(&device_plan.device, None)
                        .await?
                        .unwrap_or_else(|| DataTree::new(Arc::clone(device_plan.desired.schema())));
                    let filter_nacm = |tree: DataTree| match &self.nacm_equipements {
                        Some(nacm) => nacm.filter_read(identity, &dev_target, tree),
                        None => tree,
                    };
                    let before = filter_nacm(before_raw);
                    let after = filter_nacm(device_plan.desired.clone());
                    super::preview_mask::render_masked_cli_diff(
                        &before,
                        &after,
                        Some(&device_plan.device),
                        secrets,
                    )
                }
            };
            entries.push(nos_north::tls::DeviceDryRun {
                name: device_plan.device.as_str().to_owned(),
                data,
            });
        }

        if format == nos_north::tls::DryRunPreviewFormat::Cli && entries.is_empty() {
            let server_pair = if let Some(pair) = private_server_preview {
                Some(pair)
            } else if let Some(Some(bytes)) = shared_server_plan {
                let before = self.running_server_config_tree()?;
                let env = format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{}</data>",
                    String::from_utf8_lossy(&bytes)
                );
                nos_data::codec_xml::decoder_xml(
                    &self.schema_server,
                    env.as_bytes(),
                    &nos_data::codec_xml::DecodingOptions::default(),
                )
                .ok()
                .map(|after| (before, after))
            } else {
                None
            };
            if let Some((before_raw, after_raw)) = server_pair {
                let srv_target =
                    nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                let filter_nacm = |tree: DataTree| match &self.nacm_equipements {
                    Some(nacm) => nacm.filter_read(identity, &srv_target, tree),
                    None => tree,
                };
                let diff_text = super::preview_mask::render_masked_cli_diff(
                    &filter_nacm(before_raw),
                    &filter_nacm(after_raw),
                    None,
                    service_secrets,
                );
                if !diff_text.is_empty() {
                    entries.push(nos_north::tls::DeviceDryRun {
                        name: "local-node".to_owned(),
                        data: diff_text,
                    });
                }
            }
        }

        Ok(Some(entries))
    }

    /// Executes a Day-2 service operation (`check-sync`, `re-deploy`, `get-modifications`) on a
    /// deployed service instance, enforcing NACM on `/tailf-ncs:services`.
    pub(super) async fn manage_internal_service(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::ServiceRequest,
    ) -> Result<nos_north::tls::DeviceResult, NorthError> {
        let services_path = if self.schema_server.node("/tailf-ncs:services").is_ok() {
            nos_data::path::DataPath::parse("/tailf-ncs:services")
                .unwrap_or_else(|_| nos_data::path::DataPath::root())
        } else {
            nos_data::path::DataPath::root()
        };
        let target = nos_north::tls::NorthboundTarget::Server(services_path);
        nos_north::tls::Core::authorize(self, identity, request.action(), &target)?;
        match request {
            nos_north::tls::ServiceRequest::CheckSync { point, key } => {
                match self.server.verify_service_sync(&point, &key).await? {
                    nos_services::redeployment::ServiceSyncState::Synced => {
                        Ok(nos_north::tls::DeviceResult {
                            text: "in-sync: true\n".to_owned(),
                            succeeded: true,
                        })
                    }
                    nos_services::redeployment::ServiceSyncState::NotSynced { mut drifts } => {
                        drifts.sort_by(|a, b| {
                            a.device
                                .cmp(&b.device)
                                .then_with(|| a.path.to_string().cmp(&b.path.to_string()))
                        });
                        let mut text = String::from("in-sync: false\n");
                        for drift in drifts {
                            let expected = drift.expected.as_deref().unwrap_or("absent");
                            let found = drift.found.as_deref().unwrap_or("absent");
                            let _ = writeln!(
                                text,
                                "  {} {}: expected {}, found {}",
                                drift.device, drift.path, expected, found
                            );
                        }
                        Ok(nos_north::tls::DeviceResult {
                            text,
                            succeeded: false,
                        })
                    }
                }
            }
            nos_north::tls::ServiceRequest::GetModifications { point, key } => {
                let text = self
                    .server
                    .modifications_service(
                        &point,
                        &key,
                        false,
                        nos_services::preview::FormatModifications::Cli,
                    )
                    .await?;
                Ok(nos_north::tls::DeviceResult {
                    text,
                    succeeded: true,
                })
            }
            nos_north::tls::ServiceRequest::Redeploy {
                point,
                key,
                dry_run,
            } => {
                let cmd_request = ServiceRequest::Redeploy {
                    point: point.clone(),
                    key: key.clone(),
                };
                if dry_run {
                    let project = self
                        .server
                        .compute_service(
                            &cmd_request,
                            nos_services::preview::PreviewFormat::Diff,
                            false,
                        )
                        .await?;
                    return Ok(nos_north::tls::DeviceResult {
                        text: project.text,
                        succeeded: true,
                    });
                }
                self.keep_cluster_write()?;
                let tx_start = std::time::Instant::now();
                let outcome = self
                    .server
                    .apply_service(
                        &cmd_request,
                        None,
                        &format!(
                            "{} service-redeploy {point}[{key}]",
                            identity.listener.name()
                        ),
                        &identity.name,
                    )
                    .await;
                crate::observability::observer_transaction_j2(outcome.is_ok(), tx_start.elapsed());
                let report = outcome?;
                let version = report
                    .version
                    .map(|v| format!("commit {v}"))
                    .unwrap_or_else(|| "no change".to_owned());
                Ok(nos_north::tls::DeviceResult {
                    text: format!(
                        "re-deployed {point}[{key}] ({version}, {} device(s))\n",
                        report.devices.len()
                    ),
                    succeeded: true,
                })
            }
            nos_north::tls::ServiceRequest::Undeploy {
                point,
                key,
                dry_run,
            } => {
                let cmd_request = ServiceRequest::Delete {
                    point: point.clone(),
                    key: key.clone(),
                };
                if dry_run {
                    let project = self
                        .server
                        .compute_service(
                            &cmd_request,
                            nos_services::preview::PreviewFormat::Diff,
                            false,
                        )
                        .await?;
                    return Ok(nos_north::tls::DeviceResult {
                        text: project.text,
                        succeeded: true,
                    });
                }
                self.keep_cluster_write()?;
                let tx_start = std::time::Instant::now();
                let outcome = self
                    .server
                    .apply_service(
                        &cmd_request,
                        None,
                        &format!(
                            "{} service-undeploy {point}[{key}]",
                            identity.listener.name()
                        ),
                        &identity.name,
                    )
                    .await;
                crate::observability::observer_transaction_j2(outcome.is_ok(), tx_start.elapsed());
                let report = outcome?;
                let version = report
                    .version
                    .map(|v| format!("commit {v}"))
                    .unwrap_or_else(|| "no change".to_owned());
                Ok(nos_north::tls::DeviceResult {
                    text: format!(
                        "un-deployed {point}[{key}] ({version}, {} device(s))\n",
                        report.devices.len()
                    ),
                    succeeded: true,
                })
            }
        }
    }

    /// Executes one of the three `nos-server:service-*` YANG RPCs and builds its output tree.
    pub(super) async fn execute_service_day2_rpc(
        &self,
        identity: &nos_north::tls::Identity,
        name: &str,
        entry: &nos_data::codec_json::OperationTree,
    ) -> Result<Option<nos_data::codec_json::OperationTree>, NorthError> {
        use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
        use nos_data::value::DataValue;
        use nos_yang::schema::NodeKind;

        let missing_leaf = |leaf: &str| NorthError::Protocol {
            error_type: nos_north::errors::ErrorType::Application,
            label: nos_north::errors::ErrorLabel::MissingElement,
            path: None,
            message: format!("missing mandatory input leaf '{leaf}'"),
            app_tag: None,
            info: Vec::new(),
        };
        let point = super::operation_values(entry, "point")
            .first()
            .map(DataValue::canonical_form)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing_leaf("point"))?;
        let key = super::operation_values(entry, "key")
            .first()
            .map(DataValue::canonical_form)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing_leaf("key"))?;

        let schema_path = nos_data::path::DataPath::from_steps(
            entry
                .operation
                .steps()
                .iter()
                .map(|step| {
                    nos_data::path::Step::new_value(
                        step.module.as_deref(),
                        &step.name,
                        nos_data::path::Predicate::NoneValue,
                    )
                })
                .collect(),
        );
        let rpc_node = entry
            .schema
            .node(&schema_path.to_string())
            .map_err(|_| super::unconnected_operation_error("service RPC schema unavailable"))?;
        let output_node = rpc_node
            .children()
            .into_iter()
            .find(|node| node.kind() == NodeKind::Output)
            .ok_or_else(|| super::unconnected_operation_error("service RPC output unavailable"))?;
        let leaf_id = |leaf_name: &str| {
            output_node
                .children()
                .into_iter()
                .find(|node| node.name() == leaf_name && node.kind() == NodeKind::Leaf)
                .map(|node| node.id())
                .ok_or_else(|| {
                    super::unconnected_operation_error("service RPC output leaf missing")
                })
        };

        let nodes = match name {
            "service-check-sync" => {
                let res = self
                    .manage_internal_service(
                        identity,
                        nos_north::tls::ServiceRequest::CheckSync { point, key },
                    )
                    .await?;
                vec![
                    NodeOperation::Leaf {
                        node: leaf_id("in-sync")?,
                        value: DataValue::Boolean(res.succeeded),
                    },
                    NodeOperation::Leaf {
                        node: leaf_id("detail")?,
                        value: DataValue::Chain(res.text),
                    },
                ]
            }
            "service-redeploy" => {
                let dry_run = super::operation_values(entry, "dry-run")
                    .first()
                    .is_some_and(|v| {
                        matches!(v, DataValue::Boolean(true) | DataValue::Empty)
                            || v.canonical_form() == "true"
                    });
                let res = self
                    .manage_internal_service(
                        identity,
                        nos_north::tls::ServiceRequest::Redeploy {
                            point,
                            key,
                            dry_run,
                        },
                    )
                    .await?;
                vec![NodeOperation::Leaf {
                    node: leaf_id("result")?,
                    value: DataValue::Chain(res.text),
                }]
            }
            "service-undeploy" => {
                let dry_run = super::operation_values(entry, "dry-run")
                    .first()
                    .is_some_and(|v| matches!(v, DataValue::Boolean(true) | DataValue::Empty));
                let res = self
                    .manage_internal_service(
                        identity,
                        nos_north::tls::ServiceRequest::Undeploy {
                            point,
                            key,
                            dry_run,
                        },
                    )
                    .await?;
                vec![NodeOperation::Leaf {
                    node: leaf_id("result")?,
                    value: DataValue::Chain(res.text),
                }]
            }
            "service-get-modifications" => {
                let res = self
                    .manage_internal_service(
                        identity,
                        nos_north::tls::ServiceRequest::GetModifications { point, key },
                    )
                    .await?;
                vec![NodeOperation::Leaf {
                    node: leaf_id("modifications")?,
                    value: DataValue::Chain(res.text),
                }]
            }
            _ => return Err(super::unconnected_operation_error("unknown service RPC")),
        };

        Ok(Some(OperationTree {
            schema: Arc::clone(&entry.schema),
            operation: entry.operation.clone(),
            direction: OperationDirection::Output,
            nodes,
        }))
    }

    /// Executes `/restconf/operations/nos-server:commit-queue-list` or `commit-queue-action`.
    pub(super) async fn execute_commit_queue_rpc(
        &self,
        identity: &nos_north::tls::Identity,
        name: &str,
        entry: &nos_data::codec_json::OperationTree,
    ) -> Result<Option<nos_data::codec_json::OperationTree>, NorthError> {
        use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
        use nos_data::value::DataValue;
        use nos_north::tls::CommitQueueOperation;
        use nos_yang::schema::NodeKind;

        let schema_path = nos_data::path::DataPath::from_steps(
            entry
                .operation
                .steps()
                .iter()
                .map(|step| nos_data::path::Step::simple(step.module.as_deref(), &step.name))
                .collect(),
        );
        let rpc_node = entry.schema.node(&schema_path.to_string()).map_err(|_| {
            super::unconnected_operation_error("commit-queue RPC schema unavailable")
        })?;
        let output_node = rpc_node
            .children()
            .into_iter()
            .find(|node| node.kind() == NodeKind::Output)
            .ok_or_else(|| {
                super::unconnected_operation_error("commit-queue RPC output unavailable")
            })?;
        let leaf_id = |leaf_name: &str| {
            output_node
                .children()
                .into_iter()
                .find(|node| node.name() == leaf_name && node.kind() == NodeKind::Leaf)
                .map(|node| node.id())
                .ok_or_else(|| {
                    super::unconnected_operation_error("commit-queue RPC output leaf missing")
                })
        };

        let (operation, out_leaf) = if name == "commit-queue-list" {
            (CommitQueueOperation::List, "output")
        } else {
            let root = nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
            nos_north::tls::Core::authorize_may_write(self, identity, &root)?;
            let action = super::operation_values(entry, "action")
                .first()
                .map(DataValue::canonical_form)
                .ok_or_else(|| {
                    super::unconnected_operation_error("missing required leaf 'action'")
                })?;
            let item_id = super::operation_values(entry, "id")
                .first()
                .and_then(|v| v.canonical_form().parse::<u64>().ok());
            let require_id = || {
                item_id.ok_or_else(|| {
                    super::unconnected_operation_error("missing required leaf 'id' for action")
                })
            };
            let devices = super::operation_values(entry, "device")
                .into_iter()
                .map(|v| {
                    DeviceId::new(&v.canonical_form()).map_err(|_| {
                        super::unconnected_operation_error("invalid device identifier in input")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let timeout = super::operation_values(entry, "timeout-s")
                .first()
                .and_then(|v| v.canonical_form().parse::<u64>().ok())
                .map(std::time::Duration::from_secs)
                .unwrap_or_else(|| std::time::Duration::from_secs(30));
            let op = match action.as_str() {
                "lock" => CommitQueueOperation::Lock(require_id()?),
                "unlock" => CommitQueueOperation::Unlock(require_id()?),
                "delete" => CommitQueueOperation::Delete(require_id()?),
                "prune" => CommitQueueOperation::Prune {
                    id: require_id()?,
                    devices,
                },
                "purge" => CommitQueueOperation::Purge(devices),
                "clear" => CommitQueueOperation::Clear,
                "wait-until-completed" => CommitQueueOperation::Wait {
                    id: require_id()?,
                    timeout,
                },
                "wait-until-empty" => CommitQueueOperation::WaitEmpty { timeout },
                _ => {
                    return Err(super::unconnected_operation_error(
                        "unknown commit-queue action",
                    ));
                }
            };
            (op, "result")
        };

        let text = self.commit_queue_operation_internal(operation).await?;
        Ok(Some(OperationTree {
            schema: Arc::clone(&entry.schema),
            operation: entry.operation.clone(),
            direction: OperationDirection::Output,
            nodes: vec![NodeOperation::Leaf {
                node: leaf_id(out_leaf)?,
                value: DataValue::Chain(text),
            }],
        }))
    }
}
