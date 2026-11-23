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
    /// The service point of the list or container at the root of `path`, if it is one.
    fn root_service_point(&self, path: &nos_data::path::DataPath) -> Option<String> {
        let step = path.steps().first()?;
        let module = step.module.as_deref()?;
        self.schema_server
            .node(&format!("/{module}:{}", step.name))
            .ok()
            .and_then(|node| node.service_point())
    }

    /// Returns `true` if `root` targets a service point (either a top-level service list/container
    /// or `/tailf-ncs:services/<nano-service>` where every edited child is a nano servicepoint).
    fn node_edition_is_service(&self, root: &nos_data::merge::NodeEdition) -> bool {
        if self.root_service_point(&root.path).is_some() {
            return true;
        }
        let Some(first) = root.path.steps().first() else {
            return false;
        };
        if first.module.as_deref() != Some("tailf-ncs") || first.name != "services" {
            return false;
        }
        if root.path.steps().len() >= 2 {
            return self.nested_nano_service_point(&root.path).is_some();
        }
        !root.children.is_empty()
            && root
                .children
                .iter()
                .all(|child| self.nested_nano_service_point(&child.path).is_some())
    }

    fn nested_nano_service_point(&self, path: &nos_data::path::DataPath) -> Option<String> {
        let steps = path.steps();
        if steps.len() < 2 {
            return None;
        }
        let first = &steps[0];
        let second = &steps[1];
        if first.module.as_deref() != Some("tailf-ncs") || first.name != "services" {
            return None;
        }
        let child_mod = second.module.as_deref()?;
        let sp = self
            .schema_server
            .node(&format!("/tailf-ncs:services/{child_mod}:{}", second.name))
            .ok()
            .and_then(|node| node.service_point())?;
        self.server.is_nano_servicepoint(&sp).then_some(sp)
    }

    /// Splits an edit of the server tree into `(service roots, other roots)`.
    pub(super) fn split_service_edition(
        &self,
        edition: &nos_data::merge::Edition,
    ) -> (
        Option<nos_data::merge::Edition>,
        Option<nos_data::merge::Edition>,
    ) {
        let (service, other): (Vec<_>, Vec<_>) = edition
            .roots
            .iter()
            .cloned()
            .partition(|root| self.node_edition_is_service(root));
        let part = |roots: Vec<nos_data::merge::NodeEdition>| {
            (!roots.is_empty()).then(|| nos_data::merge::Edition {
                schema: Arc::clone(&edition.schema),
                roots,
            })
        };
        (part(service), part(other))
    }

    /// The service data of the running configuration, on the schema of the server.
    fn running_service_tree(&self) -> Result<DataTree, NorthError> {
        let store = &self.server.store;
        let mut xml = String::new();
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
                xml.push_str(&text);
            }
        }
        if xml.is_empty() {
            return Ok(DataTree::new(Arc::clone(&self.schema_server)));
        }
        let envelope =
            format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{xml}</data>");
        nos_data::codec_xml::decoder_xml(
            &self.schema_server,
            envelope.as_bytes(),
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .map_err(|e| NorthError::Data(Box::new(e)))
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
        for root in services.roots() {
            let path = root.path();
            if let Some(sub_tree) = services.sub_tree(&path) {
                tree.graft(&path, sub_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }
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
        for root in tree.roots() {
            let path = root.path();
            if let Some(point) = self.root_service_point(&path) {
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
                continue;
            }
            if root.schema().module() == "tailf-ncs" && root.name() == "services" {
                for child in root.children() {
                    let child_path = child.path();
                    let Some(point) = self.nested_nano_service_point(&child_path) else {
                        continue;
                    };
                    let xml = nos_data::codec_xml::encoder_xml(
                        &tree.extract(std::slice::from_ref(&child_path)),
                        &nos_data::codec_xml::EncodingOptions::default(),
                    );
                    found.insert(
                        IdInstance::from_path(&child_path).text().to_owned(),
                        Instance {
                            point,
                            key: instance_key(&child_path),
                            xml,
                        },
                    );
                }
            }
        }
        found
    }

    /// The service requests that bring the running service data to `wanted`: deletes, then
    /// modifications, then creations. Each one comes with the request that undoes it.
    fn requests_towards(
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

    /// Plans the requests with the service engine and registers them under a new plan identifier.
    pub(super) async fn register_service_plan(
        &self,
        pairs: Vec<(ServiceRequest, Option<ServiceRequest>)>,
        candidate: bool,
    ) -> Result<NorthPlan, NorthError> {
        let (requests, undo): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        let mut text = String::new();
        let mut empty = true;
        // The preview is the plan the commit will apply: one cycle per group of requests.
        for group in self.service_groups(&requests)? {
            let batch = group
                .iter()
                .filter_map(|index| requests.get(*index).cloned())
                .collect::<Vec<_>>();
            let project = self
                .server
                .compute_service_batch(&batch, nos_services::preview::PreviewFormat::Diff, false)
                .await?;
            empty &= project.empty && !project.memory_modified;
            text.push_str(&project.text);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        let all_nano = !requests.is_empty()
            && requests
                .iter()
                .all(|req| self.server.is_nano_servicepoint(service_request_point(req)));
        let maybe_device = self
            .server
            .list_devices()
            .await?
            .into_iter()
            .map(|device| device.id)
            .min_by(|a, b| a.as_str().cmp(b.as_str()));
        let (plan, devices) = match maybe_device {
            Some(device) => {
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
                (plan, vec![device])
            }
            None if all_nano => {
                let empty_tree = DataTree::new(Arc::clone(&self.schema_server));
                let empty_diff = nos_data::diff::diff(&empty_tree, &empty_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                let device = DeviceId::new("nano-local").map_err(|e| NorthError::Usage {
                    message: e.to_string(),
                })?;
                let plan = Plan {
                    id: nos_txn::tracked::IdTransaction::new(),
                    device,
                    version_base: CommitNumber(0),
                    target: nos_data::tree::IdDatastore::Running,
                    difference: empty_diff,
                    desired: empty_tree,
                    revision_sent: nos_data::merge::Edition {
                        schema: Arc::clone(&self.schema_server),
                        roots: Vec::new(),
                    },
                    load: Vec::new(),
                    steps: Vec::new(),
                    fingerprint: PlanFingerprint::from_bytes([0u8; 32]),
                    default_operation: nos_data::merge::DefaultOperation::Merge,
                    fingerprint_schema: self.schema_server.fingerprint(),
                    defaults_mode: nos_data::defaults::DefaultMode::Explicit,
                };
                (plan, Vec::new())
            }
            None => {
                return Err(operation_failed(
                    "no device declared to plan the service".to_owned(),
                ));
            }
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
                },
            );
        Ok(NorthPlan {
            plan,
            fingerprint,
            devices,
            empty,
        })
    }

    /// `edit-config` on `running` of service roots: the edit is planned against the running data.
    pub(super) async fn plan_service_edition(
        &self,
        edition: &nos_data::merge::Edition,
    ) -> Result<NorthPlan, NorthError> {
        let mut wanted = self.running_service_tree()?;
        nos_data::merge::apply_edition(
            &mut wanted,
            edition,
            nos_data::merge::DefaultOperation::Merge,
        )
        .map_err(|e| NorthError::Data(Box::new(e)))?;
        let requests = self.requests_towards(&wanted)?;
        self.register_service_plan(requests, false).await
    }

    /// `commit` of the service candidate. `None`: there is no service candidate.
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
        self.register_service_plan(requests, true).await.map(Some)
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

    /// Applies a service plan, request after request (each request is one service transaction).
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
        let mut version = None;
        let mut applied: Vec<Vec<usize>> = Vec::new();
        for group in self.service_groups(&commit.requests)? {
            let batch = group
                .iter()
                .filter_map(|index| commit.requests.get(*index).cloned())
                .collect::<Vec<_>>();
            match self
                .server
                .apply_plan_service_batch(&batch, None, &message, &identity.name)
                .await
            {
                Ok(report) => {
                    version = report.version.or(version);
                    applied.push(group);
                }
                Err(error) => {
                    // Nothing of this group was written (one transaction). The groups before it
                    // are written: bring their instances back so that the commit applies nothing.
                    return Err(self
                        .undo_service_groups(&commit, &applied, &message, identity, error)
                        .await);
                }
            }
        }
        self.service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        if commit.candidate {
            self.clear_service_candidate();
        }
        if let Some(confirmed) = &options.confirmed {
            self.wait_for_service_confirmation(
                &commit, &applied, confirmed, id, &message, identity,
            );
        }
        Ok(NorthboundCommitResult {
            transaction: id,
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
    ) -> Result<u64, NorthError> {
        use nos_txn::lsa_queue::{LowerNodePayload, LowerNodePlan, LsaDepositResult};
        let requests = self
            .requests_towards(wanted)?
            .into_iter()
            .map(|(request, _)| request)
            .collect::<Vec<_>>();
        self.ensure_one_package(&requests)?;
        let mut nodes = BTreeMap::new();
        let mut transaction = nos_txn::tracked::IdTransaction::new();
        let mut annexes = Vec::new();
        // The instance locks are held until the element is deposited.
        let mut guard = None;
        if !requests.is_empty() {
            let (plan_service, _, _, _freshness, lock) =
                self.server.compute_service_batch_plan(&requests).await?;
            guard = Some(lock);
            if plan_service.is_empty() && plan_service.memory_modified() {
                return Err(operation_failed(
                    "the service commit changes no device: use the ordinary commit".to_owned(),
                ));
            }
            if !plan_service.is_empty() {
                let stored = nos_services::memory::plan_annexes(&plan_service)
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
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

    /// The devices a service candidate changes, with their wanted configuration, and the annexes
    /// (memory and data of the instances) that go with them: what a lower node queues for a service
    /// commit. A candidate that changes no device gives an empty list.
    pub(super) async fn lsa_service_targets(
        &self,
        wanted: &DataTree,
    ) -> Result<LowerPayload, NorthError> {
        let requests = self
            .requests_towards(wanted)?
            .into_iter()
            .map(|(request, _)| request)
            .collect::<Vec<_>>();
        if requests.is_empty() {
            return Ok(LowerPayload::default());
        }
        self.ensure_one_package(&requests)?;
        let (plan_service, _, _, _freshness, _guard) =
            self.server.compute_service_batch_plan(&requests).await?;
        if plan_service.is_empty() && plan_service.memory_modified() {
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
            persist: Some(token.clone()),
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

    /// Removes the waiting commit named by `persist_id`, or else the one of this session.
    fn take_service_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Option<ServiceConfirmation> {
        let mut confirmations = self
            .service_confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let token = match persist_id {
            Some(token) => token.to_owned(),
            None => confirmations
                .iter()
                .find(|(_, entry)| entry.session.is_some() && entry.session == identity.session)
                .map(|(token, _)| token.clone())?,
        };
        confirmations.remove(&token)
    }

    /// `commit` that confirms a confirmed commit of services. `true`: it was one.
    pub(super) fn confirm_service(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> bool {
        match self.take_service_confirmation(identity, persist_id) {
            Some(entry) => {
                entry.timer.abort();
                forget_confirmation(&self.server, &entry.token);
                true
            }
            None => false,
        }
    }

    /// `cancel-commit` of a confirmed commit of services: the instances are brought back at once.
    /// `Ok(false)`: there was no such commit.
    pub(super) async fn cancel_service_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Result<bool, NorthError> {
        let Some(entry) = self.take_service_confirmation(identity, persist_id) else {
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

    /// Undoes the groups already applied, latest first. Returns the error to report: the original
    /// one when everything was undone, else an error that says what could not be.
    async fn undo_service_groups(
        &self,
        commit: &ServiceCommit,
        applied: &[Vec<usize>],
        message: &str,
        identity: &nos_north::tls::Identity,
        error: NorthError,
    ) -> NorthError {
        let mut left_applied = Vec::new();
        for group in applied.iter().rev() {
            let mut batch = Vec::new();
            for index in group {
                match commit.undo.get(*index).cloned().flatten() {
                    Some(request) => batch.push(request),
                    None => left_applied.push(*index),
                }
            }
            if batch.is_empty() {
                continue;
            }
            let undo_message = format!("{message} (undo)");
            if let Err(undo_error) = self
                .server
                .apply_plan_service_batch(&batch, None, &undo_message, &identity.name)
                .await
            {
                tracing::warn!(error = %undo_error, "the undo of a service group failed");
                left_applied.extend(group.iter().copied());
            }
        }
        if left_applied.is_empty() {
            return error;
        }
        operation_failed(format!(
            "service commit failed ({error}) and {} instance(s) applied before could not be undone",
            left_applied.len()
        ))
    }
}
