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
            .partition(|root| self.root_service_point(&root.path).is_some());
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
            let Some(point) = self.root_service_point(&path) else {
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
                    .ok_or_else(|| operation_failed(format!("instance de service sans clé : {id}")))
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
    async fn register_service_plan(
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
        let device = self
            .server
            .list_devices()
            .await?
            .into_iter()
            .map(|device| device.id)
            .min_by(|a, b| a.as_str().cmp(b.as_str()))
            .ok_or_else(|| {
                operation_failed("aucun équipement déclaré pour planifier le service".to_owned())
            })?;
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
            devices: vec![device],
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
        if options.confirmed.is_some() {
            return Err(unconnected_operation_error("commit confirmé d'un service"));
        }
        let mut message = options.message.clone();
        if let Some(comment) = &options.comment {
            message.push_str(&format!(" commentaire {comment}"));
        }
        if let Some(label) = &options.label {
            message.push_str(&format!(" étiquette {label}"));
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
        Ok(NorthboundCommitResult {
            transaction: id,
            version,
            plan_text: None,
        })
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
            let undo_message = format!("{message} (annulation)");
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
