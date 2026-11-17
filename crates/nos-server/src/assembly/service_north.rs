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

use super::*;

use nos_north::commands::ServiceRequest;
use nos_north::tls::{NorthPlan, NorthboundCommitResult};

/// What a service plan stands for: the requests and the text of their preview.
#[derive(Clone)]
pub(super) struct ServiceCommit {
    pub(super) requests: Vec<ServiceRequest>,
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
    /// modifications, then creations.
    fn requests_towards(&self, wanted: &DataTree) -> Result<Vec<ServiceRequest>, NorthError> {
        let running = self.instances_of(&self.running_service_tree()?);
        let wanted = self.instances_of(wanted);
        let mut deletes = Vec::new();
        let mut modifies = Vec::new();
        let mut creates = Vec::new();
        for (id, old) in &running {
            match wanted.get(id) {
                None => deletes.push(ServiceRequest::Delete {
                    point: old.point.clone(),
                    key: old.key.clone().ok_or_else(|| {
                        operation_failed(format!("instance de service sans clé : {id}"))
                    })?,
                }),
                Some(new) if new.xml != old.xml => modifies.push(ServiceRequest::Modify {
                    point: new.point.clone(),
                    key: new.key.clone().ok_or_else(|| {
                        operation_failed(format!("instance de service sans clé : {id}"))
                    })?,
                    data_xml: new.xml.clone(),
                }),
                Some(_) => {}
            }
        }
        for (id, new) in &wanted {
            if !running.contains_key(id) {
                creates.push(ServiceRequest::Create {
                    point: new.point.clone(),
                    data_xml: new.xml.clone(),
                });
            }
        }
        deletes.extend(modifies);
        deletes.extend(creates);
        Ok(deletes)
    }

    /// Plans the requests with the service engine and registers them under a new plan identifier.
    async fn register_service_plan(
        &self,
        requests: Vec<ServiceRequest>,
        candidate: bool,
    ) -> Result<NorthPlan, NorthError> {
        let mut text = String::new();
        let mut empty = true;
        for request in &requests {
            let project = self
                .server
                .compute_service(request, nos_services::preview::PreviewFormat::Diff, false)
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
        for request in &commit.requests {
            let report = self
                .server
                .apply_service(request, None, &message, &identity.name)
                .await?;
            version = report.version.or(version);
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
}
