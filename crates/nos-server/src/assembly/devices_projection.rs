//! The `tailf-ncs:devices` container of the server tree, built from the device inventory.
//!
//! NSO shows its inventory as `/devices/device[name=..]`. The server tree built from the stored
//! configurations has no such node, so a client that reads `/tailf-ncs:devices` got nothing. The
//! projection below adds the inventory (`name`, `address`, `port`, `device-type`) to a read that
//! **asks for** `/devices`; every other read is unchanged, and the projection is never part of the
//! candidate nor of what a client writes back.
//!
//! The configuration of one device (`devices/device/config`) is served through the device target of
//! the gates (`/restconf/data/tailf-ncs:devices/device=<name>/config/...`), not through this
//! tree. `authgroup` is the single implicit group `default` (the inventory keeps credentials per
//! device, never shown). The kept configuration copy of each device (the one `sync-from` writes)
//! is placed under `device/config` for the nodes the served schema models there; a read of one
//! `device[name=..]` only loads that device.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use nos_compat::ncs_models::{InventoryLine, project_inventory_with_ned_ids};
use nos_data::merge::{Edition, NodeEdition, OperationKind};
use nos_data::path::{DataPath, Predicate};
use nos_data::tree::DataTree;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::Inventory;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::tls::{NorthCommitOptions, NorthPlan, NorthboundCommitResult, NorthboundTarget};
use nos_store::engine::DeviceId;
use nos_txn::plan::{Plan, PlanFingerprint};

use nos_north::commands::Engine as _;

use super::{ServerCore, now};

/// One device `ned-id` update (`None` clears the stored identity).
pub(super) type NedIdUpdate = (DeviceId, Option<String>);

/// Pending northbound plan targeting `/tailf-ncs:devices/device/device-type/netconf/ned-id`.
#[derive(Clone)]
pub(super) struct InventoryNedPlan {
    pub(super) updates: Vec<NedIdUpdate>,
    pub(super) from_candidate: bool,
}

/// The device named by a `devices/device[name=..]` target, if any.
fn device_in_target(target: &NorthboundTarget) -> Option<String> {
    let NorthboundTarget::Server(path) = target else {
        return None;
    };
    match &path.steps().get(1)?.predicate {
        nos_data::path::Predicate::Keys(keys) => keys
            .iter()
            .find(|(key, _)| key == "name")
            .map(|(_, value)| value.clone()),
        _ => None,
    }
}

/// `true` when a read of the server tree targets `/devices` (module `tailf-ncs`, `ncs` or implied).
pub(super) fn asks_for_devices(target: &NorthboundTarget) -> bool {
    let NorthboundTarget::Server(path) = target else {
        return false;
    };
    path.steps().first().is_some_and(|step| {
        step.name == "devices" && matches!(step.module.as_deref(), None | Some("tailf-ncs" | "ncs"))
    })
}

impl ServerCore {
    /// Adds the `/tailf-ncs:devices` inventory to `tree`. Does nothing when the served schema has no
    /// such list (no NSO compatibility models loaded), and never fails a read for a model that does
    /// not carry every inventory leaf: the error is logged and the tree stays as it was.
    pub(super) async fn add_devices_container(
        &self,
        tree: &mut DataTree,
        target: &NorthboundTarget,
        candidate: bool,
    ) -> Result<(), NorthError> {
        if self
            .schema_server
            .node("/tailf-ncs:devices/device")
            .is_err()
        {
            return Ok(());
        }
        let mut lines = Vec::<InventoryLine>::new();
        let mut ned_ids = std::collections::BTreeMap::<String, String>::new();
        let mut authgroups = std::collections::BTreeMap::<String, String>::new();
        for device in self.server.list_devices().await? {
            let ned_id = nos_devices::inventory::Inventory::on(&self.server.store)
                .ned_id(&device.id)
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            if let Some(ned_id) = ned_id {
                ned_ids.insert(device.id.as_str().to_owned(), ned_id);
            }
            authgroups.insert(
                device.id.as_str().to_owned(),
                self.projected_device_authgroup(&device, candidate),
            );
            lines.push(InventoryLine {
                name: device.id.as_str().to_owned(),
                address: device.host,
                port: device.port,
                profile: device.profile,
            });
        }
        if candidate {
            let pending = self
                .inventory_ned_candidate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            for (device_id, ned_id) in pending {
                match ned_id {
                    Some(value) => {
                        ned_ids.insert(device_id.as_str().to_owned(), value);
                    }
                    None => {
                        ned_ids.remove(device_id.as_str());
                    }
                }
            }
        }
        let projected = match project_inventory_with_ned_ids(&self.schema_server, &lines, &ned_ids)
        {
            Ok(projected) => projected,
            Err(error) => {
                tracing::warn!(%error, "the devices inventory could not be projected");
                return Ok(());
            }
        };
        for root in projected.roots() {
            let path = root.path();
            if let Some(sub_tree) = projected.sub_tree(&path) {
                tree.graft(&path, sub_tree)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }
        let wanted = device_in_target(target);
        for line in &lines {
            let base = format!("/tailf-ncs:devices/device[name='{}']", line.name);
            if self
                .schema_server
                .node("/tailf-ncs:devices/device/authgroup")
                .is_ok()
                && let Ok(path) = DataPath::parse(&format!("{base}/authgroup"))
            {
                let ag = authgroups
                    .get(&line.name)
                    .map(String::as_str)
                    .unwrap_or("default");
                let _ = tree.define_text(&path, ag);
            }
            if let Ok(id) = DeviceId::new(&line.name)
                && let Some(warning) = self.server.ned_warning_text(&id)
            {
                let path = format!("{base}/state/ned-warning");
                if let Ok(path) = DataPath::parse(&path)
                    && self.schema_server.node(&path.to_string()).is_ok()
                {
                    tree.define_text(&path, &warning)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
            if wanted.as_deref().is_some_and(|name| name != line.name) {
                continue;
            }
            self.add_device_config(tree, &line.name, &base).await?;
        }
        if wanted.is_none() {
            self.project_authgroups_into(tree, candidate)?;
        }
        Ok(())
    }

    /// The kept configuration copy of one device under `<base>/config`, for the nodes the served
    /// schema knows there.
    async fn add_device_config(
        &self,
        tree: &mut DataTree,
        name: &str,
        base: &str,
    ) -> Result<(), NorthError> {
        let Ok(id) = nos_store::engine::DeviceId::new(name) else {
            return Ok(());
        };
        // A device whose kept copy cannot be read (unknown profile, never synchronized) simply
        // shows no `config`; the inventory read must not fail for it.
        let configuration = match self.server.read_config(&id, None).await {
            Ok(Some(configuration)) => configuration,
            Ok(None) => return Ok(()),
            Err(error) => {
                tracing::warn!(device = name, %error, "device configuration not projected");
                return Ok(());
            }
        };
        for (path, node) in configuration.browse() {
            let Some(value) = node.value() else {
                continue;
            };
            let text = format!("{base}/config{path}");
            let Ok(target) = DataPath::parse(&text) else {
                continue;
            };
            if self.schema_server.node(&target.to_string()).is_ok() {
                tree.define_text(&target, &value.canonical_form())
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
        }
        Ok(())
    }

    /// Splits out any edits targeting `/tailf-ncs:devices/device[name=<id>]/device-type/netconf/ned-id`
    /// from an `Edition`, validating each referenced device and canonicalizing each NED identity.
    pub(super) fn split_inventory_ned_edition(
        &self,
        edition: &Edition,
    ) -> Result<(Vec<NedIdUpdate>, Option<Edition>), NorthError> {
        let mut updates = BTreeMap::<DeviceId, Option<String>>::new();
        let mut remaining_roots = Vec::new();
        for root in &edition.roots {
            if !is_devices_step(root.path.steps().first()) {
                remaining_roots.push(root.clone());
                continue;
            }
            let mut remaining_children = Vec::new();
            for child in &root.children {
                if let Some((id, ned_id)) = self.extract_device_ned_edition(child)? {
                    updates.insert(id, ned_id);
                } else {
                    remaining_children.push(child.clone());
                }
            }
            if !remaining_children.is_empty() {
                let mut kept = root.clone();
                kept.children = remaining_children;
                remaining_roots.push(kept);
            }
        }
        let remaining = (!remaining_roots.is_empty()).then(|| Edition {
            schema: Arc::clone(&edition.schema),
            roots: remaining_roots,
        });
        Ok((updates.into_iter().collect(), remaining))
    }

    fn extract_device_ned_edition(
        &self,
        device_node: &NodeEdition,
    ) -> Result<Option<(DeviceId, Option<String>)>, NorthError> {
        let Some(step) = device_node.path.steps().get(1) else {
            return Ok(None);
        };
        if step.name != "device" {
            return Ok(None);
        }
        if matches!(
            device_node.operation,
            Some(OperationKind::Erasure | OperationKind::Removal)
        ) {
            return Ok(None);
        }
        let Some(name) = device_name_from_step(step) else {
            return Ok(None);
        };
        let mut ned_edit: Option<Option<String>> = None;
        for child in &device_node.children {
            let Some(last) = child.path.steps().last() else {
                return Ok(None);
            };
            if last.name == "name" {
                continue;
            }
            if last.name != "device-type" {
                return Ok(None);
            }
            for dt_child in &child.children {
                let Some(dt_last) = dt_child.path.steps().last() else {
                    return Ok(None);
                };
                if dt_last.name != "netconf" {
                    return Ok(None);
                }
                for nc_child in &dt_child.children {
                    let Some(nc_last) = nc_child.path.steps().last() else {
                        return Ok(None);
                    };
                    if nc_last.name != "ned-id" {
                        return Ok(None);
                    }
                    if matches!(
                        nc_child.operation,
                        Some(OperationKind::Erasure | OperationKind::Removal)
                    ) {
                        ned_edit = Some(None);
                    } else if let Some(value) = &nc_child.value {
                        let raw = value.canonical_form();
                        let canonical = self
                            .server
                            .canonical_ned_id_with_schema(&raw, Some(&self.schema_server))?;
                        ned_edit = Some(Some(canonical));
                    } else {
                        return Ok(None);
                    }
                }
            }
        }
        let Some(ned_id) = ned_edit else {
            return Ok(None);
        };
        let id = DeviceId::new(&name).map_err(|e| NorthError::Storage(Box::new(e)))?;
        let exists = Inventory::on(&self.server.store)
            .obtain(&id)
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .is_some();
        if !exists {
            return Err(NorthError::Device(Box::new(DeviceError::UnknownDevice {
                id,
            })));
        }
        Ok(Some((id, ned_id)))
    }

    /// Extracts inventory `ned-id` updates from a full server-tree wanted snapshot (used by
    /// RESTCONF PUT/PATCH/DELETE on `/tailf-ncs:devices/device=<name>/device-type/netconf/ned-id`).
    pub(super) async fn extract_inventory_ned_wanted(
        &self,
        wanted: &DataTree,
    ) -> Result<Option<Vec<(DeviceId, Option<String>)>>, NorthError> {
        let has_devices = wanted
            .roots()
            .into_iter()
            .any(|root| is_devices_step(root.path().steps().first()));
        if !has_devices {
            return Ok(None);
        }
        let devices_target = NorthboundTarget::Server(
            DataPath::parse("/tailf-ncs:devices").map_err(|e| NorthError::Data(Box::new(e)))?,
        );
        let mut current = self.read_server_tree().await?;
        self.add_devices_container(&mut current, &devices_target, false)
            .await?;

        let inventory = Inventory::on(&self.server.store);
        let mut known_devices = std::collections::BTreeSet::<String>::new();
        for device in inventory
            .list_entries()
            .map_err(|e| NorthError::Device(Box::new(e)))?
        {
            known_devices.insert(device.id.as_str().to_owned());
        }

        // Validate every device and ned-id present in the wanted tree so even an idempotent write
        // or a write to an unknown device gets the exact same validation as the CLI.
        let mut validated_ned_ids = BTreeMap::<DeviceId, String>::new();
        for (path, node) in wanted.browse() {
            let steps = path.steps();
            if !is_devices_step(steps.first()) {
                continue;
            }
            if steps.len() == 2
                && steps[1].name == "device"
                && let Some(name) = device_name_from_step(&steps[1])
            {
                let id = DeviceId::new(&name).map_err(|e| NorthError::Storage(Box::new(e)))?;
                if !known_devices.contains(&name) {
                    return Err(NorthError::Device(Box::new(DeviceError::UnknownDevice {
                        id,
                    })));
                }
            }
            if is_device_ned_id_path(&path)
                && let Some(value) = node.value()
                && let Some(name) = device_name_from_step(&steps[1])
            {
                let id = DeviceId::new(&name).map_err(|e| NorthError::Storage(Box::new(e)))?;
                let raw = value.canonical_form();
                let canonical = self
                    .server
                    .canonical_ned_id_with_schema(&raw, Some(&self.schema_server))?;
                validated_ned_ids.insert(id, canonical);
            }
        }

        let diff =
            nos_data::diff::diff(&current, wanted).map_err(|e| NorthError::Data(Box::new(e)))?;
        if diff.is_empty() {
            // Idempotent write to an existing device's ned-id (already validated above).
            return Ok(Some(Vec::new()));
        }

        let mut updates = BTreeMap::<DeviceId, Option<String>>::new();
        for change in diff.changes() {
            let path = &change.path;
            if is_device_ned_id_path(path) {
                let Some(name) = device_name_from_step(&path.steps()[1]) else {
                    return Ok(None);
                };
                let id = DeviceId::new(&name).map_err(|e| NorthError::Storage(Box::new(e)))?;
                match &change.kind {
                    nos_data::diff::ChangeKind::Created { .. }
                    | nos_data::diff::ChangeKind::ModifiedValue { .. } => {
                        let canonical = validated_ned_ids.get(&id).cloned().ok_or_else(|| {
                            NorthError::Protocol {
                                error_type: ErrorType::Application,
                                label: ErrorLabel::InvalidValue,
                                path: Some(path.to_string()),
                                message: "missing ned-id value".to_owned(),
                                app_tag: None,
                                info: Vec::new(),
                            }
                        })?;
                        updates.insert(id, Some(canonical));
                    }
                    nos_data::diff::ChangeKind::Deleted { .. } => {
                        updates.insert(id, None);
                    }
                    nos_data::diff::ChangeKind::Moved { .. } => return Ok(None),
                }
                continue;
            }
            if is_device_netconf_container_path(path) {
                // Creating or touching `device-type` / `device-type/netconf` alongside `ned-id`.
                if let Some(name) = device_name_from_step(&path.steps()[1])
                    && let Ok(id) = DeviceId::new(&name)
                    && let Some(canonical) = validated_ned_ids.get(&id)
                {
                    updates.insert(id, Some(canonical.clone()));
                }
                continue;
            }
            // Any other modification under `/devices` or outside it is not a ned-id-only write.
            return Ok(None);
        }
        Ok(Some(updates.into_iter().collect()))
    }

    pub(super) fn pending_inventory_ned_updates(&self) -> Vec<(DeviceId, Option<String>)> {
        self.inventory_ned_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, ned_id)| (id.clone(), ned_id.clone()))
            .collect()
    }

    pub(super) fn register_inventory_ned_plan(
        &self,
        mut updates: Vec<(DeviceId, Option<String>)>,
        from_candidate: bool,
    ) -> Result<NorthPlan, NorthError> {
        updates.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let mut payload = Vec::new();
        payload.extend_from_slice(b"nos-inventory-ned-id-v1");
        for (id, ned_id) in &updates {
            payload.extend_from_slice(&(id.as_str().len() as u32).to_le_bytes());
            payload.extend_from_slice(id.as_str().as_bytes());
            match ned_id {
                Some(value) => {
                    payload.push(1);
                    payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
                    payload.extend_from_slice(value.as_bytes());
                }
                None => payload.push(0),
            }
        }
        let mut digest = [0u8; 32];
        for (lane, seed) in [
            0xcbf2_9ce4_8422_2325_u64,
            0x8422_2325_cbf2_9ce4_u64,
            0x9e37_79b9_7f4a_7c15_u64,
            0xd1b5_4a32_d192_ed03_u64,
        ]
        .into_iter()
        .enumerate()
        {
            let mut h = seed;
            for &b in &payload {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            digest[lane * 8..(lane + 1) * 8].copy_from_slice(&h.to_le_bytes());
        }
        let fingerprint = PlanFingerprint::from_bytes(digest);

        let schema = Arc::clone(&self.schema_server);
        let empty = DataTree::new(Arc::clone(&schema));
        let difference =
            nos_data::diff::diff(&empty, &empty).map_err(|e| NorthError::Data(Box::new(e)))?;
        let id = nos_txn::tracked::IdTransaction::new();
        let first_device = match updates.first() {
            Some((device, _)) => device.clone(),
            None => {
                DeviceId::new("server-inventory").map_err(|e| NorthError::Storage(Box::new(e)))?
            }
        };
        let devices: Vec<DeviceId> = updates.iter().map(|(device, _)| device.clone()).collect();
        let plan = Plan {
            id,
            device: first_device,
            version_base: nos_store::engine::CommitNumber(0),
            target: nos_data::tree::IdDatastore::Running,
            difference,
            desired: empty,
            revision_sent: Edition::new_value(schema.clone()),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };
        let plan_text = if updates.is_empty() {
            "no inventory changes\n".to_owned()
        } else {
            updates
                .iter()
                .map(|(device, ned_id)| match ned_id {
                    Some(value) => format!("device {device}: ned-id -> {value}\n"),
                    None => format!("device {device}: ned-id cleared\n"),
                })
                .collect::<String>()
        };
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, plan_text);
        self.inventory_ned_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                InventoryNedPlan {
                    updates: updates.clone(),
                    from_candidate,
                },
            );
        Ok(NorthPlan {
            plan,
            fingerprint,
            devices,
            empty: updates.is_empty(),
        })
    }

    pub(super) fn take_inventory_ned_plan(
        &self,
        id: &nos_txn::tracked::IdTransaction,
        keep: bool,
    ) -> Option<InventoryNedPlan> {
        let mut guard = self
            .inventory_ned_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if keep {
            guard.get(id).cloned()
        } else {
            guard.remove(id)
        }
    }

    pub(super) fn apply_inventory_ned_plan(
        &self,
        plan_id: nos_txn::tracked::IdTransaction,
        ned_plan: InventoryNedPlan,
        identity: &nos_north::tls::Identity,
        options: &NorthCommitOptions,
    ) -> Result<NorthboundCommitResult, NorthError> {
        if options.without_effect {
            let plan_text = self
                .candidate_plan_texts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&plan_id)
                .cloned();
            return Ok(NorthboundCommitResult {
                transaction: plan_id,
                queue_id: None,
                version: None,
                plan_text,
            });
        }
        let operational_before = self.server.operational_state_tree(&self.schema_server).ok();
        let version = Inventory::on(&self.server.store)
            .set_ned_ids(&ned_plan.updates, &identity.name, now())
            .map_err(|error| NorthError::Device(Box::new(error)))?;
        for (id, ned_id) in &ned_plan.updates {
            self.server.refresh_device_ned_cache(id, ned_id.as_deref());
        }
        if let Some(before) = operational_before
            && let Ok(after) = self.server.operational_state_tree(&self.schema_server)
        {
            self.server
                .publish_operational_changes(&before, &after, plan_id.to_string());
        }
        if ned_plan.from_candidate {
            self.inventory_ned_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&plan_id);
        Ok(NorthboundCommitResult {
            transaction: plan_id,
            queue_id: None,
            version,
            plan_text: None,
        })
    }
}

fn is_devices_step(step: Option<&nos_data::path::Step>) -> bool {
    step.is_some_and(|step| {
        step.name == "devices" && matches!(step.module.as_deref(), None | Some("tailf-ncs" | "ncs"))
    })
}

fn device_name_from_step(step: &nos_data::path::Step) -> Option<String> {
    match &step.predicate {
        Predicate::Keys(keys) => keys
            .iter()
            .find(|(key, _)| key == "name")
            .map(|(_, value)| value.clone()),
        _ => None,
    }
}

fn is_device_ned_id_path(path: &DataPath) -> bool {
    let steps = path.steps();
    steps.len() == 5
        && is_devices_step(steps.first())
        && steps[1].name == "device"
        && steps[2].name == "device-type"
        && steps[3].name == "netconf"
        && steps[4].name == "ned-id"
}

fn is_device_netconf_container_path(path: &DataPath) -> bool {
    let steps = path.steps();
    is_devices_step(steps.first())
        && steps.get(1).is_some_and(|s| s.name == "device")
        && ((steps.len() == 3 && steps[2].name == "device-type")
            || (steps.len() == 4 && steps[2].name == "device-type" && steps[3].name == "netconf"))
}

#[cfg(test)]
mod tests {
    use super::asks_for_devices;
    use nos_data::path::DataPath;
    use nos_north::tls::NorthboundTarget;

    #[test]
    fn only_a_read_of_devices_asks_for_the_inventory() {
        let on = |text: &str| NorthboundTarget::Server(DataPath::parse(text).expect("valid path"));
        assert!(asks_for_devices(&on("/tailf-ncs:devices")));
        assert!(asks_for_devices(&on(
            "/tailf-ncs:devices/device[name='r1']"
        )));
        assert!(!asks_for_devices(&on("/ex:interfaces")));
        assert!(!asks_for_devices(&NorthboundTarget::Server(
            DataPath::root()
        )));
    }
}
