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

use nos_compat::ncs_models::{InventoryLine, project_inventory_with_ned_ids};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_north::errors::NorthError;
use nos_north::tls::NorthboundTarget;
use nos_store::engine::DeviceId;

use nos_north::commands::Engine as _;

use super::ServerCore;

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
        for device in self.server.list_devices().await? {
            let ned_id = nos_devices::inventory::Inventory::on(&self.server.store)
                .ned_id(&device.id)
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            if let Some(ned_id) = ned_id {
                ned_ids.insert(device.id.as_str().to_owned(), ned_id);
            }
            lines.push(InventoryLine {
                name: device.id.as_str().to_owned(),
                address: device.host,
                port: device.port,
                profile: device.profile,
            });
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
                let _ = tree.define_text(&path, "default");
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
