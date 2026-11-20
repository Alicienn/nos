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
//! tree. There is no `authgroup` leaf: the inventory keeps no authentication group, only where the
//! credentials come from, which is never shown.

use nos_compat::ncs_models::{InventoryLine, project_inventory};
use nos_data::tree::DataTree;
use nos_north::errors::NorthError;
use nos_north::tls::NorthboundTarget;

use nos_north::commands::Engine as _;

use super::ServerCore;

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
    ) -> Result<(), NorthError> {
        if self
            .schema_server
            .node("/tailf-ncs:devices/device")
            .is_err()
        {
            return Ok(());
        }
        let lines: Vec<InventoryLine> = self
            .server
            .list_devices()
            .await?
            .into_iter()
            .map(|device| InventoryLine {
                name: device.id.as_str().to_owned(),
                address: device.host,
                port: device.port,
                profile: device.profile,
            })
            .collect();
        let projected = match project_inventory(&self.schema_server, &lines) {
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
