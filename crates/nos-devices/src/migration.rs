//! Local conversion of a device configuration between loaded NED schemas.

use std::sync::Arc;

use nos_data::errors::{ValidationKind, ValidationReport};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::validation::revalidate_in;
use nos_yang::context::YangContext;

/// One schema path that could not be carried into the target NED.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModifiedPath {
    /// Path in the old schema.
    pub path: DataPath,
    /// Human-readable reason for dropping the path.
    pub info: String,
    /// Whether the old schema change is backward compatible.
    pub backward_compatible: bool,
}

/// Converted configuration and the paths dropped during conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationConversion {
    /// Configuration rebuilt in the target schema.
    pub config: DataTree,
    /// Nodes that could not be represented by the target schema.
    pub modified_paths: Vec<ModifiedPath>,
}

/// Observable result of a device NED migration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MigrationReport {
    /// Paths changed or discarded by the new schema.
    pub modified_paths: Vec<ModifiedPath>,
    /// Service instances (or service points in compact mode) that wrote affected paths.
    pub affected_services: Vec<String>,
    /// A concise status message, when the operation needs one.
    pub info: Option<String>,
    /// Whether the migration was only analyzed.
    pub dry_run: bool,
    /// Per-device outcomes for the bulk action.
    pub migrate_result: Vec<MigrationDeviceResult>,
}

/// Outcome for one item in `/devices/migrate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationDeviceResult {
    /// Device name.
    pub device: String,
    /// Whether that device was migrated or would migrate in dry-run mode.
    pub result: bool,
    /// Short, value-free detail for a failed or successful device migration.
    pub info: String,
}

/// Rebuilds a local device copy in `target`, dropping old subtrees rejected by that schema.
///
/// A path is removed only when it exists in the old copy and is directly responsible for a
/// revalidation error. New schema constraints without a corresponding old node remain fatal.
pub fn convert_local_config(
    old: &DataTree,
    target: &Arc<YangContext>,
) -> Result<MigrationConversion, ValidationReport> {
    match revalidate_in(old, target) {
        Ok(config) => Ok(MigrationConversion {
            config,
            modified_paths: Vec::new(),
        }),
        Err(report) => {
            let mut candidates = Vec::new();
            for error in &report.errors {
                if old.obtain(&error.path).is_none() {
                    return Err(report);
                }
                let info = match error.kind {
                    ValidationKind::NodeUnknown => "sub-tree has been deleted".to_owned(),
                    ValidationKind::InvalidValue { .. } => {
                        "node type has changed and the value is invalid".to_owned()
                    }
                    ValidationKind::MissingKey { .. } => {
                        "list key has changed and the entry has been deleted".to_owned()
                    }
                    ValidationKind::NodeNotConfig => {
                        "node is no longer configuration data".to_owned()
                    }
                    _ => return Err(report),
                };
                candidates.push(ModifiedPath {
                    path: error.path.clone(),
                    info,
                    backward_compatible: false,
                });
            }

            candidates.sort_by(|left, right| {
                left.path
                    .steps()
                    .len()
                    .cmp(&right.path.steps().len())
                    .then_with(|| left.path.cmp(&right.path))
            });
            let mut roots = Vec::<DataPath>::new();
            for candidate in candidates {
                if roots
                    .iter()
                    .any(|root| path_is_at_or_below(&candidate.path, root))
                {
                    continue;
                }
                roots.push(candidate.path.clone());
            }

            let mut retained = old.clone();
            let mut modified_paths = Vec::with_capacity(roots.len());
            for path in roots {
                let Some(kind) = report
                    .errors
                    .iter()
                    .find(|error| error.path == path)
                    .map(|error| &error.kind)
                else {
                    return Err(report);
                };
                let info = match kind {
                    ValidationKind::NodeUnknown => "sub-tree has been deleted".to_owned(),
                    ValidationKind::InvalidValue { .. } => {
                        "node type has changed and the value is invalid".to_owned()
                    }
                    ValidationKind::MissingKey { .. } => {
                        "list key has changed and the entry has been deleted".to_owned()
                    }
                    ValidationKind::NodeNotConfig => {
                        "node is no longer configuration data".to_owned()
                    }
                    _ => return Err(report),
                };
                retained.delete(&path).map_err(|_| report.clone())?;
                modified_paths.push(ModifiedPath {
                    path,
                    info,
                    backward_compatible: false,
                });
            }

            let config = revalidate_in(&retained, target)?;
            Ok(MigrationConversion {
                config,
                modified_paths,
            })
        }
    }
}

fn path_is_at_or_below(path: &DataPath, ancestor: &DataPath) -> bool {
    path.steps().len() >= ancestor.steps().len()
        && path.steps()[..ancestor.steps().len()] == *ancestor.steps()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::inventory::{CredentialsSource, Device, Inventory};
    use nos_data::codec_xml::{DecodingOptions, decode_xml_detailed};
    use nos_data::diff::diff;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_data::validation::revalidate_in;
    use nos_store::engine::{DeviceChange, DeviceId, Store, Timestamp};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    use super::convert_local_config;

    const OLD: &str = r#"module x_router {
      yang-version 1.1; namespace "urn:test:router:1"; prefix x;
      revision 2025-01-01;
      container router {
        leaf hostname { type string; }
        leaf renamed { type string; }
        leaf removed { type string; }
        leaf count { type string; }
      }
    }"#;

    const NEW: &str = r#"module x_router {
      yang-version 1.1; namespace "urn:test:router:2"; prefix x;
      revision 2026-01-01;
      container router {
        leaf hostname { type string; }
        leaf renamed-to { type string; }
        leaf count { type uint16; }
      }
    }"#;

    fn schema(source: &str) -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(source, FormatSource::Yang)
                .expect("add fake NED schema")
                .compile()
                .expect("compile fake NED schema"),
        )
    }

    #[test]
    fn conversion_drops_renamed_removed_and_invalid_typed_nodes() {
        let old_schema = schema(OLD);
        let new_schema = schema(NEW);
        let (old, ignored) = decode_xml_detailed(
            &old_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><router xmlns="urn:test:router:1"><hostname>edge-1</hostname><renamed>old</renamed><removed>unused</removed><count>many</count></router></data>"#,
            &DecodingOptions::default(),
        )
        .expect("decode old NED config");
        assert!(ignored.is_empty());

        let conversion = convert_local_config(&old, &new_schema).expect("convert old config");
        assert_eq!(conversion.modified_paths.len(), 3);
        assert_eq!(
            conversion
                .modified_paths
                .iter()
                .map(|change| change.path.to_string())
                .collect::<Vec<_>>(),
            vec![
                "/x_router:router/count",
                "/x_router:router/removed",
                "/x_router:router/renamed",
            ]
        );
        assert!(
            conversion
                .modified_paths
                .iter()
                .all(|change| !change.backward_compatible)
        );
        assert!(
            conversion
                .config
                .obtain(&DataPath::parse("/x_router:router/hostname").unwrap())
                .is_some()
        );
        assert!(
            conversion
                .config
                .obtain(&DataPath::parse("/x_router:router/count").unwrap())
                .is_none()
        );
        assert!(revalidate_in(&conversion.config, &new_schema).is_ok());
    }

    #[test]
    fn inventory_ned_migration_replaces_config_and_identity_in_one_commit() {
        let old_schema = schema(OLD);
        let new_schema = schema(NEW);
        let (old, _) = decode_xml_detailed(
            &old_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><router xmlns="urn:test:router:1"><hostname>edge-1</hostname><renamed>old</renamed><removed>unused</removed><count>many</count></router></data>"#,
            &DecodingOptions::default(),
        )
        .expect("decode old NED config");
        let store = Store::in_memory().expect("in-memory store");
        let inventory = Inventory::on(&store);
        let device = Device::new(
            "edge-1",
            "192.0.2.1",
            "netconf",
            CredentialsSource::Environment {
                user: "DEVICE_USER".to_owned(),
                password: "DEVICE_PASSWORD".to_owned(),
            },
            "SHA256:example",
        )
        .expect("valid device");
        let old_ned = "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0";
        let new_ned = "http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0";
        inventory
            .add_with_ned_id(
                device,
                old_ned,
                &["netconf".to_owned()],
                "alice",
                Timestamp(1),
            )
            .expect("add device");
        let empty = DataTree::new(old_schema.clone());
        let difference = diff(&empty, &old).expect("initial config difference");
        let mut write = store.writing().expect("write transaction");
        write
            .add(DeviceChange::Config {
                device: DeviceId::new("edge-1").expect("device id"),
                base: None,
                difference,
            })
            .expect("write old config");
        write
            .validate("alice".to_owned(), "initial copy".to_owned(), Timestamp(2))
            .expect("commit old config");

        let before = store.last_commit().expect("last commit");
        let conversion = convert_local_config(&old, &new_schema).expect("convert config");
        let commit = inventory
            .migrate_ned_id(
                &DeviceId::new("edge-1").expect("device id"),
                new_ned,
                Some(conversion.config),
                None,
                "alice",
                Timestamp(3),
            )
            .expect("atomic migrate");
        assert_eq!(store.last_commit().expect("last commit"), Some(commit));
        assert_ne!(Some(commit), before);
        assert_eq!(
            inventory
                .ned_id(&DeviceId::new("edge-1").unwrap())
                .unwrap()
                .as_deref(),
            Some(new_ned)
        );
        let migrated = store
            .read_config(&DeviceId::new("edge-1").unwrap(), &new_schema)
            .expect("read migrated copy")
            .expect("migrated config exists");
        assert!(
            migrated
                .tree
                .obtain(&DataPath::parse("/x_router:router/hostname").unwrap())
                .is_some()
        );
        assert!(
            migrated
                .tree
                .obtain(&DataPath::parse("/x_router:router/removed").unwrap())
                .is_none()
        );
    }
}
