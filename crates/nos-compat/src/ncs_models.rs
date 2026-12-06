//! Compatible YANG `ncs` models, inventory view and path translation (contract of WP301).
//!
//! A NSO package imports `tailf-ncs` and `tailf-common`. The project writes its **own** versions of
//! these two project-authored models and embeds them in the binary. A folder given by
//! [`NCS_MODELS_VARIABLE`] (`NOS_MODELES_NCS`) can replace them for development, and
//! [`NcsModelSource`] adds the selected models to the context constructor of M1.
//!
//! This file also provides:
//!
//! - [`project_inventory`]: the `/ncs:devices/ncs:device[name=…]` tree built from
//!   neutral inventory lines ([`InventoryLine`]: `nos-compat` does not depend on
//!   `nos-devices`);
//! - [`translate_path`]: separates a path under `…/ncs:device[name='r1']/ncs:config/…` (device
//!   data) from an internal path ([`PathTarget`]).
//!
//! ```no_run
//! use nos_compat::ncs_models::NcsModelSource;
//! use nos_yang::context::ContextBuilder;
//! # fn main() -> Result<(), nos_compat::errors::CompatError> {
//! if let Some(source) = NcsModelSource::from_environment()? {
//!     let _constructeur = source.add_to_builder(ContextBuilder::new())?;
//! }
//! # Ok(()) }
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

use crate::errors::CompatError;

/// Name of the environment variable that gives the folder of the `ncs` models.
pub const NCS_MODELS_VARIABLE: &str = "NOS_MODELES_NCS";

/// First line required in each `.yang` file of the folder (see `from_folder`).
pub const PROVENANCE_HEADER: &str = "// Independently authored NOS interoperability declarations. Definitions are limited to the interoperability surface implemented by NOS.";

/// Name of the `tailf-common` module (prefix `tailf`).
pub const MODULE_TAILF_COMMON: &str = "tailf-common";

/// Names and texts of the YANG modules embedded in this binary.
pub const EMBEDDED_YANG_MODELS: [(&str, &str); 4] = [
    (
        "tailf-common",
        include_str!("../yang/ncs/ncs-common-compat.yang"),
    ),
    (
        "tailf-ncs-ned",
        include_str!("../yang/ncs/ncs-ned-compat.yang"),
    ),
    (
        "tailf-ncs",
        include_str!("../yang/ncs/ncs-core-compat.yang"),
    ),
    (
        "tailf-kicker",
        include_str!("../yang/ncs/ncs-kicker-compat.yang"),
    ),
];

/// Source of the project-authored `tailf-common` and `tailf-ncs` models.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::ncs_models::NcsModelSource;
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let s = NcsModelSource::from_folder(Path::new("/home/moi/nos-modeles-ncs"))?;
/// assert!(s.folder().is_some_and(|folder| folder.ends_with("nos-modeles-ncs")));
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NcsModelSource {
    /// An override folder; `None` selects the built-in source.
    folder: Option<PathBuf>,
}

impl NcsModelSource {
    /// Reads `NOS_MODELES_NCS`. If it is absent or empty, selects the embedded models.
    /// If set, validates and selects the replacement folder. A diagnostic is printed when
    /// a replacement is used.
    ///
    /// Errors: `ModelMissing`, `AbsentProvenanceHeader`, `Io` (see `from_folder`).
    ///
    /// ```no_run
    /// use nos_compat::ncs_models::NcsModelSource;
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// match NcsModelSource::from_environment()? {
    ///     Some(s) => println!("ncs models folder: {:?}", s.folder()),
    ///     None => unreachable!(),
    /// }
    /// # Ok(()) }
    /// ```
    pub fn from_environment() -> Result<Option<NcsModelSource>, CompatError> {
        let Some(value) = std::env::var_os(NCS_MODELS_VARIABLE) else {
            return Ok(Some(Self::embedded()));
        };
        let folder = PathBuf::from(value);
        if folder.as_os_str().is_empty() {
            return Ok(Some(Self::embedded()));
        }
        let source = Self::from_folder(&folder)?;
        eprintln!(
            "NOS_MODELES_NCS is set; using project-authored compatibility YANG models from {}",
            folder.display()
        );
        Ok(Some(source))
    }

    /// Selects the YANG models embedded in this binary.
    pub fn embedded() -> NcsModelSource {
        NcsModelSource { folder: None }
    }

    /// Checks the folder, then keeps it. Order of checks: the folder exists (otherwise
    /// `ModelMissing` with the folder); `tailf-common.yang` then `tailf-ncs.yang` exist
    /// and are not empty (otherwise `ModelMissing` with the file); the first line of
    /// `tailf-common.yang` then of `tailf-ncs.yang` is [`PROVENANCE_HEADER`] (otherwise
    /// `AbsentProvenanceHeader`). The comparison ignores an initial BOM, spaces and the carriage return
    /// at end of line; the apostrophe may be `'` or `’`. Non-UTF-8 file:
    /// `AbsentProvenanceHeader`. Unreadable: `Io`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::ncs_models::NcsModelSource;
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// let s = NcsModelSource::from_folder(Path::new("/modeles-ncs"))?;
    /// println!("{:?}", s.folder());
    /// # Ok(()) }
    /// ```
    pub fn from_folder(folder: &Path) -> Result<NcsModelSource, CompatError> {
        if !folder.is_dir() {
            return Err(CompatError::ModelMissing {
                file: folder.to_path_buf(),
            });
        }
        let files = [
            folder.join("tailf-common.yang"),
            folder.join("tailf-ncs.yang"),
        ];
        for file in &files {
            let metadata = match fs::metadata(file) {
                Ok(metadata) => metadata,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(CompatError::ModelMissing { file: file.clone() });
                }
                Err(e) => {
                    return Err(CompatError::Io {
                        path: file.clone(),
                        message: e.to_string(),
                    });
                }
            };
            if !metadata.is_file() || metadata.len() == 0 {
                return Err(CompatError::ModelMissing { file: file.clone() });
            }
        }
        for file in &files {
            let content = fs::read(file).map_err(|e| CompatError::Io {
                path: file.clone(),
                message: e.to_string(),
            })?;
            let Ok(text) = std::str::from_utf8(&content) else {
                return Err(CompatError::AbsentProvenanceHeader { file: file.clone() });
            };
            let first_one = text.lines().next().unwrap_or_default();
            let first_one = first_one
                .strip_prefix('\u{feff}')
                .unwrap_or(first_one)
                .trim();
            let expected = PROVENANCE_HEADER.replace('\'', "’");
            let expected_ascii = PROVENANCE_HEADER;
            if first_one != expected && first_one != expected_ascii {
                return Err(CompatError::AbsentProvenanceHeader { file: file.clone() });
            }
        }
        Ok(NcsModelSource {
            folder: Some(folder.to_path_buf()),
        })
    }

    /// The replacement folder, or `None` for the embedded models.
    ///
    /// ```no_run
    /// # fn example(s: &nos_compat::ncs_models::NcsModelSource) {
    /// println!("{:?}", s.folder());
    /// # }
    /// ```
    pub fn folder(&self) -> Option<&Path> {
        self.folder.as_deref()
    }

    /// Adds the project-authored compatibility modules in dependency order.
    /// Replacement models are read from their validated folder; the built-in models use `include_str!`.
    /// Any error from M1 becomes
    /// `Yang(..)`, without being rewritten.
    ///
    /// ```no_run
    /// use nos_compat::ncs_models::NcsModelSource;
    /// use nos_yang::context::ContextBuilder;
    /// # fn example(s: &NcsModelSource) -> Result<(), nos_compat::errors::CompatError> {
    /// let ctx = s.add_to_builder(ContextBuilder::new())?.compile()?;
    /// assert!(ctx.module("tailf-ncs").is_some());
    /// # Ok(()) }
    /// ```
    pub fn add_to_builder(&self, builder: ContextBuilder) -> Result<ContextBuilder, CompatError> {
        if let Some(folder) = &self.folder {
            let mut builder = builder.add_file(&folder.join("tailf-common.yang"))?;
            let ned_file = folder.join("tailf-ncs-ned.yang");
            if ned_file.is_file() {
                builder = builder.add_file(&ned_file)?;
            } else {
                builder = builder.add_module_text(
                    include_str!("../yang/ncs/ncs-ned-compat.yang"),
                    FormatSource::Yang,
                )?;
            }
            builder = builder.add_file(&folder.join("tailf-ncs.yang"))?;
            let kicker_file = folder.join("tailf-kicker.yang");
            if kicker_file.is_file() {
                return Ok(builder.add_file(&kicker_file)?);
            }
            return Ok(builder.add_module_text(
                include_str!("../yang/ncs/ncs-kicker-compat.yang"),
                FormatSource::Yang,
            )?);
        }
        let mut builder = builder;
        for (_, model) in EMBEDDED_YANG_MODELS {
            builder = builder.add_module_text(model, FormatSource::Yang)?;
        }
        Ok(builder)
    }
}

/// One line of the device inventory (neutral type, independent of `nos-devices`).
///
/// `profile` is kept for the caller but is not projected in J3 (no `ned-id`).
///
/// ```
/// use nos_compat::ncs_models::InventoryLine;
///
/// let l = InventoryLine {
///     name: "r1".to_owned(),
///     address: "192.0.2.1".to_owned(),
///     port: 830,
///     profile: "sros".to_owned(),
/// };
/// assert_eq!(l.port, 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryLine {
    /// Device name (key of `ncs:device`).
    pub name: String,
    /// Address (hostname or IP address), non-empty text.
    pub address: String,
    /// NETCONF port, from 1 to 65535.
    pub port: u16,
    /// Name of the device's M6 profile.
    pub profile: String,
}

/// Builds the `/tailf-ncs:devices/device[name=…]` tree: for each line, `name`, `address`,
/// `port` and the presence container `device-type/netconf`. Entries are sorted by name
/// (UTF-8 byte order). Empty list: empty tree (`is_empty()`).
///
/// Checks, performed on **all** lines before any construction, in line order:
/// empty name, empty address, port 0, name already seen (error on the second occurrence), all
/// `InventoryInvalid`. Context without the module `tailf-ncs`: `ModelsAbsent`. Refusal from M2:
/// `Data(..)`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_compat::ncs_models::{project_inventory, InventoryLine};
/// # fn example(ctx: &Arc<nos_yang::context::YangContext>) -> Result<(), nos_compat::errors::CompatError> {
/// let lines = vec![InventoryLine {
///     name: "r1".to_owned(),
///     address: "192.0.2.1".to_owned(),
///     port: 830,
///     profile: "sros".to_owned(),
/// }];
/// let tree = project_inventory(ctx, &lines)?;
/// assert!(!tree.is_empty());
/// # Ok(()) }
/// ```
pub fn project_inventory(
    context: &Arc<YangContext>,
    lines: &[InventoryLine],
) -> Result<DataTree, CompatError> {
    project_inventory_with_ned_ids(context, lines, &BTreeMap::new())
}

/// Projects inventory rows and their optional canonical NETCONF NED identities.
pub fn project_inventory_with_ned_ids(
    context: &Arc<YangContext>,
    lines: &[InventoryLine],
    ned_ids: &BTreeMap<String, String>,
) -> Result<DataTree, CompatError> {
    if !context.module("tailf-ncs").is_some_and(|m| m.implemented) {
        return Err(CompatError::ModelsAbsent);
    }
    let mut names = BTreeSet::new();
    for line in lines {
        let reason = if line.name.is_empty() {
            Some("the name cannot be empty")
        } else if line.address.is_empty() {
            Some("the address cannot be empty")
        } else if line.port == 0 {
            Some("the port must be between 1 and 65535")
        } else if !names.insert(line.name.as_str()) {
            Some("the name is already used by another line")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CompatError::InventoryInvalid {
                device: line.name.clone(),
                reason: reason.to_owned(),
            });
        }
    }
    let mut sorted_list: Vec<_> = lines.iter().collect();
    sorted_list.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut tree = DataTree::new(Arc::clone(context));
    for line in sorted_list {
        let device = DataPath::from_steps(vec![
            Step::simple(Some("tailf-ncs"), "devices"),
            Step::new_value(
                Some("tailf-ncs"),
                "device",
                Predicate::Keys(vec![("name".to_owned(), line.name.clone())]),
            ),
        ]);
        let port = line.port.to_string();
        for (leaf, value) in [
            ("name", line.name.as_str()),
            ("address", line.address.as_str()),
            ("port", port.as_str()),
        ] {
            let path = DataPath::from_steps({
                let mut step = device.steps().to_vec();
                step.push(Step::simple(Some("tailf-ncs"), leaf));
                step
            });
            tree.define_text(&path, value)?;
        }
        let mut case_name = "netconf";
        let mut resolved_qname: Option<String> = None;
        if let Some(ned_id) = ned_ids.get(&line.name) {
            let (namespace, identity_name) =
                ned_id
                    .rsplit_once(':')
                    .ok_or_else(|| CompatError::InventoryInvalid {
                        device: line.name.clone(),
                        reason: "the NED identity must use namespace:name form".to_owned(),
                    })?;
            let module_name = context
                .modules_ref()
                .iter()
                .find(|module| module.namespace == namespace)
                .map(|module| module.name.as_str())
                .ok_or_else(|| CompatError::InventoryInvalid {
                    device: line.name.clone(),
                    reason: "the NED identity namespace is not loaded".to_owned(),
                })?;
            let identity = nos_yang::context::Identity::new_value(module_name, identity_name);
            for (candidate_case, base_name) in [
                ("cli", "cli-ned-id"),
                ("generic", "generic-ned-id"),
                ("snmp", "snmp-ned-id"),
                ("netconf", "netconf-ned-id"),
            ] {
                let base = nos_yang::context::Identity::new_value("tailf-ncs-ned", base_name);
                if context.identities_derived(&base).contains(&identity) {
                    case_name = candidate_case;
                    break;
                }
            }
            resolved_qname = Some(format!("{module_name}:{identity_name}"));
        }
        let presence = DataPath::from_steps({
            let mut step = device.steps().to_vec();
            step.push(Step::simple(Some("tailf-ncs"), "device-type"));
            step.push(Step::simple(Some("tailf-ncs"), case_name));
            step
        });
        tree.create(&presence)?;
        if let Some(qname) = resolved_qname {
            let id = DataPath::from_steps({
                let mut steps = presence.steps().to_vec();
                steps.push(Step::simple(Some("tailf-ncs"), "ned-id"));
                steps
            });
            tree.define_text(&id, &qname)?;
        }
    }
    Ok(tree)
}

/// Where a data path leads ([`translate_path`]).
///
/// ```
/// use nos_compat::ncs_models::PathTarget;
///
/// let c = PathTarget::Device {
///     device: "r1".to_owned(),
///     native_path: "/ex:interface[name='eth0']".to_owned(),
/// };
/// assert!(matches!(c, PathTarget::Device { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathTarget {
    /// Data of a device: its name and the rest of the path as text.
    Device {
        /// Value of predicate `name` of `ncs:device`.
        device: String,
        /// The rest of the path after `ncs:config`, as absolute text (`DataPath::to_string`
        /// of the remaining steps; `/` if none remain), to be parsed by the caller against the device's
        /// schema. A step whose module is `tailf-ncs` or `ncs` (module inherited from
        /// `config`) is written without a module: `.../ncs:config/interfaces/interface[name='eth0']`
        /// gives `/interfaces/interface[name='eth0']`; another module written explicitly is
        /// kept (`/example:interface[name='eth0']`).
        native_path: String,
    },
    /// Any other path: data of the server itself.
    Internal(DataPath),
}

/// Translates a path under `/ncs:devices/ncs:device[name='r1']/ncs:config/…` into
/// [`PathTarget::Device`]; any other path (root, `…/ncs:address`, other module) gives
/// `Internal`. The three steps `devices`, `device`, `config` are recognized with the module
/// `tailf-ncs` or the prefix `ncs` (and, for `device` and `config`, without a module).
/// In `native_path`, the module `tailf-ncs` or `ncs` inherited by a remaining step is omitted.
///
/// Error `InvalidPath`: a path that reaches `ncs:config` without an exact `name` predicate
/// (`NoneValue`, `DataValue`, or keys different from `[name]`), or with an empty name.
///
/// ```no_run
/// use nos_compat::ncs_models::{translate_path, PathTarget};
/// use nos_data::path::DataPath;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let c = DataPath::parse("/ncs:devices/device[name='r1']/config/ex:interface[name='eth0']")?;
/// assert!(matches!(translate_path(&c)?, PathTarget::Device { .. }));
/// # Ok(()) }
/// ```
pub fn translate_path(path: &DataPath) -> Result<PathTarget, CompatError> {
    let step = path.steps();
    if step.len() < 2
        || !module_ncs(step[0].module.as_deref())
        || step[0].name != "devices"
        || !(module_ncs(step[1].module.as_deref()) || step[1].module.is_none())
        || step[1].name != "device"
    {
        return Ok(PathTarget::Internal(path.clone()));
    }
    if step.len() < 3
        || !(module_ncs(step[2].module.as_deref()) || step[2].module.is_none())
        || step[2].name != "config"
    {
        return Ok(PathTarget::Internal(path.clone()));
    }
    let device = match &step[1].predicate {
        Predicate::Keys(keys)
            if keys.len() == 1 && keys[0].0 == "name" && !keys[0].1.is_empty() =>
        {
            keys[0].1.clone()
        }
        _ => {
            return Err(CompatError::InvalidPath {
                path: path.to_string(),
                reason: "the path under ncs:config requires a non-empty [name] predicate"
                    .to_owned(),
            });
        }
    };
    let steps = step[3..]
        .iter()
        .cloned()
        .map(|mut step| {
            if module_ncs(step.module.as_deref()) {
                step.module = None;
            }
            step
        })
        .collect();
    let native_path = DataPath::from_steps(steps).to_string();
    Ok(PathTarget::Device {
        device,
        native_path,
    })
}

fn module_ncs(module: Option<&str>) -> bool {
    matches!(module, Some("ncs" | "tailf-ncs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::FormatSource;

    #[test]
    fn translation_without_predicate_name_is_refused() {
        let path =
            DataPath::parse("/ncs:devices/ncs:device/ncs:config/interfaces").expect("valid path");
        let outcome = translate_path(&path);
        assert!(matches!(outcome, Err(CompatError::InvalidPath { .. })));
    }

    #[test]
    fn translation_preserves_apostrophe_name() {
        let path =
            DataPath::parse("/ncs:devices/ncs:device[name=\"o'brien\"]/ncs:config/interfaces")
                .expect("valid path");
        assert_eq!(
            translate_path(&path),
            Ok(PathTarget::Device {
                device: "o'brien".to_owned(),
                native_path: "/interfaces".to_owned()
            })
        );
    }

    #[test]
    fn projection_empty_is_empty_tree() {
        let text = "module tailf-ncs { namespace 'urn:ncs'; prefix ncs; }";
        let context = Arc::new(
            ContextBuilder::new()
                .add_module_text(text, FormatSource::Yang)
                .expect("module")
                .compile()
                .expect("compilation"),
        );
        assert!(
            project_inventory(&context, &[])
                .expect("projection")
                .is_empty()
        );
    }

    #[test]
    fn embedded_models_define_ned_identity_bases_and_device_choices() {
        let builder = NcsModelSource::embedded()
            .add_to_builder(ContextBuilder::new())
            .expect("embedded models");
        let context = builder.compile().expect("compile embedded models");
        assert_eq!(
            context
                .module("tailf-ncs-ned")
                .expect("tailf-ncs-ned module")
                .namespace,
            "http://tail-f.com/ns/ncs-ned"
        );
        assert!(
            context
                .node("/tailf-ncs:devices/device/device-type/netconf/ned-id")
                .is_ok()
        );
        assert!(
            context
                .node("/tailf-ncs:devices/device/device-type/cli/ned-id")
                .is_ok()
        );
        assert!(
            context
                .node("/tailf-ncs:devices/device/device-type/generic/ned-id")
                .is_ok()
        );
        assert!(
            context
                .node("/tailf-ncs:devices/device/device-type/snmp/ned-id")
                .is_ok()
        );
    }

    #[test]
    fn embedded_models_define_nano_plan_outline_behavior_tree_and_plan_data() {
        let nano_yang = r#"
            module demo-nano {
              yang-version 1.1;
              namespace "urn:demo:nano";
              prefix dn;
              import tailf-ncs { prefix ncs; }

              identity vm { base ncs:plan-component-type; }
              identity vm-requested { base ncs:plan-state; }

              ncs:plan-outline vm-plan {
                ncs:component-type "ncs:self" {
                  ncs:state "ncs:init";
                  ncs:state "ncs:ready";
                }
                ncs:component-type "dn:vm" {
                  ncs:state "ncs:init";
                  ncs:state "dn:vm-requested" {
                    ncs:create {
                      ncs:nano-callback;
                      ncs:pre-condition {
                        ncs:monitor "/dn:allocations/dn:ip[dn:name=$SERVICE/name]" {
                          ncs:trigger-expr "allocated = 'true'";
                        }
                      }
                      ncs:post-action-node "/dn:allocator" {
                        ncs:action-name "provision";
                        ncs:sync;
                      }
                    }
                    ncs:delete {
                      ncs:nano-callback;
                      ncs:pre-condition {
                        ncs:monitor "/dn:locks/dn:lock[dn:name=$SERVICE/name]" {
                          ncs:trigger-on-delete;
                        }
                      }
                    }
                  }
                  ncs:state "ncs:ready";
                }
              }

              ncs:service-behavior-tree demo-nano-sp {
                ncs:plan-outline-ref "vm-plan";
                ncs:selector {
                  ncs:create-component "'vm1'" {
                    ncs:component-type-ref "dn:vm";
                  }
                }
              }

              container allocations {
                list ip {
                  key name;
                  leaf name { type string; }
                  leaf allocated { type string; }
                }
              }
              container locks {
                list lock {
                  key name;
                  leaf name { type string; }
                }
              }
              container allocator {
                action provision;
              }

              augment /ncs:services {
                list demo-vm {
                  key name;
                  ncs:servicepoint "demo-nano-sp";
                  uses ncs:service-data;
                  uses ncs:nano-plan-data;
                  leaf name { type string; }
                }
              }
            }
        "#;
        let builder = NcsModelSource::embedded()
            .add_to_builder(ContextBuilder::new())
            .expect("embedded models")
            .add_module_text(nano_yang, FormatSource::Yang)
            .expect("nano yang");
        let context = builder.compile().expect("compile nano model");

        assert!(
            context
                .node("/tailf-ncs:services/demo-nano:demo-vm/plan/component/state/status")
                .is_ok()
        );
        assert!(
            context
                .node(
                    "/tailf-ncs:services/demo-nano:demo-vm/plan/component/state/post-action-status"
                )
                .is_ok()
        );
        assert!(context.node("/tailf-ncs:zombies/service/plan").is_ok());
        assert!(
            context
                .node("/tailf-ncs:side-effect-queue/queue-item/action-name")
                .is_ok()
        );

        let outlines = context.module_extensions_by_def("tailf-ncs", "plan-outline");
        assert_eq!(outlines.len(), 1);
        assert_eq!(outlines[0].0, "demo-nano");
        assert_eq!(outlines[0].1.argument(), Some("vm-plan"));
        assert_eq!(outlines[0].1.sub_instructions().len(), 2);

        let trees = context.module_extensions_by_def("tailf-ncs", "service-behavior-tree");
        assert_eq!(trees.len(), 1);
        assert_eq!(trees[0].1.argument(), Some("demo-nano-sp"));
        assert_eq!(trees[0].1.sub_instructions().len(), 2);
    }

    #[test]
    fn projection_refuses_empty_address() {
        let text = "module tailf-ncs { namespace 'urn:ncs'; prefix ncs; }";
        let context = Arc::new(
            ContextBuilder::new()
                .add_module_text(text, FormatSource::Yang)
                .expect("module")
                .compile()
                .expect("compilation"),
        );
        let line = InventoryLine {
            name: "r1".to_owned(),
            address: String::new(),
            port: 830,
            profile: "p".to_owned(),
        };
        assert!(matches!(
            project_inventory(&context, &[line]),
            Err(CompatError::InventoryInvalid { .. })
        ));
    }

    #[test]
    fn projection_selects_device_type_case_from_ned_identity_base() {
        let ned_modules = r#"
            module ned-nc-test {
                yang-version 1.1;
                namespace "urn:ned-nc-test";
                prefix nnt;
                import tailf-ncs-ned { prefix ned; }
                identity ned-nc-test {
                    base ned:netconf-ned-id;
                }
            }
        "#;
        let cli_module = r#"
            module ned-cli-test {
                yang-version 1.1;
                namespace "urn:ned-cli-test";
                prefix nct;
                import tailf-ncs-ned { prefix ned; }
                identity ned-cli-test {
                    base ned:cli-ned-id;
                }
            }
        "#;
        let gen_module = r#"
            module ned-gen-test {
                yang-version 1.1;
                namespace "urn:ned-gen-test";
                prefix ngt;
                import tailf-ncs-ned { prefix ned; }
                identity ned-gen-test {
                    base ned:generic-ned-id;
                }
            }
        "#;
        let builder = NcsModelSource::embedded()
            .add_to_builder(ContextBuilder::new())
            .expect("embedded models")
            .add_module_text(ned_modules, FormatSource::Yang)
            .expect("nc ned")
            .add_module_text(cli_module, FormatSource::Yang)
            .expect("cli ned")
            .add_module_text(gen_module, FormatSource::Yang)
            .expect("gen ned");
        let context = Arc::new(builder.compile().expect("compile"));
        let lines = vec![
            InventoryLine {
                name: "r-nc".to_owned(),
                address: "10.0.0.1".to_owned(),
                port: 830,
                profile: "p".to_owned(),
            },
            InventoryLine {
                name: "r-cli".to_owned(),
                address: "10.0.0.2".to_owned(),
                port: 22,
                profile: "p".to_owned(),
            },
            InventoryLine {
                name: "r-gen".to_owned(),
                address: "10.0.0.3".to_owned(),
                port: 443,
                profile: "p".to_owned(),
            },
            InventoryLine {
                name: "r-none".to_owned(),
                address: "10.0.0.4".to_owned(),
                port: 830,
                profile: "p".to_owned(),
            },
        ];
        let mut ned_ids = BTreeMap::new();
        ned_ids.insert("r-nc".to_owned(), "urn:ned-nc-test:ned-nc-test".to_owned());
        ned_ids.insert(
            "r-cli".to_owned(),
            "urn:ned-cli-test:ned-cli-test".to_owned(),
        );
        ned_ids.insert(
            "r-gen".to_owned(),
            "urn:ned-gen-test:ned-gen-test".to_owned(),
        );

        let tree =
            project_inventory_with_ned_ids(&context, &lines, &ned_ids).expect("project inventory");
        let read_leaf = |raw: &str| -> Option<String> {
            let path = DataPath::parse(raw).expect("path");
            tree.obtain(&path)
                .and_then(|n| n.value().map(nos_data::value::DataValue::canonical_form))
        };

        assert_eq!(
            read_leaf("/tailf-ncs:devices/device[name='r-nc']/device-type/netconf/ned-id")
                .as_deref(),
            Some("ned-nc-test:ned-nc-test")
        );
        assert_eq!(
            read_leaf("/tailf-ncs:devices/device[name='r-cli']/device-type/cli/ned-id").as_deref(),
            Some("ned-cli-test:ned-cli-test")
        );
        assert_eq!(
            read_leaf("/tailf-ncs:devices/device[name='r-nc']/device-type/cli/ned-id"),
            None
        );
        assert_eq!(
            read_leaf("/tailf-ncs:devices/device[name='r-gen']/device-type/generic/ned-id")
                .as_deref(),
            Some("ned-gen-test:ned-gen-test")
        );
        assert_eq!(
            read_leaf("/tailf-ncs:devices/device[name='r-none']/device-type/netconf/ned-id"),
            None
        );
    }
}
