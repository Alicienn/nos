//! Schema served by the northbound listeners: the compatible `ncs` models, the YANG models of the
//! loaded service packages and the `nos-server` module.
//!
//! The J6 loader reads `src/yang/*.yang` of every package, but the schema that NETCONF and RESTCONF
//! serve (`hello`, `get-schema`, `netconf-state/schemas`) and that decodes an `edit-config` was
//! built without them: a service model was therefore unknown to its own node. This module compiles
//! them into that schema. A package whose models do not compile with the others is left out and
//! reported; it never stops the node.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use nos_compat::ncs_models::NcsModelSource;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

/// Text of the `nos-server` module that every NOS node serves.
const NOS_SERVER_MODULE: &str = r#"module nos-server {
  yang-version 1.1;
  namespace "urn:nos:server";
  prefix ns;
  container system-state {
    config false;
    leaf status { type enumeration { enum running; } }
    leaf pending-confirmed-commits { type uint32; }
  }
  rpc service-check-sync {
    input {
      leaf point { type string; mandatory true; }
      leaf key { type string; mandatory true; }
    }
    output {
      leaf in-sync { type boolean; }
      leaf detail { type string; }
    }
  }
  rpc service-redeploy {
    input {
      leaf point { type string; mandatory true; }
      leaf key { type string; mandatory true; }
      leaf dry-run { type boolean; default false; }
    }
    output {
      leaf result { type string; }
    }
  }
  rpc service-undeploy {
    input {
      leaf point { type string; mandatory true; }
      leaf key { type string; mandatory true; }
      leaf dry-run { type boolean; default false; }
    }
    output {
      leaf result { type string; }
    }
  }
  rpc service-get-modifications {
    input {
      leaf point { type string; mandatory true; }
      leaf key { type string; mandatory true; }
    }
    output {
      leaf modifications { type string; }
    }
  }
  rpc commit-queue-list {
    output {
      leaf output { type string; }
    }
  }
  rpc commit-queue-action {
    input {
      leaf action { type string; mandatory true; }
      leaf id { type uint64; }
      leaf-list device { type string; }
      leaf timeout-s { type uint64; }
    }
    output {
      leaf result { type string; }
    }
  }
}"#;

/// Project-owned model for post-commit and device-notification actions.
const NOS_KICKERS_MODULE: &str = r#"module nos-kickers {
  yang-version 1.1;
  namespace "urn:nos:kickers";
  prefix nk;

  container kickers {
    list data-kicker {
      key "id";
      leaf id { type string; }
      leaf monitor { type string; mandatory true; }
      leaf trigger-expr { type string; mandatory true; }
      leaf trigger-type {
        type enumeration { enum enter; enum enter-and-leave; }
        default enter;
      }
      leaf kick-node { type string; mandatory true; }
      leaf action-name { type string; mandatory true; }
      list variable {
        key "name";
        leaf name { type string; }
        leaf value { type string; mandatory true; }
      }
      leaf priority { type int32; default 0; }
      leaf trigger-on-delete { type boolean; default false; }
    }
    list notification-kicker {
      key "id";
      leaf id { type string; }
      leaf selector-expr { type string; mandatory true; }
      leaf kick-node { type string; mandatory true; }
      leaf action-name { type string; mandatory true; }
      list variable {
        key "name";
        leaf name { type string; }
        leaf value { type string; mandatory true; }
      }
    }
  }
}"#;

/// Project-owned model for industrial southbound onboarding (`fetch-host-keys`, `authgroups`).
pub const NOS_ONBOARDING_MODULE: &str = r#"module nos-onboarding {
  yang-version 1.1;
  namespace "urn:nos:onboarding";
  prefix nob;

  rpc device-fetch-host-keys {
    input {
      leaf device { type string; mandatory true; }
      leaf replace { type boolean; default false; }
    }
    output {
      leaf result {
        type enumeration {
          enum updated;
          enum unchanged;
          enum changed-refused;
          enum failed;
        }
      }
      leaf fingerprint { type string; }
      leaf previous-fingerprint { type string; }
      leaf info { type string; }
    }
  }

  rpc devices-fetch-host-keys {
    input {
      leaf-list device { type string; }
      leaf replace { type boolean; default false; }
      leaf max-parallel {
        type uint16 { range "1..64"; }
        default 16;
      }
    }
    output {
      list fetch-result {
        key device;
        leaf device { type string; }
        leaf result {
          type enumeration {
            enum updated;
            enum unchanged;
            enum changed-refused;
            enum failed;
          }
        }
        leaf fingerprint { type string; }
        leaf previous-fingerprint { type string; }
        leaf info { type string; }
      }
    }
  }

  rpc authgroup-upsert {
    input {
      leaf name { type string; mandatory true; }
      leaf umap-user { type string; }
      leaf remote-name { type string; mandatory true; }
      leaf remote-password { type string; }
      leaf remote-secondary-password { type string; }
      leaf ssh-private-key { type string; }
      leaf ssh-passphrase { type string; }
    }
    output {
      leaf name { type string; }
      leaf commit { type uint64; }
      leaf ssh-key-fingerprint { type string; }
    }
  }

  rpc authgroup-delete {
    input {
      leaf name { type string; mandatory true; }
      leaf force { type boolean; default false; }
    }
    output {
      leaf deleted { type boolean; }
      leaf commit { type uint64; }
    }
  }

  rpc authgroup-list {
    output {
      list group {
        key name;
        leaf name { type string; }
        leaf default-remote-name { type string; }
        leaf default-has-password { type boolean; }
        leaf default-has-ssh-key { type boolean; }
        leaf default-ssh-key-algorithm { type string; }
        leaf default-ssh-key-fingerprint { type string; }
        leaf-list umap-users { type string; }
      }
    }
  }

  rpc device-set-authgroup {
    input {
      leaf device { type string; mandatory true; }
      leaf authgroup { type string; mandatory true; }
    }
    output {
      leaf commit { type uint64; }
    }
  }
}"#;

/// Embedded YANG module for the transactional F3 Resource Manager (`id-allocator` and
/// `ipaddress-allocator` pools, operational telemetry, and administrative RPCs).
pub const NOS_RESOURCE_MANAGER_MODULE: &str = r#"module nos-resource-manager {
  yang-version 1.1;
  namespace "urn:nos:resource-manager";
  prefix nrm;

  container resource-pools {
    list id-pool {
      key "name";
      leaf name {
        type string {
          length "1..128";
        }
      }
      leaf description {
        type string;
      }
      leaf strategy {
        type enumeration {
          enum first-fit;
          enum round-robin;
        }
        default first-fit;
      }
      leaf shrink-policy {
        type enumeration {
          enum reject;
          enum drain;
        }
        default reject;
      }
      list range {
        key "start end";
        min-elements 1;
        leaf start {
          type uint64;
        }
        leaf end {
          type uint64;
        }
      }
      list exclude {
        key "start end";
        leaf start {
          type uint64;
        }
        leaf end {
          type uint64;
        }
      }
    }

    list ip-pool {
      key "name";
      leaf name {
        type string {
          length "1..128";
        }
      }
      leaf description {
        type string;
      }
      leaf family {
        type enumeration {
          enum ipv4;
          enum ipv6;
        }
        mandatory true;
      }
      leaf shrink-policy {
        type enumeration {
          enum reject;
          enum drain;
        }
        default reject;
      }
      leaf-list subnet {
        type string;
        min-elements 1;
      }
      leaf-list exclude {
        type string;
      }
    }
  }

  container resource-pools-state {
    config false;
    list id-pool {
      key "name";
      leaf name {
        type string;
      }
      leaf strategy {
        type string;
      }
      leaf shrink-policy {
        type string;
      }
      leaf total-capacity {
        type string;
      }
      leaf available-count {
        type string;
      }
      leaf allocated-count {
        type uint64;
      }
      leaf draining-count {
        type uint64;
      }
      leaf utilization-percent {
        type uint8;
      }
      leaf-list free-range {
        type string;
      }
      list allocation {
        key "allocation-id";
        leaf allocation-id {
          type string;
        }
        leaf value {
          type uint64;
        }
        leaf owner-service {
          type string;
        }
        leaf status {
          type enumeration {
            enum active;
            enum draining;
          }
        }
      }
    }

    list ip-pool {
      key "name";
      leaf name {
        type string;
      }
      leaf family {
        type string;
      }
      leaf shrink-policy {
        type string;
      }
      leaf total-capacity {
        type string;
      }
      leaf available-count {
        type string;
      }
      leaf allocated-count {
        type uint64;
      }
      leaf draining-count {
        type uint64;
      }
      leaf utilization-percent {
        type uint8;
      }
      leaf-list free-block {
        type string;
      }
      list allocation {
        key "allocation-id";
        leaf allocation-id {
          type string;
        }
        leaf prefix {
          type string;
        }
        leaf owner-service {
          type string;
        }
        leaf status {
          type enumeration {
            enum active;
            enum draining;
          }
        }
      }
    }
  }

  rpc allocate-id {
    input {
      leaf pool {
        type string;
        mandatory true;
      }
      leaf allocation-id {
        type string;
        mandatory true;
      }
      leaf requested-id {
        type uint64;
      }
    }
    output {
      leaf value {
        type uint64;
      }
    }
  }

  rpc allocate-ip {
    input {
      leaf pool {
        type string;
        mandatory true;
      }
      leaf allocation-id {
        type string;
        mandatory true;
      }
      leaf prefix-length {
        type uint8;
        mandatory true;
      }
      leaf requested-prefix {
        type string;
      }
    }
    output {
      leaf prefix {
        type string;
      }
    }
  }

  rpc release-allocation {
    input {
      leaf pool-type {
        type enumeration {
          enum id;
          enum ip;
        }
        mandatory true;
      }
      leaf pool {
        type string;
        mandatory true;
      }
      leaf allocation-id {
        type string;
        mandatory true;
      }
    }
    output {
      leaf released {
        type boolean;
      }
    }
  }
}"#;

/// Project-owned operational state and administrative RPC model for Raft HA clusters.
pub const NOS_CLUSTER_MODULE: &str = r#"module nos-cluster {
  yang-version 1.1;
  namespace "urn:nos:cluster";
  prefix ncl;

  container cluster-state {
    config false;
    leaf node-id { type uint64; }
    leaf role { type string; }
    leaf term { type uint64; }
    leaf leader-id { type uint64; }
    leaf leader-address { type string; }
    leaf quorum { type boolean; }
    leaf read-only { type boolean; }
    leaf last-applied-commit { type uint64; }
    leaf active-protocol { type uint16; }
    list member {
      key "id";
      leaf id { type uint64; }
      leaf address { type string; }
      leaf role { type string; }
      leaf log-state { type string; }
      leaf lag-entries { type uint64; }
      leaf reachable { type boolean; }
    }
  }

  rpc cluster-transfer-leadership {
    input {
      leaf target-node-id { type uint64; }
    }
    output {
      leaf result { type string; }
    }
  }

  rpc cluster-set-read-only {
    input {
      leaf enabled { type boolean; mandatory true; }
    }
    output {
      leaf result { type string; }
    }
  }

  rpc cluster-add-node {
    input {
      leaf node-id { type uint64; mandatory true; }
      leaf address { type string; mandatory true; }
    }
    output {
      leaf result { type string; }
    }
  }

  rpc cluster-remove-node {
    input {
      leaf node-id { type uint64; mandatory true; }
    }
    output {
      leaf result { type string; }
    }
  }
}"#;

/// The YANG files of one loaded package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageYang {
    /// Name of the package.
    pub package: String,
    /// Its `src/yang/*.yang` files, sorted by file name.
    pub files: Vec<PathBuf>,
}

/// The schema to serve and the packages whose models were left out of it.
pub struct ServerSchema {
    /// The compiled schema.
    pub schema: YangContext,
    /// `(package, reason)` of every package left out because its models do not compile.
    pub refused: Vec<(String, String)>,
    /// Names of the modules that the accepted packages add to the schema (the ones to announce).
    pub package_modules: Vec<String>,
}

fn compile(
    ncs: Option<&NcsModelSource>,
    files: &[PathBuf],
    extra_modules: &[String],
) -> anyhow::Result<YangContext> {
    let mut builder = ContextBuilder::new();
    if let Some(source) = ncs {
        builder = source.clone().add_to_builder(builder)?;
    }
    for file in files {
        builder = builder
            .add_file(file)
            .with_context(|| format!("module YANG {}", file.display()))?;
    }
    for module in extra_modules {
        builder = builder.add_module_text(module, FormatSource::Yang)?;
    }
    Ok(builder
        .add_module_text(NOS_KICKERS_MODULE, FormatSource::Yang)?
        .add_module_text(NOS_RESOURCE_MANAGER_MODULE, FormatSource::Yang)?
        .add_module_text(NOS_CLUSTER_MODULE, FormatSource::Yang)?
        .add_module_text(NOS_SERVER_MODULE, FormatSource::Yang)?
        .add_module_text(NOS_ONBOARDING_MODULE, FormatSource::Yang)?
        .compile()?)
}

fn valid_yang_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn ned_identity_module_text(module_name: &str, namespace: &str, identity_name: &str) -> String {
    let escaped_ns = namespace.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "module {module_name} {{ yang-version 1.1; namespace \"{escaped_ns}\"; prefix {module_name}; import tailf-ncs-ned {{ prefix ned; }} identity {identity_name} {{ base ned:netconf-ned-id; }} }}"
    )
}

/// Generates synthesized identity-only YANG module texts for each NETCONF NED identity whose
/// namespace is not yet present in `existing`. Shared by server schema and per-package service
/// schema compilation so `/tailf-ncs:devices/device/device-type/netconf/ned-id` validates
/// identically in both trees.
pub fn synthesize_ned_identity_modules(
    existing: &YangContext,
    ned_identities: &[nos_compat::meta_package::NedIdentity],
) -> Vec<(String, String)> {
    if existing.module_ref("tailf-ncs-ned").is_none() {
        return Vec::new();
    }
    let mut used_namespaces: HashSet<String> = existing
        .modules_ref()
        .iter()
        .map(|module| module.namespace.clone())
        .collect();
    let mut used_names: HashSet<String> = existing
        .modules_ref()
        .iter()
        .map(|module| module.name.clone())
        .collect();
    let mut modules = Vec::new();
    for (index, identity) in ned_identities.iter().enumerate() {
        if !valid_yang_identifier(&identity.name)
            || !used_namespaces.insert(identity.namespace.clone())
        {
            continue;
        }
        let module_name = if used_names.insert(identity.name.clone()) {
            identity.name.clone()
        } else {
            let mut candidate_name = format!("{}-ned-{}", identity.name, index + 1);
            while !used_names.insert(candidate_name.clone()) {
                candidate_name.push('x');
            }
            candidate_name
        };
        let text = ned_identity_module_text(&module_name, &identity.namespace, &identity.name);
        modules.push((identity.to_string(), text));
    }
    modules
}

fn read_text(file: &Path) -> Option<String> {
    std::fs::read_to_string(file).ok()
}

/// Builds the served schema.
///
/// Input: the optional `ncs` models and the YANG files of the loaded packages, in loading order.
/// A file whose text is identical to one already taken (the same helper module shipped by two
/// packages) is taken once.
/// Output: the schema and the packages left out.
/// Errors: only the part without any package fails (the `ncs` models or the `nos-server` module).
///
/// ```
/// # fn main() -> anyhow::Result<()> {
/// let served = nos_server::server_schema::build(None, &[])?;
/// assert!(served.schema.module_ref("nos-server").is_some());
/// assert!(served.refused.is_empty());
/// # Ok(()) }
/// ```
pub fn build(
    ncs: Option<&NcsModelSource>,
    packages: &[PackageYang],
) -> anyhow::Result<ServerSchema> {
    build_with_ned_identities(ncs, packages, &[])
}

/// Builds the served schema, including synthesized identity-only YANG modules for the loaded
/// NETCONF NED identities when `tailf-ncs-ned` is present in the schema.
pub fn build_with_ned_identities(
    ncs: Option<&NcsModelSource>,
    packages: &[PackageYang],
    ned_identities: &[nos_compat::meta_package::NedIdentity],
) -> anyhow::Result<ServerSchema> {
    let mut schema = compile(ncs, &[], &[])?;
    let base: HashSet<String> = schema
        .modules_ref()
        .iter()
        .map(|module| module.name.clone())
        .collect();
    let mut accepted: Vec<PathBuf> = Vec::new();
    let mut texts: HashSet<String> = accepted.iter().filter_map(|f| read_text(f)).collect();
    let mut refused = Vec::new();
    for package in packages {
        if package.files.is_empty() {
            continue;
        }
        let mut candidate = accepted.clone();
        let mut new_texts = Vec::new();
        for file in &package.files {
            match read_text(file) {
                Some(text) if texts.contains(&text) || new_texts.contains(&text) => {}
                Some(text) => {
                    new_texts.push(text);
                    candidate.push(file.clone());
                }
                None => candidate.push(file.clone()),
            }
        }
        match compile(ncs, &candidate, &[]) {
            Ok(compiled) => {
                schema = compiled;
                accepted = candidate;
                texts.extend(new_texts);
            }
            Err(error) => refused.push((package.package.clone(), format!("{error:#}"))),
        }
    }
    let mut extra_modules = Vec::new();
    for (label, text) in synthesize_ned_identity_modules(&schema, ned_identities) {
        let mut next = extra_modules.clone();
        next.push(text);
        match compile(ncs, &accepted, &next) {
            Ok(compiled) => {
                schema = compiled;
                extra_modules = next;
            }
            Err(error) => {
                refused.push((label, format!("{error:#}")));
            }
        }
    }
    let mut package_modules: Vec<String> = schema
        .modules_ref()
        .iter()
        .filter(|module| module.implemented && !base.contains(&module.name))
        .map(|module| module.name.clone())
        .collect();
    if schema.module_ref("tailf-kicker").is_some() {
        package_modules.push("tailf-kicker".to_owned());
    }
    Ok(ServerSchema {
        schema,
        refused,
        package_modules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct TemplateSchemas(Arc<YangContext>);

    impl nos_services::template::evaluation::SchemasProvider for TemplateSchemas {
        fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
            Some(Arc::clone(&self.0))
        }

        fn profile(&self, _device: &str) -> Option<String> {
            None
        }

        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    #[test]
    fn build_with_ned_identities_loads_multiple_versions_and_projects_inventory() {
        let ncs = NcsModelSource::embedded();
        let ids = vec![
            nos_compat::meta_package::NedIdentity::new(
                "http://tail-f.com/ns/ned-id/x-nc-1.0",
                "x-nc-1.0",
            ),
            nos_compat::meta_package::NedIdentity::new(
                "http://tail-f.com/ns/ned-id/x-nc-2.0",
                "x-nc-2.0",
            ),
        ];
        let served = build_with_ned_identities(Some(&ncs), &[], &ids).expect("server schema built");
        assert!(served.refused.is_empty(), "{:?}", served.refused);
        assert!(served.schema.module_ref("x-nc-1.0").is_some());
        assert!(served.schema.module_ref("x-nc-2.0").is_some());

        let schema = Arc::new(served.schema);
        let lines = vec![
            nos_compat::ncs_models::InventoryLine {
                name: "r1".to_owned(),
                address: "127.0.0.1".to_owned(),
                port: 830,
                profile: "nos-ned-id-default".to_owned(),
            },
            nos_compat::ncs_models::InventoryLine {
                name: "r2".to_owned(),
                address: "127.0.0.1".to_owned(),
                port: 831,
                profile: "nos-ned-id-default".to_owned(),
            },
        ];
        let ned_ids = BTreeMap::from([
            (
                "r1".to_owned(),
                "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0".to_owned(),
            ),
            (
                "r2".to_owned(),
                "http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0".to_owned(),
            ),
        ]);
        let tree =
            nos_compat::ncs_models::project_inventory_with_ned_ids(&schema, &lines, &ned_ids)
                .expect("inventory projected with both ned-ids");
        let p1 = nos_data::path::DataPath::parse(
            "/tailf-ncs:devices/device[name='r1']/device-type/netconf/ned-id",
        )
        .expect("path r1");
        let p2 = nos_data::path::DataPath::parse(
            "/tailf-ncs:devices/device[name='r2']/device-type/netconf/ned-id",
        )
        .expect("path r2");
        assert_eq!(
            tree.obtain(&p1)
                .and_then(|n| n.value())
                .map(|v| v.canonical_form())
                .as_deref(),
            Some("x-nc-1.0:x-nc-1.0")
        );
        assert_eq!(
            tree.obtain(&p2)
                .and_then(|n| n.value())
                .map(|v| v.canonical_form())
                .as_deref(),
            Some("x-nc-2.0:x-nc-2.0")
        );
    }

    #[test]
    fn server_schema_exposes_kicker_configuration_for_all_northbound_interfaces() {
        let ncs = NcsModelSource::embedded();
        let served = build(Some(&ncs), &[]).expect("server schema built");
        assert!(
            served
                .package_modules
                .iter()
                .any(|module| module == "tailf-kicker")
        );
        let module = served
            .schema
            .module_ref("nos-kickers")
            .expect("kicker model is served");
        let text = served
            .schema
            .module_yang(&module.name)
            .expect("kicker source is retained");
        for node in [
            "data-kicker",
            "notification-kicker",
            "monitor",
            "trigger-expr",
            "trigger-type",
            "kick-node",
            "action-name",
            "selector-expr",
            "trigger-on-delete",
        ] {
            assert!(text.contains(node), "missing kicker node {node}");
        }
    }

    #[test]
    fn server_schema_decodes_kickers_written_with_compatibility_names() {
        let ncs = NcsModelSource::embedded();
        let served = build(Some(&ncs), &[]).expect("server schema built");
        let tree = nos_data::codec_xml::decoder_xml(
            &std::sync::Arc::new(served.schema),
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <kickers xmlns="http://tail-f.com/ns/kicker">
                <data-kicker><id>from-template</id><monitor>/kt:root</monitor><trigger-expr>true()</trigger-expr><kick-node>/kt:root</kick-node><action-name>run-data</action-name></data-kicker>
                <notification-kicker><id>from-notification</id><selector-expr>/nt:changed[severity='critical']</selector-expr><kick-node>/kt:root</kick-node><action-name>run-event</action-name></notification-kicker>
              </kickers>
              <kickers xmlns="urn:nos:kickers">
                <data-kicker><id>from-template</id><monitor>/kt:root</monitor><trigger-expr>false()</trigger-expr><kick-node>/kt:root</kick-node><action-name>duplicate-data</action-name></data-kicker>
                <notification-kicker><id>from-notification</id><selector-expr>/nt:changed</selector-expr><kick-node>/kt:root</kick-node><action-name>duplicate-event</action-name></notification-kicker>
              </kickers>
            </data>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("compatibility kicker template decoded");

        let data = crate::kickers::configured_data_kickers(&tree).expect("data kickers read");
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].id, "from-template");
        assert_eq!(data[0].action_name, "duplicate-data");
        let notification = crate::kickers::configured_notification_kickers(&tree)
            .expect("notification kickers read");
        assert_eq!(notification.len(), 1);
        assert_eq!(notification[0].id, "from-notification");
        assert_eq!(notification[0].action_name, "duplicate-event");
    }

    #[test]
    fn package_template_can_create_compatibility_kickers() {
        let ncs = NcsModelSource::embedded();
        let served = build(Some(&ncs), &[]).expect("server schema built");
        let schema = Arc::new(served.schema);
        let data = nos_data::tree::DataTree::new(Arc::clone(&schema));
        let template = nos_services::template::Template::parse(
            "kicker-setup",
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
              <devices><device><name>r1</name><config>
                <kickers xmlns="http://tail-f.com/ns/kicker">
                  <data-kicker><id>data-from-template</id><monitor>/kt:root</monitor><trigger-expr>true()</trigger-expr><kick-node>/kt:root</kick-node><action-name>run-data</action-name></data-kicker>
                  <notification-kicker><id>event-from-template</id><selector-expr>/nt:changed[severity='critical']</selector-expr><kick-node>/kt:root</kick-node><action-name>run-event</action-name></notification-kicker>
                </kickers>
              </config></device></devices>
            </config-template>"#,
        )
        .expect("template parsed");
        let providers: Arc<dyn nos_services::template::evaluation::SchemasProvider> =
            Arc::new(TemplateSchemas(Arc::clone(&schema)));
        let context = nos_services::template::evaluation::TemplateContext::new(
            &data,
            nos_data::path::DataPath::root(),
            providers,
        );
        let effects = template.apply(&context).expect("template applied");

        assert!(effects.effects().iter().any(|effect| {
            effect
                .path
                .to_string()
                .starts_with("/tailf-kicker:kickers/data-kicker[id='data-from-template']")
        }));
        assert!(effects.effects().iter().any(|effect| {
            effect
                .path
                .to_string()
                .starts_with("/tailf-kicker:kickers/notification-kicker[id='event-from-template']")
        }));
    }

    #[test]
    fn server_schema_exposes_service_day2_rpcs() {
        use nos_yang::schema::NodeKind;
        let ncs = NcsModelSource::embedded();
        let served = build(Some(&ncs), &[]).expect("server schema built");
        for (rpc_path, expected_outputs) in [
            ("/nos-server:service-check-sync", &["in-sync", "detail"][..]),
            ("/nos-server:service-redeploy", &["result"][..]),
            ("/nos-server:service-undeploy", &["result"][..]),
            (
                "/nos-server:service-get-modifications",
                &["modifications"][..],
            ),
        ] {
            let rpc = served.schema.node(rpc_path).expect("RPC node exists");
            assert_eq!(rpc.kind(), NodeKind::Rpc);
            let input = rpc
                .children()
                .into_iter()
                .find(|c| c.kind() == NodeKind::Entry)
                .expect("RPC input exists");
            let input_names: Vec<_> = input
                .children()
                .into_iter()
                .map(|c| c.name().to_owned())
                .collect();
            assert!(
                input_names.iter().any(|n| n == "point"),
                "{rpc_path}: {input_names:?}"
            );
            assert!(
                input_names.iter().any(|n| n == "key"),
                "{rpc_path}: {input_names:?}"
            );
            let output = rpc
                .children()
                .into_iter()
                .find(|c| c.kind() == NodeKind::Output)
                .expect("RPC output exists");
            let output_names: Vec<_> = output
                .children()
                .into_iter()
                .map(|c| c.name().to_owned())
                .collect();
            for leaf in expected_outputs {
                assert!(
                    output_names.iter().any(|n| n == leaf),
                    "{rpc_path} missing output leaf {leaf}: {output_names:?}"
                );
            }
        }
        assert_eq!(
            served
                .schema
                .node("/nos-server:commit-queue-list")
                .expect("commit-queue-list rpc")
                .kind(),
            NodeKind::Rpc
        );
        assert_eq!(
            served
                .schema
                .node("/nos-server:commit-queue-action")
                .expect("commit-queue-action rpc")
                .kind(),
            NodeKind::Rpc
        );
    }
}
