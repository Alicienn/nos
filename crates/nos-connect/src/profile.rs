//! Declarative device profiles: models, write settings, recognition.
//!
//! The brief excludes any Cisco NED: a NETCONF device is driven with the generic
//! connector and a **declarative profile** (a YAML file, not code). A profile states:
//!
//! - **who** the device is (brand, family, tested versions,
//!   support level) and how to recognize it from its `<hello>`;
//! - **which models** to take (starting modules,
//!   inclusion and exclusion patterns, features);
//! - **how to write** (target datastore, lock, `validate`, delete operation);
//! - **how to read** (configuration roots, default-value mode).
//!
//! M4 and M5 only use [`EffectiveSettings`], computed by
//! [`DeviceProfile::effective_settings`] from the profile **and** the capabilities actually
//! advertised. A profile never contains any secret.
//!
//! # YAML format
//!
//! Unknown fields are refused. Required fields: `name`, `brand`, `model`, `family`, `support_level`,
//! `recognition` (non-empty), `modules.departure` (non-empty), `target_datastore`, `read_filters`
//! (non-empty).
//!
//! ```yaml
//! # Profile of an invented device (no real brand).
//! nom: exemple-routeur            # unique identifier; used as the folder name and as `Device.profile`
//! marque: exemple
//! modele: routeur-x1000             # model or simulator (e.g. `SR OS` for SR OS)
//! famille: routeur-x
//! versions_logiciel: ["1.2", "1.3"]       # tested versions (informative), default []
//! niveau_support: communautaire           # certifie | simulateur | communautaire
//! reconnaissance:                         # every pattern must match a capability of the <hello>
//!   - "urn:example:conf*"                 # `*` = any sequence of characters
//!   - "urn:ietf:params:netconf:capability:candidate:1.0"
//! modules:
//!   source: get-schema                    # only value allowed in J1 (default: get-schema)
//!   depart: ["example-conf"]              # initially implemented modules (patterns)
//!   inclure: ["example-*"]                # other implemented modules to keep (patterns), default []
//!   exclure: ["example-debug"]            # modules to remove (patterns), takes precedence, default []
//! fonctionnalites:                        # replaces the advertised list for these modules, default {}
//!   example-conf: ["ipv6", "vlan"]
//! datastore_cible: candidate              # running | candidate
//! verrouiller: true                       # lock on the target before editing (default true)
//! valider_avant_commit: true              # validate if the device advertises it (default true)
//! suppression: delete                     # delete | remove (default delete)
//! operation_par_defaut: merge             # merge | replace | none (default merge): `default-operation`
//! mode_defauts: ~                         # report-all | trim | explicit | report-all-tagged ;
//!                                         # absent = the one advertised by the device
//! filtres_lecture:                        # configuration roots read (XML subtree filters)
//!   - '<conf xmlns="urn:example:conf"/>'
//! delais:                                 # seconds, default 10 and 60
//!   connexion_s: 10
//!   reponse_s: 60
//! ```
//!
//! The Nokia SR OS profile itself (`profiles/nokia-sros/`) is provided by this package.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_connect::netconf_client::Capabilities;
//! use nos_connect::profile::DeviceProfile;
//! # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
//! let profile = DeviceProfile::do_load(Path::new("profiles/example-router"))?;
//! # let capabilities = Capabilities::default();
//! if profile.recognizes(&capabilities) {
//!     let settings = profile.effective_settings(&capabilities)?;
//!     println!("target : {:?}", settings.target);
//! }
//! # Ok(()) }
//! ```
//!
//! Both [`DeviceProfile::from_yaml`] and the file-based
//! [`DeviceProfile::do_load`] entry point limit profile input to 1 MiB and enforce limits on
//! the expanded YAML content.
//!
//! # Extended format (J5, WP501 contract)
//!
//! The J1 format above remains **valid without change** (the Nokia SR OS profile is not touched).
//! J5 adds **optional** sections; an absent section keeps the J1 value. Unknown fields:
//! always refused. Only one models section exists: `modules` (J1); `source` accepts there
//! `get-schema`, `repository-git` and `capabilities-gnmi`.
//!
//! ```yaml
//! transport:                       # one transport; or `transports:` = list in priority order
//!   type: gnmi                     # netconf | gnmi | cli
//!   port: 6030
//!   encodage: json_ietf            # only value accepted in J5
//!   origine: openconfig            # openconfig (default) | rfc7951 | native | <text>
//!   chemins_lecture: ["/interfaces", "/network-instances"]   # required for gnmi
//!   modeles_requis: ["openconfig-interfaces"]
//!   reconnaissance: ["openconfig-interfaces"]
//! modules:
//!   source: capacites-gnmi         # or depot-git (with `git_repository`) or get-schema
//!   depart: ["openconfig-interfaces"]
//!   depot_git: { url: "https://exemple.test/modeles.git", revision: "<40 chiffres hexa>", chemins_recherche: ["yang", "yang/extra"] }
//! strategie_ecriture:
//!   type: set-gnmi                 # candidate-commit | running-direct | set-gnmi
//!   commit_confirme: { delai_s: 60, persist: false }   # candidate-commit only
//! particularites:
//!   motifs_sensibles: ["/system/aaa/*"]        # values masked in plans and logs
//!   espaces_de_noms: { "mon-module": "urn:exemple:mon-module" }
//!   ordre_listes: [{ chemin: "/interfaces/interface", ordre: systeme }]   # utilisateur | systeme
//!   operations_non_supportees: [creation]      # remplacement | creation | retrait | insertion
//! openconfig:
//!   modules: ["openconfig-interfaces", "openconfig-vlan"]
//!   deviations:
//!     - { fonction: vlan, chemin: "/vlans/vlan/config/name", action: { type: ignorer }, explication: "not accepted" }
//! kit_conformite:
//!   fragments: ["fragments/interface.yaml"]
//! ```
//!
//! Consistency rules: `recognition`, `read_filters` and `target_datastore` are required
//! only for NETCONF; `transport` absent = NETCONF port 830; `write_strategy` absent = deduced from
//! `target_datastore`; `set-gnmi` requires a gNMI transport and refuses `target_datastore`. See
//! [`DeviceProfile::validate_structure`].

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_data::tree::IdDatastore;
use nos_yang::library::{Conformance, ModuleSet};
use serde::Deserialize;

use crate::errors::ConnectionError;
use crate::gnmi::{GnmiCapabilities, GnmiEncoding, GnmiOrigin, GnmiPath};
use crate::netconf_client::Capabilities;

/// Reserved profile name used when a NETCONF driver identity supplies the device schema.
pub const NED_ID_DEFAULT_PROFILE: &str = "nos-ned-id-default";
use crate::netconf_transport::TransportTimeouts;
use crate::openconfig::CurrentFunction;

/// Support level displayed for a device (brief, "Product").
///
/// YAML values: `certifie`, `simulator`, `community`.
///
/// ```
/// use nos_connect::profile::SupportLevel;
/// assert_eq!(SupportLevel::Simulator.label(), "testé sur simulateur");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportLevel {
    /// `certifie`: hardware-validated.
    Certified,
    /// `simulator`: tested on simulator.
    Simulator,
    /// `community`: community, unverified.
    Community,
}

impl SupportLevel {
    /// Displayed label: "hardware-validated", "tested on simulator" or
    /// "community, unverified".
    ///
    /// ```
    /// use nos_connect::profile::SupportLevel;
    /// assert_eq!(SupportLevel::Community.label(), "communautaire non vérifié");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            SupportLevel::Certified => "validé sur matériel",
            SupportLevel::Simulator => "testé sur simulateur",
            SupportLevel::Community => "communautaire non vérifié",
        }
    }
}

/// Where the device's models come from.
///
/// ```
/// use nos_connect::profile::ModelSource;
/// assert_eq!(ModelSource::GetSchema, ModelSource::GetSchema);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelSource {
    /// Downloaded from the device by `get-schema` (RFC 6022). Only source in J1; YAML
    /// `get-schema`.
    GetSchema,
    /// Vendor Git repository at a frozen revision (J5); YAML `repository-git`, with
    /// [`ProfileExtensions::model_repository`] mandatory. No model is ever committed to the project
    /// repository: loading is done in the cache outside the repository.
    GitRepository,
    /// Models announced by `Capabilities` gNMI (J5); YAML `capabilities-gnmi`. Only the gNMI transport
    /// admits it. Capabilities only gives **names**: the YANG text comes from the repository or the cache.
    GnmiCapabilities,
    /// Models shipped in the `yang/` folder of the adapter package; YAML `adapter`. Only the
    /// `adapter` transport admits it, and the `adapter` transport requires it.
    Adapter,
    /// Local directory of `.yang` / `.yin` files (offline / air-gapped); YAML `local-dir`.
    /// Requires [`ProfileExtensions::local_models`].
    LocalDir,
}

/// Module selection (patterns with `*`, see [`matches_pattern`]).
///
/// ```
/// use nos_connect::profile::{SelectionModules, ModelSource};
/// let s = SelectionModules {
///     source: ModelSource::GetSchema,
///     departure: vec!["example-conf".to_owned()],
///     include: Vec::new(),
///     exclude: Vec::new(),
/// };
/// assert_eq!(s.departure.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionModules {
    /// Model source.
    pub source: ModelSource,
    /// Initially implemented modules: must exist in the device's set.
    pub departure: Vec<String>,
    /// Other implemented modules to keep.
    pub include: Vec<String>,
    /// Modules to remove; takes precedence over `departure` and `include`.
    pub exclude: Vec<String>,
}

/// Declarative profile of a device.
///
/// See the YAML format in the module documentation. `PartialEq` compares all fields.
///
/// ```
/// use nos_connect::profile::DeviceProfile;
/// # fn example(yaml: &str) -> Result<(), nos_connect::errors::ConnectionError> {
/// let p = DeviceProfile::from_yaml(yaml)?;
/// assert!(!p.name.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceProfile {
    /// Unique identifier of the profile (`nokia-sros`).
    pub name: String,
    /// Vendor (`nokia`).
    pub brand: String,
    /// Device or simulator model (`SR OS` for the Nokia SR OS profile). Informational;
    /// mandatory in the YAML.
    pub model: String,
    /// Product family (`sros`).
    pub family: String,
    /// Software versions tested (informational).
    pub software_versions: Vec<String>,
    /// Support level displayed.
    pub support_level: SupportLevel,
    /// Patterns that must **all** match at least one capability of the `<hello>`.
    pub recognition: Vec<String>,
    /// Module selection.
    pub modules: SelectionModules,
    /// Features to enable per module (key: exact module name). When a module in the set
    /// has an entry here, the list **replaces** the one announced by the device.
    pub features: BTreeMap<String, Vec<String>>,
    /// Datastore to write to: `Running` or `Candidate`.
    pub target_datastore: IdDatastore,
    /// Take the target's lock before editing.
    pub acquire_lock: bool,
    /// Validate before applying (if the device announces `:validate`).
    pub validate_before_commit: bool,
    /// Operation used for the deletions sent.
    pub deletion: Deletion,
    /// `default-operation` of `edit-config` (`merge`, `replace`, `none`). Default: `Merge`
    /// (`merge`). YAML: `default_operation`.
    pub default_operation: DefaultOperation,
    /// Default-values mode imposed by the profile; `None`: that of the device.
    pub defaults_mode: Option<DefaultMode>,
    /// Configuration roots to read, each one a complete XML subtree filter.
    pub read_filters: Vec<String>,
    /// Reject elements returned by the device that are absent from the selected schema.
    /// Disabled by default so a device newer than its NETCONF NED remains readable.
    pub strict_read_schema: bool,
    /// Transport timeouts.
    pub timeouts: TransportTimeouts,
    /// J5 extensions (transport, write strategy, quirks, OpenConfig, kit). For a
    /// profile in J1 format: [`ProfileExtensions::by_default_j1`].
    pub extensions: ProfileExtensions,
}

/// Settings computed from a profile and the announced capabilities: this is all that M4 and M5
/// know about a profile.
///
/// ```
/// use nos_connect::profile::EffectiveSettings;
/// # fn example(r: &EffectiveSettings) -> bool { r.acquire_lock }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveSettings {
    /// Datastore to write to.
    pub target: IdDatastore,
    /// Take the target's lock.
    pub acquire_lock: bool,
    /// Validate before applying: true if the profile wants it **and** `:validate` is announced.
    pub validate: bool,
    /// Operation for deletions.
    pub deletion: Deletion,
    /// `default-operation` to write in the `edit-config`: M4 places it in
    /// `OptionsEdition::default_operation` (`Some(value)`, so it is written in the request).
    pub default_operation: DefaultOperation,
    /// Default-values mode: that of the profile if forced, otherwise the announced base mode
    /// (`with-defaults`), otherwise `Explicit`.
    pub defaults_mode: DefaultMode,
    /// Read filters (copy of those of the profile).
    pub read_filters: Vec<String>,
    /// Reject elements returned by the device that are absent from the selected schema.
    pub strict_read_schema: bool,
}

/// Transport of a device (J5): tagged union by `type`. The order of the list
/// [`ProfileExtensions::transports`] is the **priority**: the first one is the primary.
///
/// ```
/// use nos_connect::profile::{NetconfParameters, ProfileTransport};
/// let t = ProfileTransport::Netconf(NetconfParameters::by_default());
/// assert_eq!(t.name(), "netconf");
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ProfileTransport {
    /// NETCONF over SSH.
    Netconf(NetconfParameters),
    /// gNMI over TLS.
    Gnmi(GnmiProfileParameters),
    /// Command line, through a plugin.
    Cli(CliProfileParameters),
    /// External adapter package; it must be the only transport of the profile.
    Adapter(ProfileAdapterSettings),
}

impl ProfileTransport {
    /// YAML name of the transport: `netconf`, `gnmi`, `cli` or `adapter`.
    ///
    /// ```
    /// use nos_connect::profile::{NetconfParameters, ProfileTransport};
    /// assert_eq!(ProfileTransport::Netconf(NetconfParameters::by_default()).name(), "netconf");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            ProfileTransport::Netconf(_) => "netconf",
            ProfileTransport::Gnmi(_) => "gnmi",
            ProfileTransport::Cli(_) => "cli",
            ProfileTransport::Adapter(_) => "adapter",
        }
    }
}

/// NETCONF parameters of the profile. The secrets and the host key are those of the inventory (M5), never
/// of the profile.
///
/// ```
/// use nos_connect::profile::NetconfParameters;
/// assert_eq!(NetconfParameters::by_default().port, 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetconfParameters {
    /// SSH port (830 by default, RFC 6242).
    pub port: u16,
}

impl NetconfParameters {
    /// J1 values: port 830.
    ///
    /// ```
    /// use nos_connect::profile::NetconfParameters;
    /// assert_eq!(NetconfParameters::by_default().port, 830);
    /// ```
    pub fn by_default() -> NetconfParameters {
        NetconfParameters { port: 830 }
    }
}

/// gNMI parameters of the profile (YAML `transport` with `type: gnmi`).
///
/// Neither certificate, nor fingerprint, nor password: they come from the inventory (M5) and from the
/// environment variables.
///
/// ```
/// use nos_connect::gnmi::{GnmiEncoding, GnmiOrigin};
/// use nos_connect::profile::GnmiProfileParameters;
/// let p = GnmiProfileParameters {
///     port: 6030,
///     encoding: GnmiEncoding::JsonIetf,
///     origin: GnmiOrigin::Openconfig,
///     read_paths: vec!["/interfaces".to_owned()],
///     required_models: vec!["openconfig-interfaces".to_owned()],
///     recognition: Vec::new(),
///     target: None,
/// };
/// assert_eq!(p.port, 6030);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiProfileParameters {
    /// gRPC port (6030 for Arista EOS; 9339 by default).
    pub port: u16,
    /// Encoding required at connection: `json_ietf` only in J5 (`json` is rejected by validation).
    pub encoding: GnmiEncoding,
    /// Origin written in each path: `openconfig` (default), `rfc7951`, `native` or another
    /// text.
    pub origin: GnmiOrigin,
    /// Configuration roots read, in gNMI text (`/interfaces`); **at least one**.
    pub read_paths: Vec<String>,
    /// Module patterns that must be announced by `Capabilities` (`openconfig-*`).
    pub required_models: Vec<String>,
    /// Recognition patterns: all must match an announced model name (equivalent of the
    /// `<hello>` NETCONF); empty = never recognized automatically.
    pub recognition: Vec<String>,
    /// `target` of the prefix, or `None`.
    pub target: Option<String>,
}

/// CLI parameters of the profile (YAML `transport` with `type: cli`).
///
/// ```
/// use nos_connect::profile::CliProfileParameters;
/// let p = CliProfileParameters { plugin: "exemple-cli".to_owned(), port: 22 };
/// assert_eq!(p.port, 22);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliProfileParameters {
    /// Plugin name, as registered in `CliPluginRegistry`.
    pub plugin: String,
    /// SSH port (22 by default).
    pub port: u16,
}

/// Adapter parameters of the profile (YAML `transport` with `type: adapter`).
///
/// The profile names the adapter package and its settings. It never holds a secret:
/// `credential_refs` maps a credential name to the **name** of an environment variable.
///
/// ```
/// use std::collections::BTreeMap;
/// use nos_connect::profile::ProfileAdapterSettings;
/// let p = ProfileAdapterSettings {
///     package: "example-adapter".to_owned(),
///     port: Some(161),
///     settings: serde_json::json!({ "timeout_s": 5 }),
///     credential_refs: BTreeMap::new(),
/// };
/// assert_eq!(p.port, Some(161));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileAdapterSettings {
    /// Adapter package name: 1 to 64 characters among letters, digits, `-`, `_` and `.`, starting
    /// with a letter or a digit.
    pub package: String,
    /// Port of the device, when the adapter needs one.
    pub port: Option<u16>,
    /// Free settings for the adapter: a JSON object of at most 64 KiB and 16 nested levels. Keys that
    /// look like secrets are refused at the first level.
    pub settings: serde_json::Value,
    /// Credential name to environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub credential_refs: BTreeMap<String, String>,
}

/// Maximum serialized size of the adapter `settings`.
const ADAPTER_SETTINGS_BYTES_MAX: usize = 64 * 1024;
/// Maximum nesting of containers in the adapter `settings`.
const ADAPTER_SETTINGS_DEPTH_MAX: usize = 16;
/// First-level `settings` keys refused because they look like secrets (compared in lower case).
const ADAPTER_SECRET_KEYS: [&str; 8] = [
    "password",
    "passwd",
    "passphrase",
    "community",
    "secret",
    "token",
    "private_key",
    "api_key",
];

/// Confirmed commit requested by the profile (RFC 6241 §8.4.1).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::profile::ConfirmedCommitProfile;
/// let c = ConfirmedCommitProfile { timeout: Duration::from_secs(60), persist: false };
/// assert_eq!(c.timeout.as_secs(), 60);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedCommitProfile {
    /// Confirmation timeout, from 1 to 3,600 seconds (YAML `timeout_s`).
    pub timeout: Duration,
    /// Use a `persist-id` (the confirmation may come from another session).
    pub persist: bool,
}

/// Write strategy (YAML `write_strategy`, field `type`).
///
/// ```
/// use nos_connect::profile::WriteStrategy;
/// assert_ne!(WriteStrategy::RunningDirect, WriteStrategy::SetGnmi);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteStrategy {
    /// `candidate-commit`: lock, `edit-config` on `candidate`, `validate`, `commit`, unlock;
    /// with `confirmed_commit`, `commit` confirmed, then confirmation on the same session.
    CandidateCommit {
        /// Confirmed commit, or `None` for an ordinary commit.
        confirmed_commit: Option<ConfirmedCommitProfile>,
    },
    /// `running-direct`: `edit-config` directly on `running`.
    RunningDirect,
    /// `set-gnmi`: a single `SetRequest` (gNMI transport only).
    SetGnmi,
    /// `adapter`: the adapter package owns the write sequence (adapter transport only).
    Adapter,
}

/// Git repository of models at a frozen revision (YAML `modules.git_repository`).
///
/// ```
/// use nos_connect::profile::ModelsRepository;
/// let d = ModelsRepository { url: "https://exemple.test/modeles.git".to_owned(), revision: "0".repeat(40), search_paths: Vec::new() };
/// assert_eq!(d.revision.len(), 40);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelsRepository {
    /// `https` URL of the repository (the `http`, `file` and `ssh` schemes are rejected).
    pub url: String,
    /// Full commit fingerprint: 40 lowercase hexadecimal digits (no branch nor
    /// tag: a frozen revision).
    pub revision: String,
    /// Model search folders in the repository, **in order** (the first module
    /// found wins); relative paths without `..`, without symbolic links leaving
    /// the repository. Several: OpenConfig models are scattered (`release/models/...`, `third_party/...`).
    pub search_paths: Vec<String>,
}

/// Order of the entries of a list.
///
/// ```
/// use nos_connect::profile::ListOrder;
/// assert_ne!(ListOrder::User, ListOrder::System);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListOrder {
    /// The device keeps the given order (`ordered-by user`).
    User,
    /// The device sorts the entries itself: an order difference is not a drift.
    System,
}

/// List ordering rule.
///
/// ```
/// use nos_connect::profile::{ListOrder, ListOrderRule};
/// let r = ListOrderRule { path: "/interfaces/interface".to_owned(), order: ListOrder::System };
/// assert_eq!(r.order, ListOrder::System);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListOrderRule {
    /// List path (pattern `*` allowed).
    pub path: String,
    /// Order.
    pub order: ListOrder,
}

/// Operation the device cannot perform: M4 rejects a plan that would use it.
///
/// ```
/// use nos_connect::profile::ProfileOperation;
/// assert_ne!(ProfileOperation::Creation, ProfileOperation::Removal);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOperation {
    /// `replace`.
    Replacement,
    /// `create`.
    Creation,
    /// `remove`.
    Removal,
    /// Positioned insertion (`yang:insert`).
    Insertion,
}

/// Device quirks (YAML `quirks`). The `with-defaults` mode stays in
/// `defaults_mode` (J1 format): it is **not** repeated here.
///
/// ```
/// use nos_connect::profile::Quirks;
/// assert!(Quirks::default().unsupported_operations.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quirks {
    /// XML namespace imposed per module (module name to URI), for a
    /// device whose namespaces differ from the YANG (Junos).
    pub namespaces: BTreeMap<String, String>,
    /// List ordering rules.
    pub list_order: Vec<ListOrderRule>,
    /// Unsupported operations.
    pub unsupported_operations: Vec<ProfileOperation>,
    /// Path patterns whose value is sensitive (`*` = any sequence of
    /// characters): masked in the displayed plan, the logs and the
    /// reports (`MaskedValues`). Added to the masking by YANG type.
    pub sensitive_patterns: Vec<String>,
}

/// Action of an OpenConfig deviation.
///
/// ```
/// use nos_connect::profile::ActionDeviation;
/// let a = ActionDeviation::Restrict { min: 1, max: 4094 };
/// assert!(matches!(a, ActionDeviation::Restrict { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionDeviation {
    /// The node is not accepted: it is omitted from the fragment.
    Ignore,
    /// The node goes elsewhere (for example a VLAN attached under `network-instance`): target path.
    Relocate {
        /// Destination path.
        to: String,
    },
    /// The node takes this fixed value (in canonical form).
    Fix {
        /// Value.
        value: String,
    },
    /// The accepted value range is reduced.
    Restrict {
        /// Minimum accepted.
        min: i64,
        /// Maximum accepted.
        max: i64,
    },
}

/// An OpenConfig deviation declared by a profile.
///
/// ```
/// use nos_connect::openconfig::CurrentFunction;
/// use nos_connect::profile::{ActionDeviation, DeviationOpenconfig};
/// let d = DeviationOpenconfig {
///     function: CurrentFunction::Vlan,
///     path: "/vlans/vlan/config/name".to_owned(),
///     action: ActionDeviation::Ignore,
///     explanation: "VLAN name not accepted".to_owned(),
/// };
/// assert_eq!(d.function, CurrentFunction::Vlan);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviationOpenconfig {
    /// Function concerned.
    pub function: CurrentFunction,
    /// Path of the deviated node, in the OpenConfig fragment.
    pub path: String,
    /// What the fragment must do.
    pub action: ActionDeviation,
    /// Why (free text, mandatory: the deviation must justify itself).
    pub explanation: String,
}

/// `openconfig` section: supported modules and deviations.
///
/// ```
/// use nos_connect::profile::OpenconfigParameters;
/// assert!(OpenconfigParameters::default().modules.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenconfigParameters {
    /// Supported OpenConfig modules (exact names).
    pub modules: Vec<String>,
    /// Deviations, in order of application.
    pub deviations: Vec<DeviationOpenconfig>,
}

/// `conformance_kit` section: test fragments that `nos-conformance` applies.
///
/// ```
/// use nos_connect::profile::KitConformance;
/// assert!(KitConformance::default().fragments.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KitConformance {
    /// File paths **relative to the profile folder**, without `..` or absolute path. `do_load`
    /// **canonicalizes** them and refuses any file whose real path leaves the profile folder (symbolic
    /// link, Windows junction), that does not exist, or that is not an ordinary file. The **format** of
    /// a fragment (test configuration YAML) is fixed by the kit contract (WP502), not here.
    pub fragments: Vec<String>,
}

/// Configuration of a local YANG model source (`modules.source: local-dir`).
///
/// ```
/// use nos_connect::profile::LocalModelsDir;
/// let local = LocalModelsDir {
///     paths: vec!["yang".to_owned()],
///     recursive: true,
///     fallback_get_schema: false,
///     checksums_file: None,
///     allow_missing_submodules: false,
/// };
/// assert_eq!(local.paths.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalModelsDir {
    /// Ordered search paths (1 to 16 entries, without `..` or control characters).
    /// A relative path is resolved from the profile folder; an absolute path must
    /// belong to `local_models_roots` configured on the server.
    pub paths: Vec<String>,
    /// Recursive traversal of subdirectories (maximum depth 16). Default: `false`.
    pub recursive: bool,
    /// Allow `<get-schema>` fallback only for modules absent locally. Default: `false`.
    pub fallback_get_schema: bool,
    /// Optional relative path to a SHA-256 manifest (`<hex64>  <relpath>`).
    pub checksums_file: Option<String>,
    /// Tolerate a missing included submodule when not required by the selected subtree. Default: `false`.
    pub allow_missing_submodules: bool,
}

/// Profile format extensions introduced in J5. Everything is optional for a J1-format profile.
///
/// ```
/// use nos_connect::profile::ProfileExtensions;
/// let e = ProfileExtensions::by_default_j1();
/// assert_eq!(e.transports.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileExtensions {
    /// Transports by priority; **never empty**. J1 format: one only, NETCONF port 830.
    pub transports: Vec<ProfileTransport>,
    /// Declared write strategy; `None`: deduced from `target_datastore` (see
    /// [`DeviceProfile::effective_write_strategy`]).
    pub write_strategy: Option<WriteStrategy>,
    /// Model repository (source `repository-git`).
    pub model_repository: Option<ModelsRepository>,
    /// Local directory of YANG models (`modules.source: local-dir`).
    pub local_models: Option<LocalModelsDir>,
    /// Quirks.
    pub quirks: Quirks,
    /// `openconfig` section, or `None`.
    pub openconfig: Option<OpenconfigParameters>,
    /// `conformance_kit` section, or `None`.
    pub conformance_kit: Option<KitConformance>,
}

impl ProfileExtensions {
    /// Values of a J1-format profile: NETCONF port 830, nothing else.
    /// The Nokia SR OS profile produces exactly this (`p02`).
    ///
    /// ```
    /// use nos_connect::profile::ProfileExtensions;
    /// assert!(ProfileExtensions::by_default_j1().openconfig.is_none());
    /// ```
    pub fn by_default_j1() -> ProfileExtensions {
        ProfileExtensions {
            transports: vec![ProfileTransport::Netconf(NetconfParameters::by_default())],
            write_strategy: None,
            model_repository: None,
            local_models: None,
            quirks: Quirks::default(),
            openconfig: None,
            conformance_kit: None,
        }
    }
}

impl Default for ProfileExtensions {
    /// Same as [`ProfileExtensions::by_default_j1`].
    fn default() -> ProfileExtensions {
        ProfileExtensions::by_default_j1()
    }
}

/// Write and read settings of a non-NETCONF
/// profile: the equivalent of [`EffectiveSettings`] for gNMI. [`EffectiveSettings`]
/// does not change (M4 and M5 use it as is).
///
/// ```no_run
/// # fn example(r: &nos_connect::profile::GnmiSettings) -> usize { r.read_paths.len() }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct GnmiSettings {
    /// Effective write strategy (`SetGnmi`).
    pub strategy: WriteStrategy,
    /// Required encoding.
    pub encoding: GnmiEncoding,
    /// Path origin.
    pub origin: GnmiOrigin,
    /// Read paths, already parsed.
    pub read_paths: Vec<GnmiPath>,
    /// Operations that M4 must not use.
    pub unsupported_operations: Vec<ProfileOperation>,
    /// `target` of the prefix.
    pub target: Option<String>,
    /// Profile timeouts.
    pub timeouts: TransportTimeouts,
    /// Sensitive path patterns (`quirks.sensitive_patterns`).
    pub sensitive_patterns: Vec<String>,
}

impl DeviceProfile {
    /// Transports by priority (never empty).
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> usize { p.transports_by_priority().len() }
    /// ```
    pub fn transports_by_priority(&self) -> &[ProfileTransport] {
        &self.extensions.transports
    }

    /// Primary transport: the first one, **the only one used in J5** (only
    /// one model schema active per profile; several transports may be
    /// declared, without automatic fallback). Future fallback rule
    /// (applied by the caller, never silently), **before any write only**
    /// (connection, `Capabilities`, read): after `Network`, `TimeoutExceeded` or `UnsupportedTransport`; **never** after
    /// `InvalidCertificate`, `HostKeyRefused` or `AuthenticationDenied`, **never after sending a `Set` or a commit** (then we
    /// re-read, we do not write through the other transport).
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> &'static str { p.transport_principal().name() }
    /// ```
    pub fn transport_principal(&self) -> &ProfileTransport {
        self.extensions.transports.first().unwrap_or_else(|| {
            // A profile built in Rust may violate the invariant of the YAML parser.
            // The public type keeps the documented guarantee without inventing a transport.
            static DEFAULT: std::sync::OnceLock<ProfileTransport> = std::sync::OnceLock::new();
            DEFAULT.get_or_init(|| ProfileTransport::Netconf(NetconfParameters::by_default()))
        })
    }

    /// gNMI parameters of the profile, if it declares this transport.
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> bool { p.parameters_gnmi().is_some() }
    /// ```
    pub fn parameters_gnmi(&self) -> Option<&GnmiProfileParameters> {
        self.extensions.transports.iter().find_map(|t| match t {
            ProfileTransport::Gnmi(parameters) => Some(parameters),
            _ => None,
        })
    }

    /// Effective write strategy: the declared one; otherwise, deduced from `target_datastore` (`candidate`
    /// gives `CandidateCommit` without confirmed commit, `running` gives `RunningDirect`).
    ///
    /// # Errors
    ///
    /// [`ConnectionError::InvalidProfile`] if the strategy contradicts `target_datastore` or the transport
    /// (`SetGnmi` without gNMI transport, `CandidateCommit` or `RunningDirect` with gNMI).
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _s = p.effective_write_strategy()?;
    /// # Ok(()) }
    /// ```
    pub fn effective_write_strategy(&self) -> Result<WriteStrategy, ConnectionError> {
        if let Some(strategy) = &self.extensions.write_strategy {
            return Ok(strategy.clone());
        }
        if self.has_adapter() {
            return Ok(WriteStrategy::Adapter);
        }
        Ok(match self.target_datastore {
            IdDatastore::Candidate => WriteStrategy::CandidateCommit {
                confirmed_commit: None,
            },
            IdDatastore::Running => WriteStrategy::RunningDirect,
            _ => {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("datastore_cible"),
                    "datastore not supported by a NETCONF strategy",
                ));
            }
        })
    }

    /// Whether one of the transports is the `adapter` one.
    fn has_adapter(&self) -> bool {
        self.extensions
            .transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Adapter(_)))
    }

    /// Static validation of the structure, **without network** or file; called by
    /// `from_yaml`. Full rules: contract proposal, section 2.2. In short: mandatory fields
    /// depending on the transport (`recognition`, `read_filters`, `target_datastore` only for NETCONF; `read_paths` non-empty
    /// for gNMI; `plugin` for CLI); consistent strategy; complete Git repository when
    /// the source is `repository-git`; kit paths relative; deviations justified.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::InvalidProfile`] (`field` filled in).
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.validate_structure()?;
    /// # Ok(()) }
    /// ```
    pub fn validate_structure(&self) -> Result<(), ConnectionError> {
        if self.extensions.transports.is_empty() {
            return Err(invalid(
                &self.name,
                None,
                Some("transports"),
                "the transport list cannot be empty",
            ));
        }
        let mut types = std::collections::BTreeSet::new();
        for transport in &self.extensions.transports {
            if !types.insert(transport.name()) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("transports"),
                    format!("transport {} declared more than once", transport.name()),
                ));
            }
            match transport {
                ProfileTransport::Gnmi(p) => {
                    if p.target.as_deref().is_some_and(url_contains_secret) {
                        return Err(invalid(
                            &self.name,
                            None,
                            Some("transport.cible"),
                            "the gNMI target cannot contain credentials, a query or a fragment",
                        ));
                    }
                    if p.read_paths.is_empty() {
                        return Err(invalid(
                            &self.name,
                            None,
                            Some("transport.chemins_lecture"),
                            "at least one gNMI path is required",
                        ));
                    }
                    for path in &p.read_paths {
                        if !path.starts_with('/')
                            || path.contains("//")
                            || path.contains('*')
                            || path.contains("..")
                        {
                            return Err(invalid(
                                &self.name,
                                None,
                                Some("transport.chemins_lecture"),
                                format!("invalid gNMI path: {path}"),
                            ));
                        }
                    }
                }
                ProfileTransport::Adapter(p) => validate_adapter_settings(&self.name, p)?,
                ProfileTransport::Cli(p) if p.plugin.trim().is_empty() => {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("transport.plugin"),
                        "the plugin name cannot be empty",
                    ));
                }
                _ => {}
            }
        }
        let has_adapter = self.has_adapter();
        if has_adapter {
            if self.extensions.transports.len() != 1 {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("transports"),
                    "the adapter transport must be the only transport",
                ));
            }
            if !matches!(
                self.extensions.write_strategy,
                None | Some(WriteStrategy::Adapter)
            ) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("write_strategy"),
                    "an adapter profile uses the write strategy of its adapter",
                ));
            }
        }
        if has_adapter != (self.modules.source == ModelSource::Adapter) {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.source"),
                "modules.source: adapter and the adapter transport require each other",
            ));
        }
        let strategy = self.effective_write_strategy()?;
        let a_gnmi = self
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Gnmi(_)));
        match &strategy {
            WriteStrategy::CandidateCommit { confirmed_commit } => {
                if a_gnmi || self.target_datastore != IdDatastore::Candidate {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("strategie_ecriture"),
                        "candidate-commit requires a NETCONF transport and datastore_cible: candidate",
                    ));
                }
                if let Some(c) = confirmed_commit
                    && !(1..=3600).contains(&c.timeout.as_secs())
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("strategie_ecriture.commit_confirme.delai_s"),
                        "the timeout must be between 1 and 3600 seconds",
                    ));
                }
            }
            WriteStrategy::RunningDirect
                if a_gnmi || self.target_datastore != IdDatastore::Running =>
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("strategie_ecriture"),
                    "running-direct requires a NETCONF transport and datastore_cible: running",
                ));
            }
            WriteStrategy::Adapter if !has_adapter => {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("write_strategy"),
                    "the adapter strategy requires the adapter transport",
                ));
            }
            WriteStrategy::SetGnmi if !a_gnmi => {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("strategie_ecriture"),
                    "set-gnmi requires a gNMI transport",
                ));
            }
            _ => {}
        }
        if (self.modules.source == ModelSource::GnmiCapabilities) && !a_gnmi {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.source"),
                "capacites-gnmi requires a gNMI transport",
            ));
        }
        if self.modules.source == ModelSource::GitRepository {
            let d = self.extensions.model_repository.as_ref().ok_or_else(|| {
                invalid(
                    &self.name,
                    None,
                    Some("modules.depot_git"),
                    "depot_git configuration missing",
                )
            })?;
            if !d.url.starts_with("https://")
                || url_contains_secret(&d.url)
                || d.revision.len() != 40
                || !d
                    .revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || d.search_paths.len() > 16
                || d.search_paths.iter().any(|p| !relative_path_valid(p))
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("modules.depot_git"),
                    "HTTPS URL, full hexadecimal revision and valid relative paths required",
                ));
            }
        } else if self.extensions.model_repository.is_some() {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.depot_git"),
                "depot_git is only allowed with modules.source: depot-git",
            ));
        }
        if self.modules.source == ModelSource::LocalDir {
            let d = self.extensions.local_models.as_ref().ok_or_else(|| {
                invalid(
                    &self.name,
                    None,
                    Some("modules.local_dir"),
                    "local_dir configuration missing",
                )
            })?;
            if d.paths.is_empty()
                || d.paths.len() > 16
                || d.paths.iter().any(|p| !local_dir_path_valid(p))
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("modules.local_dir.paths"),
                    "1 to 16 valid paths without '..' or control characters are required",
                ));
            }
            if let Some(checksums) = &d.checksums_file
                && (!relative_path_valid(checksums) || checksums.chars().any(char::is_control))
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("modules.local_dir.checksums_file"),
                    "checksums_file must be a valid relative path without '..'",
                ));
            }
        } else if self.extensions.local_models.is_some() {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.local_dir"),
                "local_dir is only allowed with modules.source: local-dir",
            ));
        }
        for path in self
            .extensions
            .conformance_kit
            .iter()
            .flat_map(|k| &k.fragments)
        {
            if !relative_path_valid(path) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("kit_conformite.fragments"),
                    format!("invalid fragment path: {path}"),
                ));
            }
        }
        if let Some(o) = &self.extensions.openconfig {
            if o.modules.iter().any(|m| m.trim().is_empty()) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("openconfig.modules"),
                    "module names cannot be empty",
                ));
            }
            for d in &o.deviations {
                if let ActionDeviation::Fix { value } = &d.action
                    && (value.contains(':') && value.contains('@') || value_fixed_secret(value))
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations.action.valeur"),
                        "the fixed value contains a forbidden secret form",
                    ));
                }
                if d.path.is_empty() || d.explanation.trim().is_empty() {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations"),
                        "non-empty path and explanation required",
                    ));
                }
                if let ActionDeviation::Restrict { min, max } = d.action
                    && min > max
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations.action"),
                        "min must be less than or equal to max",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Does a gNMI profile recognize the device from its `Capabilities`? True if the
    /// profile has a gNMI transport, non-empty `recognition` patterns, and each one
    /// matches an announced model. A NETCONF-only profile returns `false`.
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile, c: &nos_connect::gnmi::GnmiCapabilities) -> bool { p.recognizes_gnmi(c) }
    /// ```
    pub fn recognizes_gnmi(&self, capabilities: &GnmiCapabilities) -> bool {
        self.parameters_gnmi().is_some_and(|p| {
            !p.recognition.is_empty() && p.recognition.iter().all(|m| capabilities.has_model(m))
        })
    }

    /// gNMI settings: checks the capabilities (required encoding, required modules), then returns the settings.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::UnsupportedTransport`] (`gnmi`: the profile does not have this transport),
    /// [`ConnectionError::UnsupportedFunction`] (encoding), [`ConnectionError::ModelAbsent`]
    /// (required module), [`ConnectionError::InvalidGnmiPath`] (read path).
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile, c: &nos_connect::gnmi::GnmiCapabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let r = p.gnmi_settings(c)?;
    /// println!("{}", r.read_paths.len());
    /// # Ok(()) }
    /// ```
    pub fn gnmi_settings(
        &self,
        capabilities: &GnmiCapabilities,
    ) -> Result<GnmiSettings, ConnectionError> {
        let p = self
            .parameters_gnmi()
            .ok_or_else(|| ConnectionError::UnsupportedTransport {
                transport: "gnmi".to_owned(),
            })?;
        let strategy = self.effective_write_strategy()?;
        if !matches!(strategy, WriteStrategy::SetGnmi) {
            return Err(invalid(
                &self.name,
                None,
                Some("strategie_ecriture"),
                "the gNMI transport requires the set-gnmi strategy",
            ));
        }
        capabilities.require_encoding(&self.name, p.encoding)?;
        capabilities.require_models(&self.name, &p.required_models)?;
        let read_paths = p
            .read_paths
            .iter()
            .map(|c| {
                GnmiPath::parse(c, p.origin.clone()).map_err(|e| ConnectionError::InvalidGnmiPath {
                    path: c.clone(),
                    reason: e.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GnmiSettings {
            strategy,
            encoding: p.encoding,
            origin: p.origin.clone(),
            read_paths,
            unsupported_operations: self.extensions.quirks.unsupported_operations.clone(),
            target: p.target.clone(),
            timeouts: self.timeouts,
            sensitive_patterns: self.extensions.quirks.sensitive_patterns.clone(),
        })
    }
}

impl ProfileRegistry {
    /// Same as `recognize`, for a gNMI device: the profile for which `recognizes_gnmi` is true.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::NoProfileRecognized`]; [`ConnectionError::AmbiguousProfiles`] if several.
    ///
    /// ```no_run
    /// # fn example(r: &nos_connect::profile::ProfileRegistry, c: &nos_connect::gnmi::GnmiCapabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let p = r.recognize_gnmi(c)?;
    /// println!("{}", p.name);
    /// # Ok(()) }
    /// ```
    pub fn recognize_gnmi(
        &self,
        capabilities: &GnmiCapabilities,
    ) -> Result<&DeviceProfile, ConnectionError> {
        let recognized_list: Vec<&DeviceProfile> = self
            .profiles
            .iter()
            .filter(|p| p.recognizes_gnmi(capabilities))
            .collect();
        match recognized_list.as_slice() {
            [p] => Ok(*p),
            [] => Err(ConnectionError::NoProfileRecognized {
                tried: self.names().into_iter().map(str::to_owned).collect(),
            }),
            several => Err(ConnectionError::AmbiguousProfiles {
                candidates: several.iter().map(|p| p.name.clone()).collect(),
            }),
        }
    }
}

impl DeviceProfile {
    /// Reads a YAML profile.
    ///
    /// Refuses `yaml` beyond 1 MiB before any parsing. [`Self::do_load`] applies the same limit
    /// to the files read. Both methods also bound the expanded YAML content.
    ///
    /// # Validation
    ///
    /// - Unknown fields refused; mandatory fields: see the module; types checked.
    /// - `support_level`, `target_datastore` (`running` or `candidate` only), `deletion`, `defaults_mode`, `modules.source`:
    ///   value not in the list → `InvalidProfile` giving the
    ///   received value **and** the permitted values.
    /// - `name`: identifier (lowercase letters, digits, `-`, `_`; 1 to 64 characters).
    /// - `recognition`, `modules.departure`, `read_filters` non-empty; each filter is well-formed XML with a
    ///   single root element; timeouts are integers from 1 to 3600 seconds.
    ///
    /// Errors are `InvalidProfile { path_or_name: "(text)", line, field, reason }`;
    /// `do_load` replaces `path_or_name` with the file path.
    ///
    /// ```no_run
    /// use nos_connect::profile::DeviceProfile;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let p = DeviceProfile::from_yaml("name: x\n")?;
    /// # let _ = p; Ok(()) }
    /// ```
    pub fn from_yaml(yaml: &str) -> Result<DeviceProfile, ConnectionError> {
        if yaml.len() > 1024 * 1024 {
            return Err(invalid(
                "(text)",
                None,
                Some("fichier"),
                "maximum size exceeded: 1 MiB",
            ));
        }
        if let Err(error) = yaml_measure_limits(yaml) {
            let message = yaml_bounded_message(error.to_string());
            if message.contains(YAML_LIMIT_EXCEEDED) {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("fichier"),
                    "the expanded YAML content exceeds the node or string limits",
                ));
            }
            let line = error.location().map(|l| l.line() as u32);
            let field = field_error_yaml(&message);
            return Err(invalid("(text)", line, field, message));
        }
        let raw: YamlProfile = {
            let _counter = YamlCounterRestoration::new();
            yaml_serde::from_str(yaml).map_err(|e| {
                let message = yaml_bounded_message(e.to_string());
                if message.contains(YAML_LIMIT_EXCEEDED) {
                    return invalid(
                        "(text)",
                        None,
                        Some("fichier"),
                        "the expanded YAML content exceeds the node or string limits",
                    );
                }
                let line = e.location().map(|l| l.line() as u32);
                let field = field_error_yaml(&message);
                invalid("(text)", line, field, message)
            })?
        };

        let name = required(raw.name, "nom")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(invalid(
                "(text)",
                None,
                Some("nom"),
                format!(
                    "identifier '{name}' is invalid (lowercase letters, digits, `-`, `_`, 1 to 64 characters)"
                ),
            ));
        }
        let brand = required(raw.brand, "marque")?;
        let model = required(raw.model, "modele")?;
        let family = required(raw.family, "famille")?;
        for (field, value) in [("marque", &brand), ("modele", &model), ("famille", &family)] {
            if value.trim().is_empty() {
                return Err(invalid(
                    "(text)",
                    None,
                    Some(field),
                    format!("field {field} cannot be empty"),
                ));
            }
        }
        let support_level = match required(raw.support_level, "niveau_support")?.as_str() {
            "certifie" => SupportLevel::Certified,
            "simulateur" => SupportLevel::Simulator,
            "communautaire" => SupportLevel::Community,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("niveau_support"),
                    format!(
                        "value '{v}' is invalid; allowed values: certifie, simulateur, communautaire"
                    ),
                ));
            }
        };
        let recognition = raw.recognition.clone().unwrap_or_default();
        if recognition.iter().any(String::is_empty) {
            return Err(invalid(
                "(text)",
                None,
                Some("reconnaissance"),
                "the list must contain at least one non-empty pattern",
            ));
        }
        let modules_yaml = raw.modules.unwrap_or_default();
        let modules_source_is_adapter = modules_yaml.source.as_deref() == Some("adapter");
        let modules = SelectionModules {
            source: match modules_yaml.source.as_deref().unwrap_or("get-schema") {
                "get-schema" => ModelSource::GetSchema,
                "depot-git" => ModelSource::GitRepository,
                "capacites-gnmi" => ModelSource::GnmiCapabilities,
                "adapter" => ModelSource::Adapter,
                "local-dir" => ModelSource::LocalDir,
                v => {
                    return Err(invalid(
                        "(text)",
                        None,
                        Some("modules.source"),
                        format!(
                            "value '{v}' is invalid; allowed values: get-schema, depot-git, capacites-gnmi, adapter, local-dir"
                        ),
                    ));
                }
            },
            departure: if modules_source_is_adapter {
                modules_yaml.departure.unwrap_or_default()
            } else {
                required(modules_yaml.departure, "modules.depart")?
            },
            include: modules_yaml.include.unwrap_or_default(),
            exclude: modules_yaml.exclude.unwrap_or_default(),
        };
        if !modules_source_is_adapter
            && (modules.departure.is_empty() || modules.departure.iter().any(String::is_empty))
        {
            return Err(invalid(
                "(text)",
                None,
                Some("modules.depart"),
                "the list must contain at least one non-empty module name",
            ));
        }
        let datastore_raw = raw.target_datastore.clone();
        let default_target = if raw
            .write_strategy
            .as_ref()
            .is_some_and(|s| s.kind == "running-direct")
        {
            "running"
        } else {
            "candidate"
        };
        let target_datastore = match raw.target_datastore.as_deref().unwrap_or(default_target) {
            "running" => IdDatastore::Running,
            "candidate" => IdDatastore::Candidate,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("datastore_cible"),
                    format!("value '{v}' is invalid; allowed values: running, candidate"),
                ));
            }
        };
        let deletion = match raw.deletion.as_deref().unwrap_or("delete") {
            "delete" => Deletion::Delete,
            "remove" => Deletion::Remove,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("suppression"),
                    format!("value '{v}' is invalid; allowed values: delete, remove"),
                ));
            }
        };
        let default_operation = match raw.default_operation.as_deref().unwrap_or("merge") {
            "merge" => DefaultOperation::Merge,
            "replace" => DefaultOperation::Replacement,
            "none" => DefaultOperation::NoneEntry,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("operation_par_defaut"),
                    format!("value '{v}' is invalid; allowed values: merge, replace, none"),
                ));
            }
        };
        let defaults_mode = match raw.defaults_mode.as_deref() {
            None => None,
            Some(v) => DefaultMode::from_parameter(v).map(Some).ok_or_else(|| invalid("(text)", None, Some("mode_defauts"), format!("value '{v}' is invalid; allowed values: report-all, trim, explicit, report-all-tagged")))?,
        };
        let read_filters = raw.read_filters.clone().unwrap_or_default();
        if read_filters.is_empty()
            && (raw.transport.is_none() && raw.transports.is_none()
                || raw
                    .transport
                    .as_ref()
                    .is_some_and(|t| matches!(t, TransportYaml::Netconf { .. }))
                || raw.transports.as_ref().is_some_and(|ts| {
                    ts.iter()
                        .any(|t| matches!(t, TransportYaml::Netconf { .. }))
                }))
        {
            return Err(invalid(
                "(text)",
                None,
                Some("filtres_lecture"),
                "the list must contain at least one XML filter",
            ));
        }
        for (index, filter) in read_filters.iter().enumerate() {
            validate_filter(filter).map_err(|reason| {
                invalid(
                    "(text)",
                    None,
                    Some("filtres_lecture"),
                    format!("filter {} invalid: {reason}", index + 1),
                )
            })?;
        }
        let yaml_timeouts = raw.timeouts.unwrap_or_default();
        let connection = yaml_timeouts.connection_s.unwrap_or(10);
        let response = yaml_timeouts.response_s.unwrap_or(60);
        for (field, value) in [
            ("delais.connexion_s", connection),
            ("delais.reponse_s", response),
        ] {
            if !(1..=3600).contains(&value) {
                return Err(invalid(
                    "(text)",
                    None,
                    Some(field),
                    format!("duration {value} is invalid; allowed values: 1 to 3600 seconds"),
                ));
            }
        }
        let features = raw.features.unwrap_or_default();
        let transport_yaml = match (raw.transport, raw.transports) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("transport"),
                    "transport and transports cannot be declared together",
                ));
            }
            (Some(t), None) => vec![t],
            (None, Some(ts)) => ts,
            (None, None) => vec![TransportYaml::Netconf { port: Some(830) }],
        };
        let mut transports = Vec::new();
        for t in transport_yaml {
            transports.push(match t {
                TransportYaml::Netconf { port } => ProfileTransport::Netconf(NetconfParameters {
                    port: port.unwrap_or(830),
                }),
                TransportYaml::Cli { plugin, port } => {
                    ProfileTransport::Cli(CliProfileParameters {
                        plugin,
                        port: port.unwrap_or(22),
                    })
                }
                TransportYaml::Adapter {
                    package,
                    port,
                    settings,
                    credential_refs,
                } => ProfileTransport::Adapter(ProfileAdapterSettings {
                    package,
                    port,
                    settings: settings.unwrap_or_else(|| serde_json::json!({})),
                    credential_refs,
                }),
                TransportYaml::Gnmi {
                    port,
                    encoding,
                    origin,
                    read_paths,
                    required_models,
                    recognition,
                    target,
                } => {
                    let encoding = match encoding.as_deref().unwrap_or("json_ietf") {
                        "json_ietf" => GnmiEncoding::JsonIetf,
                        v => {
                            return Err(invalid(
                                "(text)",
                                None,
                                Some("transport.encodage"),
                                format!("encoding not supported: {v}"),
                            ));
                        }
                    };
                    let origin = match origin.as_deref().unwrap_or("openconfig") {
                        "openconfig" => GnmiOrigin::Openconfig,
                        "rfc7951" => GnmiOrigin::Rfc7951,
                        "native" => GnmiOrigin::Native,
                        v => GnmiOrigin::from_text(v),
                    };
                    ProfileTransport::Gnmi(GnmiProfileParameters {
                        port: port.unwrap_or(9339),
                        encoding,
                        origin,
                        read_paths,
                        required_models,
                        recognition,
                        target,
                    })
                }
            });
        }
        if transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Adapter(_)))
        {
            for (present, field) in [
                (datastore_raw.is_some(), "target_datastore"),
                (raw.acquire_lock.is_some(), "acquire_lock"),
                (
                    raw.validate_before_commit.is_some(),
                    "validate_before_commit",
                ),
            ] {
                if present {
                    return Err(invalid(
                        "(text)",
                        None,
                        Some(field),
                        format!("{field} does not apply to an adapter profile"),
                    ));
                }
            }
        }
        let write_strategy = raw
            .write_strategy
            .map(|s| -> Result<WriteStrategy, ConnectionError> {
                match s.kind.as_str() {
                    "candidate-commit" => Ok(WriteStrategy::CandidateCommit {
                        confirmed_commit: s.confirmed_commit.map(|c| ConfirmedCommitProfile {
                            timeout: Duration::from_secs(c.timeout_s),
                            persist: c.persist,
                        }),
                    }),
                    "running-direct" if s.confirmed_commit.is_none() => {
                        Ok(WriteStrategy::RunningDirect)
                    }
                    "set-gnmi" if s.confirmed_commit.is_none() => Ok(WriteStrategy::SetGnmi),
                    v => Err(invalid(
                        "(text)",
                        None,
                        Some("strategie_ecriture.type"),
                        format!("invalid strategy or commit_confirme not allowed: {v}"),
                    )),
                }
            })
            .transpose()?;
        let model_repository = modules_yaml.git_repository.map(|d| ModelsRepository {
            url: d.url,
            revision: d.revision,
            search_paths: d.search_paths,
        });
        let local_models = modules_yaml
            .local_dir
            .map(|d| -> Result<LocalModelsDir, ConnectionError> {
                let paths = match (d.path, d.paths) {
                    (Some(_), Some(_)) => {
                        return Err(invalid(
                            "(text)",
                            None,
                            Some("modules.local_dir"),
                            "path and paths cannot be declared together",
                        ));
                    }
                    (Some(single), None) => vec![single],
                    (None, Some(many)) => many,
                    (None, None) => {
                        return Err(invalid(
                            "(text)",
                            None,
                            Some("modules.local_dir"),
                            "either path or paths must be specified",
                        ));
                    }
                };
                Ok(LocalModelsDir {
                    paths,
                    recursive: d.recursive,
                    fallback_get_schema: d.fallback_get_schema,
                    checksums_file: d.checksums_file,
                    allow_missing_submodules: d.allow_missing_submodules,
                })
            })
            .transpose()?;
        let quirks = convert_quirks(raw.quirks)?;
        let openconfig = convert_openconfig(raw.openconfig)?;
        let conformance_kit = raw.conformance_kit.map(|k| KitConformance {
            fragments: k.fragments,
        });
        let profile = DeviceProfile {
            name,
            brand,
            model,
            family,
            software_versions: raw.software_versions.unwrap_or_default(),
            support_level,
            recognition,
            modules,
            features,
            target_datastore,
            acquire_lock: raw.acquire_lock.unwrap_or(true),
            validate_before_commit: raw.validate_before_commit.unwrap_or(true),
            deletion,
            default_operation,
            defaults_mode,
            read_filters,
            strict_read_schema: raw.strict_read_schema.unwrap_or(false),
            timeouts: TransportTimeouts {
                connection: Duration::from_secs(u64::from(connection)),
                response: Duration::from_secs(u64::from(response)),
            },
            extensions: ProfileExtensions {
                transports,
                write_strategy,
                model_repository,
                local_models,
                quirks,
                openconfig,
                conformance_kit,
            },
        };
        profile.validate_structure()?;
        let netconf = profile
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Netconf(_)));
        if netconf && profile.recognition.is_empty() {
            return Err(invalid(
                "(text)",
                None,
                Some("reconnaissance"),
                "NETCONF requires at least one pattern",
            ));
        }
        if netconf && profile.read_filters.is_empty() {
            return Err(invalid(
                "(text)",
                None,
                Some("filtres_lecture"),
                "NETCONF requires at least one XML filter",
            ));
        }
        if netconf && datastore_raw.is_none() && profile.extensions.write_strategy.is_none() {
            return Err(invalid(
                "(text)",
                None,
                Some("datastore_cible"),
                "required field missing: datastore_cible",
            ));
        }
        if matches!(profile.effective_write_strategy()?, WriteStrategy::SetGnmi)
            && datastore_raw.is_some()
        {
            return Err(invalid(
                "(text)",
                None,
                Some("datastore_cible"),
                "set-gnmi refuses an explicit datastore_cible",
            ));
        }
        Ok(profile)
    }

    /// Reads a profile from a file, or from the `profile.yaml` file of the given folder.
    ///
    /// Unreadable file: `Io`. Content error: `InvalidProfile` with the path, the line if
    /// the YAML reader gives it, and the field.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_connect::profile::DeviceProfile;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _p = DeviceProfile::do_load(Path::new("profiles/nokia-sros"))?;
    /// # Ok(()) }
    /// ```
    pub fn do_load(path: &Path) -> Result<DeviceProfile, ConnectionError> {
        let file = if path.is_dir() {
            path.join("profil.yaml")
        } else {
            path.to_path_buf()
        };
        const SIZE_MAX: u64 = 1024 * 1024;
        let mut content = Vec::new();
        File::open(&file)
            .and_then(|f| f.take(SIZE_MAX + 1).read_to_end(&mut content))
            .map_err(|e| ConnectionError::Io {
                path: file.clone(),
                message: e.to_string(),
            })?;
        if content.len() as u64 > SIZE_MAX {
            return Err(invalid(
                file.display().to_string(),
                None,
                Some("fichier"),
                "maximum size exceeded: 1 MiB",
            ));
        }
        let content = String::from_utf8(content).map_err(|e| {
            invalid(
                file.display().to_string(),
                None,
                Some("fichier"),
                format!("the profile is not valid UTF-8 text: {e}"),
            )
        })?;
        let mut profile = Self::from_yaml(&content).map_err(|e| match e {
            ConnectionError::InvalidProfile {
                line,
                field,
                reason,
                ..
            } => invalid(file.display().to_string(), line, field, reason),
            other => other,
        })?;
        if let Some(kit) = profile.extensions.conformance_kit.as_mut() {
            let canonical_file = file.canonicalize().map_err(|e| ConnectionError::Io {
                path: file.clone(),
                message: e.to_string(),
            })?;
            let root = canonical_file.parent().ok_or_else(|| ConnectionError::Io {
                path: file.clone(),
                message: "the canonical profile has no parent folder".to_owned(),
            })?;
            for fragment in &mut kit.fragments {
                let target = root.join(&*fragment);
                let canonical_form = target.canonicalize().map_err(|_| {
                    invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("fragment missing: {fragment}"),
                    )
                })?;
                let meta = fs::metadata(&canonical_form).map_err(|e| {
                    invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("unreadable fragment: {e}"),
                    )
                })?;
                if !canonical_form.starts_with(root) || !meta.is_file() {
                    return Err(invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!(
                            "the fragment is outside the profile or is not a regular file: {fragment}"
                        ),
                    ));
                }
                *fragment = canonical_form
                    .strip_prefix(root)
                    .map_err(|_| {
                        invalid(
                            file.display().to_string(),
                            None,
                            Some("kit_conformite.fragments"),
                            "canonical path outside the profile",
                        )
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
            }
        }
        Ok(profile)
    }

    /// `true` if **each** pattern of `recognition` matches (in
    /// full, see [`matches_pattern`]) at least one capability of
    /// `Capabilities::all_of_them`, parameters `?…` included.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::DeviceProfile};
    /// # fn example(p: &DeviceProfile, c: &Capabilities) -> bool { p.recognizes(c) }
    /// ```
    pub fn recognizes(&self, capabilities: &Capabilities) -> bool {
        if self.has_adapter() {
            return false;
        }
        self.recognition.iter().all(|pattern| {
            capabilities
                .all_of_them
                .iter()
                .any(|uri| matches_pattern(pattern, uri))
        })
    }

    /// Computes the settings to apply to this device.
    ///
    /// - `target` = `target_datastore`. `Candidate` without `:candidate`, or `Running` without
    ///   `:writable-running` → `IncompatibleProfile { profile, reason }`.
    /// - `validate` = `validate_before_commit` **and** `:validate` advertised.
    /// - `acquire_lock`, `deletion`, `default_operation`, `read_filters`: those of the profile.
    /// - `with-defaults` is a **declaration** by the device, not a request: its
    ///   base mode is read, and the `with-defaults` parameter is never sent.
    ///
    /// # Settings flow
    ///
    /// 1. With a connection: `NetconfConnector::per_profile(profile)` computes the settings at
    ///    open time from the `<hello>`; the session exposes them (`DeviceSession::settings`).
    /// 2. Without a connection (M4 `compute_plan`, pure function): M5 keeps in the inventory the
    ///    `Capabilities` of the last `<hello>` (`Capabilities::all_of_them` is enough, read by
    ///    `Capabilities::from_uris`), and M4 calls this method with them.
    /// 3. Both paths apply the same rule: same capabilities, same settings.
    /// - `defaults_mode`: `defaults_mode` of the profile if given (it takes precedence over the device);
    ///   otherwise `Capabilities::with_defaults.base`; otherwise `Explicit`.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::DeviceProfile};
    /// # fn example(p: &DeviceProfile, c: &Capabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let r = p.effective_settings(c)?;
    /// assert!(!r.read_filters.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn effective_settings(
        &self,
        capabilities: &Capabilities,
    ) -> Result<EffectiveSettings, ConnectionError> {
        if self.name == NED_ID_DEFAULT_PROFILE {
            let target = if capabilities.candidate {
                IdDatastore::Candidate
            } else if capabilities.writable_running {
                IdDatastore::Running
            } else {
                return Err(ConnectionError::IncompatibleProfile {
                    profile: self.name.clone(),
                    reason: "neither :candidate nor :writable-running is available".to_owned(),
                });
            };
            return Ok(EffectiveSettings {
                target,
                acquire_lock: true,
                validate: capabilities.validate,
                deletion: self.deletion,
                default_operation: self.default_operation,
                defaults_mode: self
                    .defaults_mode
                    .or_else(|| capabilities.with_defaults.as_ref().map(|c| c.base))
                    .unwrap_or(DefaultMode::Explicit),
                read_filters: self.read_filters.clone(),
                strict_read_schema: self.strict_read_schema,
            });
        }
        if matches!(
            self.effective_write_strategy()?,
            WriteStrategy::CandidateCommit {
                confirmed_commit: Some(_)
            }
        ) && !capabilities.confirmed_commit
        {
            return Err(ConnectionError::IncompatibleProfile {
                profile: self.name.clone(),
                reason: "a confirmed commit is required, but the :confirmed-commit capability is missing from the <hello>".to_owned(),
            });
        }
        let target = match self.target_datastore {
            IdDatastore::Candidate if !capabilities.candidate => return Err(ConnectionError::IncompatibleProfile { profile: self.name.clone(), reason: "the candidate target is configured, but the :candidate capability is missing from the <hello>".to_owned() }),
            IdDatastore::Running if !capabilities.writable_running => return Err(ConnectionError::IncompatibleProfile { profile: self.name.clone(), reason: "the running target is configured, but the :writable-running capability is missing from the <hello>".to_owned() }),
            c => c,
        };
        Ok(EffectiveSettings {
            target,
            acquire_lock: self.acquire_lock,
            validate: self.validate_before_commit && capabilities.validate,
            deletion: self.deletion,
            default_operation: self.default_operation,
            defaults_mode: self
                .defaults_mode
                .or_else(|| capabilities.with_defaults.as_ref().map(|c| c.base))
                .unwrap_or(DefaultMode::Explicit),
            read_filters: self.read_filters.clone(),
            strict_read_schema: self.strict_read_schema,
        })
    }

    /// Effective settings of a profile whose principal transport is **not** NETCONF (gNMI, CLI,
    /// adapter): there is no `<hello>` to gate on, so the settings come from the profile alone
    /// (no capability check, no `validate`). A NETCONF profile must use
    /// [`DeviceProfile::effective_settings`] with the capabilities of its `<hello>`.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::IncompatibleProfile`] if the principal transport is NETCONF.
    ///
    /// ```no_run
    /// # fn example(p: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _settings = p.effective_settings_without_netconf()?;
    /// # Ok(()) }
    /// ```
    pub fn effective_settings_without_netconf(&self) -> Result<EffectiveSettings, ConnectionError> {
        if matches!(self.transport_principal(), ProfileTransport::Netconf(_)) {
            return Err(ConnectionError::IncompatibleProfile {
                profile: self.name.clone(),
                reason: "the principal transport is NETCONF: the settings depend on the capabilities of the <hello>".to_owned(),
            });
        }
        Ok(EffectiveSettings {
            target: self.target_datastore,
            acquire_lock: self.acquire_lock,
            validate: false,
            deletion: self.deletion,
            default_operation: self.default_operation,
            defaults_mode: self.defaults_mode.unwrap_or(DefaultMode::Explicit),
            read_filters: self.read_filters.clone(),
            strict_read_schema: self.strict_read_schema,
        })
    }

    /// Applies the profile's module selection to a set read from the device
    /// (`schemas::read_library`).
    ///
    /// 1. Among the entries `Implemented`, keep only those whose name matches a pattern of
    ///    `departure` or `include` and no pattern of `exclude`. The `ImportOnly` entries are
    ///    removed (imports are resolved by the dependency closure of
    ///    `ContextBuilder::from_set`).
    /// 2. Deviation modules cited by a kept entry are kept too; if they are
    ///    excluded → `IncompatibleProfile`.
    /// 3. For each module with an entry in `features`, the set's
    ///    entry list is replaced by `ModuleSet::define_features(name, None, …)` (which keeps `identifier_content`
    ///    and `format_source`); its error is passed on as `Schema`.
    ///
    /// Error `IncompatibleProfile` if a pattern of `departure` matches no module of the
    /// device, or if none remains. The set is unchanged on error.
    ///
    /// ```no_run
    /// # use nos_connect::profile::DeviceProfile;
    /// # use nos_yang::library::ModuleSet;
    /// # fn example(p: &DeviceProfile, set: &mut ModuleSet) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.apply_selection(set)
    /// # }
    /// ```
    pub fn apply_selection(&self, set: &mut ModuleSet) -> Result<(), ConnectionError> {
        let prior = set.clone();
        let implemented: Vec<String> = set
            .entries()
            .iter()
            .filter(|e| e.conformance == Conformance::Implemented)
            .map(|e| e.name.clone())
            .collect();
        for pattern in &self.modules.departure {
            if !implemented.iter().any(|n| matches_pattern(pattern, n)) {
                return Err(ConnectionError::IncompatibleProfile {
                    profile: self.name.clone(),
                    reason: format!(
                        "no implemented module matches the departure pattern '{pattern}'"
                    ),
                });
            }
        }
        let retained_set: Vec<String> = implemented
            .into_iter()
            .filter(|name| {
                (self
                    .modules
                    .departure
                    .iter()
                    .chain(self.modules.include.iter())
                    .any(|m| matches_pattern(m, name)))
                    && !self
                        .modules
                        .exclude
                        .iter()
                        .any(|m| matches_pattern(m, name))
            })
            .collect();
        let mut with_deviations = retained_set.clone();
        for e in set
            .entries()
            .iter()
            .filter(|e| retained_set.contains(&e.name))
        {
            for deviation in &e.deviations {
                if self
                    .modules
                    .exclude
                    .iter()
                    .any(|m| matches_pattern(m, deviation))
                {
                    return Err(ConnectionError::IncompatibleProfile {
                        profile: self.name.clone(),
                        reason: format!(
                            "the deviation module '{deviation}' required by '{}' is excluded",
                            e.name
                        ),
                    });
                }
                with_deviations.push(deviation.clone());
            }
        }
        if with_deviations.is_empty() {
            return Err(ConnectionError::IncompatibleProfile {
                profile: self.name.clone(),
                reason: "no module remains after selection".to_owned(),
            });
        }
        set.retain(|e| {
            e.conformance == Conformance::Implemented && with_deviations.contains(&e.name)
        });
        for (name, features) in &self.features {
            if set.entries().iter().any(|e| e.name == *name) {
                let refs: Vec<&str> = features.iter().map(String::as_str).collect();
                if let Err(e) = set.define_features(name, None, &refs) {
                    *set = prior;
                    return Err(ConnectionError::Schema(e));
                }
            }
        }
        Ok(())
    }
}

/// Compares a pattern with `*` (any sequence of characters,
/// including empty) against a text **in full**. No other special
/// character. Used for recognition and module selection.
///
/// ```no_run
/// use nos_connect::profile::matches_pattern;
/// assert!(matches_pattern("urn:ex:conf*", "urn:ex:conf?module=ex&revision=2024-01-10"));
/// assert!(!matches_pattern("ex-*", "autre-ex"));
/// assert!(matches_pattern("*", ""));
/// ```
pub fn matches_pattern(pattern: &str, text: &str) -> bool {
    let mut star: Option<(usize, usize)> = None;
    let mc: Vec<char> = pattern.chars().collect();
    let tc: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    while j < tc.len() {
        if i < mc.len() && mc[i] == tc[j] {
            i += 1;
            j += 1;
        } else if i < mc.len() && mc[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((mid, tj)) = star {
            i = mid + 1;
            j = tj + 1;
            star = Some((mid, j));
        } else {
            return false;
        }
    }
    while i < mc.len() && mc[i] == '*' {
        i += 1;
    }
    i == mc.len()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlProfile {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    brand: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    model: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    family: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    software_versions: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    support_level: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    recognition: Option<Vec<String>>,
    modules: Option<ModulesYaml>,
    #[serde(default, deserialize_with = "yaml_budget_option_map_string_vec_string")]
    features: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    target_datastore: Option<String>,
    acquire_lock: Option<bool>,
    validate_before_commit: Option<bool>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    deletion: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    default_operation: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    defaults_mode: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    read_filters: Option<Vec<String>>,
    strict_read_schema: Option<bool>,
    timeouts: Option<YamlTimeouts>,
    transport: Option<TransportYaml>,
    transports: Option<Vec<TransportYaml>>,
    write_strategy: Option<YamlStrategy>,
    quirks: Option<YamlQuirks>,
    openconfig: Option<OpenconfigYaml>,
    conformance_kit: Option<KitYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum TransportYaml {
    Netconf {
        port: Option<u16>,
    },
    Gnmi {
        port: Option<u16>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        encoding: Option<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        origin: Option<String>,
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        read_paths: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        required_models: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        recognition: Vec<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        target: Option<String>,
    },
    Cli {
        #[serde(deserialize_with = "yaml_budget_string")]
        plugin: String,
        port: Option<u16>,
    },
    Adapter {
        #[serde(deserialize_with = "yaml_budget_string")]
        package: String,
        port: Option<u16>,
        settings: Option<serde_json::Value>,
        #[serde(default, deserialize_with = "yaml_budget_map_string_string")]
        credential_refs: BTreeMap<String, String>,
    },
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlStrategy {
    #[serde(rename = "type")]
    #[serde(deserialize_with = "yaml_budget_string")]
    kind: String,
    confirmed_commit: Option<CommitYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitYaml {
    timeout_s: u64,
    #[serde(default)]
    persist: bool,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlQuirks {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_map_string_string")]
    namespaces: BTreeMap<String, String>,
    #[serde(default)]
    list_order: Vec<YamlOrder>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    unsupported_operations: Vec<String>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    sensitive_patterns: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlOrder {
    #[serde(deserialize_with = "yaml_budget_string")]
    path: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    order: String,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenconfigYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    modules: Vec<String>,
    #[serde(default)]
    deviations: Vec<DeviationYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviationYaml {
    #[serde(deserialize_with = "yaml_budget_string")]
    function: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    path: String,
    action: ActionYaml,
    #[serde(deserialize_with = "yaml_budget_string")]
    explanation: String,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum ActionYaml {
    Ignore,
    Relocate {
        #[serde(deserialize_with = "yaml_budget_string")]
        to: String,
    },
    Fix {
        #[serde(deserialize_with = "yaml_budget_string")]
        value: String,
    },
    Restrict {
        min: i64,
        max: i64,
    },
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KitYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    fragments: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModulesYaml {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    source: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    departure: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    include: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    exclude: Option<Vec<String>>,
    git_repository: Option<YamlRepository>,
    local_dir: Option<LocalDirYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalDirYaml {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    path: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    paths: Option<Vec<String>>,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    fallback_get_schema: bool,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    checksums_file: Option<String>,
    #[serde(default)]
    allow_missing_submodules: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlRepository {
    #[serde(deserialize_with = "yaml_budget_string")]
    url: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    revision: String,
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    search_paths: Vec<String>,
}

fn convert_quirks(yaml: Option<YamlQuirks>) -> Result<Quirks, ConnectionError> {
    let Some(yaml) = yaml else {
        return Ok(Quirks::default());
    };
    let mut list_order = Vec::new();
    for r in yaml.list_order {
        let order = match r.order.as_str() {
            "utilisateur" => ListOrder::User,
            "systeme" => ListOrder::System,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("particularites.ordre_listes.ordre"),
                    format!("invalid value: {v}"),
                ));
            }
        };
        list_order.push(ListOrderRule {
            path: r.path,
            order,
        });
    }
    let mut unsupported_operations = Vec::new();
    for op in yaml.unsupported_operations {
        unsupported_operations.push(match op.as_str() {
            "remplacement" => ProfileOperation::Replacement,
            "creation" => ProfileOperation::Creation,
            "retrait" => ProfileOperation::Removal,
            "insertion" => ProfileOperation::Insertion,
            v => {
                return Err(invalid(
                    "(text)",
                    None,
                    Some("particularites.operations_non_supportees"),
                    format!("unknown operation: {v}"),
                ));
            }
        });
    }
    if yaml
        .namespaces
        .iter()
        .any(|(m, n)| m.trim().is_empty() || n.trim().is_empty())
    {
        return Err(invalid(
            "(text)",
            None,
            Some("particularites.espaces_de_noms"),
            "module and namespace must be non-empty",
        ));
    }
    Ok(Quirks {
        namespaces: yaml.namespaces,
        list_order,
        unsupported_operations,
        sensitive_patterns: yaml.sensitive_patterns,
    })
}

fn convert_openconfig(
    yaml: Option<OpenconfigYaml>,
) -> Result<Option<OpenconfigParameters>, ConnectionError> {
    let Some(yaml) = yaml else { return Ok(None) };
    let mut deviations = Vec::new();
    for d in yaml.deviations {
        let function = CurrentFunction::from_name(&d.function).ok_or_else(|| {
            invalid(
                "(text)",
                None,
                Some("openconfig.deviations.fonction"),
                format!("unknown function: {}", d.function),
            )
        })?;
        let action = match d.action {
            ActionYaml::Ignore => ActionDeviation::Ignore,
            ActionYaml::Relocate { to } => ActionDeviation::Relocate { to },
            ActionYaml::Fix { value } => ActionDeviation::Fix { value },
            ActionYaml::Restrict { min, max } => ActionDeviation::Restrict { min, max },
        };
        deviations.push(DeviationOpenconfig {
            function,
            path: d.path,
            action,
            explanation: d.explanation,
        });
    }
    Ok(Some(OpenconfigParameters {
        modules: yaml.modules,
        deviations,
    }))
}

fn relative_path_valid(text: &str) -> bool {
    let p = Path::new(text);
    !text.is_empty()
        && !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn local_dir_path_valid(text: &str) -> bool {
    if text.trim().is_empty() || text.chars().any(char::is_control) {
        return false;
    }
    let p = Path::new(text);
    let mut has_normal_or_cur = false;
    for component in p.components() {
        match component {
            std::path::Component::ParentDir => return false,
            std::path::Component::Normal(seg) => {
                if seg.is_empty() {
                    return false;
                }
                has_normal_or_cur = true;
            }
            std::path::Component::CurDir => {
                has_normal_or_cur = true;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    has_normal_or_cur
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlTimeouts {
    connection_s: Option<u32>,
    response_s: Option<u32>,
}

/// Whether `value` nests more than `remaining` levels of containers.
fn json_nesting_exceeds(value: &serde_json::Value, remaining: usize) -> bool {
    match value {
        serde_json::Value::Array(items) => {
            remaining == 0 || items.iter().any(|v| json_nesting_exceeds(v, remaining - 1))
        }
        serde_json::Value::Object(map) => {
            remaining == 0 || map.values().any(|v| json_nesting_exceeds(v, remaining - 1))
        }
        _ => false,
    }
}

/// Static checks of the adapter transport. No message repeats a value of the profile.
fn validate_adapter_settings(
    profile: &str,
    adapter: &ProfileAdapterSettings,
) -> Result<(), ConnectionError> {
    let package = &adapter.package;
    let mut package_chars = package.chars();
    let package_valid = package.len() <= 64
        && package_chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && package_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !package_valid {
        return Err(invalid(
            profile,
            None,
            Some("transport.package"),
            "the package name must have 1 to 64 characters among letters, digits, '-', '_' and '.', starting with a letter or a digit",
        ));
    }
    if adapter.port == Some(0) {
        return Err(invalid(
            profile,
            None,
            Some("transport.port"),
            "the port must not be 0",
        ));
    }
    let serde_json::Value::Object(settings) = &adapter.settings else {
        return Err(invalid(
            profile,
            None,
            Some("transport.settings"),
            "the settings must be a mapping",
        ));
    };
    if json_nesting_exceeds(&adapter.settings, ADAPTER_SETTINGS_DEPTH_MAX) {
        return Err(invalid(
            profile,
            None,
            Some("transport.settings"),
            format!("the settings nest more than {ADAPTER_SETTINGS_DEPTH_MAX} levels"),
        ));
    }
    let size = serde_json::to_string(&adapter.settings).map_or(usize::MAX, |text| text.len());
    if size > ADAPTER_SETTINGS_BYTES_MAX {
        return Err(invalid(
            profile,
            None,
            Some("transport.settings"),
            format!("the settings exceed {ADAPTER_SETTINGS_BYTES_MAX} bytes"),
        ));
    }
    if settings
        .keys()
        .any(|key| ADAPTER_SECRET_KEYS.contains(&key.to_ascii_lowercase().as_str()))
    {
        return Err(invalid(
            profile,
            None,
            Some("transport.settings"),
            "a settings key looks like a secret; name the environment variable in credential_refs instead",
        ));
    }
    for (name, variable) in &adapter.credential_refs {
        let name_valid = !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        let mut variable_chars = variable.chars();
        let variable_valid = variable.len() <= 128
            && variable_chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && variable_chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !name_valid || !variable_valid {
            return Err(invalid(
                profile,
                None,
                Some("transport.credential_refs"),
                "credential_refs maps a credential name to an environment variable name ([A-Za-z_][A-Za-z0-9_]*)",
            ));
        }
    }
    Ok(())
}

fn required<T>(value: Option<T>, field: &str) -> Result<T, ConnectionError> {
    value.ok_or_else(|| {
        invalid(
            "(text)",
            None,
            Some(field),
            format!("required field missing: {field}"),
        )
    })
}

fn invalid(
    path: impl Into<String>,
    line: Option<u32>,
    field: Option<impl Into<String>>,
    reason: impl Into<String>,
) -> ConnectionError {
    ConnectionError::InvalidProfile {
        path_or_name: path.into(),
        line,
        field: field.map(Into::into),
        reason: reason.into(),
    }
}

fn field_error_yaml(message: &str) -> Option<String> {
    ["unknown field `", "missing field `"]
        .iter()
        .find_map(|marker| {
            let start = message.find(marker)? + marker.len();
            let end = message[start..].find('`')? + start;
            Some(message[start..end].to_owned())
        })
}

fn yaml_bounded_message(message: String) -> String {
    const MAX_CHARACTERS: usize = 256;
    let mut characters = message.chars();
    let path_prefix: String = characters.by_ref().take(MAX_CHARACTERS).collect();
    if characters.next().is_some() {
        format!("{path_prefix}… [message truncated]")
    } else {
        path_prefix
    }
}

// yaml_serde does not publish its Alias/Anchor events. We therefore walk the tree produced by
// its deserializer, without storing it, and stop as soon as expansion exceeds the caps.
const YAML_NODES_MAX: usize = 1_000_000;
const YAML_DEPTH_MAX: usize = 256;
const YAML_BYTES_STRINGS_MAX: usize = 1024 * 1024;
const YAML_SCALAR_COST_TYPE: usize = 1024;
const YAML_LIMIT_EXCEEDED: &str = "expanded YAML content limit exceeded";

thread_local! {
    static YAML_OCTETS_CHAINES_CHARGEES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct YamlCounterRestoration(usize);

impl YamlCounterRestoration {
    fn new() -> Self {
        let previous = YAML_OCTETS_CHAINES_CHARGEES.with(|counter| counter.replace(0));
        Self(previous)
    }
}

impl Drop for YamlCounterRestoration {
    fn drop(&mut self) {
        YAML_OCTETS_CHAINES_CHARGEES.with(|counter| counter.set(self.0));
    }
}

fn count_yaml_text<E: serde::de::Error>(text: &str) -> Result<(), E> {
    YAML_OCTETS_CHAINES_CHARGEES.with(|counter| {
        let total = counter.get().saturating_add(text.len());
        if total > YAML_BYTES_STRINGS_MAX {
            return Err(E::custom(YAML_LIMIT_EXCEEDED));
        }
        counter.set(total);
        Ok(())
    })
}

fn count_scalar_type_cost<E: serde::de::Error>(limits: &mut YamlLimits) -> Result<(), E> {
    limits.string_bytes = limits.string_bytes.saturating_add(YAML_SCALAR_COST_TYPE);
    if limits.string_bytes > YAML_BYTES_STRINGS_MAX {
        return Err(E::custom(YAML_LIMIT_EXCEEDED));
    }
    Ok(())
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
// The typed profile pass requests strings for every schema field that will be stored as `String`.
// yaml_serde's `deserialize_str` returns the scalar text even when its implicit YAML type is a
// number, boolean, or null, and follows aliases before invoking this visitor. Count before making
// the owned copy so the decision does not depend on YAML's scalar type inference.
struct YamlTextBound(String);

impl<'de> Deserialize<'de> for YamlTextBound {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct YamlTextVisitor;

        impl serde::de::Visitor<'_> for YamlTextVisitor {
            type Value = YamlTextBound;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a YAML scalar converted to text")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                count_yaml_text::<E>(value)?;
                Ok(YamlTextBound(value.to_owned()))
            }

            fn visit_borrowed_str<E>(self, value: &'_ str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(value)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                count_yaml_text::<E>(&value)?;
                Ok(YamlTextBound(value))
            }
        }

        deserializer.deserialize_string(YamlTextVisitor)
    }
}

fn yaml_budget_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    YamlTextBound::deserialize(deserializer).map(|text| text.0)
}

fn yaml_budget_option_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<YamlTextBound>::deserialize(deserializer).map(|text| text.map(|text| text.0))
}

fn yaml_budget_vec_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<YamlTextBound>::deserialize(deserializer)
        .map(|texts| texts.into_iter().map(|text| text.0).collect())
}

fn yaml_budget_option_vec_string<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Vec<YamlTextBound>>::deserialize(deserializer)
        .map(|texts| texts.map(|texts| texts.into_iter().map(|text| text.0).collect()))
}

fn yaml_budget_map_string_string<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    BTreeMap::<YamlTextBound, YamlTextBound>::deserialize(deserializer).map(|entries| {
        entries
            .into_iter()
            .map(|(key, value)| (key.0, value.0))
            .collect()
    })
}

fn yaml_budget_option_map_string_vec_string<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, Vec<String>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<BTreeMap<YamlTextBound, Vec<YamlTextBound>>>::deserialize(deserializer).map(
        |entries| {
            entries.map(|entries| {
                entries
                    .into_iter()
                    .map(|(key, values)| (key.0, values.into_iter().map(|value| value.0).collect()))
                    .collect()
            })
        },
    )
}

#[derive(Default)]
struct YamlLimits {
    nodes: usize,
    string_bytes: usize,
    depth: usize,
}

struct NodeYaml<'a>(&'a mut YamlLimits);

impl<'de> serde::de::DeserializeSeed<'de> for NodeYaml<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.0.nodes = self.0.nodes.saturating_add(1);
        if self.0.nodes > YAML_NODES_MAX {
            return Err(serde::de::Error::custom(YAML_LIMIT_EXCEEDED));
        }
        self.0.depth = self.0.depth.saturating_add(1);
        if self.0.depth > YAML_DEPTH_MAX {
            self.0.depth -= 1;
            return Err(serde::de::Error::custom(YAML_LIMIT_EXCEEDED));
        }
        let outcome = deserializer.deserialize_any(YamlVisitor(self.0));
        self.0.depth -= 1;
        outcome
    }
}

struct YamlVisitor<'a>(&'a mut YamlLimits);

impl<'de> serde::de::Visitor<'de> for YamlVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a YAML value")
    }

    fn visit_str<E>(self, value: &str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.0.string_bytes = self.0.string_bytes.saturating_add(value.len());
        if self.0.string_bytes > YAML_BYTES_STRINGS_MAX {
            return Err(E::custom(YAML_LIMIT_EXCEEDED));
        }
        Ok(())
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(value)
    }

    fn visit_string<E>(self, value: String) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&value)
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_unit<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_none<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::DeserializeSeed;
        NodeYaml(self.0).deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element_seed(NodeYaml(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while map.next_key_seed(NodeYaml(self.0))?.is_some() {
            map.next_value_seed(NodeYaml(self.0))?;
        }
        Ok(())
    }

    fn visit_enum<A>(self, data: A) -> Result<(), A::Error>
    where
        A: serde::de::EnumAccess<'de>,
    {
        use serde::de::{DeserializeSeed, VariantAccess};

        struct YamlTag<'a>(&'a mut YamlLimits);

        impl<'de> DeserializeSeed<'de> for YamlTag<'_> {
            type Value = ();

            fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct TagVisitor<'a>(&'a mut YamlLimits);

                impl serde::de::Visitor<'_> for TagVisitor<'_> {
                    type Value = ();

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("a YAML tag")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.0.string_bytes = self.0.string_bytes.saturating_add(value.len());
                        if self.0.string_bytes > YAML_BYTES_STRINGS_MAX {
                            return Err(E::custom(YAML_LIMIT_EXCEEDED));
                        }
                        Ok(())
                    }

                    fn visit_borrowed_str<E>(self, value: &'_ str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(value)
                    }

                    fn visit_string<E>(self, value: String) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(&value)
                    }
                }

                deserializer.deserialize_identifier(TagVisitor(self.0))
            }
        }

        let (_variant, content) = data.variant_seed(YamlTag(self.0))?;
        content.newtype_variant_seed(NodeYaml(self.0))
    }
}

fn yaml_measure_limits(yaml: &str) -> Result<(), yaml_serde::Error> {
    use serde::de::DeserializeSeed;

    let mut limits = YamlLimits::default();
    NodeYaml(&mut limits).deserialize(yaml_serde::Deserializer::from_str(yaml))
}

fn url_contains_secret(url: &str) -> bool {
    if url.contains('?') || url.contains('#') {
        return true;
    }
    let remains = url.find("://").map_or(url, |start| &url[start + 3..]);
    let authority_end = remains.find('/').unwrap_or(remains.len());
    remains[..authority_end].contains('@')
}

fn value_fixed_secret(value: &str) -> bool {
    const BENIGN_COMPOSED_WORDS: [&str; 2] = ["keepalive-key", "token-bucket"];

    crate::plugin_cli::DEFAULT_SECRET_WORDS.iter().any(|word| {
        value
            .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
            .any(|part| {
                if BENIGN_COMPOSED_WORDS
                    .iter()
                    .any(|benign| part.eq_ignore_ascii_case(benign))
                {
                    return false;
                }
                part.split(['-', '_'])
                    .any(|mot_partie| mot_partie.eq_ignore_ascii_case(word))
            })
    })
}

fn validate_filter(xml: &str) -> Result<(), String> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut depth = 0usize;
    let mut roots = 0usize;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(_)) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
            }
            Ok(quick_xml::events::Event::Empty(_)) => {
                if depth == 0 {
                    roots += 1;
                }
            }
            Ok(quick_xml::events::Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(quick_xml::events::Event::DocType(_)) => return Err("DOCTYPE forbidden".to_owned()),
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("malformed XML: {e}")),
        }
    }
    if roots != 1 || depth != 0 {
        return Err("exactly one complete root element is required".to_owned());
    }
    Ok(())
}

/// Registry of known profiles: one directory per profile, `profiles/<name>/profile.yaml`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_connect::profile::ProfileRegistry;
/// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
/// let registry = ProfileRegistry::from_directory(Path::new("profiles"))?;
/// let known_items: Vec<String> = registry.names().iter().map(|n| (*n).to_owned()).collect();
/// println!("{known_items:?}");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct ProfileRegistry {
    profiles: Vec<DeviceProfile>,
}

impl ProfileRegistry {
    /// Empty registry.
    ///
    /// ```no_run
    /// use nos_connect::profile::ProfileRegistry;
    /// assert!(ProfileRegistry::new().names().is_empty());
    /// ```
    pub fn new() -> ProfileRegistry {
        ProfileRegistry {
            profiles: Vec::new(),
        }
    }

    /// Adds a profile. A second profile with the same `name` → `InvalidProfile`.
    ///
    /// ```no_run
    /// # use nos_connect::profile::*;
    /// # fn example(r: &mut ProfileRegistry, p: DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// r.add(p)
    /// # }
    /// ```
    pub fn add(&mut self, profile: DeviceProfile) -> Result<(), ConnectionError> {
        if self.profiles.iter().any(|p| p.name == profile.name) {
            return Err(invalid(
                profile.name,
                None,
                Some("nom"),
                "a profile with this name already exists",
            ));
        }
        self.profiles.push(profile);
        self.profiles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }

    /// Loads all subdirectories of `directory` that contain a `profile.yaml` (other
    /// entries are ignored, alphabetical order). The directory must carry the profile's name, otherwise
    /// `InvalidProfile`. Unreadable directory: `Io`.
    ///
    /// ```no_run
    /// # use std::path::Path;
    /// # use nos_connect::profile::*;
    /// # fn example() -> Result<ProfileRegistry, nos_connect::errors::ConnectionError> {
    /// ProfileRegistry::from_directory(Path::new("profiles"))
    /// # }
    /// ```
    pub fn from_directory(directory: &Path) -> Result<ProfileRegistry, ConnectionError> {
        let entries = fs::read_dir(directory).map_err(|e| ConnectionError::Io {
            path: directory.to_path_buf(),
            message: e.to_string(),
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| ConnectionError::Io {
                path: directory.to_path_buf(),
                message: e.to_string(),
            })?;
            let path = entry.path();
            if path.is_dir() && path.join("profil.yaml").is_file() {
                paths.push(path);
            }
        }
        paths.sort();
        let mut registry = Self::new();
        for path in paths {
            let profile = DeviceProfile::do_load(&path)?;
            if path.file_name().and_then(|n| n.to_str()) != Some(profile.name.as_str()) {
                return Err(invalid(
                    path.display().to_string(),
                    None,
                    Some("nom"),
                    format!(
                        "the folder must be named after the profile '{}'",
                        profile.name
                    ),
                ));
            }
            registry.add(profile)?;
        }
        Ok(registry)
    }

    /// Profile names, sorted.
    ///
    /// ```no_run
    /// # fn example(r: &nos_connect::profile::ProfileRegistry) -> Vec<&str> { r.names() }
    /// ```
    pub fn names(&self) -> Vec<&str> {
        self.profiles.iter().map(|p| p.name.as_str()).collect()
    }

    /// Profile with this name.
    ///
    /// ```no_run
    /// # fn example(r: &nos_connect::profile::ProfileRegistry) -> bool { r.obtain("nokia-sros").is_some() }
    /// ```
    pub fn obtain(&self, name: &str) -> Option<&DeviceProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Looks up the profile that recognizes these capabilities.
    ///
    /// None → `NoProfileRecognized { tried }` (all names, sorted); several →
    /// `AmbiguousProfiles { candidates }` (the first one is never chosen).
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::*};
    /// # fn example(r: &ProfileRegistry, c: &Capabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let profile = r.recognize(c)?;
    /// println!("{}", profile.support_level.label());
    /// # Ok(()) }
    /// ```
    pub fn recognize(
        &self,
        capabilities: &Capabilities,
    ) -> Result<&DeviceProfile, ConnectionError> {
        let recognized_list: Vec<&DeviceProfile> = self
            .profiles
            .iter()
            .filter(|p| p.recognizes(capabilities))
            .collect();
        match recognized_list.as_slice() {
            [only] => Ok(only),
            [] => Err(ConnectionError::NoProfileRecognized {
                tried: self.names().into_iter().map(str::to_owned).collect(),
            }),
            several => Err(ConnectionError::AmbiguousProfiles {
                candidates: several.iter().map(|p| p.name.clone()).collect(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::CAP_CANDIDATE;
    use nos_yang::library::{ModuleEntry, ModuleSet};

    fn yaml(mode: &str) -> String {
        format!(
            "name: test\nbrand: x\nmodel: x\nfamily: x\nsupport_level: communautaire\nrecognition: [\"urn:x*\"]\nmodules:\n  departure: [x]\ntarget_datastore: candidate\nread_filters: ['<x/>']\n{mode}"
        )
    }

    // exigence: RFC6243-2-MUST-1
    #[test]
    fn capability_defaults_read_base_mode_and_accepted_modes() {
        let uri = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit,report-all".to_owned();
        let capabilities = Capabilities::from_uris(&[uri]).expect("valid capability URI");
        let defaults = capabilities
            .with_defaults
            .expect("with-defaults capability read");
        assert_eq!(defaults.base, DefaultMode::Reduce);
        assert!(defaults.also.contains(&DefaultMode::Explicit));
        assert!(defaults.also.contains(&DefaultMode::ReportAll));
    }

    #[test]
    fn ned_identity_default_profile_selects_supported_datastore() {
        let profile = DeviceProfile::from_yaml(
            "name: nos-ned-id-default\nbrand: generic\nmodel: NETCONF NED\nfamily: netconf\nsupport_level: communautaire\nrecognition: [\"urn:ietf:params:netconf:base:1.0\"]\nmodules: { source: get-schema, departure: [ietf-netconf] }\ntarget_datastore: candidate\nread_filters: ['<config/>']\n",
        )
        .expect("default NED profile parses");
        let candidate = Capabilities::from_uris(&[
            crate::netconf_client::CAP_CANDIDATE.to_owned(),
            crate::netconf_client::CAP_VALIDATE.to_owned(),
        ])
        .expect("candidate capabilities parse");
        let settings = profile
            .effective_settings(&candidate)
            .expect("candidate profile settings");
        assert_eq!(settings.target, IdDatastore::Candidate);
        assert!(settings.validate);
        let running =
            Capabilities::from_uris(&[crate::netconf_client::CAP_WRITABLE_RUNNING.to_owned()])
                .expect("running capability parses");
        let settings = profile
            .effective_settings(&running)
            .expect("running profile settings");
        assert_eq!(settings.target, IdDatastore::Running);
        assert!(!settings.validate);
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn pattern_recognition_accepts_uri_with_parameters() {
        assert!(matches_pattern(
            "urn:nokia:sros:conf*",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(!matches_pattern(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(matches_pattern(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf"
        ));
        assert!(!matches_pattern(
            "urn:nokia:sros:conf?module=nokia-conf",
            "urn:nokia:sros:conf"
        ));
    }

    // exigence: NSO-DEVICE-DEFAUTS-06
    #[test]
    fn mode_defaults_imprecise_takes_hello_capability() {
        let profile = DeviceProfile::from_yaml(&yaml("")).expect("valid profile");
        let capabilities = Capabilities::from_uris(&[
            CAP_CANDIDATE.to_owned(),
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit".to_owned(),
        ]).expect("valid capabilities");
        let settings = profile
            .effective_settings(&capabilities)
            .expect("compatible settings");
        assert_eq!(settings.defaults_mode, DefaultMode::Reduce);
    }

    #[test]
    fn strict_read_schema_defaults_to_false_and_can_be_enabled() {
        let capabilities =
            Capabilities::from_uris(&[CAP_CANDIDATE.to_owned()]).expect("valid capabilities");
        let default_profile = DeviceProfile::from_yaml(&yaml("")).expect("valid profile");
        let default_settings = default_profile
            .effective_settings(&capabilities)
            .expect("compatible settings");
        assert!(!default_settings.strict_read_schema);

        let strict_profile = DeviceProfile::from_yaml(
            &yaml("").replace("read_filters:", "strict_read_schema: true\nread_filters:"),
        )
        .expect("valid strict profile");
        let strict_settings = strict_profile
            .effective_settings(&capabilities)
            .expect("compatible settings");
        assert!(strict_settings.strict_read_schema);
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn schema_yaml_rejects_unknown_fields_and_invalid_values() {
        let case = [
            (
                yaml("").replace("family: x", "family: x\ncolour: blue"),
                "colour",
            ),
            (
                yaml("").replace("support_level: communautaire", "support_level: bad"),
                "niveau_support",
            ),
            (
                yaml("").replace("target_datastore: candidate", "target_datastore: bureau"),
                "datastore_cible",
            ),
            (
                yaml("").replace("departure: [x]", "departure: []"),
                "modules.depart",
            ),
            (
                yaml("").replace("read_filters: ['<x/>']", "read_filters: ['<x>']"),
                "filtres_lecture",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: candidate\ntimeouts:\n  connection_s: 0",
                ),
                "delais.connexion_s",
            ),
            (
                yaml("").replace("modules:\n  depart", "modules:\n  unknown: yes\n  depart"),
                "unknown",
            ),
        ];
        for (text, champ_attendu) in case {
            let outcome = DeviceProfile::from_yaml(&text);
            assert!(
                outcome.is_err(),
                "the invalid profile {champ_attendu} was accepted"
            );
            assert!(
                outcome
                    .err()
                    .is_some_and(|e| e.to_string().contains(champ_attendu))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn yaml_values_optional_out_of_set_are_explained() {
        for (text, value, permitted) in [
            (
                yaml("").replace("modules:\n  depart", "modules:\n  source: other\n  depart"),
                "other",
                "get-schema",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndeletion: keep",
                ),
                "keep",
                "remove",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndefault_operation: erase",
                ),
                "erase",
                "replace",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndefaults_mode: strange",
                ),
                "strange",
                "report-all",
            ),
        ] {
            let error = DeviceProfile::from_yaml(&text).err();
            assert!(
                error
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(value))
            );
            assert!(
                error
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(permitted))
            );
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-01
    #[test]
    fn selection_reduces_modules_and_replaces_features() {
        let text = yaml("")
            .replace("departure: [x]", "departure: [x-conf]")
            .replace(
                "read_filters: ['<x/>']",
                "features:\n  x-conf: [ipv6]\nread_filters: ['<x/>']",
            );
        let profile = DeviceProfile::from_yaml(&text).expect("valid selection profile");
        let entries = vec![
            ModuleEntry::new_value("x-conf", None, Conformance::Implemented),
            ModuleEntry::new_value("x-extra", None, Conformance::Implemented),
            ModuleEntry::new_value("x-types", None, Conformance::ImportOnly),
        ];
        let mut set = ModuleSet::from_entries(entries).expect("valid set");
        profile.apply_selection(&mut set).expect("valid selection");
        assert_eq!(set.entries().len(), 1);
        assert_eq!(set.entries()[0].name, "x-conf");
        assert_eq!(set.entries()[0].features, vec!["ipv6"]);
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[test]
    fn selection_incompatible_does_not_modify_set() {
        let text = yaml("").replace("departure: [x]", "departure: [absent]");
        let profile = DeviceProfile::from_yaml(&text).expect("valid profile");
        let mut set = ModuleSet::from_entries(vec![ModuleEntry::new_value(
            "x-conf",
            None,
            Conformance::Implemented,
        )])
        .expect("valid set");
        let prior = set.clone();
        assert!(profile.apply_selection(&mut set).is_err());
        assert_eq!(set.entries(), prior.entries());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn filter_xml_refuses_document_with_multiple_roots() {
        assert!(validate_filter("<a/><b/>").is_err());
        assert!(validate_filter("<a/> ").is_ok());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn profile_file_greater_than_one_mib_refused() {
        let folder = std::env::temp_dir().join(format!("profil-trop-grand-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("temporary folder creation");
        let path = folder.join("profil.yaml");
        fs::write(&path, vec![b' '; 1024 * 1024 + 1]).expect("temporary profile write");
        let outcome = DeviceProfile::do_load(&path);
        assert!(
            outcome
                .as_ref()
                .is_err_and(|e| e.to_string().contains("1 MiB"))
        );
        fs::remove_dir_all(folder).expect("temporary folder removal");
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn identity_profile_refused_empty_fields() {
        for (yaml_key, field) in [
            ("brand", "marque"),
            ("model", "modele"),
            ("family", "famille"),
        ] {
            let text = yaml("").replace(&format!("{yaml_key}: x"), &format!("{yaml_key}: ''"));
            let outcome = DeviceProfile::from_yaml(&text);
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains(field))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn profile_gnmi_resolves_capacities_and_read_paths() {
        let text = "name: profil-gnmi\nbrand: example\nmodel: router\nfamily: example\nsupport_level: communautaire\ntransport:\n  type: gnmi\n  read_paths: [/interfaces]\n  recognition: [openconfig-interfaces]\n  required_models: [openconfig-interfaces]\nmodules:\n  source: capacites-gnmi\n  departure: [openconfig-interfaces]\nwrite_strategy:\n  type: set-gnmi\n";
        let profile = DeviceProfile::from_yaml(text).expect("valid gNMI profile");
        let capabilities = GnmiCapabilities {
            version_gnmi: "0.10.0".to_owned(),
            encodings: vec![GnmiEncoding::JsonIetf],
            models: vec![crate::gnmi::GnmiModel {
                name: "openconfig-interfaces".to_owned(),
                organization: String::new(),
                version: "1.0".to_owned(),
            }],
        };
        assert!(profile.recognizes_gnmi(&capabilities));
        assert!(!profile.recognizes_gnmi(&GnmiCapabilities::default()));
        assert!(matches!(
            profile.gnmi_settings(&GnmiCapabilities::default()),
            Err(ConnectionError::UnsupportedFunction { .. })
        ));
        assert!(matches!(
            DeviceProfile::from_yaml(&yaml(""))
                .expect("NETCONF profile")
                .gnmi_settings(&capabilities),
            Err(ConnectionError::UnsupportedTransport { .. })
        ));
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn profile_rejects_unfrozen_git_repository_and_absolute_path() {
        let profile = yaml("").replace(
            "modules:\n  departure: [x]",
            "modules:\n  source: depot-git\n  departure: [x]\n  git_repository: { url: 'http://exemple.test/modeles', revision: branche, search_paths: ['/tmp'] }",
        );
        let error = DeviceProfile::from_yaml(&profile).expect_err("non-frozen repository refused");
        assert!(error.to_string().contains("depot_git"));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn extensions_j5_validate_strategies_sources_and_deviations() {
        let running = yaml("write_strategy:\n  type: running-direct")
            .replace("target_datastore: candidate", "");
        let running = DeviceProfile::from_yaml(&running).expect("running-direct infers running");
        assert_eq!(running.target_datastore, IdDatastore::Running);
        assert_eq!(running.transport_principal().name(), "netconf");
        assert_eq!(
            running.effective_write_strategy().expect("strategy"),
            WriteStrategy::RunningDirect
        );

        let repository = yaml("").replace(
            "modules:\n  departure: [x]",
            &format!("modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: 'https://example.test/yang.git', revision: {}, search_paths: [yang, extra] }}", "a".repeat(40)),
        );
        let repository = DeviceProfile::from_yaml(&repository).expect("valid frozen repository");
        assert_eq!(
            repository
                .extensions
                .model_repository
                .as_ref()
                .map(|d| d.search_paths.len()),
            Some(2)
        );

        let rich = format!(
            "{}\nquirks:\n  namespaces: {{ exemple: urn:exemple }}\n  list_order: [{{ path: '/interfaces/*', order: utilisateur }}]\n  unsupported_operations: [remplacement, creation, retrait, insertion]\n  sensitive_patterns: ['/system/*']\nopenconfig:\n  modules: [openconfig-interfaces]\n  deviations:\n    - {{ function: interfaces, path: /interfaces/interface, action: {{ type: ignore }}, explanation: test }}\n    - {{ function: bgp, path: /bgp, action: {{ type: relocate, to: /native/bgp }}, explanation: test }}\n    - {{ function: vlan, path: /vlans, action: {{ type: fix, value: '1' }}, explanation: test }}\n    - {{ function: routage-statique, path: /routes, action: {{ type: restrict, min: 1, max: 10 }}, explanation: test }}",
            yaml("")
        );
        let rich = DeviceProfile::from_yaml(&rich).expect("valid particularities and deviations");
        let p = &rich.extensions.quirks;
        assert_eq!(p.list_order[0].order, ListOrder::User);
        assert_eq!(p.unsupported_operations.len(), 4);
        assert_eq!(p.sensitive_patterns, vec!["/system/*"]);
        assert_eq!(
            rich.extensions
                .openconfig
                .as_ref()
                .map(|o| o.deviations.len()),
            Some(4)
        );

        let mut without_transport = rich.clone();
        without_transport.extensions.transports.clear();
        assert!(without_transport.validate_structure().is_err());
        for addition in [
            "quirks:\n  list_order: [{ path: /x, order: other }]",
            "quirks:\n  unsupported_operations: [other]",
            "quirks:\n  namespaces: { '': urn:x }",
            "openconfig:\n  modules: ['']",
            "openconfig:\n  deviations: [{ function: other, path: /x, action: { type: ignorer }, explanation: test }]",
            "openconfig:\n  deviations: [{ function: vlan, path: /x, action: { type: restreindre, min: 9, max: 1 }, explanation: test }]",
            "openconfig:\n  deviations: [{ function: vlan, path: '', action: { type: ignorer }, explanation: test }]",
        ] {
            assert!(
                DeviceProfile::from_yaml(&yaml(addition)).is_err(),
                "{addition}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn gnmi_registry_handles_success_absence_and_ambiguity() {
        let text = "name: profil-gnmi\nbrand: example\nmodel: router\nfamily: example\nsupport_level: communautaire\ntransport: { type: gnmi, read_paths: [/interfaces], recognition: [openconfig-*] }\nmodules: { source: capacites-gnmi, departure: [openconfig-interfaces] }\nwrite_strategy: { type: set-gnmi }\n";
        let profile = DeviceProfile::from_yaml(text).expect("valid gNMI profile");
        let caps = GnmiCapabilities {
            version_gnmi: "0.10.0".into(),
            encodings: vec![GnmiEncoding::JsonIetf],
            models: vec![crate::gnmi::GnmiModel {
                name: "openconfig-interfaces".into(),
                organization: String::new(),
                version: String::new(),
            }],
        };
        let mut registry = ProfileRegistry::new();
        registry.add(profile.clone()).expect("profile addition");
        assert_eq!(registry.names(), vec!["profil-gnmi"]);
        assert!(registry.obtain("profil-gnmi").is_some());
        assert_eq!(
            registry.recognize_gnmi(&caps).expect("reconnaissance").name,
            "profil-gnmi"
        );
        assert!(
            registry
                .recognize_gnmi(&GnmiCapabilities::default())
                .is_err()
        );
        registry.add(profile).expect_err("duplicate refused");
        registry
            .add(
                DeviceProfile::from_yaml(&text.replace("profil-gnmi", "second-gnmi"))
                    .expect("second profile"),
            )
            .expect("second addition");
        assert!(registry.recognize_gnmi(&caps).is_err());
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registry_loads_declared_profile_directory() {
        let root = std::env::temp_dir().join(format!("registre-profils-{}", std::process::id()));
        let folder = root.join("test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&folder).expect("folder creation");
        fs::write(folder.join("profil.yaml"), yaml("")).expect("profile write");
        fs::write(root.join("note.txt"), "ignored entry").expect("write of the side entry");
        let registry = ProfileRegistry::from_directory(&root).expect("registry loading");
        assert_eq!(registry.names(), vec!["test"]);
        assert!(registry.obtain("test").is_some());
        fs::remove_dir_all(root).expect("temporary folder removal");
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn profile_j5_max_size_is_parsed() {
        let mut text = "name: profil-max\nbrand: example\nmodel: router\nfamily: example\nsupport_level: communautaire\nrecognition: [urn:exemple:configuration]\nmodules:\n  departure:\n".to_owned();
        let end = "target_datastore: candidate\nread_filters: ['<configuration/>']\ntransport: { type: netconf, port: 830 }\nwrite_strategy: { type: candidate-commit }\n";
        let mut index_value = 0u32;
        loop {
            let line = format!("    - module-reseau-{index_value:08}-configuration\n");
            if text.len() + line.len() + end.len() + 2 > 1024 * 1024 {
                break;
            }
            text.push_str(&line);
            index_value += 1;
        }
        text.push_str(end);
        text.push_str("# ");
        text.extend(std::iter::repeat_n('x', 1024 * 1024 - text.len()));
        assert_eq!(text.len(), 1024 * 1024);
        let start = std::time::Instant::now();
        let outcome = DeviceProfile::from_yaml(&text);
        let elapsed = start.elapsed();
        assert!(
            outcome.is_ok(),
            "the J5 profile of maximum size must be accepted: {outcome:?}"
        );
        eprintln!(
            "WP512 measure + YAML J5 deserialization of 1 MiB (release, in memory): {elapsed:?}"
        );
    }

    #[test]
    fn from_yaml_refuses_entry_greater_than_one_mib() {
        let text = "!".repeat(1024 * 1024 + 1);
        let error = DeviceProfile::from_yaml(&text)
            .expect_err("the size cap is applied before YAML parsing");
        assert!(
            error.to_string().contains("maximum size exceeded: 1 MiB"),
            "the refusal must come from the input cap: {error}"
        );
    }

    #[test]
    fn from_yaml_measures_worst_case_alias_yaml_under_ten_seconds() {
        const CAP: usize = 1024 * 1024;

        fn maximum_entry(path_prefix: &str) -> String {
            let marker = "@number@";
            let mut text = yaml("").replace("brand: x", path_prefix);
            let mut aliases = String::from("read_filters: [");
            for index in 0..1_000 {
                if index != 0 {
                    aliases.push(',');
                }
                aliases.push_str("*charge");
            }
            aliases.push(']');
            text = text.replace("read_filters: ['<x/>']", &aliases);
            let base = text.len() - marker.len();
            let digits = CAP - base - 2;
            text = text.replace(marker, &format!("0.{}", "1".repeat(digits)));
            assert_eq!(text.len(), CAP);
            text
        }

        let variants = [
            ("anchor on the next line", "brand: &charge\n  @number@"),
            (
                "apostrophe before the anchor on the next line",
                "brand: router's interface\nmodel: &charge\n  @number@",
            ),
        ];
        for (name, path_prefix) in variants {
            let text = maximum_entry(path_prefix);
            let start = std::time::Instant::now();
            let outcome = DeviceProfile::from_yaml(&text);
            let elapsed = start.elapsed();
            let status = if outcome.is_ok() { "loaded" } else { "refused" };
            eprintln!(
                "WP512 worst case YAML alias ({name}, release, 1 MiB): {status}, {elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(10),
                "depuis_yaml exceeded 10 s for {name}: {elapsed:?}; result: {outcome:?}"
            );
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_rejects_yaml_alias_before_deserialization() {
        let huge = "z".repeat(500_000);
        let prefixes = [
            "",                      // simple YAML bomb
            "a: x'y\n",              // apostrophe in a plain scalar
            "a: 'a''b'\n",           // doubled apostrophes in a YAML string
            "a: |\n  l'interface\n", // apostrophe in a block scalar
        ];
        for path_prefix in prefixes {
            let mut text = yaml("");
            text.push('\n');
            text.push_str(path_prefix);
            text.push_str(&format!("charge: &charge '{huge}'\nvalues: ["));
            for i in 0..50_000 {
                if i != 0 {
                    text.push(',');
                }
                text.push_str("*charge");
            }
            text.push_str("]\nb: z'w\n");
            let error = DeviceProfile::from_yaml(&text).expect_err("bounded YAML expansion");
            assert!(
                error.to_string().contains("node or string limits"),
                "refusal by cap before deserialization of the profile: {error}"
            );
            assert!(!error.to_string().contains(&huge[..32]));
        }
    }

    #[test]
    fn loading_bounds_text_of_yaml_alias_scalars_independently_of_type() {
        fn profile_with_alias(sources: &str, count: usize) -> String {
            let mut text = yaml("").replace("brand: x", &format!("brand: &c {sources}"));
            let mut filters = String::from("read_filters: [");
            for index in 0..count {
                if index != 0 {
                    filters.push(',');
                }
                filters.push_str("*c");
            }
            filters.push(']');
            text = text.replace("read_filters: ['<x/>']", &filters);
            text
        }

        let case = [
            (
                "long decimal number",
                profile_with_alias(&format!("0.{}1", "0".repeat(500_000)), 8),
            ),
            ("number", profile_with_alias(&"9".repeat(300), 5_000)),
            ("boolean", profile_with_alias("true", 1_100)),
            ("null", profile_with_alias("null", 1_100)),
            ("numeric tag", profile_with_alias("!x 0.0000000001", 1_100)),
            (
                "long string",
                profile_with_alias(&format!("!!str {}", "s".repeat(1_200)), 1_000),
            ),
        ];

        for (name, text) in case {
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("the expanded alias text must respect the cap");
            assert!(
                error.to_string().contains("node or string limits"),
                "the refusal of {name} must come from the expanded content limit: {error}"
            );
        }

        assert!(
            DeviceProfile::from_yaml(&yaml("")).is_ok(),
            "a valid profile is still accepted"
        );
    }

    #[test]
    fn loading_bounds_flat_numbers_booleans_and_null() {
        for (name, scalar) in [("number", "1"), ("boolean", "true"), ("null", "null")] {
            let values = std::iter::repeat_n(scalar, 1_100)
                .collect::<Vec<_>>()
                .join(",");
            let text = format!(
                "{}
valeurs_inconnues: [{values}]
",
                yaml("")
            );
            assert!(text.len() <= 1024 * 1024);
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("the scalar allowance must apply on the first pass");
            assert!(
                error.to_string().contains("node or string limits"),
                "the allowance of {name} must stop the measure: {error}"
            );
        }
    }

    #[test]
    fn loading_counts_yaml_tag_by_deserializer() {
        let values = std::iter::repeat_n("true", 800)
            .collect::<Vec<_>>()
            .join(",");
        let tag = format!("!{}", "x".repeat(300_000));
        let text = format!("{}\nvaleurs_inconnues: {tag} [{values}]\n", yaml(""));
        assert!(text.len() <= 1024 * 1024);
        let error = DeviceProfile::from_yaml(&text)
            .expect_err("the tag cost must add up to the measured scalars");
        assert!(
            error.to_string().contains("node or string limits"),
            "the tag must be counted during the measure: {error}"
        );
    }

    #[test]
    fn loading_counts_yaml_alias_keys_in_features() {
        let key = "m".repeat(300_000);
        let mut text = yaml("").replace("brand: x", &format!("brand: &c {key}"));
        let mut features = String::from("features:\n");
        for _ in 0..5 {
            features.push_str("  *c: [x]\n");
        }
        text = text.replace(
            "read_filters: ['<x/>']",
            &format!("{}read_filters: ['<x/>']", features),
        );

        let error = DeviceProfile::from_yaml(&text)
            .expect_err("aliased keys are counted in the expanded budget");
        assert!(
            error.to_string().contains("node or string limits"),
            "the refusal must come from the measure budget: {error}"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_accepts_quotes_and_yaml_block_scalars() {
        let text = yaml("")
            .replace("brand: x", "brand: l'interface")
            .replace("model: x", "model: |\n  router's interface\n  Junos");
        let profile = DeviceProfile::from_yaml(&text)
            .expect("apostrophes and block scalars are valid YAML values");
        assert_eq!(profile.brand, "l'interface");
        assert!(profile.model.contains("router's interface"));
    }

    #[test]
    fn yaml_syntax_error_keeps_its_line() {
        let text = format!(
            "{}\nmodules: [}}",
            yaml("").lines().take(6).collect::<Vec<_>>().join("\n")
        );
        let error = DeviceProfile::from_yaml(&text).expect_err("invalid YAML syntax");
        assert!(
            matches!(error, ConnectionError::InvalidProfile { line: Some(7), .. }),
            "the error must keep the line given by yaml_serde: {error}"
        );
    }

    #[test]
    fn yaml_error_does_not_return_integer_scalar() {
        let text = format!("{}\n{}: x\n", yaml(""), "x".repeat(500_000));
        let error = DeviceProfile::from_yaml(&text).expect_err("an unknown YAML field is invalid");
        let message = error.to_string();
        assert!(
            message.len() < 1024,
            "message too long: {} bytes",
            message.len()
        );
        assert!(!message.contains(&"x".repeat(1024)));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_rejects_yaml_tag_content_exceeding_limits() {
        let load = "s".repeat(300_000);
        let sequence = yaml("")
            .replace("brand: x", &format!("brand: &charge '{load}'"))
            .replace(
                "recognition: [\"urn:x*\"]",
                "recognition: !x [*charge, *charge, *charge, *charge]",
            );
        let mapping = yaml("")
            .replace("brand: x", &format!("brand: &charge '{load}'"))
            .replace(
                "modules:\n  departure: [x]",
                "modules: !x { departure: [*charge, *charge, *charge, *charge] }",
            );

        for (name, text) in [("sequence", sequence), ("mapping", mapping)] {
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("the expanded content of a tag must respect the caps");
            assert!(
                matches!(&error, ConnectionError::InvalidProfile { .. }),
                "the refusal of the tagged {name} must be InvalidProfile"
            );
            assert!(
                error.to_string().contains("parcours du contenu YAML")
                    || error.to_string().contains("node or string limits"),
                "the tagged {name} must be refused during the measure: {error}"
            );
        }

        let mut bomb = yaml("").replace("name: test", "name: !x example");
        bomb = bomb.replace(
            "brand: x",
            &format!("brand: &charge '{}'", "s".repeat(500_000)),
        );
        let mut aliases = String::from("read_filters: [");
        for index in 0..50_000 {
            if index != 0 {
                aliases.push(',');
            }
            aliases.push_str("*charge");
        }
        aliases.push_str("]\n");
        bomb = bomb.replace("read_filters: ['<x/>']", &aliases);
        let error = DeviceProfile::from_yaml(&bomb)
            .expect_err("the alias bomb under a tag must be refused");
        assert!(
            matches!(&error, ConnectionError::InvalidProfile { .. }),
            "the refusal of the tagged bomb must be InvalidProfile"
        );
        assert!(
            error.to_string().contains("parcours du contenu YAML")
                || error.to_string().contains("node or string limits"),
            "the measure must refuse the bomb before its full deserialization: {error}"
        );

        assert!(
            DeviceProfile::from_yaml(&yaml("")).is_ok(),
            "a legitimate profile without a tag is still accepted"
        );
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn loading_rejects_secrets_in_url_and_fixed_value() {
        let revision = "a".repeat(40);
        for url in [
            "https://ci:ghp_secret@git.exemple.org/modeles.git",
            "https://git.exemple.org/modeles.git?token=secret",
            "https://git.exemple.org/modeles.git#secret",
        ] {
            let text = yaml("").replace(
                "modules:\n  departure: [x]",
                &format!("modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: '{url}', revision: {revision}, search_paths: [yang] }}"),
            );
            let error = DeviceProfile::from_yaml(&text).expect_err("sensitive URL refused");
            assert!(error.to_string().contains("depot_git"));
            assert!(!error.to_string().contains("ghp_secret"));
        }
        for target in [
            "https://ci:secret@host/path",
            "host?token=secret",
            "host#secret",
            "ci:secret@host",
        ] {
            let gnmi = yaml(&format!(
                "transport: {{ type: gnmi, read_paths: [/interfaces], target: '{target}' }}\nwrite_strategy: {{ type: set-gnmi }}"
            ))
            .replace(
                "modules:\n  departure: [x]",
                "modules: { source: capacites-gnmi, departure: [x] }",
            )
            .replace("target_datastore: candidate\n", "");
            let error = DeviceProfile::from_yaml(&gnmi).expect_err("sensitive gNMI target refused");
            assert!(error.to_string().contains("transport.cible"));
        }
        for value in ["keepalive-key", "token-bucket"] {
            let benign = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fix, value: {value} }}, explanation: test }}]"
            ));
            assert!(
                DeviceProfile::from_yaml(&benign).is_ok(),
                "a harmless value containing {value} is accepted"
            );
        }
        let value = "token abc123";
        {
            let text = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fix, value: '{value}' }}, explanation: test }}]"
            ));
            let error = DeviceProfile::from_yaml(&text).expect_err("sensitive value refused");
            assert!(
                matches!(error, ConnectionError::InvalidProfile { field: Some(ref field), .. } if field == "openconfig.deviations.action.valeur"),
                "the error names the fixed value field: {error}"
            );
        }
        for value in [
            "username:password@host",
            "password secret",
            "db_password=x",
            "api-key abc",
            "snmp-community public",
        ] {
            let text = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fix, value: '{value}' }}, explanation: test }}]"
            ));
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("value containing a secret word refused");
            assert!(
                matches!(&error, ConnectionError::InvalidProfile { field: Some(field), .. } if field == "openconfig.deviations.action.valeur"),
                "the error must name the sensitive value field ({value}): {error}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn loading_conformance_kit_from_relative_root_path_and_symbolic_link() {
        use std::sync::Mutex;

        struct CwdRestoration(std::path::PathBuf);

        impl Drop for CwdRestoration {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        static CWD_LOCK: Mutex<()> = Mutex::new(());
        let _guard = CWD_LOCK.lock().expect("cwd lock");
        let base = std::env::temp_dir().join(format!("wp512-chemins-{}", std::process::id()));
        let target = base.join("target");
        let link = base.join("link");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(target.join("fragments")).expect("target folder creation");
        fs::create_dir_all(&link).expect("link folder creation");
        fs::write(target.join("fragments/interface.yaml"), "interface: {}").expect("fragment");
        let content = yaml("conformance_kit:\n  fragments: [fragments/interface.yaml]");
        fs::write(target.join("profil.yaml"), &content).expect("target profile");
        #[cfg(unix)]
        std::os::unix::fs::symlink(target.join("profil.yaml"), link.join("profil.yaml"))
            .expect("symbolic link");

        let old_cwd = std::env::current_dir().expect("current cwd");
        std::env::set_current_dir(&target).expect("cwd change");
        let _restoration = CwdRestoration(old_cwd);
        let relative = DeviceProfile::do_load(Path::new("profil.yaml"))
            .expect("relative kit loaded from the cwd");
        assert_eq!(
            relative.extensions.conformance_kit.unwrap().fragments,
            ["fragments/interface.yaml"]
        );
        #[cfg(unix)]
        {
            let via_link = DeviceProfile::do_load(&link.join("profil.yaml"))
                .expect("root derived from the canonical target");
            assert_eq!(
                via_link.extensions.conformance_kit.unwrap().fragments,
                ["fragments/interface.yaml"]
            );
        }
        fs::remove_dir_all(base).expect("cleanup");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn commit_confirmed_requires_capability_before_apply() {
        let text = yaml(
            "write_strategy:\n  type: candidate-commit\n  confirmed_commit: { timeout_s: 30 }",
        );
        let profile = DeviceProfile::from_yaml(&text).expect("valid profile");
        let capabilities =
            Capabilities::from_uris(&[CAP_CANDIDATE.to_owned()]).expect("candidate capability");
        let error = profile
            .effective_settings(&capabilities)
            .expect_err("capability missing");
        assert!(matches!(error, ConnectionError::IncompatibleProfile { .. }));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn loading_covers_structure_denial_j5() {
        let valid_items = yaml("");
        let repository = format!(
            "modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: 'https://git.example.org/modeles', revision: {}, search_paths: [yang] }}",
            "b".repeat(40)
        );
        for (addition, field) in [
            (
                "transports: []\ntarget_datastore: candidate\nmodules: { departure: [x] }",
                "transports",
            ),
            (
                "transport: { type: gnmi, read_paths: [] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: gnmi, read_paths: [interfaces] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: cli, plugin: ' ' }\nwrite_strategy: { type: running-direct }\ntarget_datastore: running\nmodules: { departure: [x] }",
                "transport.plugin",
            ),
            (
                "transport: { type: gnmi, read_paths: [/interfaces] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: candidate-commit }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: candidate-commit, confirmed_commit: { timeout_s: 3601 } }",
                "strategie_ecriture.commit_confirme.delai_s",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: running-direct }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { source: capacites-gnmi, departure: [x] }",
                "modules.source",
            ),
            (
                "conformance_kit: { fragments: [/tmp/fragment.yaml] }",
                "kit_conformite.fragments",
            ),
            ("openconfig: { modules: [''] }", "openconfig.modules"),
            (
                "openconfig: { deviations: [{ function: vlan, path: '', action: { type: ignore }, explanation: test }] }",
                "openconfig.deviations",
            ),
        ] {
            let mut path_prefix = valid_items.clone();
            if addition.lines().any(|line| line.starts_with("modules:")) {
                path_prefix = path_prefix.replace("modules:\n  departure: [x]\n", "");
            }
            if addition.contains("target_datastore:") || addition.contains("type: set-gnmi") {
                path_prefix = path_prefix.replace("target_datastore: candidate\n", "");
            }
            let text = format!("{path_prefix}\n{addition}");
            let error = DeviceProfile::from_yaml(&text).expect_err(addition);
            assert!(
                matches!(error, ConnectionError::InvalidProfile { field: Some(ref champ_erreur), .. } if champ_erreur == field),
                "{addition}: expected field {field}, error: {error}"
            );
        }
        let error = DeviceProfile::from_yaml(
            &valid_items.replace("modules:\n  departure: [x]", &repository),
        );
        assert!(error.is_ok(), "valid repository accepted");
    }
}
