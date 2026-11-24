//! Conformance kit for device profiles and support levels (contract of WP502, implementation of WP515).
//!
//! The kit judges a **device profile** (folder `profiles/<name>/`) as a **black box**: it
//! drives `nos-server` over RESTCONF ([`ServerDriver`]), queries the device directly
//! ([`DeviceProbe`]) and compares. It imports **no** product crate (`nos-connect`,
//! `nos-txn`...): it re-reads the profile itself ([`SeenProfile`]) and decodes the bytes received
//! by the device itself. This is what keeps it independent (CATALOGUE 6.5).
//!
//! It runs 14 `KIT-01` checks `KIT-14` to [`KitControl`], produces a
//! [`ConformanceReport`] (JSON and Markdown, without secrets), computes a support level
//! ([`SupportLevel`]) and feeds `profiles/registry.yaml`
//! ([`update_registry`]). The kit **can never** record `certifie` without a recorded
//! human signature ([`HumanSignature`]).
//!
//! The full contract is in `agentwork/proposals/contrats/WP502-contrat-j5-testkit.md`
//! (fragment format, level rules, registry format). Body:
//! Concrete accesses that have no verified transport return a typed error.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_testkit::conformance::{
//!     audit, update_registry, DeviceAccess, ProfilePath, VerificationTarget,
//!     OptionsAudit, RestconfDriver, GnmiProbe, TargetTransport,
//! };
//! # async fn example(access: DeviceAccess, driver: RestconfDriver, probe: GnmiProbe)
//! #     -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
//! let profile = ProfilePath::new(Path::new("profils/arista-eos"));
//! let target = VerificationTarget::ImageBuilder { image: "eos:4.30".into(), access };
//! let report = audit(&profile, &target, &probe, &driver, &OptionsAudit::by_default()).await?;
//! update_registry(Path::new("profils/registre.yaml"), &report)?;
//! std::process::exit(report.exit_code());
//! # }
//! ```

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::sim_gnmi::{CapturedGnmiRequest, ControlPath, SetRequest};
pub use crate::sim_gnmi::{FutureKit, SecretGnmi, TestkitError, TlsControlVerification};
use crate::sim_netconf::LogMessage;

/// Version of the JSON report format (`version_format`).
pub const VERSION_REPORT_FORMAT: u32 = 1;

/// Kit version: that of the crate `nos-testkit`.
pub const VERSION_KIT: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Support levels
// ---------------------------------------------------------------------------

/// Support level of a profile. **The only levels are those of the J1 contract**: `certifie`,
/// `simulator`, `community` (`nos_connect::profile::SupportLevel`).
///
/// This type is the **copy of the testkit**: it cannot import the one of `nos-connect` (independent
/// oracle). There is no parallel enum: these are the same three values, exchanged as
/// **text** (`text`, `from_text`); a test of WP515T reads **as text** the file of the
/// repository `crates/nos-connect/src/profile.rs` (without importing it) and checks that the three texts
/// appear there in the documentation of `SupportLevel` (J1 YAML values). The derived order is `Community < Simulator <
/// Certified`.
///
/// ```
/// use nos_testkit::conformance::SupportLevel;
/// assert!(SupportLevel::Community < SupportLevel::Simulator);
/// assert_eq!(SupportLevel::from_text("certifie"), Some(SupportLevel::Certified));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupportLevel {
    /// `community`: validated on the testkit simulator, or missing check, or failure.
    Community,
    /// `simulator`: validated on a virtualized vendor image (Junos, EOS, SR OS).
    Simulator,
    /// `certifie`: proven physical hardware **and** a recorded human signature.
    Certified,
}

impl SupportLevel {
    /// Text of the registry and of the profile: `community`, `simulator` or `certifie`.
    pub fn text(&self) -> &'static str {
        match self {
            SupportLevel::Community => "communautaire",
            SupportLevel::Simulator => "simulateur",
            SupportLevel::Certified => "certifie",
        }
    }

    /// Reads a text; `None` for any other value (no hidden variant).
    pub fn from_text(text: &str) -> Option<SupportLevel> {
        match text {
            "communautaire" => Some(SupportLevel::Community),
            "simulateur" => Some(SupportLevel::Simulator),
            "certifie" => Some(SupportLevel::Certified),
            _ => None,
        }
    }

    /// Level that the kit can record **alone**: at most `Simulator`.
    pub fn autonomous_cap() -> SupportLevel {
        SupportLevel::Simulator
    }
}

// ---------------------------------------------------------------------------
// The 14 checks
// ---------------------------------------------------------------------------

/// A kit check. `KIT-01` to `KIT-13` are **mandatory**; `KIT-14` is informative.
///
/// | Check | Purpose |
/// |---|---|
/// | `KIT-01` | profile structure (fields, transports, strategy, fragments) |
/// | `KIT-02` | cleanliness: no secret, no `.yang` vendor file, no doubtful license |
/// | `KIT-03` | TLS or SSH negotiation and announced capabilities = profile capabilities |
/// | `KIT-04` | schemas: the profile's model source is reached and compiles |
/// | `KIT-05` | idempotent read: two reads give the same tree |
/// | `KIT-06` | applying fragments: displayed plan = request received (`BRIEF-SIG-1`) |
/// | `KIT-07` | deletion and return to empty: no residue |
/// | `KIT-08` | atomicity: an error in the middle changes nothing |
/// | `KIT-09` | confirmed commit: declared by the profile = supported by the target |
/// | `KIT-10` | out-of-band drift: a change made on the device is detected |
/// | `KIT-11` | `with-defaults` mode: declared by the profile = behavior of the target |
/// | `KIT-12` | resilience: a silent target blocks neither the server nor the timeouts |
/// | `KIT-13` | OpenConfig: each declared function is actually supported |
/// | `KIT-14` | full read time measurement (informative, never blocking) |
///
/// ```
/// use nos_testkit::conformance::KitControl;
/// assert_eq!(KitControl::Kit06.code(), "KIT-06");
/// assert!(KitControl::Kit13.mandatory());
/// assert!(!KitControl::Kit14.mandatory());
/// assert_eq!(KitControl::all().len(), 14);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KitControl {
    /// `KIT-01`.
    Kit01,
    /// `KIT-02`.
    Kit02,
    /// `KIT-03`.
    Kit03,
    /// `KIT-04`.
    Kit04,
    /// `KIT-05`.
    Kit05,
    /// `KIT-06`.
    Kit06,
    /// `KIT-07`.
    Kit07,
    /// `KIT-08`.
    Kit08,
    /// `KIT-09`.
    Kit09,
    /// `KIT-10`.
    Kit10,
    /// `KIT-11`.
    Kit11,
    /// `KIT-12`.
    Kit12,
    /// `KIT-13`.
    Kit13,
    /// `KIT-14`.
    Kit14,
}

impl KitControl {
    /// The 14 checks, in execution order.
    pub fn all() -> [KitControl; 14] {
        [
            KitControl::Kit01,
            KitControl::Kit02,
            KitControl::Kit03,
            KitControl::Kit04,
            KitControl::Kit05,
            KitControl::Kit06,
            KitControl::Kit07,
            KitControl::Kit08,
            KitControl::Kit09,
            KitControl::Kit10,
            KitControl::Kit11,
            KitControl::Kit12,
            KitControl::Kit13,
            KitControl::Kit14,
        ]
    }

    /// Number from 1 to 14.
    pub fn number_value(&self) -> u8 {
        match self {
            KitControl::Kit01 => 1,
            KitControl::Kit02 => 2,
            KitControl::Kit03 => 3,
            KitControl::Kit04 => 4,
            KitControl::Kit05 => 5,
            KitControl::Kit06 => 6,
            KitControl::Kit07 => 7,
            KitControl::Kit08 => 8,
            KitControl::Kit09 => 9,
            KitControl::Kit10 => 10,
            KitControl::Kit11 => 11,
            KitControl::Kit12 => 12,
            KitControl::Kit13 => 13,
            KitControl::Kit14 => 14,
        }
    }

    /// Code written in the reports: `KIT-01` to `KIT-14`.
    pub fn code(&self) -> String {
        format!("KIT-{:02}", self.number_value())
    }

    /// Reads a `KIT-nn` code; `None` for any other text.
    pub fn from_code(code: &str) -> Option<KitControl> {
        KitControl::all().into_iter().find(|c| c.code() == code)
    }

    /// True for `KIT-01` to `KIT-13`. A mandatory failure gives a non-zero exit code.
    pub fn mandatory(&self) -> bool {
        self.number_value() <= 13
    }

    /// Short title, in French, for the Markdown report.
    pub fn title(&self) -> &'static str {
        match self {
            KitControl::Kit01 => "profile structure",
            KitControl::Kit02 => "cleanliness (secrets, models, license)",
            KitControl::Kit03 => "TLS or SSH negotiation and capabilities",
            KitControl::Kit04 => "source and compilation of models",
            KitControl::Kit05 => "idempotent read",
            KitControl::Kit06 => "displayed plan equal to the received request",
            KitControl::Kit07 => "deletion and return to empty",
            KitControl::Kit08 => "atomicity on error",
            KitControl::Kit09 => "confirmed commit",
            KitControl::Kit10 => "out-of-band deviation detection",
            KitControl::Kit11 => "mode with-defaults",
            KitControl::Kit12 => "resilience when the target is silent",
            KitControl::Kit13 => "OpenConfig conformance",
            KitControl::Kit14 => "full read time (informative)",
        }
    }
}

/// Verdict of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The check was run and passes.
    Succeeded,
    /// The check was run and fails (or could not run when it had to).
    Failed,
    /// The check does not apply; see [`NotApplicableReason`].
    NotApplicable,
}

/// Why a check is `NotApplicable`. Only `UndeclaredFunction` keeps the right to the level
/// `simulator`; the other two count as « missing check » and bring back to
/// `community` (see [`compute_levels`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotApplicableReason {
    /// The profile does not declare the function (no confirmed commit, no OpenConfig, no
    /// `with-defaults` for a gNMI profile).
    UndeclaredFunction,
    /// The profile does not provide what is needed to run (no fragment, no
    /// `return_to_empty`, no `invalid`).
    AbsentProfileData,
    /// The target does not allow the check to be done (no
    /// request log on the hardware, no out-of-band access).
    UnsuitableTarget,
}

/// Strength of a `KIT-06` proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofLevel {
    /// The **bytes received** by the target were compared with the
    /// displayed plan (testkit simulator, which logs). Strong proof.
    ReceivedBytes,
    /// Only the **effect** was compared (reading the target back after the write): the external target
    /// does not report the requests it received. Weaker proof, stated as such in the report.
    RereadEffect,
}

/// Direction of a proof exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofDirection {
    /// Sent to the target or the server.
    Sent,
    /// Received from the target or the server.
    Received,
}

/// Protocol of a proof exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofProtocol {
    /// RESTCONF to `nos-server`.
    Restconf,
    /// NETCONF to the device.
    Netconf,
    /// gNMI to the device.
    Gnmi,
    /// Read of a profile file.
    File,
}

/// Textual proof of a network exchange: a **masked** and bounded summary, and the fingerprint of
/// the complete message. Never the whole message (it contains configuration), never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeProof {
    /// Direction.
    pub direction: ProofDirection,
    /// Protocol.
    pub protocol: ProofProtocol,
    /// Readable summary (at most 2,048 characters, secrets replaced by `***`).
    pub summary: String,
    /// SHA-256 of the complete message, 64 lowercase hexadecimal digits.
    pub sha256: String,
}

/// Result of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResult {
    /// The check.
    pub control: KitControl,
    /// The verdict.
    pub verdict: Verdict,
    /// Reason if `NotApplicable`.
    pub reason_not_applicable: Option<NotApplicableReason>,
    /// Strength of the proof (`KIT-06` only).
    pub proof_level: Option<ProofLevel>,
    /// Duration of the check, in milliseconds.
    pub duration_ms: u64,
    /// Diagnostic in one or two sentences (never a secret, never the whole configuration).
    pub diagnostic: String,
    /// Proofs of the network exchanges.
    pub proofs: Vec<ExchangeProof>,
}

// ---------------------------------------------------------------------------
// Target, access, options
// ---------------------------------------------------------------------------

/// Nature of a target: it decides the support level that can be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetNature {
    /// Simulator of `nos-testkit`: maximum level `community`.
    TestkitSimulator,
    /// Virtualized vendor image (Containerlab: Junos, EOS, SR OS): `simulator`.
    ImageBuilder,
    /// Physical hardware: `certifie` **proposed**, never attributed without a human signature.
    RealHardware,
}

/// Direct transport to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetTransport {
    /// gNMI over TLS.
    Gnmi,
    /// NETCONF over SSH.
    Netconf,
}

/// How to reach the device. **No secret**: the password is given by the
/// **name of an environment variable**, read at the moment it is used.
///
/// ```
/// use nos_testkit::conformance::{DeviceAccess, TargetTransport};
/// let a = DeviceAccess::new("eos1", TargetTransport::Gnmi, "127.0.0.1:6030");
/// assert!(a.variable_password.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAccess {
    /// Name of the device in the `nos-server` inventory.
    pub name: String,
    /// Transport direct.
    pub transport: TargetTransport,
    /// Address `host:port`.
    pub address: String,
    /// User name.
    pub user: Option<String>,
    /// Name of the environment variable that holds the password.
    pub variable_password: Option<String>,
    /// gNMI: certificate verification. `None`: the kit refuses
    /// to connect (no mode without verification).
    pub verification_tls: Option<TlsControlVerification>,
    /// NETCONF: host key fingerprint `SHA256:<base64>`. `None`: refuses to connect.
    pub fingerprint_host_key: Option<String>,
    /// gNMI: expected TLS name (SNI and certificate name) when `address` is that of
    /// a [`TcpRelay`] and not that of the device. `None`: the name of the host of `address`. Not
    /// needed with `TlsControlVerification::Fingerprint`, which depends neither on the name nor on the address.
    pub tls_name: Option<String>,
    /// Full read paths coming from the gNMI profile.
    pub read_paths: Vec<String>,
}

impl DeviceAccess {
    /// Access without credentials or verification (to complete before auditing).
    pub fn new(name: &str, transport: TargetTransport, address: &str) -> DeviceAccess {
        DeviceAccess {
            name: name.to_string(),
            transport,
            address: address.to_string(),
            user: None,
            variable_password: None,
            verification_tls: None,
            fingerprint_host_key: None,
            tls_name: None,
            read_paths: Vec::new(),
        }
    }
}

/// Target of an audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTarget {
    /// Simulator of `nos-testkit` (gNMI or NETCONF): level `community` at best.
    TestkitSimulator(DeviceAccess),
    /// Virtualized vendor image: level `simulator` at best.
    ImageBuilder {
        /// Image and version (free text: `eos:4.30`).
        image: String,
        /// Access.
        access: DeviceAccess,
    },
    /// Physical hardware: `certifie` proposed, blocked without a human signature.
    RealHardware {
        /// Hardware reference (inventory number, not a secret serial number).
        reference: String,
        /// Access.
        access: DeviceAccess,
    },
}

impl VerificationTarget {
    /// Nature of the target.
    pub fn nature(&self) -> TargetNature {
        match self {
            VerificationTarget::TestkitSimulator(_) => TargetNature::TestkitSimulator,
            VerificationTarget::ImageBuilder { .. } => TargetNature::ImageBuilder,
            VerificationTarget::RealHardware { .. } => TargetNature::RealHardware,
        }
    }

    /// Access to the device.
    pub fn access(&self) -> &DeviceAccess {
        match self {
            VerificationTarget::TestkitSimulator(access) => access,
            VerificationTarget::ImageBuilder { access, .. } => access,
            VerificationTarget::RealHardware { access, .. } => access,
        }
    }
}

/// Path of a profile folder (`profiles/<name>/`).
///
/// ```
/// use std::path::Path;
/// use nos_testkit::conformance::ProfilePath;
/// let p = ProfilePath::new(Path::new("profils/arista-eos"));
/// assert_eq!(p.folder_name(), "arista-eos");
/// assert!(p.profile_file().ends_with("profil.yaml"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePath(PathBuf);

impl ProfilePath {
    /// Wraps a path (nothing is read).
    pub fn new(folder: &Path) -> ProfilePath {
        ProfilePath(folder.to_path_buf())
    }

    /// The profile folder.
    pub fn folder(&self) -> &Path {
        &self.0
    }

    /// `<folder>/profile.yaml`.
    pub fn profile_file(&self) -> PathBuf {
        self.0.join("profil.yaml")
    }

    /// Name of the folder (last element of the path), `""` if the path has none.
    pub fn folder_name(&self) -> String {
        self.0
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Options of an audit.
///
/// ```
/// use nos_testkit::conformance::OptionsAudit;
/// let o = OptionsAudit::by_default();
/// assert!(o.checks.is_none());
/// assert!(!o.stop_at_first_failure);
/// ```
#[derive(Debug, Clone)]
pub struct OptionsAudit {
    /// Checks to run (`None`: all 14). The others are absent from the report: the audit is
    /// **partial**, it writes nothing to the registry (a partial audit proves nothing).
    pub checks: Option<Vec<KitControl>>,
    /// Maximum duration of a check. Default: 60 s.
    pub control_timeout: Duration,
    /// Delay that `KIT-12` gives a silent target before concluding it is down. Default: 3 s.
    pub silent_timeout: Duration,
    /// Imposed timestamp (RFC 3339, UTC), for a reproducible report. `None`: the clock.
    pub timestamp: Option<String>,
    /// Known secret values (passwords and tokens): they are **searched for and
    /// masked** in everything the kit writes (`KIT-02` searches for them in the profile).
    pub secrets_known: Vec<SecretGnmi>,
    /// Stops after the first mandatory check that fails (the following ones are absent).
    pub stop_at_first_failure: bool,
}

impl OptionsAudit {
    /// Default options: 14 checks, 60 s, silent 3 s, clock, no known secret.
    pub fn by_default() -> OptionsAudit {
        OptionsAudit {
            checks: None,
            control_timeout: Duration::from_secs(60),
            silent_timeout: Duration::from_secs(3),
            timestamp: None,
            secrets_known: Vec::new(),
            stop_at_first_failure: false,
        }
    }

    /// Checks the options: every known secret must be **at
    /// least 6 bytes**; `control_timeout` and `silent_timeout` non-zero; `timestamp` in RFC
    /// 3339 UTC format if given. Error: [`TestkitError::Configuration`] (without
    /// quoting the secret). `audit` calls it first.
    pub fn verify(&self) -> Result<(), TestkitError> {
        if self.control_timeout.is_zero() || self.silent_timeout.is_zero() {
            return Err(TestkitError::Configuration {
                reason: "check timeouts must be positive".into(),
            });
        }
        if self.secrets_known.iter().any(|s| s.value().len() < 6) {
            return Err(TestkitError::Configuration {
                reason: "a known secret must contain at least six bytes".into(),
            });
        }
        if let Some(date) = &self.timestamp
            && (!date.ends_with('Z') || date.len() < 20 || !date.contains('T'))
        {
            return Err(TestkitError::Configuration {
                reason: "the timestamp must be RFC 3339 in UTC".into(),
            });
        }
        if let Some(checks) = &self.checks {
            let mut seen_items = HashSet::new();
            if checks.iter().any(|c| !seen_items.insert(*c)) {
                return Err(TestkitError::Configuration {
                    reason: "the selection contains a repeated check".into(),
                });
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The profile, read by the kit
// ---------------------------------------------------------------------------

/// Transport declared by a profile, as the kit reads it (its own reading of the YAML).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenTransport {
    /// `netconf`, `gnmi` or `cli`.
    pub type_transport: String,
    /// Port, if declared.
    pub port: Option<u16>,
    /// gNMI: origin (`openconfig`, `native`...), if declared.
    pub origin: Option<String>,
    /// gNMI: required models.
    pub required_models: Vec<String>,
    /// Read paths declared for gNMI.
    pub read_paths: Vec<String>,
}

/// What the kit keeps from a profile. **Independent** reading from that of
/// `nos-connect`: a disagreement between the two is a defect to report, not to hide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenProfile {
    /// Profile name.
    pub name: String,
    /// Brand.
    pub brand: String,
    /// Transports by priority (empty: implicit NETCONF 830, as in J1).
    pub transports: Vec<SeenTransport>,
    /// Level declared by the profile (`support_level`), if it is.
    pub level_declared: Option<SupportLevel>,
    /// Source of the models: `get-schema`, `repository-git`, `capabilities-gnmi`.
    pub source_models: Option<String>,
    /// Write strategy (`candidate-commit`, `running-direct`, `set-gnmi`), if declared.
    pub write_strategy: Option<String>,
    /// The profile declares a confirmed commit (`KIT-09`).
    pub confirmed_commit: bool,
    /// Declared `with-defaults` mode (`defaults_mode`), if it is (`KIT-11`).
    pub defaults_mode: Option<String>,
    /// Declared supported OpenConfig functions (`KIT-13`).
    pub openconfig_functions: Vec<String>,
    /// Relative paths of the fragments (`conformance_kit.fragments`).
    pub fragments: Vec<String>,
}

impl SeenProfile {
    /// Reads `<folder>/profile.yaml`: unknown fields refused (as in the J1 profile), ordinary
    /// file of 1 MiB at most, no symbolic link. Returns [`TestkitError::Profile`]. This is the
    /// purpose of `KIT-01`: the reading **is** the structural validation.
    pub fn read(profile: &ProfilePath) -> Result<SeenProfile, TestkitError> {
        let path = profile.profile_file();
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 1024 * 1024 {
            return Err(profile_error(
                &path,
                "not a regular file or larger than 1 MiB",
            ));
        }
        let content = fs::read_to_string(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            name: String,
            brand: String,
            #[serde(default)]
            model: Option<String>,
            #[serde(default)]
            family: Option<String>,
            #[serde(default)]
            software_versions: Vec<String>,
            #[serde(default)]
            recognition: Vec<String>,
            #[serde(default)]
            acquire_lock: Option<bool>,
            #[serde(default)]
            validate_before_commit: Option<bool>,
            #[serde(default)]
            deletion: Option<String>,
            #[serde(default)]
            default_operation: Option<String>,
            #[serde(default)]
            read_filters: Vec<String>,
            #[serde(default)]
            support_level: Option<String>,
            #[serde(default)]
            transport: Option<RawTransport>,
            #[serde(default)]
            transports: Option<Vec<RawTransport>>,
            #[serde(default)]
            modules: Option<RawModules>,
            #[serde(default)]
            write_strategy: Option<RawStrategy>,
            #[serde(default)]
            target_datastore: Option<String>,
            #[serde(default)]
            defaults_mode: Option<String>,
            #[serde(default)]
            openconfig_functions: Vec<String>,
            #[serde(default)]
            openconfig: Option<BTreeMap<String, bool>>,
            #[serde(default)]
            conformance_kit: Option<RawKit>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawTransport {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            port: Option<u16>,
            #[serde(default)]
            origin: Option<String>,
            #[serde(default)]
            required_models: Vec<String>,
            #[serde(default)]
            read_paths: Vec<String>,
            #[serde(default)]
            encoding: Option<String>,
            #[serde(default)]
            recognition: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawModules {
            source: String,
            #[serde(default)]
            departure: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[serde(untagged)]
        enum RawStrategy {
            Text(String),
            Map(MapStrategy),
        }
        #[derive(Deserialize)]
        struct MapStrategy {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            confirmed_commit: Option<Value>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawKit {
            #[serde(default)]
            fragments: Vec<String>,
        }
        let raw: Raw =
            yaml_serde::from_str(&content).map_err(|e| profile_error(&path, e.to_string()))?;
        if raw.name != profile.folder_name() {
            return Err(profile_error(
                &path,
                "the declared name must match the folder name",
            ));
        }
        let _struct_fields = (
            &raw.model,
            &raw.family,
            &raw.software_versions,
            &raw.recognition,
            &raw.acquire_lock,
            &raw.validate_before_commit,
            &raw.deletion,
            &raw.default_operation,
            &raw.read_filters,
        );
        let level_declared = match raw.support_level.as_deref() {
            Some(t) => Some(
                SupportLevel::from_text(t)
                    .ok_or_else(|| profile_error(&path, "unknown niveau_support"))?,
            ),
            None => None,
        };
        if raw.transport.is_some() && raw.transports.is_some() {
            return Err(profile_error(
                &path,
                "transport and transports cannot coexist",
            ));
        }
        let transports_raw = raw
            .transports
            .unwrap_or_else(|| raw.transport.into_iter().collect());
        if transports_raw.is_empty() {
            return Err(profile_error(&path, "at least one transport is required"));
        }
        let mut transports = Vec::with_capacity(transports_raw.len());
        for t in transports_raw {
            let _recognition = &t.recognition;
            if !matches!(t.kind.as_str(), "netconf" | "gnmi" | "cli") {
                return Err(profile_error(&path, "unknown transport type"));
            }
            if t.kind == "gnmi"
                && (t.read_paths.is_empty()
                    || !matches!(t.encoding.as_deref(), Some("json_ietf" | "JSON_IETF")))
            {
                return Err(profile_error(
                    &path,
                    "gNMI transport without read paths or JSON_IETF encoding",
                ));
            }
            transports.push(SeenTransport {
                type_transport: t.kind,
                port: t.port,
                origin: t.origin,
                required_models: t.required_models,
                read_paths: t.read_paths,
            });
        }
        let source_models = raw.modules.as_ref().map(|m| m.source.clone());
        if let Some(m) = &raw.modules
            && m.departure.is_empty()
        {
            return Err(profile_error(&path, "modules.depart cannot be empty"));
        }
        let (write_strategy, confirmed_commit) = match raw.write_strategy {
            Some(RawStrategy::Text(s)) => (Some(s), false),
            Some(RawStrategy::Map(s)) => (Some(s.kind), s.confirmed_commit.is_some()),
            None => (None, false),
        };
        if let Some(s) = &write_strategy {
            let t = transports
                .first()
                .map(|x| x.type_transport.as_str())
                .unwrap_or("");
            if (t == "gnmi") != (s == "set-gnmi") {
                return Err(profile_error(
                    &path,
                    "strategy inconsistent with the transport",
                ));
            }
        }
        let mut functions = raw.openconfig_functions;
        if let Some(map) = raw.openconfig {
            functions.extend(map.into_iter().filter_map(|(k, v)| v.then_some(k)));
        }
        if let Some(ds) = raw.target_datastore.as_deref()
            && ds.is_empty()
        {
            return Err(profile_error(&path, "datastore_cible empty"));
        }
        let profile_seen = SeenProfile {
            name: raw.name,
            brand: raw.brand,
            transports,
            level_declared,
            source_models,
            write_strategy,
            confirmed_commit,
            defaults_mode: raw.defaults_mode,
            openconfig_functions: functions,
            fragments: raw.conformance_kit.map(|k| k.fragments).unwrap_or_default(),
        };
        for fragment in &profile_seen.fragments {
            FragmentKit::do_load(profile, fragment)
                .map_err(|_| profile_error(&path, "declared fragment missing or invalid"))?;
        }
        Ok(profile_seen)
    }
}

/// SHA-256 fingerprint of a profile: sum, in alphabetical order of the relative
/// paths (separator `/`), of `path NUL length NUL bytes` for each **ordinary** file of the folder
/// (symbolic links refused, 256 files and 1 MiB per file at most). Bytes read as
/// they are (the line ending is fixed by `.gitattributes`). The file `signature-certification.yaml`, if it exists, is
/// **excluded** (it signs the fingerprint, so it cannot be part of it).
///
/// 64 lowercase hexadecimal digits.
pub fn fingerprint_profile(profile: &ProfilePath) -> Result<String, TestkitError> {
    let mut files = Vec::new();
    collect_files(profile.folder(), profile.folder(), &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.len() > 256 {
        return Err(profile_error(profile.folder(), "more than 256 files"));
    }
    let mut hash = Sha256::new();
    for (rel, path) in files {
        if rel == "signature-certification.yaml" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if meta.len() > 1024 * 1024 {
            return Err(profile_error(&path, "file larger than 1 MiB"));
        }
        let data = fs::read(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        hash.update(rel.as_bytes());
        hash.update([0]);
        hash.update(data.len().to_string().as_bytes());
        hash.update([0]);
        hash.update(data);
    }
    Ok(hex(&hash.finalize()))
}

// ---------------------------------------------------------------------------
// Test fragments
// ---------------------------------------------------------------------------

/// A value at a path.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueToPath {
    /// Absolute path `[origin:]/a/b[k=v]` (same rules as `ControlPath`). No wildcard.
    pub path: String,
    /// Value in RFC 7951 JSON (leaf: bare value; container: object; list: array).
    pub value: Value,
}

/// Operations of a fragment, in the canonical order `delete`, `replace`, `update`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OperationsFragment {
    /// Paths to delete.
    pub deletions: Vec<String>,
    /// Replacements.
    pub replacements: Vec<ValueToPath>,
    /// Updates.
    pub updates: Vec<ValueToPath>,
}

/// What a read must find at a path after a fragment has been applied.
#[derive(Debug, Clone, PartialEq)]
pub enum ExpectedValue {
    /// The path exists with this value.
    Present(Value),
    /// The path does not exist.
    Absent,
}

/// An expectation: path and value.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpectedFragment {
    /// Absolute path.
    pub path: String,
    /// Expected value.
    pub value: ExpectedValue,
}

/// Test fragment of configuration (`conformance_kit.fragments` of a profile).
///
/// YAML format, version 1 (unknown fields refused; 1 MiB and 1,000
/// operations at most; no field named `password`, `secret`, `private_key` or `token`):
///
/// ```yaml
/// format: 1
/// nom: interface-mtu
/// description: "Sets the MTU of an interface, then removes it."
/// origine: openconfig            # optional; default: origin of the profile's gNMI transport
/// espaces_de_noms: {}            # optional; prefix -> URI, for NETCONF profiles
/// appliquer:
///   mises_a_jour:
///     - chemin: "/interfaces/interface[name=Ethernet1]/config"
///       valeur: { name: Ethernet1, mtu: 9000 }
/// attendu:
///   - chemin: "/interfaces/interface[name=Ethernet1]/config/mtu"
///     valeur: 9000
///   - chemin: "/interfaces/interface[name=Ethernet9]"
///     absent: true
/// retour_a_vide:                 # optional; absent: KIT-07 not applicable (data missing)
///   suppressions: ["/interfaces/interface[name=Ethernet1]"]
/// invalide:                      # optional; absent: KIT-08 not applicable (data missing)
///   mises_a_jour:
///     - chemin: "/interfaces/interface[name=Ethernet1]/config/mtu"
///       valeur: "pas-un-entier"
/// ```
///
/// The fields of an operation (`deletions`, `replacements`, `updates`) are optional.
/// An expectation carries `value:` **or** `absent: true`, never both.
#[derive(Debug, Clone, PartialEq)]
pub struct FragmentKit {
    /// Name of the fragment.
    pub name: String,
    /// Free description.
    pub description: Option<String>,
    /// gNMI origin of the paths.
    pub origin: Option<String>,
    /// Namespaces (NETCONF): prefix to URI.
    pub namespaces: BTreeMap<String, String>,
    /// Operations to apply in **one** transaction.
    pub apply: OperationsFragment,
    /// What the read must show next.
    pub expected: Vec<ExpectedFragment>,
    /// Operations that bring the device back to the state from before `apply`.
    pub return_to_empty: Option<OperationsFragment>,
    /// Operations the target must **refuse** (added
    /// after `apply` in the same transaction by `KIT-08`).
    pub invalid: Option<OperationsFragment>,
    /// Relative path of the file, for messages.
    pub file: String,
}

impl FragmentKit {
    /// Reads a fragment from the profile folder: the path `relative` is
    /// **canonicalized** and refused if it leaves the profile folder (symbolic
    /// link, junction), if it is missing or not an ordinary file. Error: [`TestkitError::Fragment`].
    pub fn do_load(profile: &ProfilePath, relative: &str) -> Result<FragmentKit, TestkitError> {
        let rel = Path::new(relative);
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(fragment_error(relative, "invalid relative path"));
        }
        let path = profile.folder().join(rel);
        let canonical_base = fs::canonicalize(profile.folder())
            .map_err(|e| fragment_error(relative, e.to_string()))?;
        let canonical =
            fs::canonicalize(&path).map_err(|e| fragment_error(relative, e.to_string()))?;
        let meta =
            fs::symlink_metadata(&path).map_err(|e| fragment_error(relative, e.to_string()))?;
        if !canonical.starts_with(&canonical_base)
            || meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > 1024 * 1024
        {
            return Err(fragment_error(
                relative,
                "file missing, not regular, too large or outside the profile",
            ));
        }
        let text = fs::read_to_string(path).map_err(|e| fragment_error(relative, e.to_string()))?;
        Self::from_yaml(&text, relative)
    }

    /// Parses the YAML text of a fragment (for tests:
    /// no file). `file` is only used in error messages.
    pub fn from_yaml(text: &str, file: &str) -> Result<FragmentKit, TestkitError> {
        parse_fragment(text, file)
    }
}

// ---------------------------------------------------------------------------
// Displayed plan, received requests, comparison (KIT-06)
// ---------------------------------------------------------------------------

/// Kind of an operation of a displayed plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplayedKind {
    /// `delete`.
    Deletion,
    /// `replace`.
    Replacement,
    /// `update`.
    Update,
}

/// Value of a displayed operation.
#[derive(Debug, Clone, PartialEq)]
pub enum DisplayedValue {
    /// Readable JSON.
    Json(Value),
    /// Value masked by the server (`***`). It **never passes without
    /// comparison**: the plan does not show it, so `plan_equal_request` compares it **to the
    /// value of the fragment** and the received request must carry this same
    /// value; without a fragment to check it against, the verdict is `Failed`.
    Masked,
}

/// An operation of the plan displayed by the server.
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayedOperation {
    /// Kind.
    pub kind: DisplayedKind,
    /// Absolute path, **parsed**: the comparison is
    /// **structural** (`ControlPath::equivalent`: elements and keys; origin
    /// absent, empty or `native` equivalent), never on the text.
    pub path: ControlPath,
    /// Value (`None` for a deletion).
    pub value: Option<DisplayedValue>,
}

/// Plan that the server **displays** before writing (`dry-run`).
///
/// For gNMI, one line per operation: `delete <path>`,
/// `replace <path> <JSON>`, `update <path> <JSON>`, in sending order. For
/// NETCONF: the XML payload `edit-config` (`xml`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DisplayedPlan {
    /// Operations (gNMI).
    pub operations: Vec<DisplayedOperation>,
    /// XML payload of `edit-config` (NETCONF).
    pub xml: Option<String>,
}

impl DisplayedPlan {
    /// Parses the text of a gNMI plan (one line
    /// per operation; paths parsed by `ControlPath::parse`).
    /// Unknown line: [`TestkitError::Protocol`] error; never panics.
    pub fn from_gnmi_text(text: &str) -> Result<DisplayedPlan, TestkitError> {
        let mut operations = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut it = line.splitn(3, ' ');
            let (kind, path) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            let kind = match kind {
                "delete" => DisplayedKind::Deletion,
                "replace" => DisplayedKind::Replacement,
                "update" => DisplayedKind::Update,
                _ => return Err(protocol("unknown line kind")),
            };
            let value = if kind == DisplayedKind::Deletion {
                None
            } else {
                let raw = it
                    .next()
                    .ok_or_else(|| protocol("value missing from the plan"))?;
                Some(DisplayedValue::Json(
                    serde_json::from_str(raw)
                        .map_err(|_| protocol("invalid JSON value in the plan"))?,
                ))
            };
            operations.push(DisplayedOperation {
                kind,
                path: parse_local_path(path)?,
                value,
            });
        }
        Ok(DisplayedPlan {
            operations,
            xml: None,
        })
    }
}

/// What the device actually received, when it can be observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestSource {
    /// Log of the testkit's gNMI simulator: exact protobuf bytes.
    Gnmi(Vec<CapturedGnmiRequest>),
    /// Log of the testkit's NETCONF simulator.
    Netconf(Vec<LogMessage>),
}

/// Compares a displayed gNMI plan with the received request `Set` **and** with the
/// operations of the fragment (`BRIEF-SIG-1`): same operations, **same order** (`delete`, `replace`,
/// `update`), same paths (structural comparison), same values **in decoded JSON** (the
/// order of object keys does not matter, that of array elements does). A `Masked` value
/// is compared with that of the fragment (and the request must match it); it never
/// passes without comparison. Returns `Err(diagnostic)` at the first mismatch, with the rank of
/// the operation, its kind and its path, **without value**.
///
/// ```no_run
/// # fn f(plan: &nos_testkit::conformance::DisplayedPlan, received: &nos_testkit::sim_gnmi::SetRequest,
/// #      fragment: &nos_testkit::conformance::OperationsFragment) {
/// if let Err(diagnostic) = nos_testkit::conformance::plan_equal_request(plan, received, fragment, None) {
///     eprintln!("{diagnostic}");
/// }
/// # }
/// ```
pub fn plan_equal_request(
    plan: &DisplayedPlan,
    received: &SetRequest,
    fragment: &OperationsFragment,
    origin_default: Option<&str>,
) -> Result<(), String> {
    let expected = ops_requested(fragment, origin_default).map_err(|e| e.to_string())?;
    let received_ops = request_to_ops(received);
    if expected != received_ops {
        let mismatch = expected
            .iter()
            .zip(&received_ops)
            .position(|(a, b)| a != b)
            .or_else(|| Some(expected.len().min(received_ops.len())));
        if let Some(i) = mismatch
            && let Some((_, path, _)) = received_ops.get(i).or_else(|| expected.get(i))
        {
            return Err(format!(
                "operation {}: request differs at path {}",
                i + 1,
                path
            ));
        }
        return Err("the received request differs from the fragment".into());
    }
    if plan.operations.len() != received_ops.len() {
        return Err("the plan and the request do not have the same number of operations".into());
    }
    for (i, ((kind, path, value), displayed)) in
        received_ops.iter().zip(&plan.operations).enumerate()
    {
        if kind != &displayed.kind || !path.equivalent(&displayed.path) {
            return Err(format!("operation {}: kind or path differs", i + 1));
        }
        let displayed_value = match (&displayed.value, value) {
            (None, None) => true,
            (Some(DisplayedValue::Json(v)), Some(expected)) => v == expected,
            (Some(DisplayedValue::Masked), Some(_)) => true,
            _ => false,
        };
        if !displayed_value {
            return Err(format!(
                "operation {}: value differs at path {}",
                i + 1,
                path
            ));
        }
    }
    Ok(())
}

/// Compares the received request `Set` with the operations of the **fragment** (without going
/// through the plan): a server whose displayed plan and sent request are wrong **in the same
/// way** is thus detected. Same comparison rules as `plan_equal_request`. The paths of the fragment are
/// absolute: the origin of the fragment (otherwise `origin_default`) is added to those that have none.
pub fn request_equal_fragment(
    received: &SetRequest,
    fragment: &OperationsFragment,
    origin_default: Option<&str>,
) -> Result<(), String> {
    if ops_requested(fragment, origin_default).map_err(|e| e.to_string())?
        == request_to_ops(received)
    {
        Ok(())
    } else {
        Err("the received request differs from the fragment operations".into())
    }
}

/// Canonical form of an XML document to compare two `edit-config`:
/// whitespace between tags removed, attributes sorted,
/// namespaces resolved. Returns [`TestkitError::Protocol`] if the XML is malformed.
pub fn canonical_xml(xml: &str) -> Result<String, TestkitError> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut writer = quick_xml::Writer::new(Vec::new());
    let mut names: Vec<String> = Vec::new();
    let mut spaces: Vec<BTreeMap<String, String>> = Vec::new();
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Eof) => {
                if !names.is_empty() {
                    return Err(protocol("XML tag not closed"));
                }
                break;
            }
            Ok(quick_xml::events::Event::Start(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocol("invalid XML attribute"))?;
                let mut ns = spaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let path_prefix = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(path_prefix.to_string(), a.value.as_ref().to_string());
                    }
                }
                let name = extended_xml_name(e.name().as_ref(), &ns, false)?;
                names.push(name.clone());
                spaces.push(ns.clone());
                let mut attrs_extended = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        continue;
                    }
                    attrs_extended.push((
                        extended_xml_name(a.key.as_ref(), &ns, true)?,
                        a.value.into_owned(),
                    ));
                }
                attrs_extended.sort_by(|a, b| a.0.cmp(&b.0));
                let mut start = quick_xml::events::BytesStart::new(name);
                for (k, v) in attrs_extended {
                    start.push_attribute((k.as_str(), v.as_str()));
                }
                writer
                    .write_event(quick_xml::events::Event::Start(start))
                    .map_err(|_| protocol("XML write impossible"))?;
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let name = extended_xml_name(
                    e.name().as_ref(),
                    spaces
                        .last()
                        .ok_or_else(|| protocol("unexpected XML closing tag"))?,
                    false,
                )?;
                if names.pop().as_deref() != Some(name.as_str()) {
                    return Err(protocol("XML tags do not match"));
                }
                spaces.pop();
                writer
                    .write_event(quick_xml::events::Event::End(
                        quick_xml::events::BytesEnd::new(name),
                    ))
                    .map_err(|_| protocol("XML write impossible"))?;
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocol("invalid XML attribute"))?;
                let mut ns = spaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let path_prefix = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(path_prefix.to_string(), a.value.as_ref().to_string());
                    }
                }
                let name = extended_xml_name(e.name().as_ref(), &ns, false)?;
                let mut attrs_extended = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k != "xmlns" && !k.starts_with("xmlns:") {
                        attrs_extended.push((
                            extended_xml_name(a.key.as_ref(), &ns, true)?,
                            a.value.into_owned(),
                        ));
                    }
                }
                attrs_extended.sort_by(|a, b| a.0.cmp(&b.0));
                let mut empty = quick_xml::events::BytesStart::new(name);
                for (k, v) in attrs_extended {
                    empty.push_attribute((k.as_str(), v.as_str()));
                }
                writer
                    .write_event(quick_xml::events::Event::Empty(empty))
                    .map_err(|_| protocol("XML write impossible"))?;
            }
            Ok(event) => writer
                .write_event(event)
                .map_err(|_| protocol("XML write impossible"))?,
            Err(_) => return Err(protocol("malformed XML document")),
        }
    }
    String::from_utf8(writer.into_inner()).map_err(|_| protocol("XML not UTF-8"))
}

fn extended_xml_name(
    name: &str,
    spaces: &BTreeMap<String, String>,
    attribute: bool,
) -> Result<String, TestkitError> {
    let (path_prefix, local) = name.split_once(':').unwrap_or(("", name));
    let uri = if path_prefix.is_empty() && attribute {
        None
    } else {
        spaces.get(path_prefix).map(String::as_str)
    };
    match (path_prefix.is_empty(), uri) {
        (false, None) => Err(protocol("undeclared XML prefix")),
        (_, Some(uri)) if !uri.is_empty() => Ok(format!("{{{uri}}}{local}")),
        _ => Ok(local.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Access to the server (RESTCONF) and to the device (black box)
// ---------------------------------------------------------------------------

/// Result of a change requested from the server.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationResult {
    /// Plan that the server displayed for this write.
    pub plan: DisplayedPlan,
    /// True if the server reports success.
    pub success: bool,
    /// Server message (bounded, masked).
    pub message: String,
}

/// Synchronization state of a device as seen by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// The server's copy is equal to the device.
    InSync,
    /// Detected drifts (paths, without value).
    OutOfSync {
        /// Drifting paths.
        drifts: Vec<String>,
    },
}

/// Driver of `nos-server` **over RESTCONF only** (never by code call). Object-safe
/// trait: the WP515T tests replace it with a fake server that displays a
/// false plan, loses a write, sends two `Set` or stops responding.
///
/// The exact mapping of the RESTCONF URLs (inventory, plan, application,
/// comparison) is an open question of the contract (WP502, question 1): it
/// is hidden behind this trait, **in `RestconfDriver`**, and fixed by WP515.
pub trait ServerDriver: Send + Sync {
    /// Environment variable of the RESTCONF token, if the driver uses it.
    fn variable_token(&self) -> Option<&str> {
        None
    }
    /// Synchronizes the server's copy from the device.
    fn sync_from<'a>(&'a self, device: &'a str) -> FutureKit<'a, ()>;
    /// Requests the plan **without sending anything to the device**: the
    /// kit checks that **no** `Set` was received during this call (`KIT-06`).
    fn display_plan<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, DisplayedPlan>;
    /// Applies a set of operations in one transaction:
    /// **exactly one** `Set` must reach the device (`KIT-06`).
    fn apply<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, ApplicationResult>;
    /// Reads the device configuration as seen by the server (RFC 7951 JSON).
    fn read_config<'a>(&'a self, device: &'a str) -> FutureKit<'a, Value>;
    /// Compares the server's copy with the device.
    fn verify_sync<'a>(&'a self, device: &'a str) -> FutureKit<'a, SyncState>;
    /// True if the server responds (used by `KIT-12` while the target is silent).
    fn available<'a>(&'a self) -> FutureKit<'a, bool>;
}

/// Capabilities observed on the device, as text
/// (gNMI: `model:version`, `encoding:JSON_IETF`; NETCONF: capability URN).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedCapabilities {
    /// Capabilities, sorted.
    pub capabilities: Vec<String>,
    /// `with-defaults` modes announced by the target (`report-all`,
    /// `trim`, `explicit`, `report-all-tagged`); empty for gNMI.
    pub default_modes: Vec<String>,
}

/// A schema module observed on the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedModule {
    /// Module name.
    pub name: String,
    /// Revision or version, if the device provides it.
    pub revision: Option<String>,
}

/// Schema observed on the device (`KIT-04`):
/// NETCONF `get-schema` and YANG library, gNMI `Capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedSchema {
    /// Modules, sorted by name.
    pub modules: Vec<ObservedModule>,
}

/// Result of a confirmed commit trial (`KIT-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmedCommitResult {
    /// The target announces `:confirmed-commit`.
    pub announcement: bool,
    /// The confirmed commit, **not confirmed**, was rolled back alone within the timeout (re-read
    /// config equal to the one before). False if `announcement` is false (nothing was then written).
    pub undone_only: bool,
}

/// Direct access to the device, as a black box. A WP515T fake implements this
/// trait to produce each defect: incomplete schema (`KIT-04`), confirmed commit
/// announced but not rolled back (`KIT-09`), false `with-defaults` mode (`KIT-11`), silent target (`KIT-12`).
pub trait DeviceProbe: Send + Sync {
    /// Nature of the target **imposed by the probe** (not by the
    /// caller): `GnmiProbe::simulator` returns `TestkitSimulator`. `audit` refuses (`Configuration`) a `VerificationTarget` whose
    /// nature differs: a simulator cannot pass as an image.
    fn nature(&self) -> TargetNature;
    /// Negotiates TLS or SSH then reads the capabilities (`KIT-03`).
    /// The certificate or the host key are **always** verified.
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities>;
    /// Reads the configuration at the given paths (RFC
    /// 7951 JSON; empty paths: the whole configuration).
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value>;
    /// Reads the schema that the device serves (`KIT-04`).
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema>;
    /// Reads the whole configuration with a `with-defaults` mode
    /// (`KIT-11`): `report-all`, `trim`, `explicit`, `report-all-tagged`. gNMI: refuses (`Configuration`).
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value>;
    /// Tries a confirmed commit of a harmless change with this timeout
    /// (seconds), does not confirm it, waits for the timeout plus a margin and
    /// re-reads (`KIT-09`). Target without `:confirmed-commit`: writes nothing and returns `announcement: false`.
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult>;
    /// Auxiliary diagnostic of the last KIT-09 attempt, if it had to restore the target manually.
    fn diagnostic_commit_confirmed(&self) -> Option<String> {
        None
    }
    /// Variant that lets NETCONF probes take the path and the namespace from the
    /// profile. Test probes keep their historical implementation by default.
    fn commit_confirmed_profile<'a>(
        &'a self,
        timeout_s: u32,
        _profile: &'a ProfilePath,
    ) -> FutureKit<'a, ConfirmedCommitResult> {
        self.confirmed_commit(timeout_s)
    }
    /// Requests that the device received, if they can be observed (`None`: image or
    /// hardware that does not show them; `KIT-06` falls back to the effect, `ProofLevel::RereadEffect`). The kit
    /// calls it **before** and **after** each call to the server and compares the
    /// logs; an **empty** log where a request is expected is a failure.
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>>;
    /// Changes a value **out of band** through a `Set` (gNMI) or a `edit-config` (NETCONF)
    /// sent **directly by the probe to the device**, without going through `nos-server`:
    /// this is what makes `KIT-10` possible on a real image or real hardware.
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()>;
    /// Makes the target **silent** (`true`) or restores it (`false`) for
    /// `KIT-12`. Testkit simulator: `Silent` outage. Image or hardware: the
    /// testkit's [`TcpRelay`] (the connection stays open, no more bytes
    /// pass). Without relay or simulator: `Configuration`, and `KIT-12` is `NotApplicable(UnsuitableTarget)`.
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()>;
}

/// Small TCP relay of the testkit, placed **between `nos-server` and the device** to make a
/// real target silent (`KIT-12`) without touching the device. It copies the bytes in both
/// directions without reading them: TLS and SSH stay end to end (nothing is
/// decrypted). Listens on **loopback only**; the server's inventory must point to its
/// address for the check to make sense, but **keep the TLS name of the device** ([`DeviceAccess::tls_name`])
/// for SNI and certificate verification: otherwise a real image would fail wrongly.
/// With fingerprint verification, neither name nor address come into play.
pub struct TcpRelay {
    address: std::net::SocketAddr,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpRelay {
    /// Starts a relay to `target` on a free loopback port.
    pub async fn start(target: std::net::SocketAddr) -> Result<TcpRelay, TestkitError> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| TestkitError::Configuration {
                reason: format!("relay listen impossible : {e}"),
            })?;
        let address = listener
            .local_addr()
            .map_err(|e| TestkitError::Configuration {
                reason: format!("relay address impossible : {e}"),
            })?;
        let silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state = silent.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted_flag = listener.accept() => {
                        let Ok((client, _)) = accepted_flag else { break };
                        let Ok(Ok(target)) = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(target)).await else { continue };
                        let silent = state.clone();
                        connections.spawn(async move { relay_connection(client, target, silent).await; });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(TcpRelay {
            address,
            silent,
            task,
        })
    }

    /// Listening address of the relay.
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    /// `true`: no more bytes pass, connections stay
    /// open (silence). `false`: traffic resumes.
    pub fn render_silent(&self, silent: bool) {
        self.silent
            .store(silent, std::sync::atomic::Ordering::SeqCst);
    }

    /// Cuts all ongoing connections (without a clean close).
    pub fn do_cut(&self) {
        self.task.abort();
    }

    /// Stops the relay.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn relay_connection(
    client: tokio::net::TcpStream,
    target: tokio::net::TcpStream,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let (client_lire, client_ecrire) = client.into_split();
    let (cible_lire, cible_ecrire) = target.into_split();
    let to_target = pump_bytes(client_lire, cible_ecrire, silent.clone());
    let to_client = pump_bytes(cible_lire, client_ecrire, silent);
    let _ = tokio::join!(to_target, to_client);
}

async fn pump_bytes<R, W>(
    mut read: R,
    mut write: W,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = match read.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if !silent.load(std::sync::atomic::Ordering::SeqCst)
            && (write.write_all(&buffer[..n]).await.is_err() || write.flush().await.is_err())
        {
            break;
        }
    }
    let _ = write.shutdown().await;
}

/// RESTCONF driver of `nos-server` (implementation of [`ServerDriver`]).
///
/// The driver speaks HTTPS only (`http://` is refused, `BRIEF-SEC-1`) and trusts only the
/// authority it was given. The mapping to the RESTCONF API of `nos-server`:
///
/// - `sync_from`: `POST /restconf/data/tailf-ncs:devices/device=<name>/sync-from`;
/// - `read_config`: `GET /restconf/data/tailf-ncs:devices/device=<name>/config`;
/// - `verify_sync`: the `check-sync` action, then `compare-config` for the drifting paths;
/// - `display_plan`: the same request with `?dry-run=native`, nothing is applied;
/// - `apply`: one `PATCH` of the device configuration for a fragment of updates, one `PUT` for a
///   single replacement, one `DELETE` for a single deletion;
/// - `available`: `GET /restconf`.
///
/// RESTCONF cannot carry a deletion together with an update in one request (RFC 8040 `PATCH` only
/// merges), so such a fragment is refused instead of being sent as two transactions (the kit expects
/// exactly one `Set`).
pub struct RestconfDriver {
    url_base: String,
    pem_authority: String,
    variable_token: String,
}

/// Method, path and JSON body of one RESTCONF request.
type DriverRequest = (&'static str, String, Option<Value>);

/// Longest response text kept in a driver message.
const DRIVER_MESSAGE_MAX: usize = 512;
/// Time limit of one RESTCONF exchange.
const DRIVER_TIMEOUT: Duration = Duration::from_secs(30);

impl RestconfDriver {
    /// Prepares a driver. `url_base`: `https://host[:port]`; `http://` is **refused** at use
    /// (`BRIEF-SEC-1`). `pem_authority`: the trusted authority, as PEM text or as the path of a PEM
    /// file; when empty, the path in the environment variable `NOS_CONFORMANCE_CA` is used, and
    /// without any authority no connection is made. `variable_token` is the **name** of the variable
    /// that holds the credential: `user:password` (HTTP Basic) or a bearer token.
    pub fn new(url_base: &str, pem_authority: &str, variable_token: &str) -> RestconfDriver {
        RestconfDriver {
            url_base: url_base.to_string(),
            pem_authority: pem_authority.to_string(),
            variable_token: variable_token.to_string(),
        }
    }

    /// The base URL given.
    pub fn url_base(&self) -> &str {
        &self.url_base
    }

    /// Name of the environment variable that holds the RESTCONF token.
    pub fn variable_token(&self) -> &str {
        &self.variable_token
    }

    fn endpoint(&self) -> Result<(String, u16), TestkitError> {
        let rest =
            self.url_base
                .strip_prefix("https://")
                .ok_or_else(|| TestkitError::Configuration {
                    reason: "the RESTCONF server URL must start with https://".into(),
                })?;
        let authority = rest.split('/').next().unwrap_or_default();
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.ends_with(']') || host.starts_with('[') => {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| TestkitError::Configuration {
                        reason: "invalid port in the RESTCONF server URL".into(),
                    })?;
                (host, port)
            }
            _ => (authority, 443),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(TestkitError::Configuration {
                reason: "missing host in the RESTCONF server URL".into(),
            });
        }
        Ok((host.to_owned(), port))
    }

    fn authority_pem(&self) -> Result<String, TestkitError> {
        let given = self.pem_authority.trim();
        if given.contains("BEGIN CERTIFICATE") {
            return Ok(given.to_owned());
        }
        let path = if given.is_empty() {
            std::env::var("NOS_CONFORMANCE_CA").unwrap_or_default()
        } else {
            given.to_owned()
        };
        if path.is_empty() {
            return Err(TestkitError::Configuration {
                reason:
                    "no TLS authority for the RESTCONF server (PEM, file or NOS_CONFORMANCE_CA)"
                        .into(),
            });
        }
        fs::read_to_string(&path).map_err(|_| TestkitError::Configuration {
            reason: "the TLS authority file of the RESTCONF server cannot be read".into(),
        })
    }

    fn authorization(&self) -> Result<Option<String>, TestkitError> {
        if self.variable_token.is_empty() {
            return Ok(None);
        }
        let value =
            std::env::var(&self.variable_token).map_err(|_| TestkitError::Configuration {
                reason: format!("environment variable {} is not set", self.variable_token),
            })?;
        Ok(Some(if value.contains(':') {
            format!(
                "Basic {}",
                crate::scenario::restconf::base64(value.as_bytes())
            )
        } else {
            format!("Bearer {value}")
        }))
    }

    /// One RESTCONF call; returns the HTTP status and the body.
    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), TestkitError> {
        let (host, port) = self.endpoint()?;
        let connector = crate::scenario::restconf::connector_from_pem(&self.authority_pem()?)
            .map_err(|reason| TestkitError::Tls { reason })?;
        let authorization = self.authorization()?;
        let payload = match body {
            Some(value) => serde_json::to_vec(value).map_err(|e| protocol(e.to_string()))?,
            None => Vec::new(),
        };
        let mut headers = vec![("Accept".to_owned(), "application/yang-data+json".to_owned())];
        if body.is_some() {
            headers.push((
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ));
        }
        let response = crate::scenario::restconf::exchange(
            &connector,
            crate::scenario::restconf::ExchangeRequest {
                host: &host,
                port,
                authorization: authorization.as_deref(),
                method,
                path,
                headers,
                body: &payload,
            },
            DRIVER_TIMEOUT,
        )
        .await
        .map_err(|reason| TestkitError::Transport { reason })?;
        Ok((response.status, response.body))
    }

    fn device_url(device: &str) -> Result<String, TestkitError> {
        let valid = !device.is_empty()
            && device.len() <= 64
            && device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !valid {
            return Err(TestkitError::Configuration {
                reason: "invalid device name for a RESTCONF URL".into(),
            });
        }
        Ok(format!("/restconf/data/tailf-ncs:devices/device={device}"))
    }

    fn message(body: &[u8]) -> String {
        String::from_utf8_lossy(body)
            .chars()
            .take(DRIVER_MESSAGE_MAX)
            .collect()
    }

    /// The one RESTCONF request that carries a fragment: method, path, body. `None` for an empty
    /// fragment. RFC 8040 `PATCH` merges and cannot delete, and `PUT` replaces one resource, so a
    /// fragment that mixes deletions with updates, or has several replacements, cannot be one
    /// transaction over RESTCONF and is refused (never sent as two requests).
    fn request_of(
        device: &str,
        operations: &OperationsFragment,
    ) -> Result<Option<DriverRequest>, TestkitError> {
        let base = Self::device_url(device)?;
        let config = format!("{base}/config");
        Ok(Some(
            match (
                operations.deletions.as_slice(),
                operations.replacements.as_slice(),
                operations.updates.as_slice(),
            ) {
                ([], [], []) => return Ok(None),
                ([path], [], []) => (
                    "DELETE",
                    format!("{config}{}", restconf_resource(path)?),
                    None,
                ),
                ([], [one], []) => (
                    "PUT",
                    format!("{config}{}", restconf_resource(&one.path)?),
                    Some(restconf_body(&one.path, &one.value)?),
                ),
                ([], [], updates) => {
                    let mut merged = Value::Object(serde_json::Map::new());
                    for update in updates {
                        merge_json(&mut merged, restconf_body(&update.path, &update.value)?);
                    }
                    ("PATCH", config, Some(merged))
                }
                _ => {
                    return Err(protocol(
                        "RESTCONF (RFC 8040) cannot carry deletions together with updates, or several replacements, in one transaction: PATCH only merges and PUT replaces one resource",
                    ));
                }
            },
        ))
    }

    async fn action(&self, device: &str, name: &str) -> Result<Value, TestkitError> {
        let path = format!("{}/{name}", Self::device_url(device)?);
        let (status, body) = self
            .call("POST", &path, Some(&serde_json::json!({})))
            .await?;
        if !(200..300).contains(&status) {
            return Err(protocol(format!(
                "{name} refused (HTTP {status}): {}",
                Self::message(&body)
            )));
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&body).map_err(|e| protocol(format!("unreadable {name} reply: {e}")))
    }
}

/// Nested RFC 7951 JSON of a fragment path and its value: `/a/b[k=v]/c` with `1` gives
/// `{"a":{"b":[{"k":"v","c":1}]}}`. The first element carries its module (`mod:a`).
fn restconf_body(path: &str, value: &Value) -> Result<Value, TestkitError> {
    let parsed = ControlPath::parse(path)?;
    if parsed.elements.is_empty() {
        return Err(protocol("a fragment path cannot be the root"));
    }
    let mut inner = value.clone();
    for element in parsed.elements.iter().rev() {
        inner = if element.keys.is_empty() {
            serde_json::json!({ element.name.clone(): inner })
        } else {
            let mut entry = serde_json::Map::new();
            for (key, key_value) in &element.keys {
                entry.insert(key.clone(), Value::String(key_value.clone()));
            }
            if let Value::Object(members) = inner {
                entry.extend(members);
            }
            serde_json::json!({ element.name.clone(): [Value::Object(entry)] })
        };
    }
    Ok(inner)
}

/// Every string of a JSON value, depth first.
fn json_strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(json_strings).collect(),
        Value::Object(members) => members.values().flat_map(json_strings).collect(),
        _ => Vec::new(),
    }
}

fn merge_json(target: &mut Value, other: Value) {
    match (target, other) {
        (Value::Object(left), Value::Object(right)) => {
            for (key, value) in right {
                match left.get_mut(&key) {
                    Some(existing) => merge_json(existing, value),
                    None => {
                        left.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(left), Value::Array(right)) => left.extend(right),
        (target, other) => *target = other,
    }
}

/// RESTCONF URL (relative to the device) of a fragment path: `/a/b[k=v]` gives `a/b=v`.
fn restconf_resource(path: &str) -> Result<String, TestkitError> {
    let parsed = ControlPath::parse(path)?;
    if parsed.elements.is_empty() {
        return Err(protocol("a fragment path cannot be the root"));
    }
    let mut url = String::new();
    for element in &parsed.elements {
        url.push('/');
        url.push_str(&element.name);
        if !element.keys.is_empty() {
            let keys: Vec<String> = element
                .keys
                .values()
                .map(|v| {
                    v.bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                                char::from(b).to_string()
                            } else {
                                format!("%{b:02X}")
                            }
                        })
                        .collect::<String>()
                })
                .collect();
            url.push('=');
            url.push_str(&keys.join(","));
        }
    }
    Ok(url)
}

impl ServerDriver for RestconfDriver {
    fn variable_token(&self) -> Option<&str> {
        (!self.variable_token.is_empty()).then_some(self.variable_token.as_str())
    }
    fn sync_from<'a>(&'a self, device: &'a str) -> FutureKit<'a, ()> {
        Box::pin(async move {
            self.action(device, "sync-from").await?;
            Ok(())
        })
    }
    fn display_plan<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, DisplayedPlan> {
        let _ = origin;
        Box::pin(async move {
            let Some((method, path, body)) = Self::request_of(device, operations)? else {
                return Ok(DisplayedPlan::default());
            };
            // `?dry-run=native`: the project server computes the plan and sends nothing.
            let (status, response) = self
                .call(method, &format!("{path}?dry-run=native"), body.as_ref())
                .await?;
            if !(200..300).contains(&status) {
                return Err(protocol(format!(
                    "dry-run refused (HTTP {status}): {}",
                    Self::message(&response)
                )));
            }
            let reply: Value = serde_json::from_slice(&response)
                .map_err(|e| protocol(format!("unreadable dry-run reply: {e}")))?;
            let data = reply
                .pointer("/dry-run-result/native/device/0/data")
                .and_then(Value::as_str)
                .ok_or_else(|| protocol("the dry-run reply carries no native data"))?;
            if data.trim_start().starts_with('<') {
                Ok(DisplayedPlan {
                    operations: Vec::new(),
                    xml: Some(data.to_owned()),
                })
            } else {
                DisplayedPlan::from_gnmi_text(data)
            }
        })
    }
    fn apply<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, ApplicationResult> {
        let _ = origin;
        Box::pin(async move {
            let Some((method, path, body)) = Self::request_of(device, operations)? else {
                return Ok(ApplicationResult {
                    plan: DisplayedPlan::default(),
                    success: true,
                    message: "nothing to apply".into(),
                });
            };
            let (status, response) = self.call(method, &path, body.as_ref()).await?;
            Ok(ApplicationResult {
                plan: DisplayedPlan::default(),
                success: (200..300).contains(&status),
                message: Self::message(&response),
            })
        })
    }
    fn read_config<'a>(&'a self, device: &'a str) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let path = format!("{}/config", Self::device_url(device)?);
            let (status, body) = self.call("GET", &path, None).await?;
            if !(200..300).contains(&status) {
                return Err(protocol(format!(
                    "reading the configuration refused (HTTP {status}): {}",
                    Self::message(&body)
                )));
            }
            serde_json::from_slice(&body).map_err(|e| protocol(format!("unreadable reply: {e}")))
        })
    }
    fn verify_sync<'a>(&'a self, device: &'a str) -> FutureKit<'a, SyncState> {
        Box::pin(async move {
            let reply = self.action(device, "check-sync").await?;
            if json_strings(&reply).iter().any(|text| text == "in-sync") {
                return Ok(SyncState::InSync);
            }
            let detail = self
                .action(device, "compare-config")
                .await
                .unwrap_or(Value::Null);
            let drifts = json_strings(&detail)
                .iter()
                .flat_map(|text| text.lines())
                .map(str::trim)
                .filter(|line| line.starts_with('/'))
                .map(str::to_owned)
                .collect();
            Ok(SyncState::OutOfSync { drifts })
        })
    }
    fn available<'a>(&'a self) -> FutureKit<'a, bool> {
        Box::pin(async move {
            match self.call("GET", "/restconf", None).await {
                Ok((status, _)) => Ok((200..300).contains(&status)),
                Err(TestkitError::Configuration { reason }) => {
                    Err(TestkitError::Configuration { reason })
                }
                Err(_) => Ok(false),
            }
        })
    }
}

/// Refuses `TestkitSimulator` for an external probe: only a simulator probe carries it.
fn verify_external_nature(nature: TargetNature) -> Result<(), TestkitError> {
    match nature {
        TargetNature::ImageBuilder | TargetNature::RealHardware => Ok(()),
        TargetNature::TestkitSimulator => Err(TestkitError::Configuration {
            reason: "an external probe targets an image or hardware; a simulator goes through SondeGnmi::simulateur".to_string(),
        }),
    }
}

/// gNMI probe (on `GnmiControlClient`). For a testkit simulator, the probe can read its log,
/// make it silent and write out of band; for an image or hardware, it writes
/// out of band through a direct `Set` and makes it silent through a [`TcpRelay`].
pub struct GnmiProbe {
    access: DeviceAccess,
    nature: TargetNature,
    simulator: Option<std::sync::Arc<crate::sim_gnmi::GnmiSimulatorHandle>>,
    relay: Option<std::sync::Arc<TcpRelay>>,
}

impl GnmiProbe {
    /// Probe toward a vendor image or hardware. `nature` must
    /// be `ImageBuilder` or `RealHardware`; `TestkitSimulator` is **refused here** ([`TestkitError::Configuration`]): a
    /// simulator goes through [`GnmiProbe::simulator`]. No request log (`requests_received`
    /// returns `None`). `relay`: the relay placed in front of
    /// the device, if there is one (`KIT-12`).
    pub fn external(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
    ) -> Result<GnmiProbe, TestkitError> {
        verify_external_nature(nature)?;
        Ok(GnmiProbe {
            access,
            nature,
            simulator: None,
            relay,
        })
    }

    /// Probe toward a testkit simulator running in-process: nature
    /// `TestkitSimulator` (fixed here, not modifiable), request log, silence and
    /// out-of-band writing through the simulator's interface.
    pub fn simulator(
        access: DeviceAccess,
        simulator: std::sync::Arc<crate::sim_gnmi::GnmiSimulatorHandle>,
    ) -> GnmiProbe {
        GnmiProbe {
            access,
            nature: TargetNature::TestkitSimulator,
            simulator: Some(simulator),
            relay: None,
        }
    }

    /// The access used.
    pub fn access(&self) -> &DeviceAccess {
        &self.access
    }
}

impl DeviceProbe for GnmiProbe {
    fn nature(&self) -> TargetNature {
        self.nature
    }
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let caps = client.capabilities().await?;
            let mut capabilities = Vec::new();
            if caps
                .encodings
                .contains(&crate::sim_gnmi::ControlEncoding::JsonIetf)
            {
                capabilities.push("encodage:JSON_IETF".to_string());
            }
            capabilities.extend(caps.models.into_iter().map(|m| m.name));
            capabilities.sort();
            capabilities.dedup();
            Ok(ObservedCapabilities {
                capabilities,
                default_modes: Vec::new(),
            })
        })
    }
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let effective_paths = if paths.is_empty() {
                &self.access.read_paths
            } else {
                paths
            };
            if effective_paths.is_empty() {
                return Err(TestkitError::Configuration {
                    reason: "the gNMI profile declares no read path".into(),
                });
            }
            let paths = effective_paths
                .iter()
                .map(|p| parse_local_path(p))
                .collect::<Result<Vec<_>, _>>()?;
            let response = client
                .read(&crate::sim_gnmi::GetRequest {
                    paths,
                    data_type: crate::sim_gnmi::ControlDataType::All,
                    encoding: crate::sim_gnmi::ControlEncoding::JsonIetf,
                    ..Default::default()
                })
                .await?;
            let mut outcome = serde_json::Map::new();
            for notification in response.notifications {
                for update in notification.updates {
                    let key = update.path.to_string();
                    let value = update.value.to_json()?;
                    outcome.insert(key, value);
                }
            }
            if outcome.is_empty() {
                Ok(Value::Null)
            } else {
                Ok(Value::Object(outcome))
            }
        })
    }
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let caps = client.capabilities().await?;
            let modules = caps
                .models
                .into_iter()
                .map(|m| ObservedModule {
                    name: m.name,
                    revision: Some(m.version),
                })
                .collect();
            Ok(ObservedSchema { modules })
        })
    }
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
        let _ = mode;
        let _ = mode;
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "with-defaults does not apply to gNMI".into(),
            })
        })
    }
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult> {
        let _ = timeout_s;
        let _ = timeout_s;
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "confirmed commit unavailable on gNMI".into(),
            })
        })
    }
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
        Box::pin(async move {
            Ok(self
                .simulator
                .as_ref()
                .map(|s| RequestSource::Gnmi(s.log_requests())))
        })
    }
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(sim) = &self.simulator {
                return sim.write_out_of_band(&parse_local_path(path)?, value.clone());
            }
            let client = connect_gnmi(&self.access, None).await?;
            let request = crate::sim_gnmi::SetRequest {
                updates: vec![crate::sim_gnmi::UpdateControl {
                    path: parse_local_path(path)?,
                    value: crate::sim_gnmi::ControlValue::json_ietf(value),
                }],
                ..Default::default()
            };
            client.write(&request).await?;
            Ok(())
        })
    }
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(relay) = &self.relay {
                relay.render_silent(silent);
                return Ok(());
            }
            Err(TestkitError::Configuration {
                reason: "gNMI silence unavailable without relay".into(),
            })
        })
    }
}

async fn connect_gnmi(
    access: &DeviceAccess,
    simulator: Option<&crate::sim_gnmi::GnmiSimulatorHandle>,
) -> Result<crate::sim_gnmi::GnmiControlClient, TestkitError> {
    let address = access
        .address
        .parse()
        .map_err(|_| TestkitError::Configuration {
            reason: "invalid gNMI address".into(),
        })?;
    let verification = if let Some(sim) = simulator {
        TlsControlVerification::Fingerprint(sim.fingerprint_certificate())
    } else {
        access
            .verification_tls
            .clone()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "gNMI TLS verification required".into(),
            })?
    };
    let mut params = crate::sim_gnmi::GnmiControlParameters::new(
        address,
        access.tls_name.as_deref().unwrap_or("localhost"),
        verification,
    );
    if let (Some(user), Some(var)) = (&access.user, &access.variable_password) {
        let password = std::env::var(var).map_err(|_| TestkitError::Configuration {
            reason: "authentication environment variable missing".into(),
        })?;
        params = params.with_credentials(user, SecretGnmi::new(&password));
    }
    crate::sim_gnmi::GnmiControlClient::connect(params).await
}

async fn connect_netconf(
    access: &DeviceAccess,
) -> Result<crate::client_netconf::SessionNetconf, TestkitError> {
    let user = access
        .user
        .as_deref()
        .ok_or_else(|| TestkitError::Configuration {
            reason: "NETCONF user name required".into(),
        })?;
    let variable =
        access
            .variable_password
            .as_deref()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "NETCONF password variable required".into(),
            })?;
    let secret = std::env::var(variable).map_err(|_| TestkitError::Configuration {
        reason: "NETCONF environment variable missing".into(),
    })?;
    let (host, port) =
        access
            .address
            .rsplit_once(':')
            .ok_or_else(|| TestkitError::Configuration {
                reason: "NETCONF address expects host:port".into(),
            })?;
    let port = port
        .parse::<u16>()
        .map_err(|_| TestkitError::Configuration {
            reason: "invalid NETCONF port".into(),
        })?;
    let fingerprint =
        access
            .fingerprint_host_key
            .clone()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "SSH host key fingerprint required".into(),
            })?;
    crate::client_netconf::ClientNetconf::connect(crate::client_netconf::ConnectionParameters {
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        user: user.to_string(),
        secret: crate::client_netconf::Secret::Password(secret),
        host_key: crate::client_netconf::HostKeyPolicy::Fingerprint(fingerprint),
        timeout: Duration::from_secs(10),
        versions: vec![
            crate::sim_netconf::VersionBase::V1_0,
            crate::sim_netconf::VersionBase::V1_1,
        ],
    })
    .await
    .map_err(|e| TestkitError::Transport {
        reason: format!("NETCONF connection: {e}"),
    })
}

fn node_xml_to_json(node: &crate::sim_store::NodeXml) -> Value {
    if node.children.is_empty() {
        if let Some(text) = &node.text {
            return serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()));
        }
        return Value::Null;
    }
    let mut object_value = serde_json::Map::new();
    for child in &node.children {
        let value = node_xml_to_json(child);
        match object_value.entry(child.name.clone()) {
            serde_json::map::Entry::Vacant(e) => {
                e.insert(value);
            }
            serde_json::map::Entry::Occupied(mut e) => {
                if let Value::Array(items) = e.get_mut() {
                    items.push(value);
                } else {
                    let former = e.insert(Value::Null);
                    *e.get_mut() = Value::Array(vec![former, value]);
                }
            }
        }
    }
    Value::Object(object_value)
}

fn data_response_netconf(response: &crate::client_netconf::RpcResponse) -> Option<Value> {
    if let Some(data) = &response.data {
        return Some(node_xml_to_json(data));
    }
    let root = crate::sim_store::NodeXml::parse(&response.raw).ok()?;
    root.children
        .iter()
        .find(|child| child.name == "data")
        .map(node_xml_to_json)
}

fn rpc_edit_config_leaf(path: &str, value: &str, namespace_names: &str) -> String {
    let elements: Vec<_> = path
        .split('/')
        .filter(|element| !element.is_empty())
        .collect();
    let mut content = value.to_owned();
    for (rank, element) in elements.iter().enumerate().rev() {
        let namespace = if rank == 0 {
            format!(" xmlns=\"{}\"", escape_xml_attribute(namespace_names))
        } else {
            String::new()
        };
        content = format!("<{element}{namespace}>{content}</{element}>");
    }
    format!("<edit-config><target><candidate/></target><config>{content}</config></edit-config>")
}

fn escape_xml_attribute(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn restore_hostname(
    session: &mut crate::client_netconf::SessionNetconf,
    path: &str,
    value: &str,
    namespace_names: &str,
) -> Result<String, TestkitError> {
    // RFC 6241 §8.4: after expiry, the confirmed commit may
    // already be final and `cancel-commit` is then refused. Keep the outcome
    // for diagnosis, but still attempt the manual restoration.
    let diagnostic_cancel = match session.rpc("<cancel-commit/>").await {
        Ok(response) if response.ok => "cancel-commit accepted".to_string(),
        Ok(_) => "cancel-commit refused".to_string(),
        Err(_) => "cancel-commit impossible (transport error)".to_string(),
    };
    let restore_error = |operation: &str| {
        protocol(format!(
            "{operation} NETCONF impossible after {diagnostic_cancel}"
        ))
    };
    let copy = session
        .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
        .await
        .map_err(|_| restore_error("copy-config"))?;
    if !copy.ok {
        return Err(restore_error("copy-config"));
    }
    let value = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;");
    let edition = rpc_edit_config_leaf(path, &value, namespace_names);
    let response = session
        .rpc(&edition)
        .await
        .map_err(|_| restore_error("edit-config"))?;
    if !response.ok {
        return Err(restore_error("edit-config"));
    }
    let response = session
        .rpc("<commit/>")
        .await
        .map_err(|_| restore_error("commit"))?;
    if !response.ok {
        return Err(restore_error("commit"));
    }
    Ok(diagnostic_cancel)
}

/// NETCONF probe (on `client_netconf`). In this contract it only targets a vendor image or
/// hardware; a testkit NETCONF simulator will be driven by a vendor `simulator` that
/// WP515 will add if needed (same rule: nature `TestkitSimulator` fixed by the probe).
pub struct NetconfProbe {
    access: DeviceAccess,
    nature: TargetNature,
    relay: Option<std::sync::Arc<TcpRelay>>,
    hostname_profile: Option<(String, String)>,
    diagnostic_restoration: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl NetconfProbe {
    /// Probe toward a NETCONF device; `relay`: relay
    /// placed in front of the device (`KIT-12`). `nature`:
    /// `ImageBuilder` or `RealHardware` only, otherwise [`TestkitError::Configuration`].
    pub fn new_value(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
    ) -> Result<NetconfProbe, TestkitError> {
        verify_external_nature(nature)?;
        Ok(NetconfProbe {
            access,
            nature,
            relay,
            hostname_profile: None,
            diagnostic_restoration: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Probe linked to the profile, to use its path and hostname namespace in KIT-09.
    pub fn new_for_profile(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
        profile: &ProfilePath,
    ) -> Result<NetconfProbe, TestkitError> {
        let mut probe = Self::new_value(access, nature, relay)?;
        probe.hostname_profile = hostname_profile_configuration(profile)?;
        Ok(probe)
    }

    /// The access used.
    pub fn access(&self) -> &DeviceAccess {
        &self.access
    }
}

fn hostname_profile_configuration(
    profile: &ProfilePath,
) -> Result<Option<(String, String)>, TestkitError> {
    let file_path = profile.profile_file();
    let content = fs::read_to_string(&file_path).map_err(|e| TestkitError::Profile {
        path: file_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let yaml: Value = yaml_serde::from_str(&content).map_err(|e| TestkitError::Profile {
        path: file_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let Some(parameters) = yaml
        .pointer("/write_strategy/confirmed_commit")
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let path = parameters
        .get("chemin_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let namespace_names = parameters
        .get("namespace_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if path.is_empty() || namespace_names.is_empty() {
        return Ok(None);
    }
    let segments: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty()
        || segments.iter().any(|s| {
            !s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(TestkitError::Configuration {
            reason: "invalid hostname path in the profile".into(),
        });
    }
    Ok(Some((
        format!("/{}", segments.join("/")),
        namespace_names.to_string(),
    )))
}

impl DeviceProbe for NetconfProbe {
    fn nature(&self) -> TargetNature {
        self.nature
    }
    fn diagnostic_commit_confirmed(&self) -> Option<String> {
        self.diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
        Box::pin(async move {
            let session = connect_netconf(&self.access).await?;
            let caps = session.capabilities_server();
            let mut modes = Vec::new();
            for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
                if caps
                    .iter()
                    .any(|c| c.contains("with-defaults") && c.contains(mode))
                {
                    modes.push(mode.to_string());
                }
            }
            Ok(ObservedCapabilities {
                capabilities: caps.to_vec(),
                default_modes: modes,
            })
        })
    }
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let _ = paths;
            let mut session = connect_netconf(&self.access).await?;
            let response = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("NETCONF read: {e}"),
                })?;
            let value = data_response_netconf(&response).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(value)
        })
    }
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
        Box::pin(async move {
            let session = connect_netconf(&self.access).await?;
            let mut modules = Vec::new();
            for cap in session.capabilities_server() {
                if let Some(module) = cap
                    .split("module=")
                    .nth(1)
                    .and_then(|s| s.split(['&', '?']).next())
                {
                    let revision = cap
                        .split("revision=")
                        .nth(1)
                        .and_then(|s| s.split(['&', '?']).next())
                        .map(str::to_owned);
                    modules.push(ObservedModule {
                        name: module.to_string(),
                        revision,
                    });
                }
            }
            modules.sort_by(|a, b| a.name.cmp(&b.name));
            modules.dedup_by(|a, b| a.name == b.name);
            Ok(ObservedSchema { modules })
        })
    }
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
        Box::pin(async move {
            if !matches!(
                mode,
                "trim" | "report-all" | "explicit" | "report-all-tagged"
            ) {
                return Err(TestkitError::Configuration {
                    reason: "unknown with-defaults mode".into(),
                });
            }
            let mut session = connect_netconf(&self.access).await?;
            let rpc = format!(
                "<get-config><source><running/></source><with-defaults xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults\">{mode}</with-defaults></get-config>"
            );
            let response = session
                .rpc(&rpc)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("with-defaults read: {e}"),
                })?;
            let value = data_response_netconf(&response).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(value)
        })
    }
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult> {
        *self
            .diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let diagnostic_restoration = std::sync::Arc::clone(&self.diagnostic_restoration);
        Box::pin(async move {
            if timeout_s == 0 {
                return Err(TestkitError::Configuration {
                    reason: "confirmed commit timeout is zero".into(),
                });
            }
            if timeout_s > 60 {
                return Err(TestkitError::Configuration {
                    reason: "confirmed commit timeout above the 60-second limit".into(),
                });
            }
            let mut session = connect_netconf(&self.access).await?;
            let capabilities = session.capabilities_server().to_vec();
            let announcement = capabilities.iter().any(|c| c.contains(":confirmed-commit"));
            if !announcement {
                return Ok(ConfirmedCommitResult {
                    announcement: false,
                    undone_only: false,
                });
            }
            let candidate = capabilities.iter().any(|c| c.contains(":candidate:"));
            if !candidate {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let response_before = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("read before confirmed commit: {e}"),
                })?;
            let prior =
                data_response_netconf(&response_before).ok_or_else(|| TestkitError::Protocol {
                    reason: "configuration missing before confirmed commit".into(),
                })?;
            let Some((chemin_hostname, namespace_names)) = self.hostname_profile.clone() else {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            };
            let Some(hostname) = value_path(&prior, &chemin_hostname).and_then(Value::as_str)
            else {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            };
            let hostname = hostname.to_string();
            let probe = format!("{hostname}-nos-kit-probe");
            if probe.len() > 255 {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let copy = session
                .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                .await;
            if !copy.as_ref().is_ok_and(|r| r.ok) {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let escaped = probe
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;");
            let edition = rpc_edit_config_leaf(&chemin_hostname, &escaped, &namespace_names);
            let edition_result = session.rpc(&edition).await;
            if !edition_result.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let commit = format!(
                "<commit><confirmed/><confirm-timeout>{timeout_s}</confirm-timeout></commit>"
            );
            let commit_result = session.rpc(&commit).await;
            if !commit_result.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let immediate = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| data_response_netconf(&r));
            let effect_confirmed = immediate
                .as_ref()
                .is_some_and(|v| hostname_probe_visible(v, &chemin_hostname, &probe));
            tokio::time::sleep(Duration::from_secs(u64::from(timeout_s) + 1)).await;
            let after = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| data_response_netconf(&r));
            let undone = effect_confirmed && after.as_ref() == Some(&prior);
            if after.as_ref() != Some(&prior) {
                match restore_hostname(&mut session, &chemin_hostname, &hostname, &namespace_names)
                    .await
                {
                    Ok(diagnostic) => {
                        *diagnostic_restoration
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(diagnostic);
                    }
                    Err(error) => {
                        let _ = session.close_session().await;
                        return Err(error);
                    }
                }
            }
            let _ = session.close_session().await;
            Ok(ConfirmedCommitResult {
                announcement: true,
                undone_only: undone,
            })
        })
    }
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
        Box::pin(async { Ok(None) })
    }
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()> {
        Box::pin(async move {
            let _ = (path, value);
            Err(TestkitError::Configuration {
                reason:
                    "out-of-band NETCONF write requires an XML fragment with explicit namespaces"
                        .into(),
            })
        })
    }
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(relay) = &self.relay {
                relay.render_silent(silent);
                Ok(())
            } else {
                Err(TestkitError::Configuration {
                    reason: "silence unavailable without relay".into(),
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

/// Identity of the audited profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileIdentity {
    /// Name (`name` of the profile, otherwise folder name).
    pub name: String,
    /// Path of the folder as it was given.
    pub path: String,
    /// SHA-256 fingerprint of the profile ([`fingerprint_profile`]).
    pub fingerprint_sha256: String,
}

/// Summary of the target: never a secret, never a key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSummary {
    /// Nature.
    pub nature: TargetNature,
    /// Transport direct.
    pub transport: TargetTransport,
    /// Address `host:port`.
    pub address: String,
    /// Image or hardware reference, if given.
    pub reference: Option<String>,
}

/// Human signature of a certification. The kit **never signs** and never
/// creates this file: a person writes it after reading the proposed report.
///
/// YAML file `profiles/<name>/signature-certification.yaml`:
///
/// ```yaml
/// signataire: "First Last"
/// date: "2026-11-13T09:00:00Z"
/// empreinte_profil: "<SHA-256 of the audited profile>"
/// empreinte_rapport: "<fingerprint of the proposed report form>"
/// ```
///
/// **In J5, `certifie` stays manual**: the kit checks consistency (fingerprints, signer in a list
/// supplied by the caller) but **not the cryptography** (no digital signature; SSHSIG is
/// planned for J6, see contract, question 3). The Git repository keeps the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanSignature {
    /// Name of the signer.
    pub signer: String,
    /// Date RFC 3339.
    pub date: String,
    /// Fingerprint of the signed profile.
    pub fingerprint_profile: String,
    /// Fingerprint of the proposed form of the report (`ConformanceReport::fingerprint_proposed`).
    pub fingerprint_report: String,
}

impl HumanSignature {
    /// Reads the YAML above (unknown fields refused, four non-empty
    /// fields, fingerprints of 64 hexadecimal digits). Error: [`TestkitError::Signature`].
    pub fn from_yaml(text: &str) -> Result<HumanSignature, TestkitError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            signer: String,
            date: String,
            fingerprint_profile: String,
            fingerprint_report: String,
        }
        if text.len() > 8192 {
            return Err(TestkitError::Signature {
                reason: "signature too large".into(),
            });
        }
        let b: Raw = yaml_serde::from_str(text).map_err(|_| TestkitError::Signature {
            reason: "invalid signature YAML".into(),
        })?;
        if b.signer.trim().is_empty()
            || b.date.trim().is_empty()
            || !sha_valid(&b.fingerprint_profile)
            || !sha_valid(&b.fingerprint_report)
        {
            return Err(TestkitError::Signature {
                reason: "incomplete signature fields or invalid fingerprint".into(),
            });
        }
        Ok(HumanSignature {
            signer: b.signer,
            date: b.date,
            fingerprint_profile: b.fingerprint_profile,
            fingerprint_report: b.fingerprint_report,
        })
    }
}

/// State of the certification in a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificationState {
    /// No real hardware, or partial audit, or a
    /// mandatory check failed: nothing to certify.
    NoneEntry,
    /// Real hardware, all mandatory checks pass: `certifie` is **proposed** and **blocked**
    /// until a human has signed. The report **never** carries a signature.
    Proposed,
}

/// Informative measures (`KIT-14`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InformativeMeasures {
    /// Time to read the full configuration, in milliseconds.
    pub reading_complete_ms: Option<u64>,
}

/// What an audit provides to build a report. The
/// **levels are not in the input**: `ConformanceReport::build` computes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEntry {
    /// RFC 3339 timestamp, UTC.
    pub timestamp: String,
    /// Audited profile.
    pub profile: ProfileIdentity,
    /// Target.
    pub target: TargetSummary,
    /// Results, in the order of the checks executed.
    pub checks: Vec<ControlResult>,
    /// Level that the profile declares (`support_level`).
    pub level_declared: Option<SupportLevel>,
    /// Informative measures.
    pub measures: InformativeMeasures,
    /// Partial audit (`OptionsAudit::checks` or stop at the first
    /// failure): the 14 checks are not all present.
    pub partial: bool,
}

/// Report of an audit. Serialized in JSON (`to_json`) and in Markdown (`to_markdown`).
///
/// **The fields are not public**: `level_reached`, `level_assigned` and `certification` are not chosen,
/// they are **computed** at construction ([`ConformanceReport::build`]) by [`compute_levels`], and `from_json`
/// **recomputes** and refuses an inconsistent report (a JSON edited by
/// hand to show `simulator` or `certifie` is refused). The report is not a
/// cryptographic proof: it is the kit's output, reread and rechecked.
///
/// **No secret**: password, key, token, whole
/// configuration value never enter it; the known secrets
/// (`OptionsAudit::secrets_known`) and the words of [`SECRET_WORDS`] are masked in `***` ([`mask_secrets`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceReport {
    version_format: u32,
    version_kit: String,
    entry: ReportEntry,
    level_reached: SupportLevel,
    level_assigned: Option<SupportLevel>,
    certification: CertificationState,
}

impl ConformanceReport {
    /// Builds the report: checks the input (checks without duplicate, in order,
    /// at most one per code; `partial` true if the 14 are not all there; diagnostics
    /// without secret) and **computes** the levels with [`compute_levels`]. Error: [`TestkitError::Configuration`].
    pub fn build(entry: ReportEntry) -> Result<ConformanceReport, TestkitError> {
        if entry
            .checks
            .iter()
            .any(|c| diagnostic_contains_sensitive_field_unmasked(&c.diagnostic))
        {
            return Err(TestkitError::Configuration {
                reason: "a diagnostic contains a sensitive field".into(),
            });
        }
        if entry.checks.len() > 14
            || entry
                .checks
                .windows(2)
                .any(|w| w[0].control >= w[1].control)
        {
            return Err(TestkitError::Configuration {
                reason: "repeated checks or in an invalid order".into(),
            });
        }
        if entry.checks.iter().any(|c| {
            c.diagnostic.len() > 4096
                || c.proofs.len() > 256
                || c.proofs
                    .iter()
                    .any(|p| p.summary.len() > 2048 || !sha_valid(&p.sha256))
        }) {
            return Err(TestkitError::Configuration {
                reason: "diagnostic or proof out of limits".into(),
            });
        }
        let (level_reached, level_assigned, certification) =
            compute_levels(entry.target.nature, &entry.checks, entry.partial);
        Ok(ConformanceReport {
            version_format: VERSION_REPORT_FORMAT,
            version_kit: VERSION_KIT.into(),
            entry,
            level_reached,
            level_assigned,
            certification,
        })
    }

    /// Format version (`VERSION_REPORT_FORMAT`).
    pub fn version_format(&self) -> u32 {
        self.version_format
    }

    /// Kit version (`VERSION_KIT`).
    pub fn version_kit(&self) -> &str {
        &self.version_kit
    }

    /// RFC 3339 timestamp, UTC.
    pub fn timestamp(&self) -> &str {
        &self.entry.timestamp
    }

    /// Audited profile.
    pub fn profile(&self) -> &ProfileIdentity {
        &self.entry.profile
    }

    /// Target.
    pub fn target(&self) -> &TargetSummary {
        &self.entry.target
    }

    /// Results of the checks.
    pub fn checks(&self) -> &[ControlResult] {
        &self.entry.checks
    }

    /// Level declared by the profile, to flag a gap with the result.
    pub fn level_declared(&self) -> Option<SupportLevel> {
        self.entry.level_declared
    }

    /// Level that the proofs allow (can be `Certified` on real hardware).
    pub fn level_reached(&self) -> SupportLevel {
        self.level_reached
    }

    /// Level that the kit can **record**: `None`: do not touch the registry
    /// (partial audit, real hardware without signature); never `Certified`.
    pub fn level_assigned(&self) -> Option<SupportLevel> {
        self.level_assigned
    }

    /// State of the certification.
    pub fn certification(&self) -> CertificationState {
        self.certification
    }

    /// Informative measures.
    pub fn measures(&self) -> &InformativeMeasures {
        &self.entry.measures
    }

    /// Partial audit (see `ReportEntry::partial`).
    pub fn partial(&self) -> bool {
        self.entry.partial
    }

    fn as_json_value(&self) -> Value {
        serde_json::json!({
            "version_format":self.version_format,"version_kit":self.version_kit,"horodatage":self.entry.timestamp,
            "profile":{"name":self.entry.profile.name,"path":self.entry.profile.path,"empreinte_sha256":self.entry.profile.fingerprint_sha256},
            "target":{"nature":text_nature(self.entry.target.nature),"transport":transport_text(self.entry.target.transport),"address":self.entry.target.address,"reference":self.entry.target.reference},
            "controles":self.entry.checks.iter().map(|c| serde_json::json!({"controle":c.control.code(),"verdict":verdict_text(c.verdict),"raison_non_applicable":c.reason_not_applicable.map(reason_text),"niveau_preuve":c.proof_level.map(proof_text),"duration_ms":c.duration_ms,"diagnostic":c.diagnostic,"preuves":c.proofs.iter().map(|p|serde_json::json!({"direction":match p.direction{ProofDirection::Sent=>"envoye",ProofDirection::Received=>"recu"},"protocole":match p.protocol{ProofProtocol::Restconf=>"restconf",ProofProtocol::Netconf=>"netconf",ProofProtocol::Gnmi=>"gnmi",ProofProtocol::File=>"fichier"},"resume":p.summary,"sha256":p.sha256})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "niveau_declare":self.entry.level_declared.map(|n|n.text()),"niveau_atteint":self.level_reached.text(),"niveau_attribue":self.level_assigned.map(|n|n.text()),"certification":{"etat":certification_text(self.certification)},
            "mesures": {"lecture_complete_ms":self.entry.measures.reading_complete_ms},"partiel":self.entry.partial
        })
    }

    /// JSON report (indented, keys in field order, `NaN` impossible). No secret.
    pub fn to_json(&self) -> Result<String, TestkitError> {
        serde_json::to_string_pretty(&self.as_json_value())
            .map_err(|_| protocol("report serialization impossible"))
    }

    /// Rereads a JSON report (limit 16 MiB; unknown format version refused)
    /// then **passes it through `build`**: levels, certification and order are
    /// recomputed and must match those of the text, otherwise [`TestkitError::Protocol`].
    pub fn from_json(text: &str) -> Result<ConformanceReport, TestkitError> {
        if text.len() > 16 * 1024 * 1024 {
            return Err(protocol("report larger than 16 MiB"));
        }
        let v: Value = serde_json::from_str(text).map_err(|_| protocol("invalid report JSON"))?;
        if v.get("version_format").and_then(Value::as_u64) != Some(u64::from(VERSION_REPORT_FORMAT))
        {
            return Err(protocol("unknown report version"));
        }
        let e = entry_from_json(&v)?;
        let r = Self::build(e)?;
        if v.get("niveau_atteint").and_then(Value::as_str) != Some(r.level_reached.text())
            || v.get("niveau_attribue").and_then(Value::as_str)
                != r.level_assigned.map(|n| n.text())
            || v.get("certification")
                .and_then(|c| c.get("etat"))
                .and_then(Value::as_str)
                != Some(certification_text(r.certification))
        {
            return Err(protocol("report levels or certification inconsistent"));
        }
        Ok(r)
    }

    /// Markdown report: title, table of the 14 checks (code, title, verdict, diagnostic),
    /// level reached and attributed, state of the certification, proofs. No secret.
    pub fn to_markdown(&self) -> String {
        let mut s = format!(
            "# Conformance report — {}\n\n- Timestamp: {}\n- Target: {}\n- Level reached: {}\n- Level assigned: {}\n\n| Check | Verdict | Diagnostic |\n|---|---|---|\n",
            self.entry.profile.name,
            self.entry.timestamp,
            text_nature(self.entry.target.nature),
            self.level_reached.text(),
            self.level_assigned.map(|n| n.text()).unwrap_or("none")
        );
        for c in &self.entry.checks {
            s.push_str(&format!(
                "| {} {} | {} | {} |\n",
                c.control.code(),
                c.control.title(),
                verdict_text(c.verdict),
                c.diagnostic.replace('|', "\\|")
            ));
        }
        s
    }

    /// SHA-256 of the **proposed form** of the report (64 hexadecimal digits): the JSON
    /// **without** the timestamp (set to `""`), **without** the durations (set to 0), without
    /// measures. It is this that the human signature signs: two audits identical except for the
    /// timestamp give the same fingerprint, and the signature cannot put itself in it.
    pub fn fingerprint_proposed(&self) -> Result<String, TestkitError> {
        let mut v = self.as_json_value();
        if let Some(o) = v.as_object_mut() {
            o.insert("horodatage".into(), Value::String(String::new()));
            o.insert("mesures".into(), serde_json::json!({}));
            if let Some(cs) = o.get_mut("controles").and_then(Value::as_array_mut) {
                for c in cs {
                    if let Some(co) = c.as_object_mut() {
                        co.insert("duration_ms".into(), Value::from(0));
                    }
                }
            }
        }
        let b = serde_json::to_vec(&v).map_err(|_| protocol("report fingerprint impossible"))?;
        Ok(hex(&Sha256::digest(b)))
    }

    /// Exit code of `nos-conformance`: 0 if **all mandatory checks executed** pass or
    /// are not applicable, 1 otherwise. `KIT-14` is not part of it. A
    /// partial audit does not make 0 an "all is well": see `partial`.
    pub fn exit_code(&self) -> i32 {
        let failure = self
            .entry
            .checks
            .iter()
            .any(|c| c.control.mandatory() && c.verdict == Verdict::Failed);
        i32::from(failure)
    }

    /// Checks that neither the JSON nor the Markdown contains one of the
    /// `secrets` (in all its forms: raw, JSON-escaped `\"` `\\` `\uXXXX`,
    /// percent-encoded) nor a word of [`SECRET_WORDS`] followed by an unmasked value.
    /// Returns [`TestkitError::Internal`] (without quoting the secret) at the first one found.
    pub fn verify_without_secret(&self, secrets: &[SecretGnmi]) -> Result<(), TestkitError> {
        let text = format!("{}\n{}", self.to_json()?, self.to_markdown());
        if secrets.iter().any(|s| {
            let value = s.value();
            value.len() >= 6
                && [
                    value.to_string(),
                    serde_json::to_string(value)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string(),
                    percent_encode(value),
                ]
                .iter()
                .any(|form| text.contains(form))
        }) {
            return Err(TestkitError::Internal {
                reason: "a known secret is present in the report".into(),
            });
        }
        if SECRET_WORDS.iter().any(|m| {
            text.to_ascii_lowercase()
                .contains(&format!("{m}:").to_ascii_lowercase())
        }) {
            return Err(TestkitError::Internal {
                reason: "a sensitive field is present in the report".into(),
            });
        }
        Ok(())
    }
}

/// Words that trigger masking **and** that `KIT-02` looks up as field names in a profile
/// (one list for both: what the kit masks is what it refuses to find). Case
/// ignored.
pub const SECRET_WORDS: [&str; 8] = [
    "password",
    "passwd",
    "secret",
    "key",
    "community",
    "token",
    "api_key",
    "jeton",
];

fn diagnostic_contains_sensitive_field_unmasked(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|word| {
        [format!("{word}="), format!("{word}:")]
            .iter()
            .any(|marker| {
                let mut start = 0;
                while let Some(rel) = lower[start..].find(marker) {
                    let value = start + rel + marker.len();
                    let end = text[value..]
                        .find('\n')
                        .map(|n| value + n)
                        .unwrap_or(text.len());
                    if !text[value..end].trim_start().starts_with("***") {
                        return true;
                    }
                    start = end.saturating_add(1);
                    if start >= lower.len() {
                        break;
                    }
                }
                false
            })
    })
}

/// Replaces in `text` every value of `secrets` **in its raw, JSON-escaped and
/// percent-encoded forms**, and everything following one of the words of [`SECRET_WORDS`] up to the end of
/// the line, with `***`. Pure function, never panics. An empty secret or one shorter than 6 bytes
/// is not searched for (it would too easily mask ordinary text).
///
/// ```no_run
/// use nos_testkit::conformance::mask_secrets;
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = mask_secrets("user=a password=xyz-secret", &[SecretGnmi::new("xyz-secret")]);
/// assert!(!s.contains("xyz-secret"));
/// ```
pub fn mask_secrets(text: &str, secrets: &[SecretGnmi]) -> String {
    let mut s = text.to_string();
    for secret in secrets {
        let v = secret.value();
        if v.len() >= 6 {
            let enc_short = serde_json::to_string(v).unwrap_or_default();
            let percent = percent_encode(v);
            for form in [
                v.to_string(),
                enc_short.trim_matches('"').to_string(),
                percent,
            ] {
                if !form.is_empty() {
                    s = s.replace(&form, "***");
                }
            }
        }
    }
    let lower = s.to_ascii_lowercase();
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < s.len() {
        let tail = &lower[pos..];
        let next = SECRET_WORDS
            .iter()
            .filter_map(|m| tail.find(m).map(|i| (i, m.len())))
            .min_by_key(|x| x.0);
        if let Some((i, n)) = next {
            out.push_str(&s[pos..pos + i + n]);
            let after = pos + i + n;
            let end = s[after..].find('\n').map(|x| after + x).unwrap_or(s.len());
            let value_start = s[after..end]
                .find(['=', ':'])
                .map(|x| after + x + 1)
                .unwrap_or(after);
            out.push_str(&s[after..value_start]);
            if value_start < end {
                out.push_str("***");
            }
            pos = end;
            if pos < s.len() {
                out.push('\n');
                pos += 1;
            }
        } else {
            out.push_str(&s[pos..]);
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Runs the audit of a profile.
///
/// Checks first `options.verify()` and that `probe.nature() == target.nature()` (otherwise
/// [`TestkitError::Configuration`]). Order: `KIT-01` (reading the profile; its failure stops everything,
/// the others are absent), then `KIT-02` to `KIT-14`. Each check is bounded by
/// `OptionsAudit::control_timeout`; a check that exceeds it is `Failed`. The report is built
/// even if checks fail: `Err` is returned only for an error of the kit itself (profile
/// not found, `TestkitError::Internal`).
///
/// Rules per check (details in section 3.3 of the contract): a check whose function is not
/// declared by the profile is `NotApplicable(UndeclaredFunction)`; whose data is missing from the
/// profile, `NotApplicable(AbsentProfileData)`; that the target does not support,
/// `NotApplicable(UnsuitableTarget)`.
///
/// **No configuration write is left behind**: each applied
/// fragment is followed by its `return_to_empty`; if the rollback fails, the
/// report says so (`KIT-07` fails) and the kit does not retry.
pub async fn audit(
    profile: &ProfilePath,
    target: &VerificationTarget,
    probe: &dyn DeviceProbe,
    server: &dyn ServerDriver,
    options: &OptionsAudit,
) -> Result<ConformanceReport, TestkitError> {
    let mut effective_options = options.clone();
    for variable in [
        target.access().variable_password.as_deref(),
        server.variable_token(),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(secret) = std::env::var(variable)
            && secret.len() >= 6
            && !effective_options
                .secrets_known
                .iter()
                .any(|s| s.value() == secret)
        {
            effective_options
                .secrets_known
                .push(SecretGnmi::new(secret));
        }
    }
    let options = &effective_options;
    options.verify()?;
    if probe.nature() != target.nature() {
        return Err(TestkitError::Configuration {
            reason: "the declared nature does not match the probe".into(),
        });
    }
    let meta_folder =
        fs::symlink_metadata(profile.folder()).map_err(|e| TestkitError::Profile {
            path: profile.folder().display().to_string(),
            reason: e.to_string(),
        })?;
    if !meta_folder.is_dir() || meta_folder.file_type().is_symlink() {
        return Err(TestkitError::Profile {
            path: profile.folder().display().to_string(),
            reason: "profile folder missing or not regular".into(),
        });
    }
    let start = Instant::now();
    let seen = match SeenProfile::read(profile) {
        Ok(v) => v,
        Err(_e) => {
            let c = simple_result(
                KitControl::Kit01,
                Verdict::Failed,
                None,
                "profile refused: invalid profile structure or content".to_string(),
                start.elapsed(),
            );
            let entry = ReportEntry {
                timestamp: options.timestamp.clone().unwrap_or_else(timestamp_utc),
                profile: ProfileIdentity {
                    name: profile.folder_name(),
                    path: profile.folder().display().to_string(),
                    fingerprint_sha256: String::new(),
                },
                target: target_summary(target),
                checks: vec![c],
                level_declared: None,
                measures: InformativeMeasures::default(),
                partial: false,
            };
            return ConformanceReport::build(entry);
        }
    };
    let mut checks = Vec::new();
    let selection = options
        .checks
        .clone()
        .unwrap_or_else(|| KitControl::all().to_vec());
    for control in selection {
        let r = tokio::time::timeout(
            options.control_timeout,
            execute_control(control, profile, &seen, target, probe, server, options),
        )
        .await;
        let outcome = match r {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => simple_result(
                control,
                Verdict::Failed,
                None,
                mask_secrets(&e.to_string(), &options.secrets_known),
                Duration::ZERO,
            ),
            Err(_) => simple_result(
                control,
                Verdict::Failed,
                None,
                "check timeout exceeded".into(),
                options.control_timeout,
            ),
        };
        let stop = options.stop_at_first_failure
            && control.mandatory()
            && outcome.verdict == Verdict::Failed;
        checks.push(outcome);
        if stop {
            break;
        }
    }
    let partial = checks.len() != 14 || options.checks.is_some();
    let measure = checks
        .iter()
        .find(|c| c.control == KitControl::Kit14 && c.verdict == Verdict::Succeeded)
        .map(|c| c.duration_ms);
    let report = ConformanceReport::build(ReportEntry {
        timestamp: options.timestamp.clone().unwrap_or_else(timestamp_utc),
        profile: ProfileIdentity {
            name: seen.name.clone(),
            path: profile.folder().display().to_string(),
            fingerprint_sha256: fingerprint_profile(profile)?,
        },
        target: target_summary(target),
        checks,
        level_declared: seen.level_declared,
        measures: InformativeMeasures {
            reading_complete_ms: measure,
        },
        partial,
    })?;
    report.verify_without_secret(&options.secrets_known)?;
    let _ = start;
    Ok(report)
}

/// Runs **one** check on an already-read profile (for the kit's unit tests and the
/// `type: kit` scenarios). Same rules as `audit`.
pub async fn execute_control(
    control: KitControl,
    profile: &ProfilePath,
    seen: &SeenProfile,
    target: &VerificationTarget,
    probe: &dyn DeviceProbe,
    server: &dyn ServerDriver,
    options: &OptionsAudit,
) -> Result<ControlResult, TestkitError> {
    let start = Instant::now();
    let no = |r| {
        Ok(simple_result(
            control,
            Verdict::NotApplicable,
            Some(r),
            "check not applicable for the profile or target".into(),
            start.elapsed(),
        ))
    };
    let ok = |d: String| {
        Ok(simple_result(
            control,
            Verdict::Succeeded,
            None,
            d,
            start.elapsed(),
        ))
    };
    let fail = |d: String| {
        Ok(simple_result(
            control,
            Verdict::Failed,
            None,
            mask_secrets(&d, &options.secrets_known),
            start.elapsed(),
        ))
    };
    let access = target.access();
    match control {
        KitControl::Kit01 => ok("profile structure valid".into()),
        KitControl::Kit02 => {
            let mut queues = Vec::new();
            if collect_files(profile.folder(), profile.folder(), &mut queues).is_err() {
                return fail("profile file inaccessible or symbolic link".into());
            }
            if queues.len() > 256 {
                return fail("profile larger than 256 files".into());
            }
            for (name, path) in queues {
                if name.to_ascii_lowercase().ends_with(".yang") {
                    return fail("a YANG model is present in the profile".into());
                }
                let meta = match fs::metadata(&path) {
                    Ok(m) => m,
                    Err(_) => return fail("profile file unreadable".into()),
                };
                if meta.len() > 1024 * 1024 {
                    return fail("profile file larger than 1 MiB".into());
                }
                let mut bytes = Vec::new();
                if fs::File::open(path)
                    .and_then(|f| f.take(1024 * 1024 + 1).read_to_end(&mut bytes))
                    .is_err()
                {
                    return fail("profile file unreadable".into());
                }
                let t = String::from_utf8_lossy(&bytes);
                let lower = t.to_ascii_lowercase();
                let pem = lower.contains("-----begin private key-----")
                    || lower.contains("-----begin openssh private key-----")
                    || lower.contains("-----begin rsa private key-----");
                let known = options
                    .secrets_known
                    .iter()
                    .any(|s| s.value().len() >= 6 && t.contains(s.value()));
                let field = contains_secret_field(&lower);
                if pem || known || field {
                    return fail("secret, private key or sensitive field detected".into());
                }
            }
            ok("no secret or forbidden model detected".into())
        }
        KitControl::Kit03 => {
            let caps = match limit(
                probe.capabilities(),
                options.control_timeout,
                "capabilities",
            )
            .await
            {
                Ok(x) => x,
                Err(e) => return fail(e.to_string()),
            };
            let t = seen.transports.first();
            let need = if t.is_some_and(|t| t.type_transport == "gnmi") {
                t.map(|x| x.required_models.clone()).unwrap_or_default()
            } else {
                vec![]
            };
            let transport = t.map(|x| x.type_transport.as_str()).unwrap_or("");
            let coherence = if transport == "gnmi" {
                caps.capabilities.iter().any(|x| x == "encodage:JSON_IETF")
                    && need
                        .iter()
                        .all(|m| caps.capabilities.iter().any(|x| x.starts_with(m)))
            } else {
                let expected = recognition_required(profile);
                !expected.is_empty()
                    && expected
                        .iter()
                        .all(|x| caps.capabilities.iter().any(|c| c.contains(x)))
            };
            if coherence {
                ok("observed capabilities compliant".into())
            } else {
                fail("a declared capability is missing from the target".into())
            }
        }
        KitControl::Kit04 => {
            let Some(source) = seen.source_models.as_deref() else {
                return no(NotApplicableReason::AbsentProfileData);
            };
            if source == "depot-git" {
                return no(NotApplicableReason::UnsuitableTarget);
            }
            let schema =
                match limit(probe.read_schema(), options.control_timeout, "schema read").await {
                    Ok(x) => x,
                    Err(e) => return fail(e.to_string()),
                };
            let departure = required_modules(profile).unwrap_or_default();
            if !departure.is_empty()
                && departure
                    .iter()
                    .all(|n| schema.modules.iter().any(|m| &m.name == n))
            {
                ok("model source reachable".into())
            } else {
                fail("requested module missing from the schema".into())
            }
        }
        KitControl::Kit05 => {
            let a = match limit(probe.read(&[]), options.control_timeout, "first read").await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            let b = match limit(probe.read(&[]), options.control_timeout, "second read").await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if a.is_null() || a == serde_json::json!({}) || a != b {
                fail("both full reads are empty or different".into())
            } else {
                ok("both full reads are identical".into())
            }
        }
        KitControl::Kit06 | KitControl::Kit07 | KitControl::Kit08 | KitControl::Kit13 => {
            let fragments = load_fragments(profile, seen)?;
            if fragments.is_empty() {
                return no(NotApplicableReason::AbsentProfileData);
            }
            let mut proof = None;
            let mut proofs = Vec::new();
            let mut verified_functions = Vec::new();
            for f in fragments {
                let origin = f
                    .origin
                    .as_deref()
                    .or_else(|| seen.transports.first().and_then(|x| x.origin.as_deref()));
                if control == KitControl::Kit13 {
                    if seen.openconfig_functions.is_empty() {
                        return no(NotApplicableReason::UndeclaredFunction);
                    }
                    let touched_functions = openconfig_functions_touched(&f);
                    if !touched_functions.is_empty() {
                        verified_functions.extend(touched_functions);
                    }
                    if f.expected.is_empty() {
                        return fail("OpenConfig fragment without a verifiable expectation".into());
                    }
                }
                if matches!(
                    control,
                    KitControl::Kit06 | KitControl::Kit07 | KitControl::Kit08
                ) && f.expected.is_empty()
                    && (target.nature() != TargetNature::TestkitSimulator
                        || control == KitControl::Kit07
                        || control == KitControl::Kit08)
                {
                    return fail(format!(
                        "{}: fragment without expectation, no proof of the effect on the target",
                        control.code()
                    ));
                }
                if matches!(
                    control,
                    KitControl::Kit06 | KitControl::Kit07 | KitControl::Kit08 | KitControl::Kit13
                ) && target.nature() != TargetNature::TestkitSimulator
                    && f.return_to_empty.is_none()
                {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                if control == KitControl::Kit07 && f.return_to_empty.is_none() {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                if control == KitControl::Kit08 && f.invalid.is_none() {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                let prior =
                    match limit(probe.read(&[]), options.control_timeout, "initial read").await {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                let before =
                    match limit(probe.requests_received(), options.control_timeout, "log").await {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                if control == KitControl::Kit06
                    || control == KitControl::Kit07
                    || control == KitControl::Kit08
                    || control == KitControl::Kit13
                {
                    let plan = match limit(
                        server.display_plan(&access.name, &f.apply, origin),
                        options.control_timeout,
                        "plan",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                    let during = match limit(
                        probe.requests_received(),
                        options.control_timeout,
                        "log",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                    if log_count(&during) > log_count(&before) {
                        return fail("displaying the plan sent a write".into());
                    }
                    macro_rules! fail_after_application {
                        ($message:expr) => {{
                            let cleanup = clean_after_failure(
                                server,
                                &access.name,
                                f.return_to_empty.as_ref(),
                                origin,
                                options.control_timeout,
                            )
                            .await;
                            let diagnostic = match cleanup {
                                Some(error) => format!("{} ; {}", $message, error),
                                None => ($message).to_string(),
                            };
                            return fail(diagnostic);
                        }};
                    }
                    let applied = match limit(
                        server.apply(&access.name, &f.apply, origin),
                        options.control_timeout,
                        "application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_after_application!(e.to_string()),
                    };
                    if !applied.success {
                        fail_after_application!(
                            "the server refused the application fragment".to_string()
                        );
                    }
                    if applied.plan != plan {
                        fail_after_application!(
                            "the plan used differs from the displayed plan".to_string()
                        );
                    }
                    let after = match limit(
                        probe.requests_received(),
                        options.control_timeout,
                        "log",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_after_application!(e.to_string()),
                    };
                    if let (Some(RequestSource::Gnmi(_)), Some(RequestSource::Gnmi(_))) =
                        (&before, &after)
                    {
                        if log_count(&after).saturating_sub(log_count(&before)) != 1 {
                            fail_after_application!(
                                "the application must send exactly one Set".to_string()
                            );
                        }
                        let Some(RequestSource::Gnmi(j)) = after.as_ref() else {
                            fail_after_application!("request log missing".to_string());
                        };
                        if let Some(last) = j.last() {
                            let req = crate::sim_gnmi::decode_set_request(&last.bytes);
                            if let Ok(req) = req {
                                if let Err(diagnostic) =
                                    plan_equal_request(&plan, &req, &f.apply, origin)
                                {
                                    fail_after_application!(diagnostic);
                                }
                                if let Err(diagnostic) =
                                    request_equal_fragment(&req, &f.apply, origin)
                                {
                                    fail_after_application!(diagnostic);
                                }
                                proofs.push(ExchangeProof {
                                    direction: ProofDirection::Sent,
                                    protocol: ProofProtocol::Gnmi,
                                    summary: format!(
                                        "Set received: {} operation(s)",
                                        request_to_ops(&req).len()
                                    ),
                                    sha256: hex(&Sha256::digest(&last.bytes)),
                                });
                            } else {
                                fail_after_application!("received request unreadable".to_string());
                            }
                        } else {
                            fail_after_application!("request log empty".to_string());
                        }
                        proof = Some(ProofLevel::ReceivedBytes);
                    } else {
                        proof = Some(ProofLevel::RereadEffect);
                    }
                    let lu = match limit(
                        probe.read(&[]),
                        options.control_timeout,
                        "reread after application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_after_application!(e.to_string()),
                    };
                    if !expected_compliant(&f.expected, &lu) {
                        fail_after_application!(
                            "observed effect differs from the plan".to_string()
                        );
                    }
                    if control == KitControl::Kit07
                        && let Some(ret) = &f.return_to_empty
                    {
                        let r = limit(
                            server.apply(&access.name, ret, origin),
                            options.control_timeout,
                            "return to empty KIT-07",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.success).unwrap_or(true) {
                            fail_after_application!("return to empty refused".to_string());
                        }
                        let reread = limit(
                            probe.read(&[]),
                            options.control_timeout,
                            "reread after KIT-07",
                        )
                        .await;
                        if reread.as_ref().map(|v| v != &prior).unwrap_or(true) {
                            fail_after_application!("the deletion leaves a residue".to_string());
                        }
                    }
                    if control == KitControl::Kit08 {
                        if let Some(inv) = &f.invalid {
                            // The first `apply` is an independent proof that the fragment
                            // is valid. The target is reset to its initial state before
                            // sending the deliberately invalid transaction.
                            let Some(ret) = &f.return_to_empty else {
                                fail_after_application!(
                                    "return to empty missing for KIT-08".to_string()
                                );
                            };
                            let cancellation = limit(
                                server.apply(&access.name, ret, origin),
                                options.control_timeout,
                                "cancellation before KIT-08",
                            )
                            .await;
                            if cancellation.as_ref().map(|x| !x.success).unwrap_or(true) {
                                fail_after_application!(
                                    "the valid fragment could not be undone before KIT-08"
                                        .to_string()
                                );
                            }
                            let reread_before = limit(
                                probe.read(&[]),
                                options.control_timeout,
                                "reread before KIT-08",
                            )
                            .await;
                            if reread_before.as_ref().map(|v| v != &prior).unwrap_or(true) {
                                fail_after_application!(
                                    "the initial state was not restored before KIT-08".to_string()
                                );
                            }
                            let mut combo = f.apply.clone();
                            combo.replacements.extend(inv.replacements.clone());
                            combo.updates.extend(inv.updates.clone());
                            combo.deletions.extend(inv.deletions.clone());
                            let invalid_path = inv
                                .deletions
                                .first()
                                .cloned()
                                .or_else(|| inv.replacements.first().map(|x| x.path.clone()))
                                .or_else(|| inv.updates.first().map(|x| x.path.clone()));
                            let log_before_combo = limit(
                                probe.requests_received(),
                                options.control_timeout,
                                "log before KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let r = limit(
                                server.apply(&access.name, &combo, origin),
                                options.control_timeout,
                                "invalid transaction KIT-08",
                            )
                            .await;
                            let j = limit(
                                probe.requests_received(),
                                options.control_timeout,
                                "log after KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let state = limit(
                                probe.read(&[]),
                                options.control_timeout,
                                "reread after KIT-08",
                            )
                            .await;
                            if r.as_ref()
                                .map(|x| {
                                    x.success
                                        || invalid_path
                                            .as_ref()
                                            .map(|path| !x.message.contains(path))
                                            .unwrap_or(true)
                                })
                                .unwrap_or(true)
                                || (target.nature() == TargetNature::TestkitSimulator
                                    && log_count(&j) <= log_count(&log_before_combo))
                                || state.as_ref().map(|v| v != &prior).unwrap_or(true)
                            {
                                fail_after_application!(
                                    "atomic failure not demonstrated or residual change"
                                        .to_string()
                                );
                            }
                        }
                        if let Some(ret) = &f.return_to_empty {
                            let cleanup = limit(
                                server.apply(&access.name, ret, origin),
                                options.control_timeout,
                                "return to empty KIT-08",
                            )
                            .await;
                            if cleanup.as_ref().map(|r| !r.success).unwrap_or(true) {
                                let detail = match cleanup {
                                    Err(e) => format!(": {e}"),
                                    Ok(r) => format!(": {}", r.message),
                                };
                                fail_after_application!(format!(
                                    "return to empty KIT-08 impossible{detail}"
                                ));
                            }
                        }
                    }
                    if (control == KitControl::Kit06 || control == KitControl::Kit13)
                        && let Some(ret) = &f.return_to_empty
                    {
                        let r = limit(
                            server.apply(&access.name, ret, origin),
                            options.control_timeout,
                            "fragment cleanup",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.success).unwrap_or(true) {
                            fail_after_application!("fragment cleanup impossible".to_string());
                        }
                    }
                }
            }
            let mut r = simple_result(
                control,
                Verdict::Succeeded,
                None,
                "fragment check passed".into(),
                start.elapsed(),
            );
            r.proof_level = proof;
            if control == KitControl::Kit06 {
                r.proofs = proofs;
            }
            if control == KitControl::Kit13
                && !seen
                    .openconfig_functions
                    .iter()
                    .all(|f| verified_functions.contains(&f.as_str()))
            {
                return fail(
                    "a declared OpenConfig function is not covered by any fragment".into(),
                );
            }
            Ok(r)
        }
        KitControl::Kit09 => {
            if !seen.confirmed_commit {
                return no(NotApplicableReason::UndeclaredFunction);
            }
            let x = match probe.commit_confirmed_profile(30, profile).await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if x.announcement && x.undone_only {
                ok("confirmed commit automatically cancelled".into())
            } else if access.transport == TargetTransport::Netconf
                && matches!(hostname_profile_configuration(profile), Ok(None))
            {
                fail("profile incomplete: chemin_hostname and namespace_hostname required".into())
            } else {
                let diagnostic = probe
                    .diagnostic_commit_confirmed()
                    .map(|d| format!("; manual restoration: {d}"))
                    .unwrap_or_default();
                fail(format!(
                    "confirmed commit missing or not undone by the equipment{diagnostic}"
                ))
            }
        }
        KitControl::Kit10 => {
            if seen.fragments.is_empty() {
                return no(NotApplicableReason::AbsentProfileData);
            }
            let sync = server.verify_sync(&access.name).await;
            if !matches!(sync, Ok(SyncState::InSync)) {
                return fail("server already out of sync before the test".into());
            }
            let fragments = match load_fragments(profile, seen) {
                Ok(f) => f,
                Err(e) => return fail(e.to_string()),
            };
            let prior = match limit(probe.read(&[]), options.control_timeout, "read KIT-10").await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            let Some(path) = fragments
                .iter()
                .flat_map(|f| &f.expected)
                .find_map(|a| present_path(&prior, &a.path))
            else {
                return fail("no fragment path present on the target for KIT-10".into());
            };
            let Some(valeur_initiale) = value_path(&prior, &path).cloned() else {
                return fail("test path missing before the out-of-band deviation".into());
            };
            let value_test = match &valeur_initiale {
                Value::Number(n) if n.as_i64().is_some() => {
                    serde_json::json!(n.as_i64().unwrap_or_default().saturating_add(1))
                }
                Value::Number(n) if n.as_u64().is_some() => {
                    serde_json::json!(n.as_u64().unwrap_or_default().saturating_add(1))
                }
                Value::Bool(b) => Value::Bool(!b),
                Value::String(s) => Value::String(format!("{s}-kit")),
                _ => return fail("KIT-10 path value type not modifiable".into()),
            };
            if limit(
                probe.modify_out_of_band(&path, &value_test),
                options.control_timeout,
                "out-of-band write",
            )
            .await
            .is_err()
            {
                let _ = limit(
                    probe.modify_out_of_band(&path, &valeur_initiale),
                    options.control_timeout,
                    "restore after KIT-10 failure",
                )
                .await;
                return fail("out-of-band write impossible".into());
            }
            let detected = matches!(
                limit(
                    server.verify_sync(&access.name),
                    options.control_timeout,
                    "synchronization check",
                )
                .await,
                Ok(SyncState::OutOfSync { ref drifts }) if drifts.iter().any(|c| c == &path)
            );
            let restoration = limit(
                probe.modify_out_of_band(&path, &valeur_initiale),
                options.control_timeout,
                "restoration KIT-10",
            )
            .await;
            if restoration.is_err() {
                return fail("state restore after KIT-10 impossible".into());
            }
            if detected {
                ok("out-of-band deviation detected and value restored".into())
            } else {
                fail("out-of-band deviation not detected".into())
            }
        }
        KitControl::Kit11 => {
            let Some(mode) = seen.defaults_mode.as_deref() else {
                return no(NotApplicableReason::UndeclaredFunction);
            };
            if access.transport == TargetTransport::Gnmi {
                return no(NotApplicableReason::UndeclaredFunction);
            }
            let caps = probe.capabilities().await;
            if caps
                .as_ref()
                .map(|c| !c.default_modes.iter().any(|m| m == mode))
                .unwrap_or(true)
            {
                return fail("with-defaults mode not announced by the target".into());
            }
            let rendered = match probe.read_with_defaults(mode).await {
                Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                _ => return fail("with-defaults read empty or impossible".into()),
            };
            let report_all = if matches!(mode, "report-all" | "report-all-tagged") {
                rendered.clone()
            } else {
                match probe.read_with_defaults("report-all").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("report-all read empty or impossible".into()),
                }
            };
            let trim = if mode == "trim" {
                rendered.clone()
            } else {
                match probe.read_with_defaults("trim").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("trim read empty or impossible".into()),
                }
            };
            fn contains_all(complete: &Value, reduced: &Value) -> bool {
                match (complete, reduced) {
                    (Value::Object(a), Value::Object(b)) => b
                        .iter()
                        .all(|(k, v)| a.get(k).is_some_and(|x| contains_all(x, v))),
                    (Value::Array(a), Value::Array(b)) => {
                        b.len() <= a.len() && b.iter().zip(a).all(|(x, y)| contains_all(y, x))
                    }
                    (a, b) => a == b,
                }
            }
            let defaults_exposed = report_all != trim && contains_all(&report_all, &trim);
            let conformant = match mode {
                "trim" => rendered == trim && defaults_exposed,
                "report-all" | "report-all-tagged" => rendered == report_all && defaults_exposed,
                "explicit" => {
                    contains_all(&rendered, &trim)
                        && contains_all(&report_all, &rendered)
                        && defaults_exposed
                }
                _ => false,
            };
            if conformant {
                ok("with-defaults mode compliant".into())
            } else {
                fail("with-defaults mode declared differs from the behaviour".into())
            }
        }
        KitControl::Kit12 => {
            if probe.render_silent(true).await.is_err() {
                return no(NotApplicableReason::UnsuitableTarget);
            }
            let silent_start = Instant::now();
            let response =
                tokio::time::timeout(options.silent_timeout, server.sync_from(&access.name)).await;
            let avail = server.available().await;
            let restored = probe.render_silent(false).await;
            let expire = matches!(response, Ok(Err(TestkitError::TimeoutExceeded { .. })))
                || response.is_err();
            if restored.is_err()
                || !expire
                || silent_start.elapsed() > options.silent_timeout
                || avail != Ok(true)
            {
                fail("the server's timeout or availability is not respected".into())
            } else {
                ok(
                    "the silent target expires within the timeout and the server stays available"
                        .into(),
                )
            }
        }
        KitControl::Kit14 => {
            let t = Instant::now();
            let reading = probe.read(&[]).await;
            let duration = t.elapsed();
            let mut r = simple_result(
                control,
                Verdict::Succeeded,
                None,
                "informative full read measurement".into(),
                duration,
            );
            if let Ok(value) = reading {
                let bytes = serde_json::to_vec(&value).unwrap_or_default();
                r.proofs.push(ExchangeProof {
                    direction: ProofDirection::Received,
                    protocol: match access.transport {
                        TargetTransport::Gnmi => ProofProtocol::Gnmi,
                        TargetTransport::Netconf => ProofProtocol::Netconf,
                    },
                    summary: format!("full read: {} ms", duration.as_millis()),
                    sha256: hex(&Sha256::digest(bytes)),
                });
            }
            Ok(r)
        }
    }
}

fn contains_secret_field(text: &str) -> bool {
    let secrets = [
        "password",
        "passwd",
        "secret",
        "key",
        "community",
        "token",
        "jeton",
        "mot_de_passe",
        "cle_privee",
        "api_key",
    ];
    for chunk in text.split(['\n', ',', '{', '}']) {
        let chunk = chunk.trim().trim_start_matches('-').trim();
        let Some((key, _)) = chunk.split_once(':').or_else(|| chunk.split_once('=')) else {
            continue;
        };
        let key = key.trim().trim_matches(['"', '\'', ' ']);
        let compacted = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect::<String>();
        let mut tokens = Vec::new();
        let mut token = String::new();
        for (index, c) in key.chars().enumerate() {
            if (!c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && index > 0))
                && !token.is_empty()
            {
                tokens.push(token.to_ascii_lowercase());
                token.clear();
            }
            if c.is_ascii_alphanumeric() {
                token.push(c);
            }
        }
        if !token.is_empty() {
            tokens.push(token.to_ascii_lowercase());
        }
        if secrets.iter().any(|s| tokens.iter().any(|part| part == s))
            || ["motdepasse", "cleprivee", "apikey"].contains(&compacted.as_str())
            || compacted.starts_with("secret")
        {
            return true;
        }
    }
    false
}

fn simple_result(
    control: KitControl,
    verdict: Verdict,
    reason_not_applicable: Option<NotApplicableReason>,
    diagnostic: String,
    duration: Duration,
) -> ControlResult {
    ControlResult {
        control,
        verdict,
        reason_not_applicable,
        proof_level: None,
        duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        diagnostic: diagnostic.chars().take(4096).collect(),
        proofs: Vec::new(),
    }
}
async fn clean_after_failure(
    server: &dyn ServerDriver,
    device: &str,
    returned: Option<&OperationsFragment>,
    origin: Option<&str>,
    timeout: Duration,
) -> Option<String> {
    let returned = returned?;
    match limit(
        server.apply(device, returned, origin),
        timeout,
        "return to empty after error",
    )
    .await
    {
        Ok(outcome) if outcome.success => None,
        Ok(_) => Some("return to empty refused".to_string()),
        Err(error) => Some(format!("return to empty impossible: {error}")),
    }
}

async fn limit<F, T>(f: F, d: Duration, operation: &str) -> Result<T, TestkitError>
where
    F: std::future::Future<Output = Result<T, TestkitError>>,
{
    match tokio::time::timeout(d, f).await {
        Ok(r) => r,
        Err(_) => Err(TestkitError::TimeoutExceeded {
            operation: operation.to_string(),
        }),
    }
}
fn target_summary(c: &VerificationTarget) -> TargetSummary {
    let a = c.access();
    let (nature, reference) = match c {
        VerificationTarget::TestkitSimulator(_) => (TargetNature::TestkitSimulator, None),
        VerificationTarget::ImageBuilder { image, .. } => {
            (TargetNature::ImageBuilder, Some(image.clone()))
        }
        VerificationTarget::RealHardware { reference, .. } => {
            (TargetNature::RealHardware, Some(reference.clone()))
        }
    };
    TargetSummary {
        nature,
        transport: a.transport,
        address: a.address.clone(),
        reference,
    }
}
fn timestamp_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}
fn load_fragments(
    profile: &ProfilePath,
    seen: &SeenProfile,
) -> Result<Vec<FragmentKit>, TestkitError> {
    seen.fragments
        .iter()
        .map(|f| FragmentKit::do_load(profile, f))
        .collect()
}

fn openconfig_functions_touched(fragment: &FragmentKit) -> Vec<&'static str> {
    let paths = fragment
        .apply
        .deletions
        .iter()
        .chain(fragment.apply.replacements.iter().map(|x| &x.path))
        .chain(fragment.apply.updates.iter().map(|x| &x.path))
        .chain(fragment.expected.iter().map(|x| &x.path));
    let mut functions = Vec::new();
    for path in paths {
        let c = path.to_ascii_lowercase();
        let function = if c.contains("/interfaces/") {
            Some("interfaces")
        } else if c.contains("/bgp") || c.contains("/protocols/protocol[identifier=bgp]") {
            Some("bgp")
        } else if c.contains("/vlans/") {
            Some("vlan")
        } else if c.contains("/static-routes/") || c.contains("/static-routes[") {
            Some("routage-statique")
        } else {
            None
        };
        if let Some(function) = function
            && !functions.contains(&function)
        {
            functions.push(function);
        }
    }
    functions
}

fn required_modules(profile: &ProfilePath) -> Result<Vec<String>, TestkitError> {
    let text = fs::read_to_string(profile.profile_file())
        .map_err(|e| profile_error(&profile.profile_file(), e.to_string()))?;
    let v: Value = yaml_serde::from_str(&text)
        .map_err(|_| profile_error(&profile.profile_file(), "invalid YAML"))?;
    Ok(v.get("modules")
        .and_then(|m| m.get("departure"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default())
}
fn recognition_required(profile: &ProfilePath) -> Vec<String> {
    let text = fs::read_to_string(profile.profile_file()).unwrap_or_default();
    let Ok(v) = yaml_serde::from_str::<Value>(&text) else {
        return Vec::new();
    };
    v.get("recognition")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn log_count(j: &Option<RequestSource>) -> usize {
    match j {
        Some(RequestSource::Gnmi(v)) => v.len(),
        Some(RequestSource::Netconf(v)) => v.len(),
        None => 0,
    }
}
fn expected_compliant(expected_all: &[ExpectedFragment], v: &Value) -> bool {
    expected_all.iter().all(|a| match &a.value {
        ExpectedValue::Present(x) => value_path(v, &a.path) == Some(x),
        ExpectedValue::Absent => value_path(v, &a.path).is_none(),
    })
}
fn value_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(value) = v.get(path) {
        return Some(value);
    }
    let c = parse_local_path(path).ok()?;
    let mut cur = v;
    for e in c.elements {
        let mut next = cur.get(&e.name);
        if let Some(keys) = cur.get(&e.name).and_then(Value::as_array) {
            next = keys.iter().find(|item| {
                e.keys.iter().all(|(k, x)| {
                    item.get(k).map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string())
                    }) == Some(x.clone())
                })
            });
        }
        cur = next?;
    }
    Some(cur)
}

fn hostname_probe_visible(configuration: &Value, path: &str, probe: &str) -> bool {
    value_path(configuration, path) == Some(&Value::String(probe.to_string()))
}

fn present_path(v: &Value, path: &str) -> Option<String> {
    if v.get(path).is_some() {
        return Some(path.to_string());
    }
    let parsed = parse_local_path(path).ok()?;
    let mut cur = v;
    let mut rendered = String::new();
    for element in parsed.elements {
        let child = cur.get(&element.name)?;
        rendered.push('/');
        rendered.push_str(&element.name);
        if let Some(items) = child.as_array() {
            let item = items
                .iter()
                .find(|item| {
                    element.keys.iter().all(|(k, expected)| {
                        item.get(k).map(|x| {
                            x.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| x.to_string())
                        }) == Some(expected.clone())
                    })
                })
                .or_else(|| items.first())?;
            let object = item.as_object()?;
            for key in element.keys.keys() {
                let value = object.get(key)?;
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                rendered.push('[');
                rendered.push_str(key);
                rendered.push('=');
                for cur_path in value.chars() {
                    if cur_path == ']' || cur_path == '\\' {
                        rendered.push('\\');
                    }
                    rendered.push(cur_path);
                }
                rendered.push(']');
            }
            cur = item;
        } else {
            if !element.keys.is_empty() {
                return None;
            }
            cur = child;
        }
    }
    Some(rendered)
}

/// Computes `(level_reached, level_assigned, certification)` from the nature of the target,
/// the results and whether the audit is partial. Pure function, **with no input signature**:
/// the kit never assigns `certifie`.
///
/// Rules, in this order:
///
/// 1. **Partial** audit: `(Community, None, NoneEntry)`: the registry is not touched.
/// 2. A **mandatory** check (`KIT-01` to `KIT-13`) `Failed`: `(Community,
///    Some(Community), NoneEntry)` (`n04`).
/// 3. A mandatory check that is missing or `NotApplicable` for a reason other than
///    `UndeclaredFunction` (missing check): same result as in 2.
/// 4. Everything passes. `TestkitSimulator`: `(Community, Some(Community), NoneEntry)` (`n01`).
/// 5. `ImageBuilder`: `(Simulator, Some(Simulator), NoneEntry)` (`n02`).
/// 6. `RealHardware`: `(Certified, None, Proposed)`: `certifie` is **proposed**, the registry keeps
///    its level (`n03`).
pub fn compute_levels(
    nature: TargetNature,
    checks: &[ControlResult],
    partial: bool,
) -> (SupportLevel, Option<SupportLevel>, CertificationState) {
    if partial {
        return (SupportLevel::Community, None, CertificationState::NoneEntry);
    }
    for c in KitControl::all().into_iter().filter(KitControl::mandatory) {
        match checks.iter().find(|r| r.control == c) {
            Some(r) if r.verdict == Verdict::Failed => {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            Some(r)
                if r.verdict == Verdict::NotApplicable
                    && r.reason_not_applicable != Some(NotApplicableReason::UndeclaredFunction) =>
            {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            None => {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            _ => {}
        }
    }
    match nature {
        TargetNature::TestkitSimulator => (
            SupportLevel::Community,
            Some(SupportLevel::Community),
            CertificationState::NoneEntry,
        ),
        TargetNature::ImageBuilder => (
            SupportLevel::Simulator,
            Some(SupportLevel::Simulator),
            CertificationState::NoneEntry,
        ),
        TargetNature::RealHardware => (SupportLevel::Certified, None, CertificationState::Proposed),
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// State of a profile in the registry, compared with the current fingerprint of the folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRegistryState {
    /// The profile is not registered.
    Absent,
    /// Registered, identical fingerprint: the level holds.
    UpToDate {
        /// Registered level.
        level: SupportLevel,
    },
    /// Registered, but the folder has changed since the audit: **to revalidate**. The registered level is no longer
    /// proof.
    ToRevalidate {
        /// Registered level before the change.
        previous_level: SupportLevel,
    },
    /// Inconsistent entry: `certifie` without signature, or whose signature does not carry the
    /// registered profile fingerprint, or whose signer is missing. **The level is not proof.**
    Incoherent {
        /// Reason (without secret).
        reason: String,
    },
}

/// Records the result of an audit in `profiles/registry.yaml` (created if it does not exist).
///
/// Format (version 1): one entry per profile under `profiles:`;
/// details are in section 3.6 of the contract. Rules:
///
/// - **only alters the profile's entry**: the other entries keep their content and order
///   (the file's **comments** are lost: known limitation);
/// - **atomic** write (temporary file in the same folder, then rename);
///   no lock between processes (the packages that write it run in series);
/// - **partial audit** (`report.partial()`): **writes nothing** (a partial
///   audit neither downgrades a higher level nor grants one);
/// - **audit on `TestkitSimulator`**: **never** lowers an existing level (`simulator` or `certifie`),
///   even on failure: the existing entry stays as is (level, fingerprint,
///   signature); without an entry, one is created with `community`;
/// - **mandatory failure** (image or hardware): the level
///   becomes `community`; any human signature is **removed**;
/// - otherwise the recorded level is `level_assigned`, **never higher**; **except** a `certifie`
///   already recorded with the **same profile fingerprint**, which stays (with its
///   signature); any other change of level or fingerprint **removes the signature**;
/// - `RealHardware` without signature (`level_assigned` is `None`): the already
///   recorded level **does not change**; a `proposal` (`level: certifie`, `rapport_sha256`
///   = proposed fingerprint, `en_attente_signature: true`) is written;
/// - `a_revalider` is set to `false`; the date and fingerprint of the profile are those of the report.
///
/// Error: [`TestkitError::Registry`] (unreadable YAML, `version_format` unknown, write
/// impossible). The file is **not** modified in case of error.
pub fn update_registry(
    registry_path: &Path,
    report: &ConformanceReport,
) -> Result<(), TestkitError> {
    if report.partial() {
        return Ok(());
    }
    if !sha_valid(&report.profile().fingerprint_sha256) {
        return Err(registry_error(
            registry_path,
            "profile fingerprint missing or invalid",
        ));
    }
    let mut root = read_registry(registry_path)?;
    let profiles = root
        .get_mut("profiles")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| registry_error(registry_path, "profiles must be an object"))?;
    let name = &report.profile().name;
    let existing = profiles.get(name).cloned();
    if report.target().nature == TargetNature::TestkitSimulator {
        if existing.is_none() {
            profiles.insert(
                name.clone(),
                registry_json_entry(report, SupportLevel::Community, None),
            );
        }
        return if existing.is_none() {
            write_registry_atomic(registry_path, &root)
        } else {
            Ok(())
        };
    }
    if matches!(
        report.level_reached(),
        SupportLevel::Simulator | SupportLevel::Certified
    ) && let Some(entry) = existing.as_ref()
        && entry.get("level").and_then(Value::as_str) == Some("certifie")
        && entry.get("fingerprint_profile").and_then(Value::as_str)
            == Some(&report.profile().fingerprint_sha256)
        && entry.get("signature_humaine").is_some()
    {
        return Ok(());
    }
    if report.certification() == CertificationState::Proposed
        && report.level_reached() == SupportLevel::Certified
    {
        let report_hash = report.fingerprint_proposed()?;
        let mut entry =
            existing.unwrap_or_else(|| registry_json_entry(report, SupportLevel::Community, None));
        if let Some(o) = entry.as_object_mut() {
            o.insert(
                "fingerprint_profile".into(),
                Value::String(report.profile().fingerprint_sha256.clone()),
            );
            if o.get("signature_humaine")
                .and_then(|s| s.get("fingerprint_profile"))
                .and_then(Value::as_str)
                != Some(&report.profile().fingerprint_sha256)
            {
                o.remove("signature_humaine");
                if o.get("level").and_then(Value::as_str) == Some("certifie") {
                    o.insert("level".into(), Value::String("communautaire".into()));
                }
            }
            o.insert("proposition".into(),serde_json::json!({"level":"certifie","rapport_sha256":report_hash,"en_attente_signature":true}));
        }
        profiles.insert(name.clone(), entry);
    } else {
        let level = report.level_assigned().unwrap_or(SupportLevel::Community);
        let report_json = mask_secrets(&report.to_json()?, &[]);
        let mut entry = registry_json_entry(report, level, Some(report_json));
        if matches!(
            report.level_reached(),
            SupportLevel::Simulator | SupportLevel::Certified
        ) && let Some(old) = existing
            && old.get("level").and_then(Value::as_str) == Some("certifie")
            && old.get("fingerprint_profile").and_then(Value::as_str)
                == Some(&report.profile().fingerprint_sha256)
            && let Some(sig) = old.get("signature_humaine")
            && let Some(o) = entry.as_object_mut()
        {
            o.insert("level".into(), Value::String("certifie".into()));
            o.insert("signature_humaine".into(), sig.clone());
        }
        profiles.insert(name.clone(), entry);
    }
    write_registry_atomic(registry_path, &root)
}

/// Applies a human signature to a **proposal** of the registry. Checks: the
/// proposal exists; `signature.fingerprint_report` equals that of the proposal; `signature.fingerprint_profile` equals the
/// registered fingerprint **and the current fingerprint of the folder**
/// (`profile`); the signer is in `authorized_signers` (**empty list: refusal**: in J5 the list does
/// not exist yet, so `certifie` remains manual). Then records `level: certifie` and the block `signature_humaine`,
/// and removes the proposal. Any violation: [`TestkitError::Signature`], nothing is written.
pub fn apply_human_signature(
    registry_path: &Path,
    profile: &ProfilePath,
    signature: &HumanSignature,
    authorized_signers: &[String],
) -> Result<(), TestkitError> {
    if authorized_signers.is_empty() || !authorized_signers.iter().any(|s| s == &signature.signer) {
        return Err(TestkitError::Signature {
            reason: "signer not authorized".into(),
        });
    }
    if !sha_valid(&signature.fingerprint_profile) || !sha_valid(&signature.fingerprint_report) {
        return Err(TestkitError::Signature {
            reason: "invalid fingerprint".into(),
        });
    }
    let current = fingerprint_profile(profile).map_err(|_| TestkitError::Signature {
        reason: "current profile fingerprint unreadable".into(),
    })?;
    let mut root = read_registry(registry_path)?;
    let profiles = root
        .get_mut("profiles")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| TestkitError::Signature {
            reason: "registry without profiles".into(),
        })?;
    let entry =
        profiles
            .get_mut(&profile.folder_name())
            .ok_or_else(|| TestkitError::Signature {
                reason: "profile missing from the registry".into(),
            })?;
    let prop = entry
        .get("proposition")
        .ok_or_else(|| TestkitError::Signature {
            reason: "proposal missing".into(),
        })?;
    if prop.get("level").and_then(Value::as_str) != Some("certifie")
        || prop.get("rapport_sha256").and_then(Value::as_str) != Some(&signature.fingerprint_report)
        || entry.get("fingerprint_profile").and_then(Value::as_str)
            != Some(&signature.fingerprint_profile)
        || current != signature.fingerprint_profile
    {
        return Err(TestkitError::Signature {
            reason: "the signature does not match the proposal and the current profile".into(),
        });
    }
    let o = entry
        .as_object_mut()
        .ok_or_else(|| TestkitError::Signature {
            reason: "invalid registry entry".into(),
        })?;
    o.insert("level".into(), Value::String("certifie".into()));
    o.insert("signature_humaine".into(),serde_json::json!({"signer":signature.signer,"date":signature.date,"fingerprint_profile":signature.fingerprint_profile,"fingerprint_report":signature.fingerprint_report}));
    o.remove("proposition");
    write_registry_atomic(registry_path, &root)
}

/// Reads the state of a profile in the registry and compares it with the current
/// fingerprint of the folder. An absent registry gives `Absent`; an unreadable registry
/// gives an error. **Checks the signature**: an entry `certifie` whose block `signature_humaine` is missing
/// or does not carry the registered fingerprint is `Incoherent`. Writes nothing.
pub fn profile_registry_state(
    registry_path: &Path,
    profile_name: &str,
    fingerprint_current: &str,
) -> Result<ProfileRegistryState, TestkitError> {
    if !registry_path.exists() {
        return Ok(ProfileRegistryState::Absent);
    }
    let root = read_registry(registry_path)?;
    let Some(entry) = root.get("profiles").and_then(|p| p.get(profile_name)) else {
        return Ok(ProfileRegistryState::Absent);
    };
    let level = entry
        .get("level")
        .and_then(Value::as_str)
        .and_then(SupportLevel::from_text)
        .ok_or_else(|| registry_error(registry_path, "level missing or invalid"))?;
    if level == SupportLevel::Certified {
        let Some(sig) = entry.get("signature_humaine") else {
            return Ok(ProfileRegistryState::Incoherent {
                reason: "certified level without human signature".into(),
            });
        };
        if sig.get("fingerprint_profile").and_then(Value::as_str)
            != entry.get("fingerprint_profile").and_then(Value::as_str)
            || sig
                .get("signer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        {
            return Ok(ProfileRegistryState::Incoherent {
                reason: "human signature inconsistent".into(),
            });
        }
    }
    if entry.get("fingerprint_profile").and_then(Value::as_str) != Some(fingerprint_current) {
        return Ok(ProfileRegistryState::ToRevalidate {
            previous_level: level,
        });
    }
    Ok(ProfileRegistryState::UpToDate { level })
}

fn profile_error(path: &Path, reason: impl Into<String>) -> TestkitError {
    TestkitError::Profile {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}
fn fragment_error(file: &str, reason: impl Into<String>) -> TestkitError {
    TestkitError::Fragment {
        file: file.to_string(),
        reason: reason.into(),
    }
}
fn protocol(reason: impl Into<String>) -> TestkitError {
    TestkitError::Protocol {
        reason: reason.into(),
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn collect_files(
    base: &Path,
    folder: &Path,
    outcome: &mut Vec<(String, PathBuf)>,
) -> Result<(), TestkitError> {
    let entries = fs::read_dir(folder).map_err(|e| profile_error(folder, e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| profile_error(folder, e.to_string()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(profile_error(&path, "forbidden symbolic link"));
        }
        if meta.is_dir() {
            collect_files(base, &path, outcome)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| profile_error(&path, "path outside the profile"))?
                .to_string_lossy()
                .replace('\\', "/");
            outcome.push((rel, path));
        } else {
            return Err(profile_error(&path, "forbidden file type"));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFragment {
    format: u32,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    namespaces: BTreeMap<String, String>,
    apply: Option<RawOps>,
    #[serde(default)]
    expected: Vec<RawExpected>,
    #[serde(default)]
    return_to_empty: Option<RawOps>,
    #[serde(default)]
    invalid: Option<RawOps>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawOps {
    #[serde(default)]
    deletions: Vec<String>,
    #[serde(default)]
    replacements: Vec<RawValue>,
    #[serde(default)]
    updates: Vec<RawValue>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawValue {
    path: String,
    value: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExpected {
    path: String,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    absent: Option<bool>,
}
fn ops_convert(x: RawOps) -> OperationsFragment {
    OperationsFragment {
        deletions: x.deletions,
        replacements: x
            .replacements
            .into_iter()
            .map(|v| ValueToPath {
                path: v.path,
                value: v.value,
            })
            .collect(),
        updates: x
            .updates
            .into_iter()
            .map(|v| ValueToPath {
                path: v.path,
                value: v.value,
            })
            .collect(),
    }
}
fn parse_fragment(text: &str, file: &str) -> Result<FragmentKit, TestkitError> {
    if text.len() > 1024 * 1024 {
        return Err(fragment_error(file, "fragment larger than 1 MiB"));
    }
    let low = text.to_ascii_lowercase();
    if ["mot_de_passe:", "secret:", "cle_privee:", "jeton:"]
        .iter()
        .any(|m| low.contains(m))
    {
        return Err(fragment_error(file, "forbidden sensitive field"));
    }
    let b: RawFragment =
        yaml_serde::from_str(text).map_err(|e| fragment_error(file, e.to_string()))?;
    if b.format != 1 || b.name.is_empty() {
        return Err(fragment_error(file, "invalid format or name"));
    }
    let mut total = 0usize;
    let apply = ops_convert(
        b.apply
            .ok_or_else(|| fragment_error(file, "apply missing"))?,
    );
    total = total
        .saturating_add(apply.deletions.len() + apply.replacements.len() + apply.updates.len());
    let ret = b.return_to_empty.map(ops_convert);
    let inv = b.invalid.map(ops_convert);
    total = total
        .saturating_add(ret.as_ref().map_or(0, |o| {
            o.deletions.len() + o.replacements.len() + o.updates.len()
        }))
        .saturating_add(inv.as_ref().map_or(0, |o| {
            o.deletions.len() + o.replacements.len() + o.updates.len()
        }))
        .saturating_add(b.expected.len());
    if total > 1000 {
        return Err(fragment_error(file, "more than 1,000 operations"));
    }
    let mut expected_all = Vec::new();
    for a in b.expected {
        match (a.value, a.absent) {
            (Some(v), None | Some(false)) => expected_all.push(ExpectedFragment {
                path: a.path,
                value: ExpectedValue::Present(v),
            }),
            (None, Some(true)) => expected_all.push(ExpectedFragment {
                path: a.path,
                value: ExpectedValue::Absent,
            }),
            _ => {
                return Err(fragment_error(
                    file,
                    "expected must have value or absent: true",
                ));
            }
        }
    }
    for op in apply
        .replacements
        .iter()
        .chain(&apply.updates)
        .chain(
            ret.iter()
                .flat_map(|o| o.replacements.iter().chain(&o.updates)),
        )
        .chain(
            inv.iter()
                .flat_map(|o| o.replacements.iter().chain(&o.updates)),
        )
    {
        parse_local_path(&op.path).map_err(|_| fragment_error(file, "invalid operation path"))?;
    }
    Ok(FragmentKit {
        name: b.name,
        description: b.description,
        origin: b.origin,
        namespaces: b.namespaces,
        apply,
        expected: expected_all,
        return_to_empty: ret,
        invalid: inv,
        file: file.to_string(),
    })
}

fn ops_requested(
    ops: &OperationsFragment,
    origin: Option<&str>,
) -> Result<Vec<(DisplayedKind, ControlPath, Option<Value>)>, TestkitError> {
    let mut out = Vec::new();
    for c in &ops.deletions {
        let mut p = parse_local_path(c)?;
        if p.origin.is_none() {
            p.origin = origin.map(str::to_string);
        }
        out.push((DisplayedKind::Deletion, p, None));
    }
    for (items, g) in [
        (&ops.replacements, DisplayedKind::Replacement),
        (&ops.updates, DisplayedKind::Update),
    ] {
        for v in items {
            let mut p = parse_local_path(&v.path)?;
            if p.origin.is_none() {
                p.origin = origin.map(str::to_string);
            }
            out.push((g, p, Some(v.value.clone())));
        }
    }
    Ok(out)
}
fn request_to_ops(d: &SetRequest) -> Vec<(DisplayedKind, ControlPath, Option<Value>)> {
    let mut o = Vec::new();
    for p in &d.deletions {
        o.push((DisplayedKind::Deletion, p.clone(), None));
    }
    for (vs, g) in [
        (&d.replacements, DisplayedKind::Replacement),
        (&d.updates, DisplayedKind::Update),
    ] {
        for v in vs {
            o.push((g, v.path.clone(), v.value.to_json().ok()));
        }
    }
    o
}

fn parse_local_path(text: &str) -> Result<ControlPath, TestkitError> {
    let (origin, body) = if let Some(i) = text.find(':').filter(|_| !text.starts_with('/')) {
        (Some(text[..i].to_string()), &text[i + 1..])
    } else {
        (None, text)
    };
    if !body.starts_with('/') || body.len() > 8192 {
        return Err(protocol("invalid absolute path"));
    }
    if body == "/" {
        return Ok(ControlPath {
            origin,
            elements: Vec::new(),
        });
    }
    let mut elements = Vec::new();
    for segment in body.split('/').skip(1) {
        if segment.is_empty() {
            return Err(protocol("empty path segment"));
        }
        let mut chars = segment.chars().peekable();
        let mut name = String::new();
        let mut keys = BTreeMap::new();
        for c in chars.by_ref() {
            if c == '[' {
                break;
            }
            name.push(c);
        }
        if name.is_empty() {
            return Err(protocol("element name missing"));
        }
        while chars.peek().is_some() {
            let mut key = String::new();
            let mut equal = false;
            for c in chars.by_ref() {
                if c == '=' {
                    equal = true;
                    break;
                }
                if c == ']' {
                    return Err(protocol("invalid predicate"));
                }
                key.push(c);
            }
            if !equal || key.is_empty() {
                return Err(protocol("invalid predicate key"));
            }
            let mut value = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    value.push(
                        chars
                            .next()
                            .ok_or_else(|| protocol("final escape in the path"))?,
                    );
                } else if c == ']' {
                    closed = true;
                    break;
                } else {
                    value.push(c);
                }
            }
            if !closed || keys.insert(key, value).is_some() {
                return Err(protocol("invalid or duplicated predicate"));
            }
            if chars.peek() == Some(&'[') {
                chars.next();
            } else if chars.peek().is_some() {
                return Err(protocol("text after predicate"));
            }
        }
        elements.push(crate::sim_gnmi::ControlItem { name, keys });
    }
    Ok(ControlPath { origin, elements })
}

fn registry_error(path: &Path, reason: impl Into<String>) -> TestkitError {
    TestkitError::Registry {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}
fn read_registry(path: &Path) -> Result<Value, TestkitError> {
    if !path.exists() {
        return Ok(serde_json::json!({"version_format":1,"profiles":{}}));
    }
    let meta = fs::metadata(path).map_err(|e| registry_error(path, e.to_string()))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(registry_error(path, "registry larger than 4 MiB"));
    }
    let content = fs::read_to_string(path).map_err(|e| registry_error(path, e.to_string()))?;
    let v: Value =
        yaml_serde::from_str(&content).map_err(|_| registry_error(path, "unreadable YAML"))?;
    if v.get("version_format").and_then(Value::as_u64) != Some(1) {
        return Err(registry_error(path, "unknown version_format"));
    }
    if !v.get("profiles").is_some_and(Value::is_object) {
        return Err(registry_error(path, "profiles must be an object"));
    }
    Ok(v)
}
fn registry_json_entry(r: &ConformanceReport, level: SupportLevel, json: Option<String>) -> Value {
    let success = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::Succeeded)
        .count();
    let failed_items = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::Failed)
        .count();
    let na = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::NotApplicable)
        .count();
    let e = serde_json::json!({"level":level.text(),"fingerprint_profile":r.profile().fingerprint_sha256,"version_kit":VERSION_KIT,"date":r.timestamp(),"target":text_nature(r.target().nature),"rapport_sha256":json.as_ref().map(|s|hex(&Sha256::digest(s.as_bytes()))).unwrap_or_default(),"controles":{"reussis":success,"echoues":failed_items,"non_applicables":na},"a_revalider":false});
    e
}
fn write_registry_atomic(path: &Path, value: &Value) -> Result<(), TestkitError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| registry_error(path, e.to_string()))?;
    }
    let text = yaml_serde::to_string(value)
        .map_err(|_| registry_error(path, "YAML serialization impossible"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .unwrap_or(std::ffi::OsStr::new("registre.yaml"));
    let temp = path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        stamp
    ));
    let result = (|| {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| registry_error(path, e.to_string()))
}
fn sha_valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn percent_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}
fn text_nature(n: TargetNature) -> &'static str {
    match n {
        TargetNature::TestkitSimulator => "simulateur-testkit",
        TargetNature::ImageBuilder => "image-constructeur",
        TargetNature::RealHardware => "materiel-reel",
    }
}
fn nature_parse(s: &str) -> Option<TargetNature> {
    match s {
        "simulateur-testkit" => Some(TargetNature::TestkitSimulator),
        "image-constructeur" => Some(TargetNature::ImageBuilder),
        "materiel-reel" => Some(TargetNature::RealHardware),
        _ => None,
    }
}
fn transport_text(t: TargetTransport) -> &'static str {
    match t {
        TargetTransport::Gnmi => "gnmi",
        TargetTransport::Netconf => "netconf",
    }
}
fn verdict_text(v: Verdict) -> &'static str {
    match v {
        Verdict::Succeeded => "succeeded",
        Verdict::Failed => "echoue",
        Verdict::NotApplicable => "non_applicable",
    }
}
fn proof_text(v: ProofLevel) -> &'static str {
    match v {
        ProofLevel::ReceivedBytes => "octets_recus",
        ProofLevel::RereadEffect => "effet_relu",
    }
}
fn reason_text(v: NotApplicableReason) -> &'static str {
    match v {
        NotApplicableReason::UndeclaredFunction => "fonction_non_declaree",
        NotApplicableReason::AbsentProfileData => "donnee_profil_absente",
        NotApplicableReason::UnsuitableTarget => "cible_inadaptee",
    }
}
fn certification_text(v: CertificationState) -> &'static str {
    match v {
        CertificationState::NoneEntry => "aucune",
        CertificationState::Proposed => "proposee",
    }
}
fn entry_from_json(v: &Value) -> Result<ReportEntry, TestkitError> {
    fn obj<'a>(x: &'a Value, k: &str) -> Result<&'a Value, TestkitError> {
        x.get(k)
            .ok_or_else(|| protocol(format!("field {k} missing")))
    }
    let strf = |x: &Value, k: &str| {
        obj(x, k)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| protocol(format!("invalid field {k}")))
    };
    let p = obj(v, "profile")?;
    let c = obj(v, "target")?;
    let profile = ProfileIdentity {
        name: strf(p, "name")?,
        path: strf(p, "path")?,
        fingerprint_sha256: strf(p, "empreinte_sha256")?,
    };
    let nature = nature_parse(&strf(c, "nature")?).ok_or_else(|| protocol("unknown nature"))?;
    let transport = match strf(c, "transport")?.as_str() {
        "gnmi" => TargetTransport::Gnmi,
        "netconf" => TargetTransport::Netconf,
        _ => return Err(protocol("unknown transport")),
    };
    let reference = c
        .get("reference")
        .and_then(Value::as_str)
        .map(str::to_string);
    let target = TargetSummary {
        nature,
        transport,
        address: strf(c, "address")?,
        reference,
    };
    let arr = obj(v, "controles")?
        .as_array()
        .ok_or_else(|| protocol("controles must be a list"))?;
    if arr.len() > 14 {
        return Err(protocol("too many checks"));
    }
    let mut checks = Vec::with_capacity(arr.len());
    for x in arr {
        let ctrl = KitControl::from_code(&strf(x, "controle")?)
            .ok_or_else(|| protocol("unknown check code"))?;
        let verdict = match strf(x, "verdict")?.as_str() {
            "succeeded" => Verdict::Succeeded,
            "echoue" => Verdict::Failed,
            "non_applicable" => Verdict::NotApplicable,
            _ => return Err(protocol("unknown verdict")),
        };
        let enum_opt = |key: &str| x.get(key).and_then(Value::as_str);
        let reason = match enum_opt("raison_non_applicable") {
            None => None,
            Some("fonction_non_declaree") => Some(NotApplicableReason::UndeclaredFunction),
            Some("donnee_profil_absente") => Some(NotApplicableReason::AbsentProfileData),
            Some("cible_inadaptee") => Some(NotApplicableReason::UnsuitableTarget),
            _ => return Err(protocol("unknown non-applicable reason")),
        };
        let proof = match enum_opt("niveau_preuve") {
            None => None,
            Some("octets_recus") => Some(ProofLevel::ReceivedBytes),
            Some("effet_relu") => Some(ProofLevel::RereadEffect),
            _ => return Err(protocol("unknown proof level")),
        };
        let d = x
            .get("duration_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| protocol("invalid duration"))?;
        let diagnostic = strf(x, "diagnostic")?;
        checks.push(ControlResult {
            control: ctrl,
            verdict,
            reason_not_applicable: reason,
            proof_level: proof,
            duration_ms: d,
            diagnostic,
            proofs: x
                .get("preuves")
                .and_then(Value::as_array)
                .ok_or_else(|| protocol("preuves must be a list"))?
                .iter()
                .map(|p| {
                    let s = |k: &str| {
                        p.get(k)
                            .and_then(Value::as_str)
                            .ok_or_else(|| protocol(format!("invalid proof {k}")))
                    };
                    let direction = match s("direction")? {
                        "envoye" => ProofDirection::Sent,
                        "recu" => ProofDirection::Received,
                        _ => return Err(protocol("unknown proof direction")),
                    };
                    let protocol_exchange = match s("protocole")? {
                        "restconf" => ProofProtocol::Restconf,
                        "netconf" => ProofProtocol::Netconf,
                        "gnmi" => ProofProtocol::Gnmi,
                        "fichier" => ProofProtocol::File,
                        _ => return Err(protocol("unknown proof protocol")),
                    };
                    let sha256 = s("sha256")?.to_string();
                    if !sha_valid(&sha256) {
                        return Err(protocol("invalid proof fingerprint"));
                    }
                    Ok(ExchangeProof {
                        direction,
                        protocol: protocol_exchange,
                        summary: s("resume")?.to_string(),
                        sha256,
                    })
                })
                .collect::<Result<Vec<_>, TestkitError>>()?,
        });
    }
    let nd = match v.get("niveau_declare").and_then(Value::as_str) {
        None => None,
        Some(s) => {
            Some(SupportLevel::from_text(s).ok_or_else(|| protocol("invalid declared level"))?)
        }
    };
    let measures = InformativeMeasures {
        reading_complete_ms: v
            .get("mesures")
            .and_then(|m| m.get("lecture_complete_ms"))
            .and_then(Value::as_u64),
    };
    Ok(ReportEntry {
        timestamp: strf(v, "horodatage")?,
        profile,
        target,
        checks,
        level_declared: nd,
        measures,
        partial: v
            .get("partiel")
            .and_then(Value::as_bool)
            .ok_or_else(|| protocol("invalid partial field"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct InertServer;
    struct RollbackServer {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct RespondingServer {
        plans: std::sync::atomic::AtomicUsize,
        applications: std::sync::atomic::AtomicUsize,
    }
    struct Kit08CleanupServer {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct InertProbe {
        nature: TargetNature,
    }
    struct Kit08FragmentProbe {
        reads: std::sync::atomic::AtomicUsize,
    }

    fn inert_error<'a, T: Send + 'a>() -> FutureKit<'a, T> {
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "operation not used by KIT-02".into(),
            })
        })
    }

    impl ServerDriver for InertServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            inert_error()
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            inert_error()
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            inert_error()
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(false) })
        }
    }

    impl ServerDriver for RollbackServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            inert_error()
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ApplicationResult {
                    plan: DisplayedPlan::default(),
                    success: true,
                    message: "return applied".into(),
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            inert_error()
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl ServerDriver for RespondingServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            self.plans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(DisplayedPlan::default()) })
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ApplicationResult {
                    plan: DisplayedPlan::default(),
                    success: true,
                    message: "application succeeded".into(),
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            Box::pin(async { Ok(SyncState::InSync) })
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl ServerDriver for Kit08CleanupServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            Box::pin(async { Ok(DisplayedPlan::default()) })
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            let call = self
                .applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(match call {
                    0 | 1 => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: true,
                        message: "application succeeded".into(),
                    },
                    2 => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: false,
                        message: "/interfaces/interface[name=Ethernet1]/config/mtu refused".into(),
                    },
                    _ => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: false,
                        message: "return to empty refused".into(),
                    },
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            Box::pin(async { Ok(SyncState::InSync) })
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl DeviceProbe for InertProbe {
        fn nature(&self) -> TargetNature {
            self.nature
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            inert_error()
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            Box::pin(async {
                Err(TestkitError::Protocol {
                    reason: "NETCONF restoration impossible".into(),
                })
            })
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            inert_error()
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    impl DeviceProbe for Kit08FragmentProbe {
        fn nature(&self) -> TargetNature {
            TargetNature::ImageBuilder
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            Box::pin(async {
                Ok(ObservedCapabilities {
                    capabilities: Vec::new(),
                    default_modes: Vec::new(),
                })
            })
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            let reading = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                let mtu = if reading == 1 { 9000 } else { 1500 };
                Ok(
                    serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet1","config":{"mtu":mtu}}]}}),
                )
            })
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            inert_error()
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            Box::pin(async { Ok(None) })
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    struct ProbeWithDefaults {
        rendered_trim: Value,
    }

    impl DeviceProbe for ProbeWithDefaults {
        fn nature(&self) -> TargetNature {
            TargetNature::ImageBuilder
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            Box::pin(async {
                Ok(ObservedCapabilities {
                    capabilities: Vec::new(),
                    default_modes: vec!["trim".into(), "report-all".into()],
                })
            })
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async move {
                Ok(if mode == "trim" {
                    self.rendered_trim.clone()
                } else {
                    serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}})
                })
            })
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            inert_error()
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            inert_error()
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    #[tokio::test]
    async fn kit11_validate_and_refuse_per_rendered_trim_real() {
        let folder = std::env::temp_dir().join(format!(
            "kit11-modes-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("temporary folder");
        let name = folder.file_name().and_then(|x| x.to_str()).expect("name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {name}\nbrand: test\ntransport: {{ type: netconf }}\ndefaults_mode: trim\n"
            ),
        )
        .expect("profile");
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access: DeviceAccess::new("edge", TargetTransport::Netconf, "127.0.0.1:830"),
        };
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit11]);
        let trim = serde_json::json!({"system":{"config":{"hostname":"edge"}}});
        let conformant = audit(
            &ProfilePath::new(&folder),
            &target,
            &ProbeWithDefaults {
                rendered_trim: trim.clone(),
            },
            &InertServer,
            &options,
        )
        .await
        .expect("audit KIT-11 compliant");
        assert_eq!(conformant.checks()[0].verdict, Verdict::Succeeded);
        let invalid = audit(
            &ProfilePath::new(&folder),
            &target,
            &ProbeWithDefaults {
                rendered_trim: serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}}),
            },
            &InertServer,
            &options,
        )
        .await
        .expect("invalid audit KIT-11");
        assert_eq!(invalid.checks()[0].verdict, Verdict::Failed);
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[tokio::test]
    async fn return_to_empty_applied_after_comparison_failure() {
        let server = RollbackServer {
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        let returned = OperationsFragment {
            deletions: vec!["/interfaces/interface[name=Ethernet1]".into()],
            ..OperationsFragment::default()
        };
        let diagnostic = clean_after_failure(
            &server,
            "routeur-test",
            Some(&returned),
            Some("openconfig"),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(diagnostic, None);
        assert_eq!(
            server
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn kit09_reports_restoration_error_in_verdict() {
        const VARIABLE: &str = "NOS_TESTKIT_KIT09_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("current test binary"),
            )
            .args([
                "--exact",
                "conformite::tests::kit09_rapporte_une_erreur_de_restauration_dans_le_verdict",
                "--nocapture",
            ])
            .env(VARIABLE, "password-test")
            .output()
            .expect("start the isolated NETCONF subprocess");
            assert!(
                output.status.success(),
                "NETCONF child test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_behaviors::{Effect, Failure, Repetition, Trigger};
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::{NodeXml, TagError};

        let mut config = ConfigSimulator::new_j2(
            "kit09-restauration-erreur",
            Authentication::Password {
                user: "testeur".into(),
                password: "password-test".into(),
            },
        )
        .with_confirmed_commit(crate::sim_netconf::ConfirmedCommitVersion::V1_0);
        config.ignore_timer = true;
        config.behaviors.outages.push(Failure {
            // The network path sends eight RPCs before the restore edit-config.
            trigger: Trigger::AfterMessages(8),
            effect: Effect::RpcError {
                tag: TagError::OperationFailed,
                message: "restore edit refused".into(),
            },
            repetition: Repetition::Once,
        });
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulator::start(config).await.expect("NETCONF simulator");
        let mut access = DeviceAccess::new(
            "fixture",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some(VARIABLE.into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let folder = std::env::temp_dir().join(format!(
            "kit09-restauration-erreur-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("profile folder");
        let profile_name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("folder name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\ntransport: {{ type: netconf }}\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profile KIT-09");
        let profile = ProfilePath::new(&folder);
        let seen = SeenProfile::read(&profile).expect("profile read");
        let probe =
            NetconfProbe::new_for_profile(access, TargetNature::ImageBuilder, None, &profile)
                .expect("NETCONF probe");
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: probe.access().clone(),
        };
        let outcome = execute_control(
            KitControl::Kit09,
            &profile,
            &seen,
            &target,
            &probe,
            &InertServer,
            &OptionsAudit::by_default(),
        )
        .await
        .expect("KIT-09 check");
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(
            outcome
                .diagnostic
                .contains("edit-config NETCONF impossible")
        );
        assert!(outcome.diagnostic.contains("cancel-commit refused"));
        sim.stop().await;
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[tokio::test]
    async fn kit06_07_08_simulator_without_expected_does_not_succeed_without_proof() {
        let folder = std::env::temp_dir().join(format!(
            "kit-sans-attendu-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("profile folder");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n",
                folder.file_name().and_then(|x| x.to_str()).expect("folder name")
            ),
        )
        .expect("profile fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment fixture");
        let profile = ProfilePath::new(&folder);
        let target = VerificationTarget::TestkitSimulator(DeviceAccess::new(
            "sim",
            TargetTransport::Gnmi,
            "127.0.0.1:9339",
        ));
        for control in [KitControl::Kit06, KitControl::Kit07, KitControl::Kit08] {
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &profile,
                &target,
                &InertProbe {
                    nature: TargetNature::TestkitSimulator,
                },
                &InertServer,
                &options,
            )
            .await
            .expect("simulated audit");
            assert_ne!(report.checks()[0].verdict, Verdict::Succeeded);
        }
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[tokio::test]
    async fn restoration_hostname_continues_after_denial_cancel_commit() {
        const VARIABLE: &str = "NOS_TESTKIT_CANCEL_REFUSE_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("current test binary"),
            )
            .args([
                "--exact",
                "conformite::tests::restauration_hostname_continue_apres_refus_cancel_commit",
                "--nocapture",
            ])
            .env(VARIABLE, "password-test")
            .output()
            .expect("start the isolated NETCONF subprocess");
            assert!(
                output.status.success(),
                "NETCONF child test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "cancel-refuse-restauration",
            Authentication::Password {
                user: "testeur".into(),
                password: "password-test".into(),
            },
        )
        .with_confirmed_commit(crate::sim_netconf::ConfirmedCommitVersion::V1_0);
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulator::start(config).await.expect("NETCONF simulator");
        let mut access = DeviceAccess::new(
            "fixture",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some(VARIABLE.into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let mut session = connect_netconf(&access).await.expect("session NETCONF");
        let prior = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("initial read");
        assert!(prior.ok);
        let copy = session
            .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
            .await
            .expect("candidate copy");
        assert!(copy.ok);
        let probe = rpc_edit_config_leaf(
            "/system/config/hostname",
            "router-finalise",
            "urn:ietf:params:xml:ns:yang:ietf-system",
        );
        assert!(session.rpc(&probe).await.expect("hostname edit").ok);
        assert!(
            session
                .rpc("<commit><confirmed/><confirm-timeout>30</confirm-timeout></commit>")
                .await
                .expect("confirmed commit")
                .ok
        );
        assert!(
            session
                .rpc("<commit/>")
                .await
                .expect("final confirmation")
                .ok
        );
        assert!(
            !session
                .rpc("<cancel-commit/>")
                .await
                .expect("cancel-commit response")
                .ok
        );
        let diagnostic = restore_hostname(
            &mut session,
            "/system/config/hostname",
            "router-original",
            "urn:ietf:params:xml:ns:yang:ietf-system",
        )
        .await
        .expect("restore despite the cancel-commit refusal");
        assert_eq!(diagnostic, "cancel-commit refused");
        let after = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("read after restore");
        assert_eq!(
            value_path(
                &data_response_netconf(&after).expect("configuration re-read"),
                "/system/config/hostname"
            ),
            Some(&Value::String("router-original".into()))
        );
        let _ = session.close_session().await;
        sim.stop().await;
    }

    #[tokio::test]
    async fn kit07_08_simulator_without_expected_fail_for_absent_expected_responding_server() {
        let folder = std::env::temp_dir().join(format!(
            "kit-sans-attendu-repondant-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("profile folder");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n",
                folder.file_name().and_then(|x| x.to_str()).expect("folder name")
            ),
        )
        .expect("profile fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment without expectation");
        let profile = ProfilePath::new(&folder);
        parse_fragment(
            &std::fs::read_to_string(folder.join("fragments/test.yaml")).expect("fragment"),
            "fragments/test.yaml",
        )
        .expect("valid fragment");
        SeenProfile::read(&profile).expect("valid profile fixture");
        let target = VerificationTarget::TestkitSimulator(DeviceAccess::new(
            "sim",
            TargetTransport::Gnmi,
            "127.0.0.1:9339",
        ));
        let server = RespondingServer {
            plans: std::sync::atomic::AtomicUsize::new(0),
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        for control in [KitControl::Kit07, KitControl::Kit08] {
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &profile,
                &target,
                &InertProbe {
                    nature: TargetNature::TestkitSimulator,
                },
                &server,
                &options,
            )
            .await
            .expect("simulated audit");
            let outcome = &report.checks()[0];
            assert_eq!(outcome.verdict, Verdict::Failed);
            assert!(
                outcome
                    .diagnostic
                    .contains(&format!("{}: fragment without expectation", control.code())),
                "unexpected diagnostic for {}: {}",
                control.code(),
                outcome.diagnostic
            );
        }
        assert_eq!(server.plans.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            server
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[tokio::test]
    async fn kit08_fails_if_cleanup_final_return_to_empty_refused() {
        let folder = std::env::temp_dir().join(format!(
            "kit08-nettoyage-refuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("profile folder");
        let name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("folder name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {name}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n"
            ),
        )
        .expect("profile fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nexpected:\n  - path: /interfaces/interface[name=Ethernet1]/config/mtu\n    value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment KIT-08");
        let profile = ProfilePath::new(&folder);
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: DeviceAccess::new("sim", TargetTransport::Gnmi, "127.0.0.1:9339"),
        };
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit08]);
        let report = audit(
            &profile,
            &target,
            &Kit08FragmentProbe {
                reads: std::sync::atomic::AtomicUsize::new(0),
            },
            &Kit08CleanupServer {
                applications: std::sync::atomic::AtomicUsize::new(0),
            },
            &options,
        )
        .await
        .expect("audit KIT-08");
        let outcome = &report.checks()[0];
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(
            outcome
                .diagnostic
                .contains("return to empty KIT-08 impossible"),
            "unexpected diagnostic: {}",
            outcome.diagnostic
        );
        assert!(outcome.diagnostic.contains("return to empty refused"));
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[test]
    fn profile_rejects_name_different_from_folder() {
        let folder = std::env::temp_dir().join(format!(
            "profil-conformite-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&folder).expect("fixture folder");
        fs::write(folder.join("profil.yaml"), "name: nokia-sros\nbrand: nokia\ntransport: { type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }\n").expect("profile fixture");
        let result = SeenProfile::read(&ProfilePath::new(&folder));
        assert!(matches!(result, Err(TestkitError::Profile { .. })));
        fs::remove_dir_all(folder).expect("cleanup fixture");
    }

    #[test]
    fn levels_stable() {
        assert_eq!(
            SupportLevel::from_text("simulateur"),
            Some(SupportLevel::Simulator)
        );
        assert_eq!(KitControl::all().len(), 14);
    }

    #[test]
    fn local_path_accepts_escaped_keys_and_rejects_empty_segments() {
        let c = parse_local_path("openconfig:/interfaces/interface[name=Ethernet\\]1]/config")
            .expect("valid fixture path");
        assert_eq!(c.origin.as_deref(), Some("openconfig"));
        assert_eq!(c.elements.len(), 3);
        assert!(parse_local_path("/interfaces//config").is_err());
    }

    #[test]
    fn masking_processes_known_keys_and_values() {
        let secret = SecretGnmi::new("password-test-6");
        let text = mask_secrets("api_key=abc\npassword=visible password-test-6", &[secret]);
        assert!(!text.contains("abc"));
        assert!(!text.contains("visible"));
        assert!(!text.contains("password-test-6"));
    }

    #[test]
    fn masking_also_covers_known_short_passwords() {
        assert_eq!(mask_secrets("password=abc", &[]), "password=***");
    }

    #[test]
    fn path_and_namespace_hostname_come_from_profile() {
        let folder = std::env::temp_dir().join(format!(
            "hostname-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("profile folder");
        std::fs::write(
            folder.join("profil.yaml"),
            "name: hostname-profil\nbrand: test\ntransport: { type: netconf }\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /constructeur/systeme/config/hostname\n    namespace_hostname: urn:vendor:test\n",
        )
        .expect("profile fixture");
        let profile = ProfilePath::new(&folder);
        let (path, namespace) = hostname_profile_configuration(&profile)
            .expect("profile read")
            .expect("declared hostname");
        assert_eq!(path, "/constructeur/systeme/config/hostname");
        assert_eq!(namespace, "urn:vendor:test");
        assert!(
            rpc_edit_config_leaf(&path, "edge-1", &namespace)
                .contains("<constructeur xmlns=\"urn:vendor:test\"")
        );
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[test]
    fn kit09_does_not_validate_accepted_commit_without_effect() {
        let configuration = serde_json::json!({
            "constructeur": { "systeme": { "config": { "hostname": "edge" } } }
        });
        assert!(!hostname_probe_visible(
            &configuration,
            "/constructeur/systeme/config/hostname",
            "edge-nos-kit-probe"
        ));
        assert!(hostname_probe_visible(
            &serde_json::json!({"constructeur":{"systeme":{"config":{"hostname":"edge-nos-kit-probe"}}}}),
            "/constructeur/systeme/config/hostname",
            "edge-nos-kit-probe"
        ));
    }

    fn report_with_nature_and_failure(nature: TargetNature, failure: bool) -> ConformanceReport {
        let checks = KitControl::all()
            .into_iter()
            .map(|control| ControlResult {
                control,
                verdict: if failure && control == KitControl::Kit01 {
                    Verdict::Failed
                } else {
                    Verdict::Succeeded
                },
                reason_not_applicable: None,
                proof_level: None,
                duration_ms: 1,
                diagnostic: "test".into(),
                proofs: Vec::new(),
            })
            .collect();
        ConformanceReport::build(ReportEntry {
            timestamp: "2026-11-13T09:00:00Z".into(),
            profile: ProfileIdentity {
                name: "fixture".into(),
                path: "profils/fixture".into(),
                fingerprint_sha256: "a".repeat(64),
            },
            target: TargetSummary {
                nature,
                transport: TargetTransport::Gnmi,
                address: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            checks,
            level_declared: None,
            measures: InformativeMeasures::default(),
            partial: false,
        })
        .expect("valid test report")
    }

    #[test]
    fn registry_keeps_certified_only_if_level_reached_permits() {
        for (failure, niveau_attendu, signature_attendue) in
            [(false, "certifie", true), (true, "communautaire", false)]
        {
            let folder = std::env::temp_dir().join(format!(
                "registre-niveau-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos(),
                failure
            ));
            std::fs::create_dir_all(&folder).expect("temporary folder");
            let path = folder.join("registre.yaml");
            std::fs::write(
                &path,
                format!(
                    "version_format: 1\nprofiles:\n  fixture:\n    level: certifie\n    fingerprint_profile: {}\n    signature_humaine: {{ signer: humain, fingerprint_profile: {} }}\n",
                    "a".repeat(64),
                    "a".repeat(64)
                ),
            )
            .expect("initial registry");
            let report = report_with_nature_and_failure(TargetNature::ImageBuilder, failure);
            update_registry(&path, &report).expect("registry update");
            let registry: Value =
                yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registry reread"))
                    .expect("valid YAML");
            let entry = &registry["profiles"]["fixture"];
            assert_eq!(entry["level"], niveau_attendu);
            assert_eq!(entry.get("signature_humaine").is_some(), signature_attendue);
            std::fs::remove_dir_all(folder).expect("cleanup");
        }
    }

    #[test]
    fn proposal_after_fingerprint_change_does_not_keep_certified_without_signature() {
        let folder = std::env::temp_dir().join(format!(
            "registre-proposition-sans-signature-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("temporary folder");
        let path = folder.join("registre.yaml");
        std::fs::write(
            &path,
            format!(
                "version_format: 1\nprofiles:\n  fixture:\n    level: certifie\n    fingerprint_profile: {}\n    signature_humaine: {{ signer: humain, fingerprint_profile: {} }}\n",
                "b".repeat(64), "b".repeat(64)
            ),
        )
        .expect("initial signed registry");
        let report = report_with_nature_and_failure(TargetNature::RealHardware, false);
        update_registry(&path, &report).expect("proposal updated");
        let registry: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registry reread"))
                .expect("valid YAML");
        let entry = &registry["profiles"]["fixture"];
        assert_eq!(entry["level"], "communautaire");
        assert!(entry.get("signature_humaine").is_none());
        assert_eq!(entry["proposition"]["level"], "certifie");
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[test]
    fn fingerprint_proposal_is_recalculated_from_current_report() {
        let folder = std::env::temp_dir().join(format!(
            "registre-proposition-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("temporary folder");
        let path = folder.join("registre.yaml");
        std::fs::write(&path, "version_format: 1\nprofiles: {}\n").expect("empty registry");
        let report = report_with_nature_and_failure(TargetNature::RealHardware, false);
        update_registry(&path, &report).expect("proposal recorded");
        let registry: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registry reread"))
                .expect("valid YAML");
        assert_eq!(
            registry["profiles"]["fixture"]["proposition"]["rapport_sha256"],
            report.fingerprint_proposed().expect("current fingerprint")
        );
        std::fs::remove_dir_all(folder).expect("cleanup");
    }

    #[test]
    fn report_json_recalculates_its_levels() {
        let checks = KitControl::all()
            .into_iter()
            .map(|control| ControlResult {
                control,
                verdict: Verdict::Succeeded,
                reason_not_applicable: None,
                proof_level: None,
                duration_ms: 1,
                diagnostic: "ok".into(),
                proofs: if control == KitControl::Kit01 {
                    vec![ExchangeProof {
                        direction: ProofDirection::Received,
                        protocol: ProofProtocol::Gnmi,
                        summary: "test proof".into(),
                        sha256: "b".repeat(64),
                    }]
                } else {
                    Vec::new()
                },
            })
            .collect();
        let report = ConformanceReport::build(ReportEntry {
            timestamp: "2026-11-13T09:00:00Z".into(),
            profile: ProfileIdentity {
                name: "fixture".into(),
                path: "profils/fixture".into(),
                fingerprint_sha256: "a".repeat(64),
            },
            target: TargetSummary {
                nature: TargetNature::ImageBuilder,
                transport: TargetTransport::Gnmi,
                address: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            checks,
            level_declared: None,
            measures: InformativeMeasures::default(),
            partial: false,
        })
        .expect("valid report");
        let json = report.to_json().expect("report JSON");
        assert_eq!(ConformanceReport::from_json(&json), Ok(report));
    }

    #[test]
    fn kit02_detect_secret_field_names_yaml_json_and_flow() {
        for input in [
            "- mot_de_passe: x",
            "{\"PASSWORD\": \"x\"}",
            "{password: x}",
            "api-key: x",
            "community: x",
            "token: x",
            "secret: x",
            "{user: a, password: x}",
            "{user: a, secretKey: x}",
        ] {
            assert!(
                contains_secret_field(&input.to_ascii_lowercase()),
                "field not detected: {input}"
            );
        }
    }

    #[tokio::test]
    async fn audit_masked_secret_env_variable() {
        const MARKER: &str = "NOS_TESTKIT_AUDIT_SECRET_ENFANT";
        const VARIABLE_SECRET: &str = "NOS_TESTKIT_AUDIT_SECRET";
        const SECRET_VALUE: &str = "Secret-env-2026-long";
        if std::env::var_os(MARKER).is_none() {
            let output =
                std::process::Command::new(std::env::current_exe().expect("current test binary"))
                    .args([
                        "--exact",
                        "conformite::tests::auditer_masque_un_secret_de_la_variable_environnement",
                        "--nocapture",
                    ])
                    .env(MARKER, "1")
                    .env(VARIABLE_SECRET, SECRET_VALUE)
                    .output()
                    .expect("start the isolated test subprocess");
            assert!(
                output.status.success(),
                "masking child test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let folder = std::env::temp_dir().join(format!(
            "nos-conformance-secret-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("monotonic clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("profile folder");
        let profile_name = folder
            .file_name()
            .and_then(|name| name.to_str())
            .expect("UTF-8 folder name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\nmodel: test\nfamily: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\n"),
        )
        .expect("minimal profile");
        std::fs::write(
            folder.join("LISEZMOI.md"),
            format!("temporary secret: {SECRET_VALUE}"),
        )
        .expect("file containing the environment secret");
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit02]);
        let mut access = DeviceAccess::new("target", TargetTransport::Gnmi, "127.0.0.1:6030");
        access.variable_password = Some(VARIABLE_SECRET.into());
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access,
        };
        let report = audit(
            &ProfilePath::new(&folder),
            &target,
            &InertProbe {
                nature: TargetNature::ImageBuilder,
            },
            &InertServer,
            &options,
        )
        .await
        .expect("partial audit KIT-02");
        let kit02 = report
            .checks()
            .iter()
            .find(|c| c.control == KitControl::Kit02)
            .expect("KIT-02 result");
        assert_eq!(kit02.verdict, Verdict::Failed);
        assert!(!kit02.diagnostic.contains(SECRET_VALUE));
        std::fs::remove_dir_all(folder).expect("cleanup profile");
    }

    #[tokio::test]
    async fn audit_image_refuses_fragments_without_return_or_expected() {
        let folder = std::env::temp_dir().join(format!(
            "nos-conformance-fragment-incomplet-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("monotonic clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("fragments folder");
        let profile_name = folder
            .file_name()
            .and_then(|name| name.to_str())
            .expect("UTF-8 folder name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {profile_name}\nbrand: test\nmodel: test\nfamily: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nopenconfig_functions: [interfaces]\nconformance_kit: {{ fragments: [fragments/interface.yaml] }}\n"
            ),
        )
        .expect("nominal profile");
        let fragment_base = "format: 1\nname: interface-test\norigin: openconfig\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config\n      value: { name: Ethernet1, mtu: 9000 }\n";
        let fragment_with_expected = format!(
            "{fragment_base}expected:\n  - path: /interfaces/interface[name=Ethernet1]/config/mtu\n    value: 9000\n"
        );
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access: DeviceAccess::new("target", TargetTransport::Gnmi, "127.0.0.1:6030"),
        };
        for control in [
            KitControl::Kit06,
            KitControl::Kit07,
            KitControl::Kit08,
            KitControl::Kit13,
        ] {
            let fragment_path = folder.join("fragments/interface.yaml");
            std::fs::write(&fragment_path, &fragment_with_expected)
                .expect("fragment without return");
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &ProfilePath::new(&folder),
                &target,
                &InertProbe {
                    nature: TargetNature::ImageBuilder,
                },
                &InertServer,
                &options,
            )
            .await
            .expect("fragment audit without return");
            let outcome = report.checks().first().expect("check result");
            assert_eq!(outcome.control, control);
            assert_eq!(
                outcome.verdict,
                Verdict::NotApplicable,
                "{control:?}: {}",
                outcome.diagnostic
            );

            if control != KitControl::Kit13 {
                std::fs::write(&fragment_path, fragment_base)
                    .expect("fragment without expectation");
                let report = audit(
                    &ProfilePath::new(&folder),
                    &target,
                    &InertProbe {
                        nature: TargetNature::ImageBuilder,
                    },
                    &InertServer,
                    &options,
                )
                .await
                .expect("fragment audit without expectation");
                let outcome = report.checks().first().expect("check result");
                assert_eq!(outcome.verdict, Verdict::Failed, "{control:?}");
            }
        }
        std::fs::remove_dir_all(folder).expect("cleanup profile");
    }

    #[tokio::test]
    async fn probe_gnmi_external_queries_real_simulator() {
        use crate::sim_gnmi::{ConfigGnmiSimulator, FixtureTls, GnmiSimulator, OptionsFixtureTls};

        let fixture =
            FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("TLS fixture generated");
        let config = ConfigGnmiSimulator::new_value("sonde-conformite", fixture.identity_server());
        let sim = GnmiSimulator::start(config).await.expect("gNMI simulator");
        let mut access = DeviceAccess::new(
            "sonde-conformite",
            TargetTransport::Gnmi,
            &sim.address().to_string(),
        );
        access.verification_tls = Some(TlsControlVerification::Fingerprint(
            sim.fingerprint_certificate(),
        ));
        let probe = GnmiProbe::external(access, TargetNature::ImageBuilder, None)
            .expect("external gNMI probe");
        let caps = probe.capabilities().await.expect("Capabilities gNMI");
        assert!(caps.capabilities.iter().any(|c| c == "encodage:JSON_IETF"));
        sim.stop().await;
    }

    #[tokio::test]
    async fn probe_netconf_queries_real_simulator() {
        const CHILD: &str = "NOS_TESTKIT_SONDE_NETCONF_ENFANT";
        if std::env::var_os(CHILD).is_none() {
            let output =
                std::process::Command::new(std::env::current_exe().expect("current test binary"))
                    .args([
                        "--exact",
                        "conformite::tests::sonde_netconf_interroge_le_simulateur_reel",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env("NOS_TESTKIT_SONDE_NETCONF_MDP", "password-test")
                    .output()
                    .expect("start the isolated test subprocess");
            assert!(
                output.status.success(),
                "NETCONF child test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "sonde-conformite-netconf",
            Authentication::Password {
                user: "testeur".into(),
                password: "password-test".into(),
            },
        );
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>test-router</hostname></config></system></data>",
            )
            .expect("configuration with hostname"),
        ));
        let sim = Simulator::start(config).await.expect("NETCONF simulator");
        let mut access = DeviceAccess::new(
            "sonde-conformite-netconf",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some("NOS_TESTKIT_SONDE_NETCONF_MDP".into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let folder_profile = std::env::temp_dir().join(format!(
            "sonde-netconf-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder_profile).expect("profile folder");
        std::fs::write(
            folder_profile.join("profil.yaml"),
            "name: sonde-netconf-profil\nbrand: test\ntransport: { type: netconf }\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n",
        )
        .expect("profile KIT-09");
        let profile_path = ProfilePath::new(&folder_profile);
        let probe =
            NetconfProbe::new_for_profile(access, TargetNature::ImageBuilder, None, &profile_path)
                .expect("external NETCONF probe");
        let caps = probe.capabilities().await.expect("hello NETCONF");
        assert!(
            caps.capabilities
                .iter()
                .any(|c| c.contains(":confirmed-commit:1.1"))
        );
        let read_data = probe.read(&[]).await.expect("gNMI check read");
        assert_eq!(
            read_data.pointer("/system/config/hostname"),
            Some(&serde_json::json!("test-router"))
        );
        let commit = probe
            .confirmed_commit(1)
            .await
            .expect("confirmed commit probe");
        assert!(commit.announcement && commit.undone_only, "{commit:?}");
        sim.stop().await;
        std::fs::remove_dir_all(folder_profile).expect("cleanup profile");
    }

    #[tokio::test]
    async fn kit09_rewrites_initial_hostname_if_confirmed_commit_does_not_revert() {
        const VARIABLE: &str = "NOS_TESTKIT_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("current test binary"),
            )
            .args([
                "--exact",
                "conformite::tests::kit09_recrit_hostname_initial_si_le_commit_confirme_ne_revertit_pas",
                "--nocapture",
            ])
            .env(VARIABLE, "password-test")
            .output()
            .expect("start the isolated NETCONF subprocess");
            assert!(
                output.status.success(),
                "NETCONF child test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "hostname-restauration",
            Authentication::Password {
                user: "testeur".into(),
                password: "password-test".into(),
            },
        );
        config.ignore_timer = true;
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration with hostname"),
        ));
        let sim = Simulator::start(config).await.expect("NETCONF simulator");
        let mut access = DeviceAccess::new(
            "hostname-restauration",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        access.variable_password = Some("NOS_TESTKIT_RESTAURATION_MDP".into());
        let folder = std::env::temp_dir().join(format!(
            "hostname-restauration-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("profile folder");
        let profile_name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("folder name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\ntransport: {{ type: netconf }}\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profile KIT-09");
        let profile = ProfilePath::new(&folder);
        let probe =
            NetconfProbe::new_for_profile(access, TargetNature::ImageBuilder, None, &profile)
                .expect("NETCONF probe");
        let seen = SeenProfile::read(&profile).expect("profile read");
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: probe.access().clone(),
        };
        let outcome = execute_control(
            KitControl::Kit09,
            &profile,
            &seen,
            &target,
            &probe,
            &InertServer,
            &OptionsAudit::by_default(),
        )
        .await
        .expect("check after confirmed commit");
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(outcome.diagnostic.contains("not undone by the equipment"));
        assert!(outcome.diagnostic.contains("cancel-commit accepted"));
        let configuration = probe.read(&[]).await.expect("read after restore");
        assert_eq!(
            value_path(&configuration, "/system/config/hostname"),
            Some(&Value::String("router-original".into()))
        );
        sim.stop().await;
        std::fs::remove_dir_all(folder).expect("cleanup profile");
    }

    #[test]
    fn kit10_path_derived_from_fragment_and_linked_to_read_data() {
        let config = serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet2","config":{"mtu":1500}}]}});
        let actual = present_path(&config, "/interfaces/interface[name=Ethernet1]/config/mtu");
        assert_eq!(
            actual.as_deref(),
            Some("/interfaces/interface[name=Ethernet2]/config/mtu")
        );
        assert_eq!(
            value_path(&config, actual.as_deref().unwrap_or_default()),
            Some(&serde_json::json!(1500))
        );
        let flat = serde_json::json!({"/interfaces/interface[name=Ethernet2]/config/mtu":1500});
        assert_eq!(
            value_path(&flat, "/interfaces/interface[name=Ethernet2]/config/mtu"),
            Some(&serde_json::json!(1500))
        );
    }

    #[test]
    fn netconf_conversion_preserves_values_and_lists() {
        let leaf = |text: &str| crate::sim_store::NodeXml {
            namespace_names: None,
            name: "name".into(),
            attributes: Vec::new(),
            children: Vec::new(),
            text: Some(text.into()),
        };
        let item = |text: &str| crate::sim_store::NodeXml {
            namespace_names: None,
            name: "interface".into(),
            attributes: Vec::new(),
            children: vec![leaf(text)],
            text: None,
        };
        let root = crate::sim_store::NodeXml {
            namespace_names: None,
            name: "data".into(),
            attributes: Vec::new(),
            children: vec![item("eth0"), item("eth1")],
            text: None,
        };
        assert_eq!(
            node_xml_to_json(&root),
            serde_json::json!({"interface":[{"name":"eth0"},{"name":"eth1"}]})
        );
        let mut scalar = leaf("1500");
        scalar.name = "mtu".into();
        assert_eq!(node_xml_to_json(&scalar), serde_json::json!(1500));
        scalar.text = Some("enabled".into());
        assert_eq!(node_xml_to_json(&scalar), serde_json::json!("enabled"));
        scalar.text = None;
        assert_eq!(node_xml_to_json(&scalar), Value::Null);
    }

    #[tokio::test]
    async fn probe_netconf_rejects_each_operation_without_verified_identity() {
        let access = DeviceAccess::new("edge", TargetTransport::Netconf, "127.0.0.1:830");
        let probe = NetconfProbe::new_value(access, TargetNature::ImageBuilder, None)
            .expect("external probe");
        assert!(probe.capabilities().await.is_err());
        assert!(probe.read(&[]).await.is_err());
        assert!(probe.read_schema().await.is_err());
        assert!(probe.read_with_defaults("trim").await.is_err());
        assert!(probe.confirmed_commit(30).await.is_err());
        assert!(probe.confirmed_commit(0).await.is_err());
        assert!(
            probe
                .modify_out_of_band(
                    "/interfaces/interface[name=eth0]/mtu",
                    &serde_json::json!(1500)
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tcp_relay_transmits_then_blocks_and_resumes_without_closing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("echo server");
        let server_address = server.local_addr().expect("server address");
        let server_task = tokio::spawn(async move {
            let Ok((mut flow, _)) = server.accept().await else {
                return;
            };
            let mut bytes = [0u8; 32];
            while let Ok(n) = flow.read(&mut bytes).await {
                if n == 0 || flow.write_all(&bytes[..n]).await.is_err() {
                    break;
                }
            }
        });
        let relay = TcpRelay::start(server_address)
            .await
            .expect("relay started");
        let mut client = tokio::net::TcpStream::connect(relay.address())
            .await
            .expect("relay connection");
        client.write_all(b"ping").await.expect("initial write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("initial reply in time")
            .expect("initial reply");
        assert_eq!(&buf, b"ping");
        relay.render_silent(true);
        client
            .write_all(b"drop")
            .await
            .expect("write during silence");
        assert!(
            tokio::time::timeout(Duration::from_millis(40), client.read_exact(&mut buf))
                .await
                .is_err()
        );
        relay.render_silent(false);
        client
            .write_all(b"pong")
            .await
            .expect("write after recovery");
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("resume in time")
            .expect("reply after resume");
        assert_eq!(&buf, b"pong");
        relay.stop().await;
        server_task.abort();
    }

    #[test]
    fn xml_canonical_rejects_malformed_document() {
        assert_eq!(
            canonical_xml("<a z=\"1\" a=\"2\">  <b/> </a>").expect("valid XML"),
            "<a a=\"2\" z=\"1\"><b/></a>"
        );
        assert!(canonical_xml("<a>").is_err());
    }
}
