//! Startup options and paths used by the J1 server.

use std::env;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nos_north::commands::{GlobalOptionsJ2, separate_globals_j2};

/// J4 gate configuration, separate from the historical options of the J1 to J3 commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationJ4 {
    /// Historical configuration of the store and transactions.
    pub base: Configuration,
    /// Section for RESTCONF and JSON-RPC over HTTPS.
    pub restconf: Option<RestconfJ4>,
    /// Section NETCONF SSH.
    pub netconf: Option<SshJ4>,
    /// Section CLI SSH.
    pub cli: Option<SshJ4>,
    /// Limits exposed to the gates.
    pub limits: LimitsDay4,
    /// Duration of the authentication cache in seconds.
    pub cache_duration_s: u64,
    /// Enterprise external AAA settings (OIDC, TACACS+, RADIUS, break-glass policy).
    pub authentication: AuthenticationJ4,
    /// Optional Prometheus exporter configuration.
    pub metrics_j4: Option<MetricsDay4>,
    /// Allows profiles marked as community in the registry loaded at startup.
    pub admit_community_profiles: bool,
    /// Whether `profile_registry` was explicitly configured in the YAML document.
    pub profile_registry_explicit: bool,
    /// Whether `server.control_socket` was explicitly configured in the YAML document.
    pub control_socket_explicit: bool,
    /// Support levels currently registered in the registry.
    pub profile_support_levels: std::collections::BTreeMap<String, String>,
    /// Loading of NSO packages and settings of the J6 Python bridge.
    pub compat: Option<CompatJ6>,
    /// Declarative settings of the J7 milestone, kept in YAML form after size check.
    pub j7: ConfigurationJ7,
    /// Declarative settings of the J8 milestone.
    pub j8: ConfigurationJ8,
    /// Layered service architecture (LSA) section; `None` keeps the behavior of J1 to J8.
    pub lsa: Option<LsaConfig>,
    /// MCP endpoint policy (disabled when the `mcp:` section is absent).
    pub mcp: nos_north::mcp::McpPolicy,
}

/// Role played by this server in a layered (LSA) deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsaRole {
    /// Top node: places services on lower/middle nodes and mounts them as `nos-lower` devices.
    Top,
    /// Intermediate node in a multi-layer LSA hierarchy: serves the `nos-lsa` NETCONF extension
    /// northbound while dispatching services and forwarding LSA RPCs to child nodes via `lsa.map`.
    Middle,
    /// Leaf lower node: serves the `nos-lsa` NETCONF extension to an upper node and manages
    /// network devices directly.
    Lower,
}

impl LsaRole {
    /// Returns `true` when this role dispatches downward through `lsa.map` (`top` or `middle`).
    pub const fn has_top_wiring(self) -> bool {
        matches!(self, LsaRole::Top | LsaRole::Middle)
    }
}

/// Validated `lsa:` section of the configuration. It never holds a secret: the credentials of the
/// lower nodes live in the inventory of the top node (environment variables or encrypted records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaConfig {
    /// Role of this server.
    pub role: LsaRole,
    /// Path of the placement map (`lsa.yaml`); present when the role is `top` or `middle`.
    pub map: Option<PathBuf>,
    /// Timeout, in seconds, to open a NETCONF session to a lower node.
    pub connect_timeout_s: u64,
    /// Timeout, in seconds, of one request to a lower node.
    pub request_timeout_s: u64,
    /// Interval, in milliseconds, between two polls of a lower queue item.
    pub poll_interval_ms: u64,
    /// Whether `sync-from`, `check-sync` and `compare-config` also reach the devices of the lower
    /// nodes when the caller does not choose.
    pub deep_by_default: bool,
}

/// Validated J8 sections, with the cluster absent in standalone server mode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationJ8 {
    /// Raft configuration with mandatory mutual TLS.
    pub cluster: Option<ClusterJ8>,
    /// Durable queue settings.
    pub commit_queue: CommitQueueJ8,
    /// Budget for fleet tasks.
    pub fleet: FleetJ8,
    /// Administrator command for rolling restart.
    pub update: UpdateDay8,
    /// Local socket reserved for J8 control.
    pub server: J8Server,
}

/// Declarative configuration of a Raft node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterJ8 {
    /// Cluster name.
    pub name: String,
    /// Local identifier.
    pub node_id: u64,
    /// Local Raft address.
    pub address: SocketAddr,
    /// Initial members, excluding the local node.
    pub pairs: Vec<PairJ8>,
    /// Creates the cluster when its log does not exist.
    pub create: bool,
    /// Local X.509 certificate.
    pub certificate: PathBuf,
    /// Local private key.
    pub key: PathBuf,
    /// Certification authority of the peers.
    pub authority: PathBuf,
    /// Raft timeouts.
    pub timeouts: ClusterTimeoutsJ8,
    /// When enabled, RESTCONF mutating requests on a Follower respond with HTTP `307` toward the
    /// advertised RESTCONF URL of the current Leader instead of `503`.
    pub redirect_writes: bool,
    /// Optional advertised HTTPS base URL (`https://host:port`) for this node's RESTCONF listener.
    pub advertise_restconf: Option<String>,
}

/// Address of a peer member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairJ8 {
    /// Identifier of the peer.
    pub id: u64,
    /// Address of the peer.
    pub address: SocketAddr,
    /// Optional advertised HTTPS base URL (`https://host:port`) for this peer's RESTCONF listener.
    pub advertise_restconf: Option<String>,
}

/// Configurable Raft timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterTimeoutsJ8 {
    /// Heartbeat interval.
    pub heartbeat_ms: u64,
    /// Start of the election range.
    pub election_min_ms: u64,
    /// End of the election range.
    pub election_max_ms: u64,
    /// Write timeout.
    pub write_s: u64,
}

/// Default settings of the J8 queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitQueueJ8 {
    /// Enables the queue for commits without an explicit option.
    pub activated_by_default: bool,
    /// Delay between two attempts.
    pub retry_delay_s: u64,
    /// Maximum number of items processed in parallel.
    pub parallelism: usize,
    /// Mode used by default.
    pub default_mode: String,
    /// Policy used by default after failure.
    pub default_error_option: String,
}

impl Default for CommitQueueJ8 {
    fn default() -> Self {
        Self {
            activated_by_default: false,
            retry_delay_s: 30,
            parallelism: 16,
            default_mode: "atomic".to_owned(),
            default_error_option: "continue".to_owned(),
        }
    }
}

/// Budget for memory, connections and fleet tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetJ8 {
    /// Maximum memory budget in MiB.
    pub max_memory_mib: u64,
    /// Maximum simultaneous connections.
    pub max_connections: usize,
    /// Maximum simultaneous tasks.
    pub max_parallelism: usize,
}

impl Default for FleetJ8 {
    fn default() -> Self {
        Self {
            max_memory_mib: 512,
            max_connections: 256,
            max_parallelism: 64,
        }
    }
}

/// Setting for the rolling restart administrator command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateDay8 {
    /// Administration program, empty in manual mode.
    pub restart_command: String,
}

/// Settings of the local control server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct J8Server {
    /// Path of the control Unix socket.
    pub control_socket: PathBuf,
}

impl Default for J8Server {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("./nos-controle.sock"),
        }
    }
}

/// J7 startup sections validated by the bounded YAML parser.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationJ7 {
    /// NACM policy and local recovery session.
    pub nacm: Option<yaml_serde::Value>,
    /// Audit log policy.
    pub audit: Option<yaml_serde::Value>,
    /// Alarm thresholds and deduplication.
    pub alarms: Option<yaml_serde::Value>,
    /// Live drift detection mode.
    pub direct_drifts: Option<yaml_serde::Value>,
    /// Asynchronous export to Git.
    pub git: Option<yaml_serde::Value>,
    /// Startup security rules.
    pub rules: Option<yaml_serde::Value>,
    /// Default wave policy.
    pub waves: Option<yaml_serde::Value>,
}

/// Settings of the J6 loader and of the separate Python processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatJ6 {
    /// Directories and archives read in the given order.
    pub package_paths: Vec<PathBuf>,
    /// Maximum size of a source YANG file in MiB (default 256, maximum 256).
    pub yang_file_max_mib: u64,
    /// Private directory used for the bridge archives and sockets.
    pub state_directory: PathBuf,
    /// NCS version exposed to the packages.
    pub emulated_ncs_version: String,
    /// Associations of `space:name` to existing profiles.
    pub ned_id_profiles: std::collections::BTreeMap<String, String>,
    /// Optional folder whose child `ncs/` contains the Python compatibility library.
    pub python_library_path: Option<PathBuf>,
    /// Python program.
    pub command: String,
    /// Bridge timeouts in seconds.
    pub timeouts_s: PythonTimeoutsJ6,
    /// Memory limit per VM in MiB (minimum 512).
    pub memory_limit_mib: u64,
    /// Number of simultaneous callbacks per VM.
    pub simultaneous_callbacks: u32,
    /// Retry policy.
    pub relaunch: PythonRelaunchJ6,
}

/// Configurable timeouts of the Python protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonTimeoutsJ6 {
    /// Connection timeout.
    pub connection: u64,
    /// Session opening timeout.
    pub new_session: u64,
    /// Request timeout.
    pub request: u64,
    /// Action timeout.
    pub action: u64,
    /// Stop timeout.
    pub stopping: u64,
}

/// Retry settings of the Python VMs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonRelaunchJ6 {
    /// First wait.
    pub initial_s: u64,
    /// Maximum wait.
    pub cap_s: u64,
    /// Number of failures before retries stop.
    pub failures_before_failed: u32,
}

/// TLS settings of the HTTPS endpoint shared by RESTCONF and JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfJ4 {
    /// Listen address.
    pub address: SocketAddr,
    /// X.509 certificate of the server.
    pub certificate: PathBuf,
    /// TLS private key.
    pub key: PathBuf,
    /// Port HTTPS.
    pub port: u16,
    /// Optional client certificate authority.
    pub client_authority: Option<PathBuf>,
    /// Client certificate authentication mode.
    pub client_certificate: String,
    /// Ordered rules that map a client certificate to a user.
    pub certificate_rules: Vec<nos_north::tls::CertificateNameRule>,
    /// Idle duration of JSON-RPC sessions.
    pub jsonrpc_session_timeout_s: u64,
}

/// Settings of a J4 SSH gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshJ4 {
    /// Listen address.
    pub address: SocketAddr,
    /// Port SSH.
    pub port: u16,
    /// SSH host private key.
    pub host_key: PathBuf,
    /// Optional interactive CLI prompt host name (`listeners.cli.host_name` / `nom_hote`).
    pub host_name: Option<String>,
}

/// Configurable limits of the J4 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsDay4 {
    /// Maximum message size, in MiB.
    pub max_size_mib: usize,
    /// Maximum number of authenticated sessions.
    pub sessions_max: usize,
    /// Maximum number of requests per JSON-RPC session.
    pub jsonrpc_requests_per_session: u64,
}

impl Default for LimitsDay4 {
    fn default() -> Self {
        Self {
            max_size_mib: 16,
            sessions_max: 1_000,
            jsonrpc_requests_per_session: 10_000,
        }
    }
}

/// Optional configuration of the Prometheus collection point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsDay4 {
    /// Listen address.
    pub address: SocketAddr,
    /// TLS is required outside the loopback unless `allow_non_loopback` is set.
    pub tls: bool,
    /// Explicitly permits HTTP plaintext metrics outside loopback (isolated networks).
    pub allow_non_loopback: bool,
    /// Optional dedicated X.509 certificate for the metrics TLS listener.
    pub certificate: Option<PathBuf>,
    /// Optional dedicated TLS private key for the metrics TLS listener.
    pub key: Option<PathBuf>,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DocumentJ4 {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    listeners: YamlListeners,
    #[serde(default)]
    limits: YamlLimits,
    #[serde(default)]
    authentication: AuthYaml,
    #[serde(default)]
    metrics: Option<YamlMetrics>,
    #[serde(default)]
    data: Option<PathBuf>,
    #[serde(default, alias = "schema_cache")]
    cache_schemas: Option<PathBuf>,
    #[serde(default)]
    profiles: Option<PathBuf>,
    #[serde(default)]
    local_models_roots: Vec<PathBuf>,
    #[serde(default)]
    yang_file_max_mib: Option<u64>,
    #[serde(default)]
    profile_registry: Option<PathBuf>,
    #[serde(default)]
    compat: Option<CompatYaml>,
    #[serde(default = "admit_community_defaults")]
    admit_community_profiles: bool,
    #[serde(default)]
    nacm: Option<yaml_serde::Value>,
    #[serde(default)]
    audit: Option<yaml_serde::Value>,
    #[serde(default)]
    alarms: Option<yaml_serde::Value>,
    #[serde(default)]
    direct_drifts: Option<yaml_serde::Value>,
    #[serde(default)]
    git: Option<yaml_serde::Value>,
    #[serde(default)]
    rules: Option<yaml_serde::Value>,
    #[serde(default)]
    waves: Option<yaml_serde::Value>,
    #[serde(default)]
    cluster: Option<ClusterYaml>,
    #[serde(default)]
    commit_queue: CommitQueueYaml,
    #[serde(default)]
    fleet: FleetYaml,
    #[serde(default)]
    update: YamlUpdate,
    #[serde(default)]
    server: YamlServer,
    #[serde(default)]
    adapters: Option<AdaptersYaml>,
    /// Kept as a generic value so that a secret key is refused with its own message before the
    /// typed reading (see [`parse_lsa_section`]).
    #[serde(default)]
    lsa: Option<yaml_serde::Value>,
    /// MCP endpoint for AI assistants (see [`crate::mcp_wiring`]).
    #[serde(default)]
    mcp: Option<yaml_serde::Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LsaYaml {
    role: String,
    #[serde(default)]
    map: Option<PathBuf>,
    #[serde(default = "lsa_connect_timeout_default")]
    connect_timeout_s: u64,
    #[serde(default = "lsa_request_timeout_default")]
    request_timeout_s: u64,
    #[serde(default = "lsa_poll_interval_default")]
    poll_interval_ms: u64,
    #[serde(default)]
    deep_by_default: bool,
}

fn lsa_connect_timeout_default() -> u64 {
    10
}

fn lsa_request_timeout_default() -> u64 {
    60
}

fn lsa_poll_interval_default() -> u64 {
    500
}

/// Key names that can only hold a secret. The same family is refused in the placement map.
fn lsa_forbidden_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "key"
        || ["password", "secret", "token", "passphrase", "private_key"]
            .iter()
            .any(|forbidden| lower.contains(forbidden))
}

/// Looks for a secret key at any depth. Only the key name is reported, never a value.
fn lsa_find_secret_key(value: &yaml_serde::Value) -> Option<String> {
    match value {
        yaml_serde::Value::Mapping(mapping) => {
            for (key, inner) in mapping {
                if let Some(name) = key.as_str()
                    && lsa_forbidden_key(name)
                {
                    return Some(name.to_ascii_lowercase());
                }
                if let Some(found) = lsa_find_secret_key(inner) {
                    return Some(found);
                }
            }
            None
        }
        yaml_serde::Value::Sequence(items) => items.iter().find_map(lsa_find_secret_key),
        _ => None,
    }
}

/// Validates the `lsa:` section. Unknown keys and secrets are refused; the role `top` needs a map
/// and the role `lower` has none (a lower node does not read the placement map).
pub fn parse_lsa_section(value: &yaml_serde::Value) -> Result<LsaConfig> {
    if let Some(name) = lsa_find_secret_key(value) {
        bail!(
            "lsa: the key '{name}' is forbidden: no secret in the configuration (the credentials of the lower nodes live in the inventory)"
        );
    }
    let raw: LsaYaml = yaml_serde::from_value(value.clone()).context("lsa: invalid section")?;
    let role = match raw.role.as_str() {
        "top" => LsaRole::Top,
        "middle" => LsaRole::Middle,
        "lower" => LsaRole::Lower,
        _ => bail!("lsa.role must be top, middle or lower"),
    };
    match (role, &raw.map) {
        (LsaRole::Top | LsaRole::Middle, None) => {
            bail!("lsa.map is required with the top or middle role")
        }
        (LsaRole::Top | LsaRole::Middle, Some(path)) if path.as_os_str().is_empty() => {
            bail!("lsa.map must not be empty")
        }
        (LsaRole::Lower, Some(_)) => bail!("lsa.map is not allowed with the lower role"),
        _ => {}
    }
    if !(1..=600).contains(&raw.connect_timeout_s) {
        bail!("lsa.connect_timeout_s must be between 1 and 600");
    }
    if !(1..=3600).contains(&raw.request_timeout_s) {
        bail!("lsa.request_timeout_s must be between 1 and 3600");
    }
    if !(10..=60_000).contains(&raw.poll_interval_ms) {
        bail!("lsa.poll_interval_ms must be between 10 and 60000");
    }
    Ok(LsaConfig {
        role,
        map: raw.map,
        connect_timeout_s: raw.connect_timeout_s,
        request_timeout_s: raw.request_timeout_s,
        poll_interval_ms: raw.poll_interval_ms,
        deep_by_default: raw.deep_by_default,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClusterYaml {
    name: String,
    node_id: u64,
    address: String,
    pairs: Vec<PairYaml>,
    #[serde(default)]
    create: bool,
    certificate: String,
    key: String,
    authority: String,
    #[serde(default)]
    timeouts: ClusterTimeoutsYaml,
    #[serde(default)]
    redirect_writes: bool,
    #[serde(default)]
    advertise_restconf: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PairYaml {
    id: u64,
    address: String,
    #[serde(default)]
    advertise_restconf: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ClusterTimeoutsYaml {
    heartbeat_ms: u64,
    election_min_ms: u64,
    election_max_ms: u64,
    write_s: u64,
}
impl Default for ClusterTimeoutsYaml {
    fn default() -> Self {
        Self {
            heartbeat_ms: 500,
            election_min_ms: 1500,
            election_max_ms: 3000,
            write_s: 10,
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CommitQueueYaml {
    #[serde(alias = "enabled_by_default", alias = "enabled-by-default")]
    activated_by_default: bool,
    retry_delay_s: u64,
    parallelism: usize,
    default_mode: String,
    default_error_option: String,
}
impl Default for CommitQueueYaml {
    fn default() -> Self {
        Self {
            activated_by_default: false,
            retry_delay_s: 30,
            parallelism: 16,
            default_mode: "atomic".to_owned(),
            default_error_option: "continue".to_owned(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FleetYaml {
    max_memory_mib: u64,
    max_connections: usize,
    max_parallelism: usize,
}
impl Default for FleetYaml {
    fn default() -> Self {
        Self {
            max_memory_mib: 512,
            max_connections: 256,
            max_parallelism: 64,
        }
    }
}
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct YamlUpdate {
    restart_command: String,
}
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct YamlServer {
    control_socket: Option<PathBuf>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatYaml {
    package_paths: Vec<PathBuf>,
    state_directory: PathBuf,
    emulated_ncs_version: String,
    #[serde(default = "default_yang_file_max_mib")]
    yang_file_max_mib: u64,
    #[serde(default)]
    ned_id_profiles: std::collections::BTreeMap<String, String>,
    #[serde(default = "python_default")]
    python: PythonYaml,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PythonYaml {
    #[serde(default)]
    library_path: Option<PathBuf>,
    #[serde(default = "python_default_command")]
    command: String,
    #[serde(default)]
    timeouts_s: YamlTimeouts,
    #[serde(default = "default_memory")]
    memory_limit_mib: u64,
    #[serde(default = "default_callbacks")]
    simultaneous_callbacks: u32,
    #[serde(default)]
    relaunch: YamlRelaunch,
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct YamlTimeouts {
    connection: u64,
    new_session: u64,
    request: u64,
    action: u64,
    stopping: u64,
}
impl Default for YamlTimeouts {
    fn default() -> Self {
        Self {
            connection: 10,
            new_session: 30,
            request: 120,
            action: 240,
            stopping: 1,
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct YamlRelaunch {
    initial_s: u64,
    cap_s: u64,
    failures_before_failed: u32,
}
impl Default for YamlRelaunch {
    fn default() -> Self {
        Self {
            initial_s: 1,
            cap_s: 60,
            failures_before_failed: 5,
        }
    }
}
fn python_default() -> PythonYaml {
    PythonYaml {
        library_path: None,
        command: python_default_command(),
        timeouts_s: YamlTimeouts::default(),
        memory_limit_mib: default_memory(),
        simultaneous_callbacks: default_callbacks(),
        relaunch: YamlRelaunch::default(),
    }
}
fn python_default_command() -> String {
    "python3".to_owned()
}
fn default_memory() -> u64 {
    1024
}
fn default_callbacks() -> u32 {
    8
}
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct YamlListeners {
    #[serde(default)]
    restconf: Option<RestconfYaml>,
    #[serde(default)]
    netconf: Option<SshYaml>,
    #[serde(default)]
    cli: Option<CliYaml>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RestconfYaml {
    address: String,
    #[serde(default = "port_https")]
    port: u16,
    certificate: Option<String>,
    key: Option<String>,
    #[serde(default)]
    client_authority: Option<String>,
    #[serde(default = "client_certificate_default")]
    client_certificate: String,
    #[serde(default)]
    certificate_rules: Vec<YamlCertificateRule>,
    #[serde(default = "inactivity_jsonrpc_default")]
    jsonrpc_session_timeout_s: u64,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlCertificateRule {
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    common_name: Option<bool>,
    #[serde(default)]
    san: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SshYaml {
    address: String,
    #[serde(default = "port_netconf")]
    port: u16,
    host_key: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CliYaml {
    address: String,
    #[serde(default = "port_cli")]
    port: u16,
    host_key: Option<String>,
    #[serde(default, alias = "nom_hote")]
    host_name: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlLimits {
    #[serde(default = "default_size")]
    max_size_mib: usize,
    #[serde(default = "sessions_default")]
    sessions_max: usize,
    #[serde(default = "default_requests")]
    jsonrpc_requests_per_session: u64,
    #[serde(default)]
    yang_file_max_mib: Option<u64>,
}
impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_size_mib: default_size(),
            sessions_max: sessions_default(),
            jsonrpc_requests_per_session: default_requests(),
            yang_file_max_mib: None,
        }
    }
}
/// Validated `authentication:` section of the server configuration (`WP-F4-5`).
///
/// Never holds inline plaintext secrets: shared secrets are referenced exclusively via
/// [`nos_north::aaa::SecretSource`] (`secret_env` or `secret_file` with mode `0600`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationJ4 {
    /// TTL in seconds of the in-memory SHA-256 AAA decision cache.
    pub cache_duration_s: u64,
    /// Maximum entries retained in the in-memory SHA-256 AAA decision cache.
    pub cache_max_entries: usize,
    /// Maximum concurrent in-flight external AAA operations.
    pub max_concurrent_aaa: usize,
    /// Ordered external password providers (`tacacs`, `radius`).
    pub providers: Vec<nos_north::aaa::composite::ExternalPasswordProvider>,
    /// Local fallback policy when all external password providers are unreachable.
    pub fallback_policy: nos_north::aaa::composite::FallbackPolicy,
    /// Explicit emergency local accounts allowed under `break_glass_only`.
    pub local_break_glass_users: Vec<String>,
    /// Validated OIDC / JWT Bearer configuration when `oidc.enabled` is `true`.
    pub oidc: Option<nos_north::aaa::oidc::OidcConfig>,
    /// Declarative TACACS+ settings when `tacacs.enabled` is `true`.
    pub tacacs: Option<TacacsJ4>,
    /// Declarative RADIUS / RadSec settings when `radius.enabled` is `true`.
    pub radius: Option<RadiusJ4>,
}

impl Default for AuthenticationJ4 {
    fn default() -> Self {
        Self {
            cache_duration_s: cache_default(),
            cache_max_entries: aaa_cache_max_entries_default(),
            max_concurrent_aaa: nos_north::aaa::composite::DEFAULT_MAX_CONCURRENT_AAA,
            providers: Vec::new(),
            fallback_policy: nos_north::aaa::composite::FallbackPolicy::BreakGlassOnly,
            local_break_glass_users: Vec::new(),
            oidc: None,
            tacacs: None,
            radius: None,
        }
    }
}

/// Validated declarative TACACS+ server entry (secret resolved via [`nos_north::aaa::SecretSource`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsServerJ4 {
    /// Socket address of the TACACS+ server.
    pub address: SocketAddr,
    /// Whether TACACS+ over TLS 1.3 (RFC 9887) is used.
    pub tls: bool,
    /// Expected TLS SNI / server certificate subject name when `tls` is `true`.
    pub server_name: Option<String>,
    /// Optional PEM CA file for TLS 1.3 verification.
    pub ca_file: Option<PathBuf>,
    /// Explicit opt-in for RFC 8907 legacy MD5 obfuscation over plain TCP.
    pub allow_legacy_md5: bool,
    /// External secret reference (`secret_env` or `secret_file`).
    pub secret_source: Option<nos_north::aaa::SecretSource>,
}

/// Validated declarative TACACS+ section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsJ4 {
    /// Ordered primary and backup TACACS+ servers.
    pub servers: Vec<TacacsServerJ4>,
    /// Per-server exchange timeout.
    pub timeout: Duration,
    /// Per-server circuit-breaker duration on transport errors.
    pub circuit_breaker: Duration,
    /// Run TACACS+ `AUTHOR` after `AUTHEN PASS`.
    pub authorization: bool,
    /// Service name sent in `AUTHOR` (`service=<name>`).
    pub service_name: String,
    /// Attribute names carrying NACM groups in `AUTHOR` responses.
    pub group_attributes: Vec<String>,
    /// Mapping from `priv-lvl` strings (`"1".."15"`) to NACM groups.
    pub priv_lvl_mapping: std::collections::BTreeMap<String, String>,
    /// Optional explicit mapping from upstream group names to local NACM groups.
    pub group_mapping: std::collections::BTreeMap<String, String>,
}

/// Validated declarative RADIUS / RadSec server entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusServerJ4 {
    /// Socket address of the RADIUS or RadSec server.
    pub address: SocketAddr,
    /// Whether RadSec over TLS 1.3 (RFC 6614) is used.
    pub radsec_tls: bool,
    /// Expected TLS SNI / server certificate subject name when `radsec_tls` is `true`.
    pub server_name: Option<String>,
    /// Optional PEM CA file for RadSec TLS 1.3 verification.
    pub ca_file: Option<PathBuf>,
    /// External secret reference (`secret_env` or `secret_file`).
    pub secret_source: Option<nos_north::aaa::SecretSource>,
}

/// Validated declarative RADIUS / RadSec section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusJ4 {
    /// Ordered primary and backup RADIUS / RadSec servers.
    pub servers: Vec<RadiusServerJ4>,
    /// Per-server request timeout.
    pub timeout: Duration,
    /// Per-server circuit-breaker duration on transport errors.
    pub circuit_breaker: Duration,
    /// Require RFC 3579 `Message-Authenticator` on every response (Blast-RADIUS defense).
    pub require_message_authenticator: bool,
    /// Attributes from which external groups are extracted (`"filter-id"`, `"class"`, `"vsa"`).
    pub group_attributes: Vec<String>,
    /// Optional Vendor-Specific Attribute specs carrying external groups.
    pub vsa_specs: Vec<nos_north::aaa::radius::RadiusVsaSpec>,
    /// Optional explicit mapping from upstream group names to local NACM groups.
    pub group_mapping: std::collections::BTreeMap<String, String>,
    /// `NAS-Identifier` sent in `Access-Request`.
    pub nas_identifier: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthYaml {
    #[serde(default = "cache_default")]
    cache_duration_s: u64,
    #[serde(default = "aaa_cache_max_entries_default")]
    cache_max_entries: usize,
    #[serde(default = "aaa_max_concurrent_default")]
    max_concurrent_aaa: usize,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default = "aaa_fallback_policy_default")]
    fallback_policy: String,
    #[serde(default)]
    local_break_glass_users: Vec<String>,
    #[serde(default)]
    oidc: Option<OidcYaml>,
    #[serde(default)]
    tacacs: Option<TacacsYaml>,
    #[serde(default)]
    radius: Option<RadiusYaml>,
}
impl Default for AuthYaml {
    fn default() -> Self {
        Self {
            cache_duration_s: cache_default(),
            cache_max_entries: aaa_cache_max_entries_default(),
            max_concurrent_aaa: aaa_max_concurrent_default(),
            providers: Vec::new(),
            fallback_policy: aaa_fallback_policy_default(),
            local_break_glass_users: Vec::new(),
            oidc: None,
            tacacs: None,
            radius: None,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcYaml {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    jwks_uri: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default = "oidc_allowed_algs_default")]
    allowed_algorithms: Vec<String>,
    #[serde(default = "oidc_username_claim_default")]
    username_claim: String,
    #[serde(default = "oidc_groups_claims_default")]
    groups_claims: Vec<String>,
    #[serde(default)]
    group_mapping: std::collections::BTreeMap<String, String>,
    #[serde(default = "oidc_clock_skew_default")]
    clock_skew_s: u64,
    #[serde(default = "oidc_http_timeout_ms_default")]
    http_timeout_ms: u64,
    #[serde(default = "oidc_jwks_refresh_s_default")]
    jwks_refresh_s: u64,
    #[serde(default = "oidc_unknown_kid_cooldown_s_default")]
    jwks_unknown_kid_cooldown_s: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TacacsYaml {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    servers: Vec<TacacsServerYaml>,
    #[serde(default = "tacacs_timeout_ms_default")]
    timeout_ms: u64,
    #[serde(default = "aaa_circuit_breaker_s_default")]
    circuit_breaker_s: u64,
    #[serde(default = "bool_true")]
    authorization: bool,
    #[serde(default = "aaa_service_name_default")]
    service_name: String,
    #[serde(default = "tacacs_group_attrs_default")]
    group_attributes: Vec<String>,
    #[serde(default)]
    priv_lvl_mapping: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    group_mapping: std::collections::BTreeMap<String, String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TacacsServerYaml {
    address: String,
    #[serde(default = "bool_true")]
    tls: bool,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default)]
    allow_legacy_md5: bool,
    #[serde(default)]
    secret_env: Option<String>,
    #[serde(default)]
    secret_file: Option<PathBuf>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RadiusYaml {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    servers: Vec<RadiusServerYaml>,
    #[serde(default = "radius_timeout_ms_default")]
    timeout_ms: u64,
    #[serde(default = "aaa_circuit_breaker_s_default")]
    circuit_breaker_s: u64,
    #[serde(default = "bool_true")]
    require_message_authenticator: bool,
    #[serde(default = "radius_group_attrs_default")]
    group_attributes: Vec<String>,
    #[serde(default)]
    vsa_specs: Vec<RadiusVsaYaml>,
    #[serde(default)]
    group_mapping: std::collections::BTreeMap<String, String>,
    #[serde(default = "aaa_service_name_default")]
    nas_identifier: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RadiusServerYaml {
    address: String,
    #[serde(default)]
    radsec_tls: bool,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default)]
    secret_env: Option<String>,
    #[serde(default)]
    secret_file: Option<PathBuf>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RadiusVsaYaml {
    vendor_id: u32,
    vendor_type: u8,
}

fn aaa_cache_max_entries_default() -> usize {
    1_024
}
fn aaa_max_concurrent_default() -> usize {
    nos_north::aaa::composite::DEFAULT_MAX_CONCURRENT_AAA
}
fn aaa_fallback_policy_default() -> String {
    "break_glass_only".to_owned()
}
fn oidc_allowed_algs_default() -> Vec<String> {
    vec!["RS256".to_owned(), "ES256".to_owned(), "EdDSA".to_owned()]
}
fn oidc_username_claim_default() -> String {
    "preferred_username".to_owned()
}
fn oidc_groups_claims_default() -> Vec<String> {
    vec!["groups".to_owned()]
}
fn oidc_clock_skew_default() -> u64 {
    30
}
fn oidc_http_timeout_ms_default() -> u64 {
    3_000
}
fn oidc_jwks_refresh_s_default() -> u64 {
    300
}
fn oidc_unknown_kid_cooldown_s_default() -> u64 {
    30
}
fn tacacs_timeout_ms_default() -> u64 {
    3_000
}
fn radius_timeout_ms_default() -> u64 {
    2_000
}
fn aaa_circuit_breaker_s_default() -> u64 {
    5
}
fn aaa_service_name_default() -> String {
    "nos".to_owned()
}
fn tacacs_group_attrs_default() -> Vec<String> {
    vec!["nos-groups".to_owned(), "roles".to_owned()]
}
fn radius_group_attrs_default() -> Vec<String> {
    vec!["filter-id".to_owned(), "class".to_owned()]
}
fn bool_true() -> bool {
    true
}

fn parse_secret_source(
    context_label: &str,
    secret_env: Option<String>,
    secret_file: Option<PathBuf>,
) -> Result<Option<nos_north::aaa::SecretSource>> {
    match (secret_env, secret_file) {
        (Some(_), Some(_)) => {
            bail!("{context_label}: configure either `secret_env` or `secret_file`, not both")
        }
        (Some(env_name), None) => Ok(Some(nos_north::aaa::SecretSource::Env(env_name))),
        (None, Some(path)) => Ok(Some(nos_north::aaa::SecretSource::File(path))),
        (None, None) => Ok(None),
    }
}

fn parse_authentication_yaml(raw: AuthYaml) -> Result<AuthenticationJ4> {
    use nos_north::aaa::composite::{ExternalPasswordProvider, FallbackPolicy};
    use nos_north::aaa::oidc::{AllowedJwsAlg, OidcConfig};

    if raw.cache_max_entries > 100_000 {
        bail!("authentication.cache_max_entries must not exceed 100000");
    }
    if raw.max_concurrent_aaa == 0 || raw.max_concurrent_aaa > 1_024 {
        bail!("authentication.max_concurrent_aaa must be between 1 and 1024");
    }
    let fallback_policy = FallbackPolicy::from_yaml_str(&raw.fallback_policy).ok_or_else(|| {
        anyhow::anyhow!(
            "authentication.fallback_policy must be `break_glass_only`, `on_unreachable` or `never`"
        )
    })?;
    for bg_user in &raw.local_break_glass_users {
        nos_north::users::validate_name(bg_user).map_err(|e| {
            anyhow::anyhow!("authentication.local_break_glass_users entry `{bg_user}` invalid: {e}")
        })?;
    }

    let mut providers = Vec::with_capacity(raw.providers.len());
    for p in &raw.providers {
        let kind = match p.as_str() {
            "tacacs" => ExternalPasswordProvider::Tacacs,
            "radius" => ExternalPasswordProvider::Radius,
            _ => bail!(
                "authentication.providers contains unknown provider `{p}` (expected `tacacs` or `radius`)"
            ),
        };
        if !providers.contains(&kind) {
            providers.push(kind);
        }
    }

    let oidc = match raw.oidc {
        Some(o) if o.enabled => {
            let mut algs = Vec::with_capacity(o.allowed_algorithms.len());
            for name in &o.allowed_algorithms {
                let alg = AllowedJwsAlg::from_jws_name(name).ok_or_else(|| {
                    anyhow::anyhow!(
                        "authentication.oidc.allowed_algorithms contains disallowed or unknown algorithm `{name}`"
                    )
                })?;
                if !algs.contains(&alg) {
                    algs.push(alg);
                }
            }
            let cfg = OidcConfig {
                issuer: o.issuer,
                jwks_uri: o.jwks_uri,
                audience: o.audience,
                ca_file: o.ca_file,
                allowed_algorithms: algs,
                username_claim: o.username_claim,
                groups_claims: o.groups_claims,
                group_mapping: o.group_mapping,
                clock_skew_s: o.clock_skew_s,
                http_timeout: Duration::from_millis(o.http_timeout_ms),
                jwks_refresh: Duration::from_secs(o.jwks_refresh_s),
                jwks_unknown_kid_cooldown: Duration::from_secs(o.jwks_unknown_kid_cooldown_s),
            };
            cfg.validate()
                .map_err(|e| anyhow::anyhow!("authentication.oidc: {e}"))?;
            Some(cfg)
        }
        _ => None,
    };

    let tacacs = match raw.tacacs {
        Some(t) if t.enabled => {
            if t.servers.is_empty() {
                bail!("authentication.tacacs.servers must list at least one server when enabled");
            }
            if t.timeout_ms == 0 || t.timeout_ms > 30_000 {
                bail!("authentication.tacacs.timeout_ms must be between 1 and 30000");
            }
            let mut servers = Vec::with_capacity(t.servers.len());
            for s in t.servers {
                let address = s
                    .address
                    .parse::<SocketAddr>()
                    .context("authentication.tacacs.servers.address must be IP:port")?;
                let secret_source = parse_secret_source(
                    "authentication.tacacs.servers",
                    s.secret_env,
                    s.secret_file,
                )?;
                if s.tls {
                    if s.server_name.as_deref().is_none_or(|n| n.trim().is_empty()) {
                        bail!(
                            "authentication.tacacs.servers `{address}` with `tls: true` requires `server_name`"
                        );
                    }
                } else {
                    if !s.allow_legacy_md5 {
                        bail!(
                            "authentication.tacacs.servers `{address}` with `tls: false` requires `allow_legacy_md5: true`"
                        );
                    }
                    if secret_source.is_none() {
                        bail!(
                            "authentication.tacacs.servers `{address}` in legacy MD5 mode requires `secret_env` or `secret_file`"
                        );
                    }
                }
                servers.push(TacacsServerJ4 {
                    address,
                    tls: s.tls,
                    server_name: s.server_name,
                    ca_file: s.ca_file,
                    allow_legacy_md5: s.allow_legacy_md5,
                    secret_source,
                });
            }
            Some(TacacsJ4 {
                servers,
                timeout: Duration::from_millis(t.timeout_ms),
                circuit_breaker: Duration::from_secs(t.circuit_breaker_s),
                authorization: t.authorization,
                service_name: t.service_name,
                group_attributes: t.group_attributes,
                priv_lvl_mapping: t.priv_lvl_mapping,
                group_mapping: t.group_mapping,
            })
        }
        _ => None,
    };

    let radius = match raw.radius {
        Some(r) if r.enabled => {
            if r.servers.is_empty() {
                bail!("authentication.radius.servers must list at least one server when enabled");
            }
            if r.timeout_ms == 0 || r.timeout_ms > 30_000 {
                bail!("authentication.radius.timeout_ms must be between 1 and 30000");
            }
            let mut servers = Vec::with_capacity(r.servers.len());
            for s in r.servers {
                let address = s
                    .address
                    .parse::<SocketAddr>()
                    .context("authentication.radius.servers.address must be IP:port")?;
                let secret_source = parse_secret_source(
                    "authentication.radius.servers",
                    s.secret_env,
                    s.secret_file,
                )?;
                if s.radsec_tls {
                    if s.server_name.as_deref().is_none_or(|n| n.trim().is_empty()) {
                        bail!(
                            "authentication.radius.servers `{address}` with `radsec_tls: true` requires `server_name`"
                        );
                    }
                } else if secret_source.is_none() {
                    bail!(
                        "authentication.radius.servers `{address}` over UDP requires `secret_env` or `secret_file`"
                    );
                }
                servers.push(RadiusServerJ4 {
                    address,
                    radsec_tls: s.radsec_tls,
                    server_name: s.server_name,
                    ca_file: s.ca_file,
                    secret_source,
                });
            }
            let vsa_specs = r
                .vsa_specs
                .into_iter()
                .map(|v| nos_north::aaa::radius::RadiusVsaSpec {
                    vendor_id: v.vendor_id,
                    vendor_type: v.vendor_type,
                })
                .collect();
            Some(RadiusJ4 {
                servers,
                timeout: Duration::from_millis(r.timeout_ms),
                circuit_breaker: Duration::from_secs(r.circuit_breaker_s),
                require_message_authenticator: r.require_message_authenticator,
                group_attributes: r.group_attributes,
                vsa_specs,
                group_mapping: r.group_mapping,
                nas_identifier: r.nas_identifier,
            })
        }
        _ => None,
    };

    // If `providers` was omitted in YAML while `tacacs` or `radius` is explicitly `enabled: true`,
    // populate the active provider order deterministically (`tacacs` then `radius`). Conversely,
    // reject listing a provider in `providers` when its section is missing or `enabled: false`.
    if providers.is_empty() {
        if tacacs.is_some() {
            providers.push(ExternalPasswordProvider::Tacacs);
        }
        if radius.is_some() {
            providers.push(ExternalPasswordProvider::Radius);
        }
    } else {
        for p in &providers {
            match p {
                ExternalPasswordProvider::Tacacs if tacacs.is_none() => {
                    bail!(
                        "`tacacs` is listed in `authentication.providers` without `tacacs.enabled: true`"
                    );
                }
                ExternalPasswordProvider::Radius if radius.is_none() => {
                    bail!(
                        "`radius` is listed in `authentication.providers` without `radius.enabled: true`"
                    );
                }
                _ => {}
            }
        }
    }

    Ok(AuthenticationJ4 {
        cache_duration_s: raw.cache_duration_s,
        cache_max_entries: raw.cache_max_entries,
        max_concurrent_aaa: raw.max_concurrent_aaa,
        providers,
        fallback_policy,
        local_break_glass_users: raw.local_break_glass_users,
        oidc,
        tacacs,
        radius,
    })
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlMetrics {
    address: String,
    #[serde(default)]
    tls: bool,
    #[serde(default, alias = "allow_remote_plaintext")]
    allow_non_loopback: bool,
    #[serde(default)]
    certificate: Option<PathBuf>,
    #[serde(default)]
    key: Option<PathBuf>,
}
fn port_https() -> u16 {
    8888
}
fn port_netconf() -> u16 {
    830
}
fn port_cli() -> u16 {
    2024
}
fn default_size() -> usize {
    16
}
fn default_yang_file_max_mib() -> u64 {
    256
}
fn sessions_default() -> usize {
    1_000
}
fn default_requests() -> u64 {
    10_000
}
fn cache_default() -> u64 {
    300
}
fn inactivity_jsonrpc_default() -> u64 {
    1800
}
fn client_certificate_default() -> String {
    "none".to_owned()
}
fn admit_community_defaults() -> bool {
    true
}

fn read_bounded_yaml_document(path: &Path) -> Result<DocumentJ4> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening configuration {}", path.display()))?;
    if file
        .metadata()
        .with_context(|| format!("size of configuration {}", path.display()))?
        .len()
        > 1_048_576
    {
        bail!("configuration {} too large (maximum 1 MiB)", path.display());
    }
    let mut content = Vec::new();
    file.take(1_048_577)
        .read_to_end(&mut content)
        .with_context(|| format!("reading configuration {}", path.display()))?;
    if content.len() > 1_048_576 {
        bail!("configuration {} too large (maximum 1 MiB)", path.display());
    }
    let text = std::str::from_utf8(&content).context("configuration not UTF-8")?;
    let text = expand_variables(text)?;
    let raw: DocumentJ4 = yaml_serde::from_str(&text)
        .with_context(|| format!("parsing YAML of {}", path.display()))?;
    if raw.version != 1 {
        bail!("configuration {} : version must be 1", path.display());
    }
    Ok(raw)
}

fn normalize_commit_queue_mode(raw: &str) -> String {
    match raw {
        "atomique" => {
            tracing::warn!(
                "commit_queue.default_mode value 'atomique' is deprecated; use 'atomic'"
            );
            "atomic".to_owned()
        }
        "non-atomique" => {
            tracing::warn!(
                "commit_queue.default_mode value 'non-atomique' is deprecated; use 'non-atomic'"
            );
            "non-atomic".to_owned()
        }
        other => other.to_owned(),
    }
}

fn normalize_commit_queue_error_option(raw: &str) -> String {
    match raw {
        "continuer" => {
            tracing::warn!(
                "commit_queue.default_error_option value 'continuer' is deprecated; use 'continue'"
            );
            "continue".to_owned()
        }
        "arret" => {
            tracing::warn!(
                "commit_queue.default_error_option value 'arret' is deprecated; use 'stop'"
            );
            "stop".to_owned()
        }
        other => other.to_owned(),
    }
}

fn normalize_client_certificate(raw: &str) -> String {
    match raw {
        "non" => {
            tracing::warn!(
                "listeners.restconf.client_certificate value 'non' is deprecated; use 'none'"
            );
            "none".to_owned()
        }
        "accepter" => {
            tracing::warn!(
                "listeners.restconf.client_certificate value 'accepter' is deprecated; use 'accept'"
            );
            "accept".to_owned()
        }
        "exiger" => {
            tracing::warn!(
                "listeners.restconf.client_certificate value 'exiger' is deprecated; use 'require'"
            );
            "require".to_owned()
        }
        other => other.to_owned(),
    }
}

fn validate_cli_host_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        bail!("listeners.cli.host_name must be 1..64 non-control bytes");
    }
    Ok(())
}

/// Reads a bounded J4 YAML configuration, expands `${VARIABLE}` and refuses unknown keys.
pub fn load_j4(path: &Path) -> Result<ConfigurationJ4> {
    let mut raw = read_bounded_yaml_document(path)?;
    raw.commit_queue.default_mode = normalize_commit_queue_mode(&raw.commit_queue.default_mode);
    raw.commit_queue.default_error_option =
        normalize_commit_queue_error_option(&raw.commit_queue.default_error_option);
    let cluster = raw
        .cluster
        .map(|g| -> Result<ClusterJ8> {
            let address = g
                .address
                .parse::<SocketAddr>()
                .context("cluster.address must be IP:port")?;
            if g.name.is_empty()
                || g.name.len() > 128
                || g.node_id == 0
                || g.pairs.len() < 2
                || g.pairs.len() > 4
            {
                bail!("cluster : name, identifier or number of peers out of bounds");
            }
            let mut ids = std::collections::BTreeSet::new();
            let mut addresses = std::collections::BTreeSet::new();
            ids.insert(g.node_id);
            addresses.insert(address);
            let pairs = g
                .pairs
                .into_iter()
                .map(|p| -> Result<PairJ8> {
                    let pair_address = p
                        .address
                        .parse::<SocketAddr>()
                        .context("cluster.pairs.address must be IP:port")?;
                    if p.id == 0 || !ids.insert(p.id) || !addresses.insert(pair_address) {
                        bail!("cluster.pairs contains a duplicated identifier or address");
                    }
                    let advertise_restconf = p
                        .advertise_restconf
                        .as_deref()
                        .map(validate_advertise_restconf)
                        .transpose()?;
                    Ok(PairJ8 {
                        id: p.id,
                        address: pair_address,
                        advertise_restconf,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if g.timeouts.heartbeat_ms == 0
                || g.timeouts.election_min_ms <= g.timeouts.heartbeat_ms
                || g.timeouts.election_max_ms < g.timeouts.election_min_ms
                || g.timeouts.write_s == 0
            {
                bail!("cluster.timeouts is invalid");
            }
            let advertise_restconf = g
                .advertise_restconf
                .as_deref()
                .map(validate_advertise_restconf)
                .transpose()?;
            Ok(ClusterJ8 {
                name: g.name,
                node_id: g.node_id,
                address,
                pairs,
                create: g.create,
                certificate: g.certificate.into(),
                key: g.key.into(),
                authority: g.authority.into(),
                timeouts: ClusterTimeoutsJ8 {
                    heartbeat_ms: g.timeouts.heartbeat_ms,
                    election_min_ms: g.timeouts.election_min_ms,
                    election_max_ms: g.timeouts.election_max_ms,
                    write_s: g.timeouts.write_s,
                },
                redirect_writes: g.redirect_writes,
                advertise_restconf,
            })
        })
        .transpose()?;
    if raw.commit_queue.retry_delay_s == 0
        || raw.commit_queue.retry_delay_s > 86_400
        || raw.commit_queue.parallelism == 0
        || !["atomic", "non-atomic"].contains(&raw.commit_queue.default_mode.as_str())
        || !["continue", "rollback", "stop"]
            .contains(&raw.commit_queue.default_error_option.as_str())
    {
        bail!("commit_queue : invalid settings");
    }
    if raw.fleet.max_memory_mib == 0
        || raw.fleet.max_memory_mib > 544
        || raw.fleet.max_connections == 0
        || raw.fleet.max_parallelism == 0
    {
        bail!(
            "fleet : budget out of bounds (memory 1..544 MiB, connections and parallelism positive)"
        );
    }
    if raw
        .server
        .control_socket
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        bail!("server.control_socket cannot be empty");
    }
    let parse_address = |text: &str, listener: &str| -> Result<SocketAddr> {
        let ip = text
            .parse::<std::net::IpAddr>()
            .with_context(|| format!("{listener}.address must be an IP address"))?;
        Ok(SocketAddr::new(ip, 0))
    };
    let restconf = raw.listeners.restconf.map(|mut c| -> Result<RestconfJ4> {
        let address = parse_address(&c.address, "listeners.restconf")?;
        let cert = c.certificate.ok_or_else(|| anyhow::anyhow!("listeners.restconf.certificate is required : HTTPS cannot start in clear text"))?;
        let key = c.key.ok_or_else(|| anyhow::anyhow!("listeners.restconf.key is required : HTTPS cannot start in clear text"))?;
        c.client_certificate = normalize_client_certificate(&c.client_certificate);
        if !["require", "accept", "none"].contains(&c.client_certificate.as_str()) { bail!("listeners.restconf.client_certificate must be require, accept or none"); }
        let certificate_rules = c
            .certificate_rules
            .into_iter()
            .map(|rule| match (rule.fingerprint, rule.user, rule.common_name, rule.san) {
                (Some(fingerprint), Some(name), None, None) if fingerprint.starts_with("SHA256:") => {
                    let fingerprint_hex = fingerprint.trim_start_matches("SHA256:").replace(':', "");
                    if fingerprint_hex.len() != 64
                        || !fingerprint_hex.bytes().all(|b| b.is_ascii_hexdigit())
                        || name.is_empty()
                    {
                        bail!("certificate_rules : invalid SHA256 fingerprint or user");
                    }
                    Ok(nos_north::tls::CertificateNameRule::Fingerprint { fingerprint_hex, name })
                }
                (None, None, Some(true), None) => Ok(nos_north::tls::CertificateNameRule::CommonName),
                (None, None, None, Some(san)) => {
                    let kind = match san.as_str() {
                        "rfc822Name" => nos_north::tls::PlaintextKind::Rfc822,
                        "dNSName" => nos_north::tls::PlaintextKind::Dns,
                        "iPAddress" => nos_north::tls::PlaintextKind::Ip,
                        _ => bail!("certificate_rules.san must be rfc822Name, dNSName or iPAddress"),
                    };
                    Ok(nos_north::tls::CertificateNameRule::FirstSan(kind))
                }
                _ => bail!("each certificate_rules entry must define exactly one recognized rule"),
            })
            .collect::<Result<Vec<_>>>()?;
        if c.client_certificate != "none" && c.client_authority.is_none() {
            bail!("listeners.restconf.client_authority is required when client certificates are enabled");
        }
        if c.client_authority.is_some() && certificate_rules.is_empty() {
            bail!("listeners.restconf.certificate_rules is required with a client authority");
        }
        Ok(RestconfJ4 {
            address: SocketAddr::new(address.ip(), c.port),
            port: c.port,
            certificate: cert.into(),
            key: key.into(),
            client_authority: c.client_authority.map(Into::into),
            client_certificate: c.client_certificate,
            certificate_rules,
            jsonrpc_session_timeout_s: c.jsonrpc_session_timeout_s,
        })
    }).transpose()?;
    let netconf = raw
        .listeners
        .netconf
        .map(|c| -> Result<SshJ4> {
            let address = parse_address(&c.address, "listeners.netconf")?;
            let host_key = c
                .host_key
                .ok_or_else(|| anyhow::anyhow!("listeners.netconf.host_key is required for SSH"))?;
            Ok(SshJ4 {
                address: SocketAddr::new(address.ip(), c.port),
                port: c.port,
                host_key: host_key.into(),
                host_name: None,
            })
        })
        .transpose()?;
    let cli = raw
        .listeners
        .cli
        .map(|c| -> Result<SshJ4> {
            let address = parse_address(&c.address, "listeners.cli")?;
            let host_key = c
                .host_key
                .ok_or_else(|| anyhow::anyhow!("listeners.cli.host_key is required for SSH"))?;
            if let Some(name) = c.host_name.as_deref() {
                validate_cli_host_name(name)?;
            }
            Ok(SshJ4 {
                address: SocketAddr::new(address.ip(), c.port),
                port: c.port,
                host_key: host_key.into(),
                host_name: c.host_name,
            })
        })
        .transpose()?;
    if raw.limits.max_size_mib == 0
        || raw.limits.max_size_mib > 1024
        || raw.limits.sessions_max == 0
        || raw.limits.sessions_max > 1_000_000
        || raw.limits.jsonrpc_requests_per_session == 0
    {
        bail!(
            "limits : values out of bounds (size 1..1024 MiB, sessions 1..1000000, requests > 0)"
        );
    }
    let metrics_j4 = raw
        .metrics
        .map(|m| -> Result<MetricsDay4> {
            let address = m
                .address
                .parse::<SocketAddr>()
                .context("metrics.address must be IP:port address")?;
            if !address.ip().is_loopback() && !m.tls && !m.allow_non_loopback {
                bail!(
                    "metrics.tls or metrics.allow_non_loopback must be true when metrics.address is outside loopback"
                );
            }
            if m.certificate.is_some() != m.key.is_some() {
                bail!("metrics.certificate and metrics.key must be configured together");
            }
            Ok(MetricsDay4 {
                address,
                tls: m.tls,
                allow_non_loopback: m.allow_non_loopback,
                certificate: m.certificate,
                key: m.key,
            })
        })
        .transpose()?;
    let mut base = Configuration::default();
    if let Some(data) = raw
        .data
        .or_else(|| env::var_os("NOS_DONNEES").map(PathBuf::from))
    {
        base.data = data;
        base.data_explicit = true;
    }
    base.profiles = raw
        .profiles
        .or_else(|| env::var_os("NOS_PROFILS").map(PathBuf::from))
        .unwrap_or(base.profiles);
    validate_local_models_roots(&raw.local_models_roots)?;
    base.local_models_roots = raw.local_models_roots;
    if let Some(max_mib) = raw.yang_file_max_mib.or(raw.limits.yang_file_max_mib) {
        if max_mib == 0 || max_mib > 256 {
            bail!("yang_file_max_mib must be between 1 and 256");
        }
        base.yang_file_max_mib = max_mib;
    }
    let profile_registry_explicit = raw.profile_registry.is_some();
    let profile_registry = raw
        .profile_registry
        .unwrap_or_else(|| base.profiles.join("registre.yaml"));
    let profile_support_levels = if profile_registry_explicit || profile_registry.is_file() {
        load_profile_registry_levels(&profile_registry)?
    } else {
        std::collections::BTreeMap::new()
    };
    if raw.admit_community_profiles {
        tracing::warn!(
            "admission of community profiles enabled ; their support level stays visible"
        );
    }
    let compat = raw
        .compat
        .map(|c| -> Result<CompatJ6> {
            if c.package_paths.is_empty() {
                bail!("compat.package_paths must contain at least one path");
            }
            for path in &c.package_paths {
                if !path.exists() {
                    bail!("compat.package_paths : path not found {}", path.display());
                }
                let metadata = std::fs::symlink_metadata(path)
                    .with_context(|| format!("reading package path {}", path.display()))?;
                if !(metadata.is_dir() || metadata.is_file()) {
                    bail!(
                        "compat.package_paths : forbidden file type {}",
                        path.display()
                    );
                }
            }
            let version_ok = !c.emulated_ncs_version.is_empty()
                && c.emulated_ncs_version
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            if !version_ok {
                bail!("compat.emulated_ncs_version must be a numeric version separated by dots");
            }
            if c.state_directory.as_os_str().is_empty() {
                bail!("compat.state_directory cannot be empty");
            }
            if c.yang_file_max_mib == 0 || c.yang_file_max_mib > 256 {
                bail!("compat.yang_file_max_mib must be between 1 and 256");
            }
            for (ned, profile) in &c.ned_id_profiles {
                if !ned.contains(':') || ned.len() > 256 {
                    bail!("compat.ned_id_profiles contains an invalid NED identity");
                }
                if profile.is_empty() || !base.profiles.join(profile).is_dir() {
                    bail!("compat.ned_id_profiles references an unknown profile : {profile}");
                }
            }
            let d = &c.python.timeouts_s;
            if [d.connection, d.new_session, d.request, d.action, d.stopping].contains(&0) {
                bail!("compat.python.timeouts_s : each delay must be greater than zero");
            }
            if c.python.memory_limit_mib < 512
                || c.python.simultaneous_callbacks == 0
                || c.python.relaunch.initial_s == 0
                || c.python.relaunch.cap_s == 0
                || c.python.relaunch.failures_before_failed == 0
            {
                bail!("compat.python : memory, callbacks and relaunch out of bounds");
            }
            if c.python.command.is_empty()
                || c.python.command.len() > 256
                || c.python.command.contains('\0')
            {
                bail!("compat.python.command is empty or invalid");
            }
            Ok(CompatJ6 {
                package_paths: c.package_paths,
                yang_file_max_mib: c.yang_file_max_mib,
                state_directory: c.state_directory,
                emulated_ncs_version: c.emulated_ncs_version,
                ned_id_profiles: c.ned_id_profiles,
                python_library_path: c.python.library_path,
                command: c.python.command,
                timeouts_s: PythonTimeoutsJ6 {
                    connection: d.connection,
                    new_session: d.new_session,
                    request: d.request,
                    action: d.action,
                    stopping: d.stopping,
                },
                memory_limit_mib: c.python.memory_limit_mib,
                simultaneous_callbacks: c.python.simultaneous_callbacks,
                relaunch: PythonRelaunchJ6 {
                    initial_s: c.python.relaunch.initial_s,
                    cap_s: c.python.relaunch.cap_s,
                    failures_before_failed: c.python.relaunch.failures_before_failed,
                },
            })
        })
        .transpose()?;
    if let Some(ref compat_cfg) = compat {
        base.yang_file_max_mib = compat_cfg.yang_file_max_mib;
    }
    base.control_socket = raw.server.control_socket.clone();
    base.cache_schemas = raw
        .cache_schemas
        .or_else(|| env::var_os("NOS_CACHE_SCHEMAS").map(PathBuf::from))
        .unwrap_or(cache_default_setting(&mut |name| env::var_os(name))?);
    verify_cache_outside_repository(&base.cache_schemas)?;
    base.transactions = ServerSettings::default();
    base.adapters = raw
        .adapters
        .map(|section| adapters_checked(section, &base.data))
        .transpose()?;
    let lsa = raw.lsa.as_ref().map(parse_lsa_section).transpose()?;
    let authentication = parse_authentication_yaml(raw.authentication)?;
    let mcp = crate::mcp_wiring::parse_mcp_section(
        raw.mcp.as_ref(),
        authentication.oidc.as_ref().map(|o| o.issuer.as_str()),
        restconf.is_some(),
    )?;
    let cache_duration_s = authentication.cache_duration_s;
    let control_socket_explicit = raw.server.control_socket.is_some();
    let control_socket = raw
        .server
        .control_socket
        .unwrap_or_else(|| base.data.join("nos-control.sock"));
    Ok(ConfigurationJ4 {
        base,
        lsa,
        mcp,
        restconf,
        netconf,
        cli,
        limits: LimitsDay4 {
            max_size_mib: raw.limits.max_size_mib,
            sessions_max: raw.limits.sessions_max,
            jsonrpc_requests_per_session: raw.limits.jsonrpc_requests_per_session,
        },
        cache_duration_s,
        authentication,
        metrics_j4,
        admit_community_profiles: raw.admit_community_profiles,
        profile_registry_explicit,
        control_socket_explicit,
        profile_support_levels,
        compat,
        j7: ConfigurationJ7 {
            nacm: raw.nacm,
            audit: raw.audit,
            alarms: raw.alarms,
            direct_drifts: raw.direct_drifts,
            git: raw.git,
            rules: raw.rules,
            waves: raw.waves,
        },
        j8: ConfigurationJ8 {
            cluster,
            commit_queue: CommitQueueJ8 {
                activated_by_default: raw.commit_queue.activated_by_default,
                retry_delay_s: raw.commit_queue.retry_delay_s,
                parallelism: raw.commit_queue.parallelism,
                default_mode: raw.commit_queue.default_mode,
                default_error_option: raw.commit_queue.default_error_option,
            },
            fleet: FleetJ8 {
                max_memory_mib: raw.fleet.max_memory_mib,
                max_connections: raw.fleet.max_connections,
                max_parallelism: raw.fleet.max_parallelism,
            },
            update: UpdateDay8 {
                restart_command: raw.update.restart_command,
            },
            server: J8Server { control_socket },
        },
    })
}

/// Reads and normalizes the profile support levels from a `registre.yaml` file.
pub fn load_profile_registry_levels(
    path: &Path,
) -> Result<std::collections::BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Registry {
        version_format: u8,
        #[serde(default)]
        profiles: std::collections::BTreeMap<String, ProfileEntry>,
    }
    #[derive(serde::Deserialize)]
    struct ProfileEntry {
        level: String,
    }
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening profile registry {}", path.display()))?;
    if file.metadata()?.len() > 1_048_576 {
        bail!(
            "profile registry {} too large (maximum 1 MiB)",
            path.display()
        );
    }
    let mut content = Vec::new();
    file.take(1_048_577).read_to_end(&mut content)?;
    if content.len() > 1_048_576 {
        bail!(
            "profile registry {} too large (maximum 1 MiB)",
            path.display()
        );
    }
    let registry: Registry = yaml_serde::from_slice(&content)
        .with_context(|| format!("parsing profile registry {}", path.display()))?;
    if registry.version_format != 1 {
        bail!(
            "profile registry {} : version_format must be 1",
            path.display()
        );
    }
    if registry
        .profiles
        .keys()
        .any(|name| name.is_empty() || name.len() > 128)
    {
        bail!(
            "profile registry {} : profile name empty or too long",
            path.display()
        );
    }
    let mut normalized = std::collections::BTreeMap::new();
    for (name, profile) in registry.profiles {
        let level = match profile.level.as_str() {
            "communautaire" | "community" => "communautaire",
            "simulateur" | "simulator" => "simulateur",
            "certifie" | "certified" => "certifie",
            _ => {
                bail!(
                    "profile registry {} : invalid support level",
                    path.display()
                );
            }
        };
        normalized.insert(name, level.to_owned());
    }
    Ok(normalized)
}

fn expand_variables(text: &str) -> Result<String> {
    let mut outcome = String::with_capacity(text.len());
    let mut remaining = text;
    while let Some(start) = remaining.find("${") {
        outcome.push_str(&remaining[..start]);
        let after = &remaining[start + 2..];
        let end = after.find('}').ok_or_else(|| {
            anyhow::anyhow!("unterminated variable ${{...}} in the configuration")
        })?;
        let name = &after[..end];
        if name.is_empty()
            || name.len() > 128
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("invalid environment variable name in the configuration");
        }
        let value = env::var(name)
            .with_context(|| format!("environment variable {name} missing or not UTF-8"))?;
        if value.contains(['\n', '\r']) {
            bail!("the environment variable {name} contains a line break");
        }
        if outcome.len().saturating_add(value.len()) > 4_194_304 {
            bail!("expanded configuration larger than 4 MiB");
        }
        outcome.push_str(&value);
        if outcome.len() > 4_194_304 {
            bail!("expanded configuration larger than 4 MiB");
        }
        remaining = &after[end + 1..];
    }
    outcome.push_str(remaining);
    if outcome.len() > 4_194_304 {
        bail!("expanded configuration larger than 4 MiB");
    }
    Ok(outcome)
}

/// Effective server paths after applying options and environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// NOS store directory.
    pub data: PathBuf,
    /// YANG model cache, which must be outside the repository.
    pub cache_schemas: PathBuf,
    /// Directory containing the device profiles.
    pub profiles: PathBuf,
    /// Timeouts and parallelism applied to J2 transactions.
    pub transactions: ServerSettings,
    /// Configured OTLP endpoint, reserved for export when an SDK is available.
    pub otlp: Option<String>,
    /// Local address of the requested Prometheus server.
    pub metrics: Option<SocketAddr>,
    /// Destination Prometheus textfile.
    pub file_metrics: Option<PathBuf>,
    /// NSO package directory loaded at startup.
    pub packages: Option<PathBuf>,
    /// Additional package directories or archives configured via `compat.package_paths`.
    pub package_paths: Vec<PathBuf>,
    /// Allowed shared filesystem roots for `modules.source: local-dir` profiles.
    pub local_models_roots: Vec<PathBuf>,
    /// Maximum size of a source YANG file in MiB (default 256).
    pub yang_file_max_mib: u64,
    /// Declarative stand-in file loaded at startup.
    pub substitute: Option<PathBuf>,
    /// Section `adapters`: external southbound adapter packages. `None`: no adapter at all.
    pub adapters: Option<AdaptersConfig>,
    /// Local control Unix socket path configured via `--config` (`server.control_socket`).
    pub control_socket: Option<PathBuf>,
    /// Whether `data` was explicitly configured via CLI flag, YAML, or `NOS_DONNEES`.
    pub data_explicit: bool,
}

impl Configuration {
    /// Ordered package directories/archives from `--packages` or `compat.package_paths`.
    pub fn effective_package_paths(&self) -> Vec<PathBuf> {
        if !self.package_paths.is_empty() {
            self.package_paths.clone()
        } else {
            self.packages.iter().cloned().collect()
        }
    }
}

/// Section `adapters` of the configuration (J11): where the adapter packages are, how their
/// processes are supervised. No secret is ever stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptersConfig {
    /// Directory holding one sub-directory per adapter package.
    pub directory: PathBuf,
    /// Directory where the supervisor creates its private socket directory.
    pub state_directory: PathBuf,
    /// Maximum wait, in seconds, for an adapter to answer its first `Describe`.
    pub startup_timeout_s: u64,
    /// Interval, in seconds, between two health checks of a running adapter.
    pub health_interval_s: u64,
    /// Restart policy of a lost adapter process.
    pub restart: AdaptersRestart,
    /// Optional per-call deadlines, in seconds.
    pub rpc_deadlines: AdaptersRpcDeadlines,
    /// Maximum size of one message exchanged with an adapter, in bytes.
    pub max_message_bytes: usize,
    /// Allows devices whose adapter cannot undo a change (`best-effort` guarantee) in transactions.
    pub allow_best_effort: bool,
}

/// Restart policy of the adapter processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptersRestart {
    /// First delay before a restart, in seconds.
    pub initial_s: u64,
    /// Longest delay before a restart, in seconds.
    pub max_s: u64,
    /// Consecutive failed starts before the adapter is given up.
    pub start_failures: u32,
}

/// Per-call deadlines of the adapter protocol, in seconds (`None`: protocol default).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdaptersRpcDeadlines {
    /// `Describe`.
    pub describe_s: Option<u64>,
    /// `Connect`.
    pub connect_s: Option<u64>,
    /// `Disconnect`.
    pub disconnect_s: Option<u64>,
    /// `GetConfig`.
    pub get_config_s: Option<u64>,
    /// `GetState`.
    pub get_state_s: Option<u64>,
    /// `Prepare`.
    pub prepare_s: Option<u64>,
    /// `Commit`.
    pub commit_s: Option<u64>,
    /// `Abort`.
    pub abort_s: Option<u64>,
    /// `Revert`.
    pub revert_s: Option<u64>,
    /// `Fingerprint`.
    pub fingerprint_s: Option<u64>,
    /// `Action`.
    pub action_s: Option<u64>,
    /// Opening of the notification stream.
    pub notifications_open_s: Option<u64>,
    /// `Ping`.
    pub ping_s: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdaptersYaml {
    directory: PathBuf,
    #[serde(default)]
    state_directory: Option<PathBuf>,
    #[serde(default = "adapters_startup_default")]
    startup_timeout_s: u64,
    #[serde(default = "adapters_health_default")]
    health_interval_s: u64,
    #[serde(default)]
    restart: AdaptersRestartYaml,
    #[serde(default)]
    rpc_deadlines: AdaptersDeadlinesYaml,
    #[serde(default = "adapters_message_default")]
    max_message_bytes: usize,
    #[serde(default)]
    allow_best_effort: bool,
}

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AdaptersRestartYaml {
    initial_s: u64,
    max_s: u64,
    start_failures: u32,
}

impl Default for AdaptersRestartYaml {
    fn default() -> Self {
        Self {
            initial_s: 1,
            max_s: 60,
            start_failures: 5,
        }
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct AdaptersDeadlinesYaml {
    describe_s: Option<u64>,
    connect_s: Option<u64>,
    disconnect_s: Option<u64>,
    get_config_s: Option<u64>,
    get_state_s: Option<u64>,
    prepare_s: Option<u64>,
    commit_s: Option<u64>,
    abort_s: Option<u64>,
    revert_s: Option<u64>,
    fingerprint_s: Option<u64>,
    action_s: Option<u64>,
    notifications_open_s: Option<u64>,
    ping_s: Option<u64>,
}

fn adapters_startup_default() -> u64 {
    30
}

fn adapters_health_default() -> u64 {
    10
}

fn adapters_message_default() -> usize {
    ADAPTERS_MESSAGE_MAX
}

/// Largest message size accepted for an adapter exchange (same bound as the protocol).
const ADAPTERS_MESSAGE_MAX: usize = 16 * 1024 * 1024;
/// Largest delay accepted in the `adapters` section, in seconds (one day).
const ADAPTERS_SECONDS_MAX: u64 = 86_400;

/// Checks the bounds of the `adapters` section and resolves the state directory.
fn adapters_checked(raw: AdaptersYaml, data: &Path) -> Result<AdaptersConfig> {
    let seconds = |name: &str, value: u64| -> Result<()> {
        if value == 0 || value > ADAPTERS_SECONDS_MAX {
            bail!("adapters.{name} must be between 1 and {ADAPTERS_SECONDS_MAX}");
        }
        Ok(())
    };
    seconds("startup_timeout_s", raw.startup_timeout_s)?;
    seconds("health_interval_s", raw.health_interval_s)?;
    seconds("restart.initial_s", raw.restart.initial_s)?;
    seconds("restart.max_s", raw.restart.max_s)?;
    if raw.restart.max_s < raw.restart.initial_s {
        bail!("adapters.restart.max_s must not be lower than restart.initial_s");
    }
    if raw.restart.start_failures == 0 || raw.restart.start_failures > 1000 {
        bail!("adapters.restart.start_failures must be between 1 and 1000");
    }
    if raw.max_message_bytes == 0 || raw.max_message_bytes > ADAPTERS_MESSAGE_MAX {
        bail!("adapters.max_message_bytes must be between 1 and {ADAPTERS_MESSAGE_MAX}");
    }
    let d = raw.rpc_deadlines;
    let deadlines = [
        ("describe_s", d.describe_s),
        ("connect_s", d.connect_s),
        ("disconnect_s", d.disconnect_s),
        ("get_config_s", d.get_config_s),
        ("get_state_s", d.get_state_s),
        ("prepare_s", d.prepare_s),
        ("commit_s", d.commit_s),
        ("abort_s", d.abort_s),
        ("revert_s", d.revert_s),
        ("fingerprint_s", d.fingerprint_s),
        ("action_s", d.action_s),
        ("notifications_open_s", d.notifications_open_s),
        ("ping_s", d.ping_s),
    ];
    for (name, value) in deadlines {
        if let Some(value) = value {
            seconds(&format!("rpc_deadlines.{name}"), value)?;
        }
    }
    if raw.directory.as_os_str().is_empty() {
        bail!("adapters.directory must not be empty");
    }
    let state_directory = raw
        .state_directory
        .unwrap_or_else(|| data.join("adapters-state"));
    Ok(AdaptersConfig {
        directory: raw.directory,
        state_directory,
        startup_timeout_s: raw.startup_timeout_s,
        health_interval_s: raw.health_interval_s,
        restart: AdaptersRestart {
            initial_s: raw.restart.initial_s,
            max_s: raw.restart.max_s,
            start_failures: raw.restart.start_failures,
        },
        rpc_deadlines: AdaptersRpcDeadlines {
            describe_s: d.describe_s,
            connect_s: d.connect_s,
            disconnect_s: d.disconnect_s,
            get_config_s: d.get_config_s,
            get_state_s: d.get_state_s,
            prepare_s: d.prepare_s,
            commit_s: d.commit_s,
            abort_s: d.abort_s,
            revert_s: d.revert_s,
            fingerprint_s: d.fingerprint_s,
            action_s: d.action_s,
            notifications_open_s: d.notifications_open_s,
            ping_s: d.ping_s,
        },
        max_message_bytes: raw.max_message_bytes,
        allow_best_effort: raw.allow_best_effort,
    })
}

/// J2 settings resolved with priority option, environment variable, default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSettings {
    /// Preparation timeout per device.
    pub prepare_timeout: Duration,
    /// Decision timeout.
    pub decision_timeout: Duration,
    /// Confirmation timeout.
    pub confirmation_timeout: Duration,
    /// Maximum number of simultaneous preparations.
    pub parallelism: usize,
    /// Lock acquisition timeout.
    pub lock_timeout: Duration,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            prepare_timeout: Duration::from_secs(30),
            decision_timeout: Duration::from_secs(120),
            confirmation_timeout: Duration::from_secs(600),
            parallelism: 16,
            lock_timeout: Duration::from_secs(30),
        }
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            data: PathBuf::from("./nos-donnees"),
            cache_schemas: PathBuf::from("./cache/nos/schemas"),
            profiles: PathBuf::from("./profils"),
            transactions: ServerSettings::default(),
            otlp: None,
            metrics: None,
            file_metrics: None,
            packages: None,
            package_paths: Vec::new(),
            local_models_roots: Vec::new(),
            yang_file_max_mib: 256,
            substitute: None,
            adapters: None,
            control_socket: None,
            data_explicit: false,
        }
    }
}

/// Parses the global arguments and resolves each directory by option, variable, default.
///
/// Input: `args`, the command-line arguments (without the binary name).
/// Output: the resolved [`Configuration`] and the slice of remaining arguments (the command).
/// Errors: malformed global option, or `--schema-cache` directory located inside the git repository.
///
/// ```no_run
/// use nos_server::config::do_load;
///
/// let args = vec!["--data".to_owned(), "/tmp/nos-d".to_owned(), "help".to_owned()];
/// let Ok((cfg, remains)) = do_load(&args) else { return; };
/// assert_eq!(remains, &["help".to_owned()]);
/// ```
pub fn do_load(args: &[String]) -> Result<(Configuration, &[String])> {
    let (globals, remains) = separate_globals_j2(args).context("parsing of global J2 options")?;
    let configuration = from_globals(&globals, |name| env::var_os(name))?;
    Ok((configuration, remains))
}

/// Parses the global J2 options, including the observability settings specific to the server.
pub fn load_j2(args: &[String]) -> Result<(Configuration, Vec<String>)> {
    let mut j2_globals = Vec::new();
    let mut base_globals = Vec::new();
    let mut command = Vec::new();
    let mut cli_metrics = None;
    let mut otlp_cli = None;
    let mut packages_cli = None;
    let mut substitute_cli = None;
    let mut config_cli = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--metrics"
            | "--otlp"
            | "--prepare-timeout"
            | "--decision-timeout"
            | "--confirm-timeout"
            | "--lock-timeout"
            | "--parallelism"
            | "--metrics-file"
            | "--packages"
            | "--service-substitute"
            | "--config"
            | "--data"
            | "--schema-cache"
            | "--profiles" => {
                let option = args[i].as_str();
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("option {option} expects a value"))?;
                if value.starts_with("--") {
                    anyhow::bail!("option {option} expects a value");
                }
                if option == "--metrics" {
                    if cli_metrics.is_some() {
                        anyhow::bail!("option --metrics is given twice");
                    }
                    cli_metrics = Some(
                        value
                            .parse::<SocketAddr>()
                            .with_context(|| "--metrics expects an IP:port address")?,
                    );
                } else if option == "--otlp" {
                    if otlp_cli.is_some() {
                        anyhow::bail!("option --otlp is given twice");
                    }
                    verify_otlp_url(value)?;
                    otlp_cli = Some(value.clone());
                } else if option == "--packages" {
                    if packages_cli.replace(PathBuf::from(value)).is_some() {
                        anyhow::bail!("option --packages is given twice");
                    }
                } else if option == "--service-substitute" {
                    if substitute_cli.replace(PathBuf::from(value)).is_some() {
                        anyhow::bail!("option --service-substitute is given twice");
                    }
                } else if matches!(
                    option,
                    "--config" | "--data" | "--schema-cache" | "--profiles"
                ) {
                    if option == "--config" {
                        config_cli = Some(PathBuf::from(value));
                    }
                    base_globals.push(option.to_owned());
                    base_globals.push(value.clone());
                } else {
                    j2_globals.push(option.to_owned());
                    j2_globals.push(value.clone());
                }
                i += 2;
            }
            _ => {
                command.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    j2_globals.extend(base_globals);
    j2_globals.extend(command);
    let (globals, remains) =
        separate_globals_j2(&j2_globals).context("parsing of global J2 options")?;
    let mut configuration = from_globals(&globals, |name| env::var_os(name))?;
    let mut yaml_packages = Vec::new();
    if let Some(config_path) = config_cli.as_deref() {
        let raw = read_bounded_yaml_document(config_path)?;
        if let Some(sock) = raw.server.control_socket {
            if sock.as_os_str().is_empty() {
                bail!("server.control_socket cannot be empty");
            }
            configuration.control_socket = Some(sock);
        }
        if globals.base.data.is_none()
            && let Some(data) = raw.data
        {
            configuration.data = data;
            configuration.data_explicit = true;
        }
        if globals.base.profiles.is_none()
            && let Some(profiles) = raw.profiles
        {
            configuration.profiles = profiles;
        }
        if globals.base.cache_schemas.is_none()
            && let Some(cache) = raw.cache_schemas
        {
            verify_cache_outside_repository(&cache)?;
            configuration.cache_schemas = cache;
        }
        if let Some(adapters) = raw.adapters {
            configuration.adapters = Some(adapters_checked(adapters, &configuration.data)?);
        }
        if !raw.local_models_roots.is_empty() {
            validate_local_models_roots(&raw.local_models_roots)?;
            configuration.local_models_roots = raw.local_models_roots;
        }
        if let Some(max_mib) = raw.yang_file_max_mib.or(raw.limits.yang_file_max_mib) {
            if max_mib == 0 || max_mib > 256 {
                bail!("yang_file_max_mib must be between 1 and 256");
            }
            configuration.yang_file_max_mib = max_mib;
        }
        if let Some(compat) = raw.compat {
            if compat.yang_file_max_mib == 0 || compat.yang_file_max_mib > 256 {
                bail!("compat.yang_file_max_mib must be between 1 and 256");
            }
            configuration.yang_file_max_mib = compat.yang_file_max_mib;
            yaml_packages = compat.package_paths;
        }
    }
    if let Some(address) = cli_metrics {
        configuration.metrics = Some(verify_local_address(address)?);
    }
    if let Some(endpoint) = otlp_cli {
        configuration.otlp = Some(endpoint);
    }
    let explicit_packages = packages_cli.or_else(|| env::var_os("NOS_PAQUETS").map(PathBuf::from));
    if let Some(folder) = explicit_packages {
        let metadata = std::fs::metadata(&folder)
            .with_context(|| format!("reading the --packages folder {}", folder.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--packages must designate a folder : {}", folder.display());
        }
        std::fs::read_dir(&folder)
            .with_context(|| format!("--packages folder unreadable : {}", folder.display()))?;
        configuration.package_paths = vec![folder.clone()];
        configuration.packages = Some(folder);
    } else if !yaml_packages.is_empty() {
        for path in &yaml_packages {
            if !path.exists() {
                bail!("compat.package_paths : path not found {}", path.display());
            }
        }
        configuration.packages = yaml_packages.iter().find(|p| p.is_dir()).cloned();
        configuration.package_paths = yaml_packages;
    }
    configuration.substitute = substitute_cli.or_else(|| {
        env::var_os("NOS_SUBSTITUT").map(PathBuf::from).or_else(|| {
            (configuration.packages.is_some() || !configuration.package_paths.is_empty())
                .then(find_substitute_example)
                .flatten()
        })
    });
    Ok((configuration, remains.to_vec()))
}

fn validate_local_models_roots(roots: &[PathBuf]) -> Result<()> {
    for root in roots {
        if root.as_os_str().is_empty() {
            bail!("local_models_roots cannot contain an empty path");
        }
        if root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "local_models_roots cannot contain '..' segments : {}",
                root.display()
            );
        }
    }
    Ok(())
}

fn from_globals<F>(globals: &GlobalOptionsJ2, mut variable: F) -> Result<Configuration>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let env_data = variable("NOS_DONNEES");
    let data_explicit = globals.base.data.is_some() || env_data.is_some();
    let data = choose(&globals.base.data, env_data, "./nos-donnees");
    let profiles = choose(&globals.base.profiles, variable("NOS_PROFILS"), "./profils");
    let cache_schemas = if let Some(option) = &globals.base.cache_schemas {
        option.clone()
    } else if let Some(value) = variable("NOS_CACHE_SCHEMAS") {
        PathBuf::from(value)
    } else {
        cache_default_setting(&mut variable)?
    };
    verify_cache_outside_repository(&cache_schemas)?;
    let transactions = ServerSettings {
        prepare_timeout: choose_duration(
            globals.prepare_timeout,
            variable("NOS_DELAI_PREPARATION"),
            30,
            "NOS_DELAI_PREPARATION",
        )?,
        decision_timeout: choose_duration(
            globals.decision_timeout,
            variable("NOS_DELAI_DECISION"),
            120,
            "NOS_DELAI_DECISION",
        )?,
        confirmation_timeout: choose_duration(
            globals.confirmation_timeout,
            variable("NOS_DELAI_CONFIRMATION"),
            600,
            "NOS_DELAI_CONFIRMATION",
        )?,
        parallelism: choose_usize(
            globals.parallelism,
            variable("NOS_PARALLELISME"),
            16,
            "NOS_PARALLELISME",
        )?,
        lock_timeout: choose_duration(
            globals.lock_timeout,
            variable("NOS_DELAI_VERROU"),
            30,
            "NOS_DELAI_VERROU",
        )?,
    };
    let metrics = variable("NOS_METRIQUES")
        .map(|v| {
            v.to_string_lossy()
                .parse::<SocketAddr>()
                .context("NOS_METRIQUES must be an IP:port address")
        })
        .transpose()?
        .map(verify_local_address)
        .transpose()?;
    let file_metrics = globals
        .file_metrics
        .clone()
        .or_else(|| variable("NOS_METRIQUES_FICHIER").map(PathBuf::from));
    let otlp = otlp_endpoint(variable("NOS_OTLP_ENDPOINT"))?;
    Ok(Configuration {
        data,
        cache_schemas,
        profiles,
        transactions,
        otlp,
        metrics,
        file_metrics,
        packages: None,
        package_paths: Vec::new(),
        local_models_roots: Vec::new(),
        yang_file_max_mib: 256,
        substitute: find_substitute_example(),
        adapters: None,
        control_socket: None,
        data_explicit,
    })
}

fn find_substitute_example() -> Option<PathBuf> {
    std::fs::read_dir("exemples")
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("substitut.yaml"))
        .find(|path| path.is_file())
}

fn otlp_endpoint(value: Option<std::ffi::OsString>) -> Result<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let text = value.to_string_lossy().into_owned();
    verify_otlp_url(&text)?;
    Ok(Some(text))
}

fn verify_otlp_url(value: &str) -> Result<()> {
    if value.starts_with("http://") || value.starts_with("https://") {
        Ok(())
    } else {
        bail!("invalid OTLP endpoint « {value} » : http:// or https:// expected")
    }
}

fn validate_advertise_restconf(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("cluster.advertise_restconf must be a bounded HTTPS origin without whitespace");
    }
    let Some(authority) = trimmed.strip_prefix("https://") else {
        bail!("cluster.advertise_restconf must start with https://");
    };
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| matches!(c, '/' | '?' | '#' | '@'))
    {
        bail!("cluster.advertise_restconf must be an HTTPS origin (https://host[:port])");
    }
    Ok(trimmed.to_owned())
}

fn choose_duration(
    option: Option<Duration>,
    env: Option<std::ffi::OsString>,
    default_value: u64,
    name: &str,
) -> Result<Duration> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(value) = env else {
        return Ok(Duration::from_secs(default_value));
    };
    let text = value.to_string_lossy();
    let seconds = text
        .parse::<u64>()
        .with_context(|| format!("{name} must be an integer number of seconds"))?;
    if seconds == 0 {
        bail!("{name} must be greater than zero");
    }
    Ok(Duration::from_secs(seconds))
}

fn choose_usize(
    option: Option<usize>,
    env: Option<std::ffi::OsString>,
    default_value: usize,
    name: &str,
) -> Result<usize> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(value) = env else {
        return Ok(default_value);
    };
    let text = value.to_string_lossy();
    let n = text
        .parse::<usize>()
        .with_context(|| format!("{name} must be an integer from 1 to 1024"))?;
    if !(1..=1024).contains(&n) {
        bail!("{name} must be an integer from 1 to 1024");
    }
    Ok(n)
}

fn verify_local_address(address: SocketAddr) -> Result<SocketAddr> {
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        bail!("metrics address refused : only a local address (127.0.0.1 or ::1) is allowed in J2")
    }
}

fn choose(
    option: &Option<PathBuf>,
    variable: Option<std::ffi::OsString>,
    default_value: impl AsRef<Path>,
) -> PathBuf {
    option
        .clone()
        .or_else(|| variable.map(PathBuf::from))
        .unwrap_or_else(|| default_value.as_ref().to_path_buf())
}

fn cache_default_setting<F>(variable: &mut F) -> Result<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if let Some(xdg) = variable("XDG_CACHE_HOME") {
        return Ok(PathBuf::from(xdg).join("nos/schemas"));
    }
    if let Some(home) = variable("HOME") {
        return Ok(PathBuf::from(home).join(".cache/nos/schemas"));
    }
    bail!("cannot choose the schema cache : XDG_CACHE_HOME and HOME are not defined")
}

/// Refuses a schema cache located in the current repository.
pub fn verify_cache_outside_repository(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    for folder in absolute.ancestors() {
        if folder.join(".git").exists() && folder.join("crates").is_dir() {
            bail!(
                "schema cache refused in the git repository {} : choose a folder outside it",
                folder.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod lsa_config_tests {
    use super::*;

    fn section(text: &str) -> yaml_serde::Value {
        yaml_serde::from_str(text).expect("valid test YAML")
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_config_top_with_defaults() {
        let config = parse_lsa_section(&section("role: top\nmap: /etc/nos/lsa.yaml\n"))
            .expect("valid top section");
        assert_eq!(config.role, LsaRole::Top);
        assert_eq!(config.map, Some(PathBuf::from("/etc/nos/lsa.yaml")));
        assert_eq!(config.connect_timeout_s, 10);
        assert_eq!(config.request_timeout_s, 60);
        assert_eq!(config.poll_interval_ms, 500);
        assert!(!config.deep_by_default);
    }

    // requirement: NSO-HA-LSA-04
    #[test]
    fn lsa_wiring_config_lower_has_no_map() {
        let config = parse_lsa_section(&section("role: lower\n")).expect("valid lower section");
        assert_eq!(config.role, LsaRole::Lower);
        assert_eq!(config.map, None);
        assert!(parse_lsa_section(&section("role: lower\nmap: lsa.yaml\n")).is_err());
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_config_explicit_values_are_kept() {
        let config = parse_lsa_section(&section(
            "role: top\nmap: lsa.yaml\nconnect_timeout_s: 3\nrequest_timeout_s: 90\npoll_interval_ms: 250\ndeep_by_default: true\n",
        ))
        .expect("valid section");
        assert_eq!(config.connect_timeout_s, 3);
        assert_eq!(config.request_timeout_s, 90);
        assert_eq!(config.poll_interval_ms, 250);
        assert!(config.deep_by_default);
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_config_middle_requires_map() {
        let config = parse_lsa_section(&section("role: middle\nmap: /etc/nos/lsa-mid.yaml\n"))
            .expect("valid middle section");
        assert_eq!(config.role, LsaRole::Middle);
        assert!(config.role.has_top_wiring());
        assert_eq!(config.map, Some(PathBuf::from("/etc/nos/lsa-mid.yaml")));
        assert!(parse_lsa_section(&section("role: middle\n")).is_err());
        assert!(parse_lsa_section(&section("role: middle\nmap: \"\"\n")).is_err());
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_config_invalid_sections_are_refused() {
        for text in [
            "role: unknown\n",
            "role: middle\n",
            "role: top\n",
            "role: top\nmap: \"\"\n",
            "map: lsa.yaml\n",
            "role: top\nmap: lsa.yaml\nunknown_key: 1\n",
            "role: top\nmap: lsa.yaml\nconnect_timeout_s: 0\n",
            "role: top\nmap: lsa.yaml\nrequest_timeout_s: 100000\n",
            "role: top\nmap: lsa.yaml\npoll_interval_ms: 1\n",
            "role: top\nmap: lsa.yaml\ndeep_by_default: maybe\n",
        ] {
            assert!(
                parse_lsa_section(&section(text)).is_err(),
                "section wrongly accepted: {text}"
            );
        }
    }

    // requirement: BRIEF-SEC-1
    #[test]
    fn lsa_wiring_config_secret_is_refused_without_echoing_the_value() {
        let error = parse_lsa_section(&section(
            "role: top\nmap: lsa.yaml\nlower:\n  password: hunter2-secret-value\n",
        ))
        .expect_err("a secret must be refused");
        let text = format!("{error:#}");
        assert!(text.contains("password"));
        assert!(!text.contains("hunter2"));
        for key in [
            "token",
            "secret",
            "key",
            "private_key",
            "passphrase",
            "Password",
        ] {
            let document = section(&format!("role: top\nmap: lsa.yaml\n{key}: x\n"));
            assert!(parse_lsa_section(&document).is_err(), "key {key} accepted");
        }
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_config_absent_section_leaves_the_document_unchanged() {
        let document: DocumentJ4 =
            yaml_serde::from_str("version: 1\n").expect("document without lsa section");
        assert!(document.lsa.is_none());
        let document: DocumentJ4 =
            yaml_serde::from_str("version: 1\nlsa:\n  role: lower\n").expect("document with lsa");
        assert!(document.lsa.is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_j7_accepted_and_preserves_operational_sections() {
        let document: DocumentJ4 = yaml_serde::from_str(
            "version: 1\nnacm: {enable_nacm: true}\naudit: {page_max: 1000}\nalarms: {historique_max: 50}\ndirect_drifts: {source_preferee: yang-push}\ngit: {branche: main}\nrules: {actives: true}\nwaves: {strategie: canari}\n",
        )
        .expect("valid J7 sections");
        assert!(document.nacm.is_some());
        assert!(document.audit.is_some());
        assert!(document.alarms.is_some());
        assert!(document.direct_drifts.is_some());
        assert!(document.git.is_some());
        assert!(document.rules.is_some());
        assert!(document.waves.is_some());
    }

    // requirement: NSO-PYAPI-DELAI-01
    #[test]
    fn compat_deserializes_documented_defaults_and_rejects_unknown_keys() {
        let document: CompatYaml = yaml_serde::from_str(
            "package_paths: [/tmp/paquets]\nstate_directory: /tmp/etat\nemulated_ncs_version: '6.1.21'\n",
        ).expect("minimal valid compat");
        assert_eq!(document.yang_file_max_mib, 256);
        assert_eq!(document.python.timeouts_s.request, 120);
        assert_eq!(document.python.memory_limit_mib, 1024);
        assert_eq!(document.python.relaunch.failures_before_failed, 5);
        assert!(document.python.library_path.is_none());
        let explicit: CompatYaml = yaml_serde::from_str(
            "package_paths: [/tmp/paquets]\nstate_directory: /tmp/etat\nemulated_ncs_version: '6.1.21'\nyang_file_max_mib: 64\npython:\n  library_path: /opt/custom/python\n",
        )
        .expect("configured Python library path");
        assert_eq!(explicit.yang_file_max_mib, 64);
        assert_eq!(
            explicit.python.library_path,
            Some(PathBuf::from("/opt/custom/python"))
        );
        let invalid = yaml_serde::from_str::<CompatYaml>(
            "package_paths: [/tmp/paquets]\nstate_directory: /tmp/etat\nemulated_ncs_version: '6.1.21'\necoute_tcp: 4000\n",
        );
        assert!(invalid.is_err());
    }
    use nos_north::commands::GlobalOptions;
    use std::collections::HashMap;

    fn env_map<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl FnMut(&str) -> Option<std::ffi::OsString> + 'a {
        let map: HashMap<_, _> = pairs.iter().copied().collect();
        move |key| map.get(key).map(std::ffi::OsString::from)
    }

    // requirement: BRIEF-TEST-1
    #[test]
    fn option_variable_default_for_three_folders() {
        let options = GlobalOptionsJ2 {
            base: GlobalOptions {
                data: Some("option-data".into()),
                cache_schemas: Some("/tmp/option-cache".into()),
                profiles: Some("option-profils".into()),
                ..GlobalOptions::default()
            },
            prepare_timeout: Some(Duration::from_secs(3)),
            decision_timeout: Some(Duration::from_secs(13)),
            confirmation_timeout: Some(Duration::from_secs(60)),
            parallelism: Some(2),
            lock_timeout: Some(Duration::from_secs(4)),
            ..GlobalOptionsJ2::default()
        };
        let config = from_globals(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("NOS_DELAI_PREPARATION", "7"),
                ("NOS_DELAI_DECISION", "70"),
                ("NOS_DELAI_CONFIRMATION", "90"),
                ("NOS_PARALLELISME", "3"),
                ("NOS_DELAI_VERROU", "8"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("valid configuration");
        assert_eq!(config.data, PathBuf::from("option-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/option-cache"));
        assert_eq!(config.profiles, PathBuf::from("option-profils"));
        assert_eq!(config.transactions.prepare_timeout, Duration::from_secs(3));
        assert_eq!(
            config.transactions.decision_timeout,
            Duration::from_secs(13)
        );
        assert_eq!(
            config.transactions.confirmation_timeout,
            Duration::from_secs(60)
        );
        assert_eq!(config.transactions.parallelism, 2);
        assert_eq!(config.transactions.lock_timeout, Duration::from_secs(4));
        let options = GlobalOptionsJ2::default();
        let config = from_globals(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("NOS_DELAI_PREPARATION", "7"),
                ("NOS_DELAI_DECISION", "70"),
                ("NOS_DELAI_CONFIRMATION", "90"),
                ("NOS_PARALLELISME", "3"),
                ("NOS_DELAI_VERROU", "8"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("valid variables");
        assert_eq!(config.data, PathBuf::from("env-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/cache"));
        assert_eq!(config.profiles, PathBuf::from("env-profils"));
        assert_eq!(config.transactions.prepare_timeout, Duration::from_secs(7));
        assert_eq!(
            config.transactions.decision_timeout,
            Duration::from_secs(70)
        );
        assert_eq!(
            config.transactions.confirmation_timeout,
            Duration::from_secs(90)
        );
        assert_eq!(config.transactions.parallelism, 3);
        assert_eq!(config.transactions.lock_timeout, Duration::from_secs(8));
        let config = from_globals(
            &GlobalOptionsJ2::default(),
            env_map(&[("HOME", "/tmp/home")]),
        )
        .expect("valid defaults");
        assert_eq!(config.data, PathBuf::from("./nos-donnees"));
        assert_eq!(config.profiles, PathBuf::from("./profils"));
        assert_eq!(config.transactions.prepare_timeout, Duration::from_secs(30));
        assert_eq!(
            config.transactions.decision_timeout,
            Duration::from_secs(120)
        );
        assert_eq!(
            config.transactions.confirmation_timeout,
            Duration::from_secs(600)
        );
        assert_eq!(config.transactions.parallelism, 16);
        assert_eq!(config.transactions.lock_timeout, Duration::from_secs(30));
        assert_eq!(
            config.cache_schemas,
            PathBuf::from("/tmp/home/.cache/nos/schemas")
        );
    }

    // requirement: BRIEF-TEST-1
    #[test]
    fn cache_in_repository_refused() {
        let base = env::current_dir().expect("current directory");
        let error = verify_cache_outside_repository(&base.join("crates/nos-yang"))
            .expect_err("cache under repository refused");
        assert!(error.to_string().contains("git repository"));
    }

    // requirement: BRIEF-SEC-1
    #[test]
    fn metrics_address_limited_to_loopback() {
        assert!(verify_local_address("127.0.0.1:0".parse().expect("valid address")).is_ok());
        assert!(verify_local_address("[::1]:9464".parse().expect("valid address")).is_ok());
        assert!(verify_local_address("0.0.0.0:9464".parse().expect("valid address")).is_err());
        assert!(verify_local_address("192.0.2.1:9464".parse().expect("valid address")).is_err());
    }

    // requirement: BRIEF-TECH-15
    #[test]
    fn endpoint_otlp_invalid_quotes_value() {
        let error = verify_otlp_url("not-a-url").expect_err("invalid URL refused");
        assert!(error.to_string().contains("not-a-url"));
    }

    #[test]
    fn options_packages_substitute_and_settings_errors_covered() {
        let folder_test =
            std::env::temp_dir().join(format!("nos-config-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder_test);
        std::fs::create_dir_all(folder_test.join("pkgs")).expect("packages folder created");
        let args = [
            "--packages",
            folder_test.join("pkgs").to_str().expect("UTF-8 path"),
            "--service-substitute",
            "s.yaml",
            "--data",
            "db",
            "service",
            "list",
        ]
        .map(str::to_owned);
        let (config, command) = load_j2(&args).expect("J3 options parsed");
        assert_eq!(config.packages, Some(folder_test.join("pkgs")));
        assert_eq!(config.substitute, Some(PathBuf::from("s.yaml")));
        assert_eq!(config.data, PathBuf::from("db"));
        assert_eq!(command, vec!["service", "list"]);
        for args in [
            vec!["--packages".to_owned()],
            vec![
                "--packages".to_owned(),
                "a".to_owned(),
                "--packages".to_owned(),
                "b".to_owned(),
            ],
            vec![
                "--service-substitute".to_owned(),
                "a".to_owned(),
                "--service-substitute".to_owned(),
                "b".to_owned(),
            ],
            vec!["--data".to_owned(), "--profiles".to_owned()],
            vec![
                "--metrics".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--metrics".to_owned(),
                "127.0.0.1:1".to_owned(),
            ],
            vec!["--metrics".to_owned(), "0.0.0.0:9464".to_owned()],
        ] {
            assert!(load_j2(&args).is_err());
        }
        assert!(
            load_j2(&[
                String::from("--packages"),
                folder_test.join("absent").to_string_lossy().into_owned(),
            ])
            .is_err()
        );
        let file = folder_test.join("not-a-folder");
        std::fs::write(&file, "content").expect("temporary file created");
        assert!(
            load_j2(&[
                String::from("--packages"),
                file.to_string_lossy().into_owned()
            ])
            .is_err()
        );
        let (avec_j2, _) = load_j2(&[
            String::from("--parallelism"),
            String::from("3"),
            String::from("service"),
            String::from("list"),
        ])
        .expect("J2 option passed to the global parser");
        assert_eq!(avec_j2.transactions.parallelism, 3);
        assert!(
            load_j2(&[
                String::from("--otlp"),
                String::from("https://collector.example"),
                String::from("--otlp"),
                String::from("https://collector.example"),
            ])
            .is_err()
        );
        let _ = std::fs::remove_dir_all(folder_test);
        let globals = GlobalOptionsJ2::default();
        for (name, value) in [
            ("NOS_DELAI_PREPARATION", "0"),
            ("NOS_DELAI_DECISION", "x"),
            ("NOS_DELAI_CONFIRMATION", "-1"),
            ("NOS_DELAI_VERROU", "0"),
            ("NOS_PARALLELISME", "1025"),
        ] {
            assert!(
                from_globals(&globals, env_map(&[(name, value), ("HOME", "/tmp/home")])).is_err()
            );
        }
        assert!(cache_default_setting(&mut env_map(&[])).is_err());
        assert_eq!(
            cache_default_setting(&mut env_map(&[("XDG_CACHE_HOME", "/cache")]))
                .expect("XDG accepted"),
            PathBuf::from("/cache/nos/schemas")
        );
        assert!(otlp_endpoint(Some("file:///secret".into())).is_err());
        assert_eq!(
            otlp_endpoint(Some("https://collector.example".into()))
                .expect("https URL accepted")
                .as_deref(),
            Some("https://collector.example")
        );
        assert!(
            from_globals(
                &globals,
                env_map(&[("NOS_METRIQUES", "host:9464"), ("HOME", "/tmp/home")])
            )
            .is_err()
        );
    }

    #[test]
    fn load_returns_command_arguments_after_global_options() {
        let root = std::env::temp_dir().join(format!("nos-config-charger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temporary folder created");
        let args = [
            "--data".to_owned(),
            root.join("donnees").to_string_lossy().into_owned(),
            "--schema-cache".to_owned(),
            root.join("cache").to_string_lossy().into_owned(),
            "--profiles".to_owned(),
            "profils".to_owned(),
            "service".to_owned(),
            "list".to_owned(),
        ];
        let (configuration, remains) = do_load(&args).expect("valid global options");
        assert_eq!(configuration.data, root.join("donnees"));
        assert_eq!(remains, &["service".to_owned(), "list".to_owned()]);
        assert!(do_load(&["--lock-timeout".to_owned(), "invalid".to_owned()]).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_j4_applies_default_ports_and_expands_variables() {
        let path = env::temp_dir().join(format!("nos-j4-config-{}.yaml", std::process::id()));
        let yaml = "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: ${HOME}/serveur.pem\n    key: ${HOME}/serveur.cle\n  netconf:\n    address: 127.0.0.1\n    host_key: ${HOME}/hote.cle\n  cli:\n    address: 127.0.0.1\n    host_key: ${HOME}/hote.cle\n";
        std::fs::write(&path, yaml).expect("temporary configuration written");
        let configuration = load_j4(&path).expect("valid J4 configuration");
        assert_eq!(configuration.restconf.as_ref().map(|p| p.port), Some(8888));
        assert_eq!(configuration.netconf.as_ref().map(|p| p.port), Some(830));
        assert_eq!(configuration.cli.as_ref().map(|p| p.port), Some(2024));
        assert_eq!(
            configuration
                .restconf
                .as_ref()
                .map(|p| p.jsonrpc_session_timeout_s),
            Some(1800)
        );
        assert_eq!(
            configuration.restconf.unwrap().certificate,
            PathBuf::from(env::var("HOME").expect("HOME present")).join("serveur.pem")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn yaml_j4_refuses_unencrypted_listeners_unknown_keys_and_exposed_metrics() {
        let path = env::temp_dir().join(format!("nos-j4-invalide-{}.yaml", std::process::id()));
        for yaml in [
            "version: 1\nlisteners:\n  restconf: {address: 127.0.0.1, port: 8888}\n",
            "version: 1\nlisteners:\n  netconf: {address: 127.0.0.1, port: 830, host_key: /tmp/host}\n    http: true\n",
            "version: 1\nmetrics: {address: 0.0.0.0:9464, tls: false}\n",
        ] {
            std::fs::write(&path, yaml).expect("temporary configuration written");
            assert!(load_j4(&path).is_err());
        }
        let _ = std::fs::remove_file(path);
        assert!(expand_variables("${NOS_WP423_VARIABLE_ABSENTE}").is_err());
    }

    // requirement: BRIEF-PROD-4
    #[test]
    fn registry_j5_loads_levels_and_refuses_unknown_versions() {
        let folder = env::temp_dir().join(format!("nos-registre-j5-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("registry folder created");
        let path = folder.join("registre.yaml");
        std::fs::write(
            &path,
            "version_format: 1\nprofiles:\n  arista-eos:\n    level: simulateur\n    version_kit: '1'\n  profil-local:\n    level: communautaire\n",
        )
        .expect("compliance registry written");
        let levels = load_profile_registry_levels(&path).expect("valid registry read");
        assert_eq!(
            levels.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            levels.get("profil-local").map(String::as_str),
            Some("communautaire")
        );

        std::fs::write(&path, "version_format: 2\nprofiles: {}\n")
            .expect("invalid registry written");
        assert!(load_profile_registry_levels(&path).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: BRIEF-SEC-5
    #[test]
    fn registry_j5_accepts_its_bounded_max_size() {
        let folder = env::temp_dir().join(format!("nos-registre-max-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("registry folder created");
        let path = folder.join("registre.yaml");
        let mut yaml = String::from(
            "version_format: 1\nprofiles:\n  arista-eos:\n    level: simulateur\n    version_kit: '0.0.0'\n",
        );
        yaml.push('#');
        yaml.extend(std::iter::repeat_n('x', 1_048_576 - yaml.len()));
        std::fs::write(&path, &yaml).expect("maximal registry written");

        let start = std::time::Instant::now();
        let levels = load_profile_registry_levels(&path).expect("maximal registry loaded");
        eprintln!("registry of 1048576 bytes loaded in {:?}", start.elapsed());
        assert_eq!(
            levels.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            std::fs::metadata(&path).expect("metadata read").len(),
            1_048_576
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn config_j8_default_values() {
        let path = env::temp_dir().join(format!("nos-j8-defauts-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\n").expect("configuration written");
        let configuration = load_j4(&path).expect("default J8 configuration");
        assert_eq!(configuration.j8.fleet.max_memory_mib, 512);
        assert_eq!(configuration.j8.commit_queue.parallelism, 16);
        assert!(configuration.j8.cluster.is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_refuses_tls_deactivated() {
        let path = env::temp_dir().join(format!("nos-j8-tls-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\ncluster: {tls: false}\n")
            .expect("configuration written");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_refuses_unknown_key() {
        let path = env::temp_dir().join(format!("nos-j8-cle-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\ncluster: {mot_de_passe: secret}\n")
            .expect("configuration written");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_secrets_never_in_file() {
        let path = env::temp_dir().join(format!("nos-j8-secret-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\nserver: {mot_de_passe: secret}\n")
            .expect("configuration written");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn yaml_j4_accepts_english_and_deprecated_french_enums_cli_host_name_and_metrics_options() {
        let root = env::temp_dir().join(format!("nos-cfg-lot5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).expect("profiles dir");
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles:\n  custom-a:\n    level: certified\n  custom-b:\n    level: simulator\n  custom-c:\n    level: community\n",
        )
        .expect("english registry written");

        let path = root.join("config.yaml");
        let yaml = format!(
            "version: 1\ndata: {}\nprofiles: {}\nschema_cache: {}\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: /tmp/s.pem\n    key: /tmp/s.key\n    client_certificate: non\n  netconf:\n    address: 127.0.0.1\n    host_key: /tmp/h.key\n  cli:\n    address: 127.0.0.1\n    host_key: /tmp/h.key\n    nom_hote: nos-demo-01\nmetrics:\n  address: 0.0.0.0:9464\n  tls: false\n  allow_non_loopback: true\ncommit_queue:\n  default_mode: non-atomique\n  default_error_option: arret\n",
            root.join("data").display(),
            profiles.display(),
            root.join("cache").display(),
        );
        std::fs::write(&path, yaml).expect("config written");
        let cfg = load_j4(&path).expect("config loaded");
        assert_eq!(
            cfg.restconf.as_ref().map(|r| r.client_certificate.as_str()),
            Some("none")
        );
        assert_eq!(
            cfg.cli.as_ref().and_then(|c| c.host_name.as_deref()),
            Some("nos-demo-01")
        );
        assert_eq!(cfg.j8.commit_queue.default_mode, "non-atomic");
        assert_eq!(cfg.j8.commit_queue.default_error_option, "stop");
        assert!(!cfg.control_socket_explicit);
        assert_eq!(
            cfg.j8.server.control_socket,
            root.join("data").join("nos-control.sock")
        );
        assert!(
            cfg.metrics_j4
                .as_ref()
                .is_some_and(|m| m.allow_non_loopback)
        );
        assert_eq!(
            cfg.profile_support_levels
                .get("custom-a")
                .map(String::as_str),
            Some("certifie")
        );
        assert_eq!(
            cfg.profile_support_levels
                .get("custom-b")
                .map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            cfg.profile_support_levels
                .get("custom-c")
                .map(String::as_str),
            Some("communautaire")
        );

        // Also test `host_name:` directly, `accepter`, `exiger`, `atomique`, `continuer`, and TLS metrics cert/key.
        let yaml_en = format!(
            "version: 1\nschema_cache: {}\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: /tmp/s.pem\n    key: /tmp/s.key\n    client_authority: /tmp/ca.pem\n    client_certificate: accepter\n    certificate_rules:\n      - common_name: true\n  cli:\n    address: 127.0.0.1\n    host_key: /tmp/h.key\n    host_name: edge-core\nmetrics:\n  address: 0.0.0.0:9464\n  tls: true\n  certificate: /tmp/m.pem\n  key: /tmp/m.key\ncommit_queue:\n  default_mode: atomique\n  default_error_option: continuer\nserver:\n  control_socket: /tmp/custom-nos.sock\n",
            root.join("cache").display(),
        );
        std::fs::write(&path, yaml_en).expect("en config written");
        let cfg_en = load_j4(&path).expect("en config loaded");
        assert_eq!(
            cfg_en
                .restconf
                .as_ref()
                .map(|r| r.client_certificate.as_str()),
            Some("accept")
        );
        assert_eq!(
            cfg_en.cli.as_ref().and_then(|c| c.host_name.as_deref()),
            Some("edge-core")
        );
        assert_eq!(cfg_en.j8.commit_queue.default_mode, "atomic");
        assert_eq!(cfg_en.j8.commit_queue.default_error_option, "continue");
        assert!(cfg_en.control_socket_explicit);
        assert_eq!(
            cfg_en.j8.server.control_socket,
            PathBuf::from("/tmp/custom-nos.sock")
        );

        // Reject invalid host_name, mismatched metrics cert/key, and check English error key names.
        for (bad_yaml, expected_substr) in [
            (
                format!(
                    "version: 1\nschema_cache: {}\nlisteners:\n  cli: {{address: 127.0.0.1, host_key: /tmp/k, host_name: ''}}\n",
                    root.join("cache").display()
                ),
                "listeners.cli.host_name",
            ),
            (
                format!(
                    "version: 1\nschema_cache: {}\nmetrics: {{address: 0.0.0.0:9464, tls: false}}\n",
                    root.join("cache").display()
                ),
                "metrics.allow_non_loopback",
            ),
            (
                format!(
                    "version: 1\nschema_cache: {}\nmetrics: {{address: 127.0.0.1:9464, tls: true, certificate: /tmp/m.pem}}\n",
                    root.join("cache").display()
                ),
                "metrics.certificate and metrics.key",
            ),
            (
                format!(
                    "version: 1\nschema_cache: {}\nlisteners:\n  restconf: {{address: 127.0.0.1, certificate: /tmp/c, key: /tmp/k, client_certificate: exiger}}\n",
                    root.join("cache").display()
                ),
                "listeners.restconf.client_authority",
            ),
        ] {
            std::fs::write(&path, bad_yaml).expect("bad yaml written");
            let err = format!("{:#}", load_j4(&path).expect_err("expected failure"));
            assert!(
                err.contains(expected_substr),
                "expected '{expected_substr}' in '{err}'"
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn load_j2_reads_yaml_config_and_respects_cli_flag_precedence() {
        let root = env::temp_dir().join(format!("nos-j2-yaml-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pkg_a = root.join("pkgs-a");
        let pkg_b = root.join("pkgs-b");
        let cli_pkgs = root.join("pkgs-cli");
        let yaml_profiles = root.join("profiles-yaml");
        let cli_profiles = root.join("profiles-cli");
        for dir in [&pkg_a, &pkg_b, &cli_pkgs, &yaml_profiles, &cli_profiles] {
            std::fs::create_dir_all(dir).expect("dir created");
        }
        let cfg_file = root.join("daemon.yaml");
        std::fs::write(
            &cfg_file,
            format!(
                "version: 1\ndata: {}\nprofiles: {}\nschema_cache: {}\nserver:\n  control_socket: {}\ncompat:\n  package_paths: [{}, {}]\n  state_directory: {}\n  emulated_ncs_version: '6.2'\n  yang_file_max_mib: 64\n",
                root.join("yaml-data").display(),
                yaml_profiles.display(),
                root.join("yaml-cache").display(),
                root.join("ctrl.sock").display(),
                pkg_a.display(),
                pkg_b.display(),
                root.join("state").display(),
            ),
        )
        .expect("daemon yaml written");

        let (from_yaml, cmd) = load_j2(&[
            "--config".to_owned(),
            cfg_file.to_string_lossy().into_owned(),
            "packages".to_owned(),
            "list".to_owned(),
        ])
        .expect("load_j2 from --config");
        assert_eq!(cmd, vec!["packages".to_owned(), "list".to_owned()]);
        assert_eq!(from_yaml.data, root.join("yaml-data"));
        assert!(from_yaml.data_explicit);
        assert_eq!(from_yaml.profiles, yaml_profiles);
        assert_eq!(from_yaml.cache_schemas, root.join("yaml-cache"));
        assert_eq!(from_yaml.control_socket, Some(root.join("ctrl.sock")));
        assert_eq!(from_yaml.yang_file_max_mib, 64);
        assert_eq!(from_yaml.effective_package_paths(), vec![pkg_a, pkg_b]);

        // Explicit CLI flags override YAML paths.
        let (overridden, _) = load_j2(&[
            "--config".to_owned(),
            cfg_file.to_string_lossy().into_owned(),
            "--data".to_owned(),
            root.join("cli-data").to_string_lossy().into_owned(),
            "--profiles".to_owned(),
            cli_profiles.to_string_lossy().into_owned(),
            "--packages".to_owned(),
            cli_pkgs.to_string_lossy().into_owned(),
            "service".to_owned(),
            "list".to_owned(),
        ])
        .expect("load_j2 with CLI overrides");
        assert_eq!(overridden.data, root.join("cli-data"));
        assert_eq!(overridden.profiles, cli_profiles);
        assert_eq!(overridden.effective_package_paths(), vec![cli_pkgs]);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn load_j4_validates_san_certificate_rules_and_ned_id_length_boundaries() {
        let root = env::temp_dir().join(format!("nos-j4-san-ned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pkg_dir = root.join("pkgs");
        let prof_dir = root.join("profiles").join("sros-p");
        std::fs::create_dir_all(&pkg_dir).expect("pkg dir");
        std::fs::create_dir_all(&prof_dir).expect("prof dir");
        let cfg_file = root.join("san_ned.yaml");

        let ned_256 = format!("m:{}", "a".repeat(254));
        assert_eq!(ned_256.len(), 256);
        let valid_yaml = format!(
            "version: 1\nprofiles: {}\nschema_cache: {}\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: /tmp/s.pem\n    key: /tmp/s.key\n    client_authority: /tmp/ca.pem\n    client_certificate: accept\n    certificate_rules:\n      - san: rfc822Name\n      - san: dNSName\n      - san: iPAddress\ncompat:\n  package_paths: [{}]\n  state_directory: {}\n  emulated_ncs_version: '6.2'\n  ned_id_profiles:\n    '{}': sros-p\n",
            root.join("profiles").display(),
            root.join("cache").display(),
            pkg_dir.display(),
            root.join("state").display(),
            ned_256,
        );
        std::fs::write(&cfg_file, valid_yaml).expect("valid yaml");
        let loaded = load_j4(&cfg_file).expect("valid san and 256-char ned_id");
        let rules = &loaded.restconf.expect("restconf").certificate_rules;
        assert_eq!(
            rules,
            &vec![
                nos_north::tls::CertificateNameRule::FirstSan(
                    nos_north::tls::PlaintextKind::Rfc822
                ),
                nos_north::tls::CertificateNameRule::FirstSan(nos_north::tls::PlaintextKind::Dns),
                nos_north::tls::CertificateNameRule::FirstSan(nos_north::tls::PlaintextKind::Ip),
            ]
        );

        let ned_257 = format!("m:{}", "a".repeat(255));
        assert_eq!(ned_257.len(), 257);
        let too_long_yaml = format!(
            "version: 1\nprofiles: {}\nschema_cache: {}\ncompat:\n  package_paths: [{}]\n  state_directory: {}\n  emulated_ncs_version: '6.2'\n  ned_id_profiles:\n    '{}': sros-p\n",
            root.join("profiles").display(),
            root.join("cache").display(),
            pkg_dir.display(),
            root.join("state").display(),
            ned_257,
        );
        std::fs::write(&cfg_file, too_long_yaml).expect("257 yaml");
        let err_len = format!(
            "{:#}",
            load_j4(&cfg_file).expect_err("257-char ned_id rejected")
        );
        assert!(err_len.contains("compat.ned_id_profiles"), "{err_len}");

        let bad_san_yaml = format!(
            "version: 1\nschema_cache: {}\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: /tmp/s.pem\n    key: /tmp/s.key\n    client_authority: /tmp/ca.pem\n    client_certificate: accept\n    certificate_rules:\n      - san: uniformResourceIdentifier\n",
            root.join("cache").display(),
        );
        std::fs::write(&cfg_file, bad_san_yaml).expect("bad san yaml");
        let err_san = format!("{:#}", load_j4(&cfg_file).expect_err("bad san rejected"));
        assert!(err_san.contains("certificate_rules.san"), "{err_san}");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cluster_redirect_writes_and_advertise_restconf_validation() {
        let root = std::env::temp_dir().join(format!(
            "nos-cfg-cluster-redir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&root).expect("tmp root");
        let cfg = root.join("cluster.yaml");

        // Default fields keep backward compatibility when omitted.
        let yaml_default = format!(
            "version: 1\nschema_cache: {}\ncluster:\n  name: ha\n  node_id: 1\n  address: 127.0.0.1:4571\n  certificate: /tmp/c.pem\n  key: /tmp/k.pem\n  authority: /tmp/ca.pem\n  pairs:\n    - id: 2\n      address: 127.0.0.1:4572\n    - id: 3\n      address: 127.0.0.1:4573\n",
            root.join("cache").display()
        );
        std::fs::write(&cfg, yaml_default).expect("write default");
        let loaded_def = load_j4(&cfg).expect("load default");
        let cl_def = loaded_def.j8.cluster.expect("cluster section");
        assert!(!cl_def.redirect_writes);
        assert_eq!(cl_def.advertise_restconf, None);
        assert!(cl_def.pairs.iter().all(|p| p.advertise_restconf.is_none()));

        // Explicit valid HTTPS origins normalize trailing slashes.
        let yaml_opt = format!(
            "version: 1\nschema_cache: {}\ncluster:\n  name: ha\n  node_id: 1\n  address: 127.0.0.1:4571\n  redirect_writes: true\n  advertise_restconf: https://nos-1.internal:8881/\n  certificate: /tmp/c.pem\n  key: /tmp/k.pem\n  authority: /tmp/ca.pem\n  pairs:\n    - id: 2\n      address: 127.0.0.1:4572\n      advertise_restconf: https://nos-2.internal:8882\n    - id: 3\n      address: 127.0.0.1:4573\n      advertise_restconf: https://172.28.55.13:8883/\n",
            root.join("cache").display()
        );
        std::fs::write(&cfg, yaml_opt).expect("write opt");
        let loaded_opt = load_j4(&cfg).expect("load opt");
        let cl_opt = loaded_opt.j8.cluster.expect("cluster section");
        assert!(cl_opt.redirect_writes);
        assert_eq!(
            cl_opt.advertise_restconf.as_deref(),
            Some("https://nos-1.internal:8881")
        );
        assert_eq!(
            cl_opt.pairs[0].advertise_restconf.as_deref(),
            Some("https://nos-2.internal:8882")
        );
        assert_eq!(
            cl_opt.pairs[1].advertise_restconf.as_deref(),
            Some("https://172.28.55.13:8883")
        );

        // Plain HTTP or path-containing advertise_restconf is rejected.
        for bad in [
            "http://nos-1.internal:8881",
            "https://nos-1.internal:8881/restconf",
            "https://user@nos-1.internal:8881",
        ] {
            assert!(validate_advertise_restconf(bad).is_err(), "{bad} must fail");
        }

        let _ = std::fs::remove_dir_all(root);
    }
}
