//! Options de démarrage et chemins utilisés par le serveur J1.

use std::env;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nos_north::commands::{GlobalOptionsJ2, separate_globals_j2};

/// Configuration des portes J4, distincte des options historiques des commandes J1 à J3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationJ4 {
    /// Configuration historique du magasin et des transactions.
    pub base: Configuration,
    /// Section RESTCONF et JSON-RPC HTTPS.
    pub restconf: Option<RestconfJ4>,
    /// Section NETCONF SSH.
    pub netconf: Option<SshJ4>,
    /// Section CLI SSH.
    pub cli: Option<SshJ4>,
    /// Limites exposées aux portes.
    pub limits: LimitsDay4,
    /// Durée du cache d'authentification en secondes.
    pub cache_duration_s: u64,
    /// Configuration facultative de l'exporteur Prometheus.
    pub metrics_j4: Option<MetricsDay4>,
    /// Autorise les profils marqués communautaires dans le registre chargé au démarrage.
    pub admit_community_profiles: bool,
    /// Niveaux de support actuellement inscrits dans le registre.
    pub profile_support_levels: std::collections::BTreeMap<String, String>,
    /// Chargement des paquets NSO et réglages du pont Python J6.
    pub compat: Option<CompatJ6>,
    /// Réglages déclaratifs du jalon J7, conservés sous forme YAML après contrôle de taille.
    pub j7: ConfigurationJ7,
    /// Réglages déclaratifs du jalon J8.
    pub j8: ConfigurationJ8,
}

/// Sections J8 validées, avec la grappe absente en mode serveur seul.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationJ8 {
    /// Configuration Raft avec TLS mutuel obligatoire.
    pub cluster: Option<ClusterJ8>,
    /// Réglages de la file durable.
    pub commit_queue: CommitQueueJ8,
    /// Budget des tâches de flotte.
    pub fleet: FleetJ8,
    /// Commande administrateur de redémarrage progressif.
    pub update: UpdateDay8,
    /// Socket local réservé au contrôle J8.
    pub server: J8Server,
}

/// Configuration déclarative d'un nœud Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterJ8 {
    /// Nom de la grappe.
    pub name: String,
    /// Identifiant local.
    pub node_id: u64,
    /// Adresse locale Raft.
    pub address: SocketAddr,
    /// Membres initiaux, hors nœud local.
    pub pairs: Vec<PairJ8>,
    /// Crée la grappe lorsque son journal n'existe pas.
    pub create: bool,
    /// Certificat X.509 local.
    pub certificate: PathBuf,
    /// Clé privée locale.
    pub key: PathBuf,
    /// Autorité de certification des pairs.
    pub authority: PathBuf,
    /// Délais Raft.
    pub timeouts: ClusterTimeoutsJ8,
}

/// Adresse d'un membre pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairJ8 {
    /// Identifiant du pair.
    pub id: u64,
    /// Adresse du pair.
    pub address: SocketAddr,
}

/// Délais Raft configurables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterTimeoutsJ8 {
    /// Intervalle de battement.
    pub heartbeat_ms: u64,
    /// Début de la plage d'élection.
    pub election_min_ms: u64,
    /// Fin de la plage d'élection.
    pub election_max_ms: u64,
    /// Délai d'écriture.
    pub write_s: u64,
}

/// Réglages par défaut de la file J8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitQueueJ8 {
    /// Active la file pour les commits sans option explicite.
    pub activated_by_default: bool,
    /// Délai entre deux tentatives.
    pub retry_delay_s: u64,
    /// Nombre maximal d'éléments traités en parallèle.
    pub parallelism: usize,
    /// Mode utilisé par défaut.
    pub default_mode: String,
    /// Politique utilisée par défaut après échec.
    pub default_error_option: String,
}

impl Default for CommitQueueJ8 {
    fn default() -> Self {
        Self {
            activated_by_default: false,
            retry_delay_s: 30,
            parallelism: 16,
            default_mode: "atomique".to_owned(),
            default_error_option: "continuer".to_owned(),
        }
    }
}

/// Budget mémoire, connexions et tâches de flotte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetJ8 {
    /// Budget mémoire maximal en Mio.
    pub max_memory_mib: u64,
    /// Connexions simultanées maximales.
    pub max_connections: usize,
    /// Tâches simultanées maximales.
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

/// Réglage de la commande administrateur de redémarrage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateDay8 {
    /// Programme d'administration, vide en mode manuel.
    pub restart_command: String,
}

/// Réglages du serveur de contrôle local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct J8Server {
    /// Chemin de la socket Unix de contrôle.
    pub control_socket: PathBuf,
}

impl Default for J8Server {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("./nos-controle.sock"),
        }
    }
}

/// Sections de démarrage J7 validées par le parseur YAML borné.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationJ7 {
    /// Politique NACM et session locale de récupération.
    pub nacm: Option<yaml_serde::Value>,
    /// Politique du journal d'audit.
    pub audit: Option<yaml_serde::Value>,
    /// Seuils et déduplication des alarmes.
    pub alarms: Option<yaml_serde::Value>,
    /// Mode de détection d'écarts en direct.
    pub direct_drifts: Option<yaml_serde::Value>,
    /// Export asynchrone vers Git.
    pub git: Option<yaml_serde::Value>,
    /// Règles de sécurité de démarrage.
    pub rules: Option<yaml_serde::Value>,
    /// Politique par défaut des vagues.
    pub waves: Option<yaml_serde::Value>,
}

/// Réglages du chargeur J6 et des processus Python séparés.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatJ6 {
    /// Dossiers et archives lus dans l'ordre donné.
    pub package_paths: Vec<PathBuf>,
    /// Dossier privé utilisé pour les archives et sockets du pont.
    pub state_directory: PathBuf,
    /// Version de NCS exposée aux paquets.
    pub emulated_ncs_version: String,
    /// Associations `space:name` vers des profils existants.
    pub ned_id_profiles: std::collections::BTreeMap<String, String>,
    /// Programme Python.
    pub command: String,
    /// Délais du pont en secondes.
    pub timeouts_s: PythonTimeoutsJ6,
    /// Limite mémoire par VM en Mio (minimum 512).
    pub memory_limit_mib: u64,
    /// Nombre de rappels simultanés par VM.
    pub simultaneous_callbacks: u32,
    /// Politique de relance.
    pub relaunch: PythonRelaunchJ6,
}

/// Délais configurables du protocole Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonTimeoutsJ6 {
    /// Délai de connexion.
    pub connection: u64,
    /// Délai d'ouverture d'une session.
    pub new_session: u64,
    /// Délai d'une requête.
    pub request: u64,
    /// Délai d'une action.
    pub action: u64,
    /// Délai d'arrêt.
    pub stopping: u64,
}

/// Réglages de relance des VM Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonRelaunchJ6 {
    /// Première attente.
    pub initial_s: u64,
    /// Attente maximale.
    pub cap_s: u64,
    /// Nombre d'échecs avant arrêt des relances.
    pub failures_before_failed: u32,
}

/// Réglages TLS du point HTTPS commun à RESTCONF et JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfJ4 {
    /// Adresse d'écoute.
    pub address: SocketAddr,
    /// Certificat X.509 du serveur.
    pub certificate: PathBuf,
    /// Clé privée TLS.
    pub key: PathBuf,
    /// Port HTTPS.
    pub port: u16,
    /// Autorité des certificats clients facultative.
    pub client_authority: Option<PathBuf>,
    /// Mode d'authentification par certificat client.
    pub client_certificate: String,
    /// Règles ordonnées qui associent un certificat client à un utilisateur.
    pub certificate_rules: Vec<nos_north::tls::CertificateNameRule>,
    /// Durée d'inactivité des sessions JSON-RPC.
    pub jsonrpc_session_timeout_s: u64,
}

/// Réglages d'une porte SSH J4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshJ4 {
    /// Adresse d'écoute.
    pub address: SocketAddr,
    /// Port SSH.
    pub port: u16,
    /// Clé privée d'hôte SSH.
    pub host_key: PathBuf,
}

/// Limites configurables du serveur J4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsDay4 {
    /// Taille maximale d'un message, en Mio.
    pub max_size_mib: usize,
    /// Nombre maximal de sessions authentifiées.
    pub sessions_max: usize,
    /// Nombre maximal de requêtes par session JSON-RPC.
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

/// Configuration facultative du point de collecte Prometheus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsDay4 {
    /// Adresse d'écoute.
    pub address: SocketAddr,
    /// TLS est exigé hors boucle locale.
    pub tls: bool,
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
    #[serde(default)]
    cache_schemas: Option<PathBuf>,
    #[serde(default)]
    profiles: Option<PathBuf>,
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
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PairYaml {
    id: u64,
    address: String,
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
            default_mode: "atomique".to_owned(),
            default_error_option: "continuer".to_owned(),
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
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct YamlServer {
    control_socket: PathBuf,
}
impl Default for YamlServer {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("./nos-controle.sock"),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatYaml {
    package_paths: Vec<PathBuf>,
    state_directory: PathBuf,
    emulated_ncs_version: String,
    #[serde(default)]
    ned_id_profiles: std::collections::BTreeMap<String, String>,
    #[serde(default = "python_default")]
    python: PythonYaml,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PythonYaml {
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
    #[serde(default)]
    #[serde(rename = "nom_hote")]
    _host_name: Option<String>,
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
}
impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_size_mib: default_size(),
            sessions_max: sessions_default(),
            jsonrpc_requests_per_session: default_requests(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthYaml {
    #[serde(default = "cache_default")]
    cache_duration_s: u64,
}
impl Default for AuthYaml {
    fn default() -> Self {
        Self {
            cache_duration_s: cache_default(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlMetrics {
    address: String,
    #[serde(default)]
    tls: bool,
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
    "non".to_owned()
}
fn admit_community_defaults() -> bool {
    true
}

/// Lit une configuration YAML J4 bornée, développe `${VARIABLE}` et refuse les clés inconnues.
pub fn load_j4(path: &Path) -> Result<ConfigurationJ4> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("ouverture de la configuration {}", path.display()))?;
    if file
        .metadata()
        .with_context(|| format!("taille de la configuration {}", path.display()))?
        .len()
        > 1_048_576
    {
        bail!(
            "configuration {} trop volumineuse (maximum 1 Mio)",
            path.display()
        );
    }
    let mut content = Vec::new();
    file
        .take(1_048_577)
        .read_to_end(&mut content)
        .with_context(|| format!("lecture de la configuration {}", path.display()))?;
    if content.len() > 1_048_576 {
        bail!(
            "configuration {} trop volumineuse (maximum 1 Mio)",
            path.display()
        );
    }
    let text = std::str::from_utf8(&content).context("configuration non UTF-8")?;
    let text = expand_variables(text)?;
    let raw: DocumentJ4 = yaml_serde::from_str(&text)
        .with_context(|| format!("analyse YAML de {}", path.display()))?;
    if raw.version != 1 {
        bail!("configuration {} : version doit être 1", path.display());
    }
    let cluster = raw
        .cluster
        .map(|g| -> Result<ClusterJ8> {
            let address = g
                .address
                .parse::<SocketAddr>()
                .context("grappe.adresse doit être IP:port")?;
            if g.name.is_empty()
                || g.name.len() > 128
                || g.node_id == 0
                || g.pairs.len() < 2
                || g.pairs.len() > 4
            {
                bail!("grappe : nom, identifiant ou nombre de pairs hors limites");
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
                        .context("grappe.pairs.adresse doit être IP:port")?;
                    if p.id == 0 || !ids.insert(p.id) || !addresses.insert(pair_address) {
                        bail!("grappe.pairs contient un identifiant ou une adresse dupliqués");
                    }
                    Ok(PairJ8 {
                        id: p.id,
                        address: pair_address,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if g.timeouts.heartbeat_ms == 0
                || g.timeouts.election_min_ms <= g.timeouts.heartbeat_ms
                || g.timeouts.election_max_ms < g.timeouts.election_min_ms
                || g.timeouts.write_s == 0
            {
                bail!("grappe.delais est invalide");
            }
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
            })
        })
        .transpose()?;
    if raw.commit_queue.retry_delay_s == 0
        || raw.commit_queue.parallelism == 0
        || !["atomique", "non-atomique"].contains(&raw.commit_queue.default_mode.as_str())
        || !["continuer", "retour", "arret"]
            .contains(&raw.commit_queue.default_error_option.as_str())
    {
        bail!("file_commits : réglages invalides");
    }
    if raw.fleet.max_memory_mib == 0
        || raw.fleet.max_memory_mib > 544
        || raw.fleet.max_connections == 0
        || raw.fleet.max_parallelism == 0
    {
        bail!(
            "flotte : budget hors bornes (mémoire 1..544 Mio, connexions et parallélisme positifs)"
        );
    }
    if raw.server.control_socket.as_os_str().is_empty() {
        bail!("serveur.socket_controle ne peut pas être vide");
    }
    let parse_address = |text: &str, listener: &str| -> Result<SocketAddr> {
        let ip = text
            .parse::<std::net::IpAddr>()
            .with_context(|| format!("{listener}.adresse doit être une adresse IP"))?;
        Ok(SocketAddr::new(ip, 0))
    };
    let restconf = raw.listeners.restconf.map(|c| -> Result<RestconfJ4> {
        let address = parse_address(&c.address, "portes.restconf")?;
        let cert = c.certificate.ok_or_else(|| anyhow::anyhow!("portes.restconf.certificat est obligatoire : HTTPS ne peut pas démarrer en clair"))?;
        let key = c.key.ok_or_else(|| anyhow::anyhow!("portes.restconf.cle est obligatoire : HTTPS ne peut pas démarrer en clair"))?;
        if !["exiger", "accepter", "non"].contains(&c.client_certificate.as_str()) { bail!("portes.restconf.certificat_client doit valoir exiger, accepter ou non"); }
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
                        bail!("règle de certificat : empreinte SHA256 ou utilisateur invalide");
                    }
                    Ok(nos_north::tls::CertificateNameRule::Fingerprint { fingerprint_hex, name })
                }
                (None, None, Some(true), None) => Ok(nos_north::tls::CertificateNameRule::CommonName),
                (None, None, None, Some(san)) => {
                    let kind = match san.as_str() {
                        "rfc822Name" => nos_north::tls::PlaintextKind::Rfc822,
                        "dNSName" => nos_north::tls::PlaintextKind::Dns,
                        "iPAddress" => nos_north::tls::PlaintextKind::Ip,
                        _ => bail!("regles_certificat.san doit être rfc822Name, dNSName ou iPAddress"),
                    };
                    Ok(nos_north::tls::CertificateNameRule::FirstSan(kind))
                }
                _ => bail!("chaque regle_certificat doit définir exactement une règle reconnue"),
            })
            .collect::<Result<Vec<_>>>()?;
        if c.client_certificate != "non" && c.client_authority.is_none() {
            bail!("portes.restconf.autorite_clients est obligatoire si les certificats clients sont activés");
        }
        if c.client_authority.is_some() && certificate_rules.is_empty() {
            bail!("portes.restconf.regles_certificat est obligatoire avec une autorité cliente");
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
            let address = parse_address(&c.address, "portes.netconf")?;
            let host_key = c.host_key.ok_or_else(|| {
                anyhow::anyhow!("portes.netconf.cle_hote est obligatoire pour SSH")
            })?;
            Ok(SshJ4 {
                address: SocketAddr::new(address.ip(), c.port),
                port: c.port,
                host_key: host_key.into(),
            })
        })
        .transpose()?;
    let cli = raw
        .listeners
        .cli
        .map(|c| -> Result<SshJ4> {
            let address = parse_address(&c.address, "portes.cli")?;
            let host_key = c
                .host_key
                .ok_or_else(|| anyhow::anyhow!("portes.cli.cle_hote est obligatoire pour SSH"))?;
            Ok(SshJ4 {
                address: SocketAddr::new(address.ip(), c.port),
                port: c.port,
                host_key: host_key.into(),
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
            "limites : valeurs hors bornes (taille 1..1024 Mio, sessions 1..1000000, requêtes > 0)"
        );
    }
    let metrics_j4 = raw
        .metrics
        .map(|m| -> Result<MetricsDay4> {
            let address = m
                .address
                .parse::<SocketAddr>()
                .context("metriques.adresse doit être adresse IP:port")?;
            if !address.ip().is_loopback() && !m.tls {
                bail!("metriques.tls doit être true hors boucle locale");
            }
            Ok(MetricsDay4 {
                address,
                tls: m.tls,
            })
        })
        .transpose()?;
    let mut base = Configuration::default();
    base.data = raw
        .data
        .or_else(|| env::var_os("NOS_DONNEES").map(PathBuf::from))
        .unwrap_or(base.data);
    base.profiles = raw
        .profiles
        .or_else(|| env::var_os("NOS_PROFILS").map(PathBuf::from))
        .unwrap_or(base.profiles);
    let profiles_registry_explicit = raw.profile_registry.is_some();
    let profile_registry = raw
        .profile_registry
        .unwrap_or_else(|| base.profiles.join("registre.yaml"));
    let profile_support_levels = if profiles_registry_explicit || profile_registry.is_file() {
        load_profile_registry_levels(&profile_registry)?
    } else {
        std::collections::BTreeMap::new()
    };
    if raw.admit_community_profiles {
        tracing::warn!(
            "admission des profils communautaires activée ; leur niveau de support reste visible"
        );
    }
    let compat = raw.compat.map(|c| -> Result<CompatJ6> {
        if c.package_paths.is_empty() {
            bail!("compat.chemins_paquets doit contenir au moins un chemin");
        }
        for path in &c.package_paths {
            if !path.exists() {
                bail!("compat.chemins_paquets : chemin introuvable {}", path.display());
            }
            let metadata = std::fs::symlink_metadata(path)
                .with_context(|| format!("lecture du chemin de paquet {}", path.display()))?;
            if !(metadata.is_dir() || metadata.is_file()) {
                bail!("compat.chemins_paquets : type de fichier interdit {}", path.display());
            }
        }
        let version_ok = !c.emulated_ncs_version.is_empty()
            && c.emulated_ncs_version.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !version_ok { bail!("compat.version_ncs_emulee doit être une version numérique séparée par des points"); }
        if c.state_directory.as_os_str().is_empty() { bail!("compat.repertoire_etat ne peut pas être vide"); }
        for (ned, profile) in &c.ned_id_profiles {
            if !ned.contains(':') || ned.len() > 256 { bail!("compat.ned_id_profils contient une identité NED invalide"); }
            if profile.is_empty() || !base.profiles.join(profile).is_dir() {
                bail!("compat.ned_id_profils référence un profil inconnu : {profile}");
            }
        }
        let d = &c.python.timeouts_s;
        if [d.connection, d.new_session, d.request, d.action, d.stopping].contains(&0) {
            bail!("compat.python.delais_s : chaque délai doit être supérieur à zéro");
        }
        if c.python.memory_limit_mib < 512 || c.python.simultaneous_callbacks == 0
            || c.python.relaunch.initial_s == 0 || c.python.relaunch.cap_s == 0
            || c.python.relaunch.failures_before_failed == 0 {
            bail!("compat.python : mémoire, rappels et relance hors bornes");
        }
        if c.python.command.is_empty() || c.python.command.len() > 256 || c.python.command.contains('\0') {
            bail!("compat.python.commande est vide ou invalide");
        }
        Ok(CompatJ6 {
            package_paths: c.package_paths,
            state_directory: c.state_directory,
            emulated_ncs_version: c.emulated_ncs_version,
            ned_id_profiles: c.ned_id_profiles,
            command: c.python.command,
            timeouts_s: PythonTimeoutsJ6 { connection: d.connection, new_session: d.new_session, request: d.request, action: d.action, stopping: d.stopping },
            memory_limit_mib: c.python.memory_limit_mib,
            simultaneous_callbacks: c.python.simultaneous_callbacks,
            relaunch: PythonRelaunchJ6 { initial_s: c.python.relaunch.initial_s, cap_s: c.python.relaunch.cap_s, failures_before_failed: c.python.relaunch.failures_before_failed },
        })
    }).transpose()?;
    base.cache_schemas = raw
        .cache_schemas
        .or_else(|| env::var_os("NOS_CACHE_SCHEMAS").map(PathBuf::from))
        .unwrap_or(cache_default_setting(&mut |name| env::var_os(name))?);
    verify_cache_outside_repository(&base.cache_schemas)?;
    base.transactions = ServerSettings::default();
    Ok(ConfigurationJ4 {
        base,
        restconf,
        netconf,
        cli,
        limits: LimitsDay4 {
            max_size_mib: raw.limits.max_size_mib,
            sessions_max: raw.limits.sessions_max,
            jsonrpc_requests_per_session: raw.limits.jsonrpc_requests_per_session,
        },
        cache_duration_s: raw.authentication.cache_duration_s,
        metrics_j4,
        admit_community_profiles: raw.admit_community_profiles,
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
            server: J8Server {
                control_socket: raw.server.control_socket,
            },
        },
    })
}

pub(crate) fn load_profile_registry_levels(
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
        .with_context(|| format!("ouverture du registre de profils {}", path.display()))?;
    if file.metadata()?.len() > 1_048_576 {
        bail!(
            "registre de profils {} trop volumineux (maximum 1 Mio)",
            path.display()
        );
    }
    let mut content = Vec::new();
    file.take(1_048_577).read_to_end(&mut content)?;
    if content.len() > 1_048_576 {
        bail!(
            "registre de profils {} trop volumineux (maximum 1 Mio)",
            path.display()
        );
    }
    let registry: Registry = yaml_serde::from_slice(&content)
        .with_context(|| format!("analyse du registre de profils {}", path.display()))?;
    if registry.version_format != 1 {
        bail!(
            "registre de profils {} : version_format doit être 1",
            path.display()
        );
    }
    if registry
        .profiles
        .keys()
        .any(|name| name.is_empty() || name.len() > 128)
    {
        bail!(
            "registre de profils {} : nom de profil vide ou trop long",
            path.display()
        );
    }
    if registry.profiles.values().any(|profile| {
        !["communautaire", "simulateur", "certifie"].contains(&profile.level.as_str())
    }) {
        bail!(
            "registre de profils {} : niveau de support invalide",
            path.display()
        );
    }
    Ok(registry
        .profiles
        .into_iter()
        .map(|(name, profile)| (name, profile.level))
        .collect())
}

fn expand_variables(text: &str) -> Result<String> {
    let mut outcome = String::with_capacity(text.len());
    let mut remaining = text;
    while let Some(start) = remaining.find("${") {
        outcome.push_str(&remaining[..start]);
        let after = &remaining[start + 2..];
        let end = after.find('}').ok_or_else(|| {
            anyhow::anyhow!("variable ${{...}} non terminée dans la configuration")
        })?;
        let name = &after[..end];
        if name.is_empty()
            || name.len() > 128
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("nom de variable d'environnement invalide dans la configuration");
        }
        let value = env::var(name)
            .with_context(|| format!("variable d'environnement {name} absente ou non UTF-8"))?;
        if value.contains(['\n', '\r']) {
            bail!("la variable d'environnement {name} contient un retour à la ligne");
        }
        if outcome.len().saturating_add(value.len()) > 4_194_304 {
            bail!("configuration développée supérieure à 4 Mio");
        }
        outcome.push_str(&value);
        if outcome.len() > 4_194_304 {
            bail!("configuration développée supérieure à 4 Mio");
        }
        remaining = &after[end + 1..];
    }
    outcome.push_str(remaining);
    if outcome.len() > 4_194_304 {
        bail!("configuration développée supérieure à 4 Mio");
    }
    Ok(outcome)
}

/// Chemins effectifs du serveur après application des options et variables d'environnement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Répertoire du magasin NOS.
    pub data: PathBuf,
    /// Cache des modèles YANG, obligatoirement extérieur au dépôt.
    pub cache_schemas: PathBuf,
    /// Répertoire contenant les profils d'équipement.
    pub profiles: PathBuf,
    /// Délais et parallélisme appliqués aux transactions J2.
    pub transactions: ServerSettings,
    /// Endpoint OTLP configuré, réservé pour l'export lorsqu'un SDK est disponible.
    pub otlp: Option<String>,
    /// Adresse locale du serveur Prometheus demandé.
    pub metrics: Option<SocketAddr>,
    /// Destination Prometheus textfile.
    pub file_metrics: Option<PathBuf>,
    /// Dossier de paquets NSO chargé au démarrage.
    pub packages: Option<PathBuf>,
    /// Fichier du substitut déclaratif chargé au démarrage.
    pub substitute: Option<PathBuf>,
}

/// Réglages J2 résolus avec la priorité option, variable d'environnement, défaut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSettings {
    /// Délai de préparation par équipement.
    pub prepare_timeout: Duration,
    /// Délai de décision.
    pub decision_timeout: Duration,
    /// Délai de confirmation.
    pub confirmation_timeout: Duration,
    /// Nombre maximal de préparations simultanées.
    pub parallelism: usize,
    /// Délai d'acquisition des verrous.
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
            substitute: None,
        }
    }
}

/// Analyse les arguments globaux et résout chaque dossier selon option, variable, défaut.
///
/// Entrée : `args`, les arguments de la ligne de commande (sans le nom du binaire).
/// Sortie : la [`Configuration`] résolue et la tranche des arguments restants (la commande).
/// Erreurs : option globale mal formée ou dossier `--cache-schemas` situé à l'intérieur du dépôt git.
///
/// ```no_run
/// use nos_server::config::do_load;
///
/// let args = vec!["--donnees".to_owned(), "/tmp/nos-d".to_owned(), "aide".to_owned()];
/// let Ok((cfg, remains)) = do_load(&args) else { return; };
/// assert_eq!(remains, &["help".to_owned()]);
/// ```
pub fn do_load(args: &[String]) -> Result<(Configuration, &[String])> {
    let (globals, remains) = separate_globals_j2(args).context("analyse des options globales J2")?;
    let configuration = from_globals(&globals, |name| env::var_os(name))?;
    Ok((configuration, remains))
}

/// Analyse les options globales J2, y compris les réglages d'observabilité propres au serveur.
pub fn load_j2(args: &[String]) -> Result<(Configuration, Vec<String>)> {
    let mut j2_globals = Vec::new();
    let mut base_globals = Vec::new();
    let mut command = Vec::new();
    let mut cli_metrics = None;
    let mut otlp_cli = None;
    let mut packages_cli = None;
    let mut substitute_cli = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--metriques"
            | "--otlp"
            | "--delai-preparation"
            | "--delai-decision"
            | "--delai-confirmation"
            | "--delai-verrou"
            | "--parallelisme"
            | "--metriques-fichier"
            | "--paquets"
            | "--substitut"
            | "--config"
            | "--donnees"
            | "--cache-schemas"
            | "--profils" => {
                let option = args[i].as_str();
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("l'option {option} attend une valeur"))?;
                if value.starts_with("--") {
                    anyhow::bail!("l'option {option} attend une valeur");
                }
                if option == "--metriques" {
                    if cli_metrics.is_some() {
                        anyhow::bail!("l'option --metriques est donnée deux fois");
                    }
                    cli_metrics = Some(
                        value
                            .parse::<SocketAddr>()
                            .with_context(|| "--metriques attend une adresse IP:port")?,
                    );
                } else if option == "--otlp" {
                    if otlp_cli.is_some() {
                        anyhow::bail!("l'option --otlp est donnée deux fois");
                    }
                    verify_otlp_url(value)?;
                    otlp_cli = Some(value.clone());
                } else if option == "--paquets" {
                    if packages_cli.replace(PathBuf::from(value)).is_some() {
                        anyhow::bail!("l'option --paquets est donnée deux fois");
                    }
                } else if option == "--substitut" {
                    if substitute_cli.replace(PathBuf::from(value)).is_some() {
                        anyhow::bail!("l'option --substitut est donnée deux fois");
                    }
                } else if matches!(
                    option,
                    "--config" | "--donnees" | "--cache-schemas" | "--profils"
                ) {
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
        separate_globals_j2(&j2_globals).context("analyse des options globales J2")?;
    let mut configuration = from_globals(&globals, |name| env::var_os(name))?;
    if let Some(address) = cli_metrics {
        configuration.metrics = Some(verify_local_address(address)?);
    }
    if let Some(endpoint) = otlp_cli {
        configuration.otlp = Some(endpoint);
    }
    configuration.packages = packages_cli.or_else(|| env::var_os("NOS_PAQUETS").map(PathBuf::from));
    configuration.substitute = substitute_cli.or_else(|| {
        env::var_os("NOS_SUBSTITUT").map(PathBuf::from).or_else(|| {
            (configuration.packages.is_some())
                .then(find_substitute_example)
                .flatten()
        })
    });
    if let Some(folder) = configuration.packages.as_deref() {
        let metadata = std::fs::metadata(folder)
            .with_context(|| format!("lecture du dossier --paquets {}", folder.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--paquets doit désigner un dossier : {}", folder.display());
        }
        std::fs::read_dir(folder)
            .with_context(|| format!("dossier --paquets illisible : {}", folder.display()))?;
    }
    Ok((configuration, remains.to_vec()))
}

fn from_globals<F>(globals: &GlobalOptionsJ2, mut variable: F) -> Result<Configuration>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let data = choose(
        &globals.base.data,
        variable("NOS_DONNEES"),
        "./nos-donnees",
    );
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
                .context("NOS_METRIQUES doit être une adresse IP:port")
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
        substitute: find_substitute_example(),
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
        bail!("endpoint OTLP invalide « {value} » : http:// ou https:// attendu")
    }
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
        .with_context(|| format!("{name} doit être un entier de secondes"))?;
    if seconds == 0 {
        bail!("{name} doit être supérieur à zéro");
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
        .with_context(|| format!("{name} doit être un entier de 1 à 1024"))?;
    if !(1..=1024).contains(&n) {
        bail!("{name} doit être un entier de 1 à 1024");
    }
    Ok(n)
}

fn verify_local_address(address: SocketAddr) -> Result<SocketAddr> {
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        bail!(
            "adresse de métriques refusée : seule une adresse locale (127.0.0.1 ou ::1) est autorisée en J2"
        )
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
    bail!("impossible de choisir le cache des schémas : XDG_CACHE_HOME et HOME ne sont pas définis")
}

/// Refuse un cache de schémas situé dans le dépôt courant.
pub fn verify_cache_outside_repository(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    for folder in absolute.ancestors() {
        if folder.join(".git").exists() && folder.join("crates").is_dir() {
            bail!(
                "cache de schémas refusé dans le dépôt git {} : choisir un dossier extérieur",
                folder.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_j7_accepted_and_preserves_operational_sections() {
        let document: DocumentJ4 = yaml_serde::from_str(
            "version: 1\nnacm: {enable_nacm: true}\naudit: {page_max: 1000}\nalarms: {historique_max: 50}\ndirect_drifts: {source_preferee: yang-push}\ngit: {branche: main}\nrules: {actives: true}\nwaves: {strategie: canari}\n",
        )
        .expect("sections J7 valides");
        assert!(document.nacm.is_some());
        assert!(document.audit.is_some());
        assert!(document.alarms.is_some());
        assert!(document.direct_drifts.is_some());
        assert!(document.git.is_some());
        assert!(document.rules.is_some());
        assert!(document.waves.is_some());
    }

    // exigence: NSO-PYAPI-DELAI-01
    #[test]
    fn compat_deserialise_les_defauts_documentes_et_refuse_les_clés_inconnues() {
        let document: CompatYaml = yaml_serde::from_str(
            "package_paths: [/tmp/paquets]\nstate_directory: /tmp/etat\nemulated_ncs_version: '6.1.21'\n",
        ).expect("compat minimal valide");
        assert_eq!(document.python.timeouts_s.request, 120);
        assert_eq!(document.python.memory_limit_mib, 1024);
        assert_eq!(document.python.relaunch.failures_before_failed, 5);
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

    // exigence: BRIEF-TEST-1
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
        .expect("configuration valide");
        assert_eq!(config.data, PathBuf::from("option-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/option-cache"));
        assert_eq!(config.profiles, PathBuf::from("option-profils"));
        assert_eq!(
            config.transactions.prepare_timeout,
            Duration::from_secs(3)
        );
        assert_eq!(config.transactions.decision_timeout, Duration::from_secs(13));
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
        .expect("variables valides");
        assert_eq!(config.data, PathBuf::from("env-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/cache"));
        assert_eq!(config.profiles, PathBuf::from("env-profils"));
        assert_eq!(
            config.transactions.prepare_timeout,
            Duration::from_secs(7)
        );
        assert_eq!(config.transactions.decision_timeout, Duration::from_secs(70));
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
        .expect("défauts valides");
        assert_eq!(config.data, PathBuf::from("./nos-donnees"));
        assert_eq!(config.profiles, PathBuf::from("./profils"));
        assert_eq!(
            config.transactions.prepare_timeout,
            Duration::from_secs(30)
        );
        assert_eq!(config.transactions.decision_timeout, Duration::from_secs(120));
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

    // exigence: BRIEF-TEST-1
    #[test]
    fn cache_in_repository_refused() {
        let base = env::current_dir().expect("répertoire courant");
        let error = verify_cache_outside_repository(&base.join("crates/nos-yang"))
            .expect_err("cache sous dépôt refusé");
        assert!(error.to_string().contains("dépôt git"));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn metrics_address_limited_to_loopback() {
        assert!(verify_local_address("127.0.0.1:0".parse().expect("adresse valide")).is_ok());
        assert!(verify_local_address("[::1]:9464".parse().expect("adresse valide")).is_ok());
        assert!(verify_local_address("0.0.0.0:9464".parse().expect("adresse valide")).is_err());
        assert!(
            verify_local_address("192.0.2.1:9464".parse().expect("adresse valide")).is_err()
        );
    }

    // exigence: BRIEF-TECH-15
    #[test]
    fn endpoint_otlp_invalid_quotes_value() {
        let error = verify_otlp_url("pas-une-url").expect_err("URL invalide refusée");
        assert!(error.to_string().contains("pas-une-url"));
    }

    #[test]
    fn options_packages_substitute_and_settings_errors_covered() {
        let folder_test =
            std::env::temp_dir().join(format!("nos-config-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder_test);
        std::fs::create_dir_all(folder_test.join("pkgs")).expect("dossier paquets créé");
        let args = [
            "--paquets",
            folder_test.join("pkgs").to_str().expect("chemin UTF-8"),
            "--substitut",
            "s.yaml",
            "--donnees",
            "db",
            "service",
            "lister",
        ]
        .map(str::to_owned);
        let (config, command) = load_j2(&args).expect("options J3 analysées");
        assert_eq!(config.packages, Some(folder_test.join("pkgs")));
        assert_eq!(config.substitute, Some(PathBuf::from("s.yaml")));
        assert_eq!(config.data, PathBuf::from("db"));
        assert_eq!(command, vec!["service", "lister"]);
        for args in [
            vec!["--paquets".to_owned()],
            vec![
                "--paquets".to_owned(),
                "a".to_owned(),
                "--paquets".to_owned(),
                "b".to_owned(),
            ],
            vec![
                "--substitut".to_owned(),
                "a".to_owned(),
                "--substitut".to_owned(),
                "b".to_owned(),
            ],
            vec!["--donnees".to_owned(), "--profils".to_owned()],
            vec![
                "--metriques".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--metriques".to_owned(),
                "127.0.0.1:1".to_owned(),
            ],
            vec!["--metriques".to_owned(), "0.0.0.0:9464".to_owned()],
        ] {
            assert!(load_j2(&args).is_err());
        }
        assert!(
            load_j2(&[
                String::from("--paquets"),
                folder_test.join("absent").to_string_lossy().into_owned(),
            ])
            .is_err()
        );
        let file = folder_test.join("pas-un-dossier");
        std::fs::write(&file, "contenu").expect("fichier temporaire créé");
        assert!(
            load_j2(&[
                String::from("--paquets"),
                file.to_string_lossy().into_owned()
            ])
            .is_err()
        );
        let (avec_j2, _) = load_j2(&[
            String::from("--parallelisme"),
            String::from("3"),
            String::from("service"),
            String::from("lister"),
        ])
        .expect("option J2 transmise au parseur global");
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
                from_globals(&globals, env_map(&[(name, value), ("HOME", "/tmp/home")]))
                    .is_err()
            );
        }
        assert!(cache_default_setting(&mut env_map(&[])).is_err());
        assert_eq!(
            cache_default_setting(&mut env_map(&[("XDG_CACHE_HOME", "/cache")])).expect("XDG accepté"),
            PathBuf::from("/cache/nos/schemas")
        );
        assert!(otlp_endpoint(Some("file:///secret".into())).is_err());
        assert_eq!(
            otlp_endpoint(Some("https://collector.example".into()))
                .expect("URL https acceptée")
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
        let root =
            std::env::temp_dir().join(format!("nos-config-charger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dossier temporaire créé");
        let args = [
            "--donnees".to_owned(),
            root.join("donnees").to_string_lossy().into_owned(),
            "--cache-schemas".to_owned(),
            root.join("cache").to_string_lossy().into_owned(),
            "--profils".to_owned(),
            "profils".to_owned(),
            "service".to_owned(),
            "lister".to_owned(),
        ];
        let (configuration, remains) = do_load(&args).expect("options globales valides");
        assert_eq!(configuration.data, root.join("donnees"));
        assert_eq!(remains, &["service".to_owned(), "lister".to_owned()]);
        assert!(do_load(&["--delai-verrou".to_owned(), "invalide".to_owned()]).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_j4_applies_default_ports_and_expands_variables() {
        let path = env::temp_dir().join(format!("nos-j4-config-{}.yaml", std::process::id()));
        let yaml = "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: ${HOME}/serveur.pem\n    key: ${HOME}/serveur.cle\n  netconf:\n    address: 127.0.0.1\n    host_key: ${HOME}/hote.cle\n  cli:\n    address: 127.0.0.1\n    host_key: ${HOME}/hote.cle\n";
        std::fs::write(&path, yaml).expect("configuration temporaire écrite");
        let configuration = load_j4(&path).expect("configuration J4 valide");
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
            PathBuf::from(env::var("HOME").expect("HOME présent")).join("serveur.pem")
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
            std::fs::write(&path, yaml).expect("configuration temporaire écrite");
            assert!(load_j4(&path).is_err());
        }
        let _ = std::fs::remove_file(path);
        assert!(expand_variables("${NOS_WP423_VARIABLE_ABSENTE}").is_err());
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registry_j5_loads_levels_and_refuses_unknown_versions() {
        let folder = env::temp_dir().join(format!("nos-registre-j5-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("dossier de registre créé");
        let path = folder.join("registre.yaml");
        std::fs::write(
            &path,
            "version_format: 1\nprofiles:\n  arista-eos:\n    level: simulateur\n    version_kit: '1'\n  profil-local:\n    level: communautaire\n",
        )
        .expect("registre de conformité écrit");
        let levels = load_profile_registry_levels(&path).expect("registre valide lu");
        assert_eq!(
            levels.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            levels.get("profil-local").map(String::as_str),
            Some("communautaire")
        );

        std::fs::write(&path, "version_format: 2\nprofiles: {}\n")
            .expect("registre invalide écrit");
        assert!(load_profile_registry_levels(&path).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn registry_j5_accepts_its_bounded_max_size() {
        let folder = env::temp_dir().join(format!("nos-registre-max-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("dossier de registre créé");
        let path = folder.join("registre.yaml");
        let mut yaml = String::from(
            "version_format: 1\nprofiles:\n  arista-eos:\n    level: simulateur\n    version_kit: '0.0.0'\n",
        );
        yaml.push('#');
        yaml.extend(std::iter::repeat_n('x', 1_048_576 - yaml.len()));
        std::fs::write(&path, &yaml).expect("registre maximal écrit");

        let start = std::time::Instant::now();
        let levels = load_profile_registry_levels(&path).expect("registre maximal chargé");
        eprintln!("registre de 1048576 octets chargé en {:?}", start.elapsed());
        assert_eq!(
            levels.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            std::fs::metadata(&path).expect("métadonnées lues").len(),
            1_048_576
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn config_j8_default_values() {
        let path = env::temp_dir().join(format!("nos-j8-defauts-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\n").expect("configuration écrite");
        let configuration = load_j4(&path).expect("configuration J8 par défaut");
        assert_eq!(configuration.j8.fleet.max_memory_mib, 512);
        assert_eq!(configuration.j8.commit_queue.parallelism, 16);
        assert!(configuration.j8.cluster.is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_refuses_tls_deactivated() {
        let path = env::temp_dir().join(format!("nos-j8-tls-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\ncluster: {tls: false}\n")
            .expect("configuration écrite");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_refuses_unknown_key() {
        let path = env::temp_dir().join(format!("nos-j8-cle-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\ncluster: {mot_de_passe: secret}\n")
            .expect("configuration écrite");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_j8_secrets_never_in_file() {
        let path = env::temp_dir().join(format!("nos-j8-secret-{}.yaml", std::process::id()));
        std::fs::write(&path, "version: 1\nserver: {mot_de_passe: secret}\n")
            .expect("configuration écrite");
        assert!(load_j4(&path).is_err());
        let _ = std::fs::remove_file(path);
    }
}
