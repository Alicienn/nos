//! Options de démarrage et chemins utilisés par le serveur J1.

use std::env;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nos_north::commandes::{OptionsGlobalesJ2, separer_globales_j2};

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
    pub limites: LimitesJ4,
    /// Durée du cache d'authentification en secondes.
    pub duree_cache_s: u64,
    /// Configuration facultative de l'exporteur Prometheus.
    pub metriques_j4: Option<MetriquesJ4>,
    /// Autorise les profils marqués communautaires dans le registre chargé au démarrage.
    pub admettre_profils_communautaires: bool,
    /// Niveaux de support actuellement inscrits dans le registre.
    pub niveaux_support_profils: std::collections::BTreeMap<String, String>,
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
    pub grappe: Option<GrappeJ8>,
    /// Réglages de la file durable.
    pub file_commits: FileCommitsJ8,
    /// Budget des tâches de flotte.
    pub flotte: FlotteJ8,
    /// Commande administrateur de redémarrage progressif.
    pub mise_a_jour: MiseAJourJ8,
    /// Socket local réservé au contrôle J8.
    pub serveur: ServeurJ8,
}

/// Configuration déclarative d'un nœud Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrappeJ8 {
    /// Nom de la grappe.
    pub nom: String,
    /// Identifiant local.
    pub id_noeud: u64,
    /// Adresse locale Raft.
    pub adresse: SocketAddr,
    /// Membres initiaux, hors nœud local.
    pub pairs: Vec<PairJ8>,
    /// Crée la grappe lorsque son journal n'existe pas.
    pub creer: bool,
    /// Certificat X.509 local.
    pub certificat: PathBuf,
    /// Clé privée locale.
    pub cle: PathBuf,
    /// Autorité de certification des pairs.
    pub autorite: PathBuf,
    /// Délais Raft.
    pub delais: DelaisGrappeJ8,
}

/// Adresse d'un membre pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairJ8 {
    /// Identifiant du pair.
    pub id: u64,
    /// Adresse du pair.
    pub adresse: SocketAddr,
}

/// Délais Raft configurables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelaisGrappeJ8 {
    /// Intervalle de battement.
    pub battement_ms: u64,
    /// Début de la plage d'élection.
    pub election_min_ms: u64,
    /// Fin de la plage d'élection.
    pub election_max_ms: u64,
    /// Délai d'écriture.
    pub ecriture_s: u64,
}

/// Réglages par défaut de la file J8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCommitsJ8 {
    /// Active la file pour les commits sans option explicite.
    pub activee_par_defaut: bool,
    /// Délai entre deux tentatives.
    pub delai_nouvel_essai_s: u64,
    /// Nombre maximal d'éléments traités en parallèle.
    pub parallelisme: usize,
    /// Mode utilisé par défaut.
    pub mode_par_defaut: String,
    /// Politique utilisée par défaut après échec.
    pub option_erreur_par_defaut: String,
}

impl Default for FileCommitsJ8 {
    fn default() -> Self {
        Self {
            activee_par_defaut: false,
            delai_nouvel_essai_s: 30,
            parallelisme: 16,
            mode_par_defaut: "atomique".to_owned(),
            option_erreur_par_defaut: "continuer".to_owned(),
        }
    }
}

/// Budget mémoire, connexions et tâches de flotte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlotteJ8 {
    /// Budget mémoire maximal en Mio.
    pub memoire_max_mio: u64,
    /// Connexions simultanées maximales.
    pub connexions_max: usize,
    /// Tâches simultanées maximales.
    pub parallelisme_max: usize,
}

impl Default for FlotteJ8 {
    fn default() -> Self {
        Self {
            memoire_max_mio: 512,
            connexions_max: 256,
            parallelisme_max: 64,
        }
    }
}

/// Réglage de la commande administrateur de redémarrage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MiseAJourJ8 {
    /// Programme d'administration, vide en mode manuel.
    pub commande_redemarrage: String,
}

/// Réglages du serveur de contrôle local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeurJ8 {
    /// Chemin de la socket Unix de contrôle.
    pub socket_controle: PathBuf,
}

impl Default for ServeurJ8 {
    fn default() -> Self {
        Self {
            socket_controle: PathBuf::from("./nos-controle.sock"),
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
    pub alarmes: Option<yaml_serde::Value>,
    /// Mode de détection d'écarts en direct.
    pub ecarts_direct: Option<yaml_serde::Value>,
    /// Export asynchrone vers Git.
    pub git: Option<yaml_serde::Value>,
    /// Règles de sécurité de démarrage.
    pub regles: Option<yaml_serde::Value>,
    /// Politique par défaut des vagues.
    pub vagues: Option<yaml_serde::Value>,
}

/// Réglages du chargeur J6 et des processus Python séparés.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatJ6 {
    /// Dossiers et archives lus dans l'ordre donné.
    pub chemins_paquets: Vec<PathBuf>,
    /// Dossier privé utilisé pour les archives et sockets du pont.
    pub repertoire_etat: PathBuf,
    /// Version de NCS exposée aux paquets.
    pub version_ncs_emulee: String,
    /// Associations `espace:nom` vers des profils existants.
    pub ned_id_profils: std::collections::BTreeMap<String, String>,
    /// Programme Python.
    pub commande: String,
    /// Délais du pont en secondes.
    pub delais_s: DelaisPythonJ6,
    /// Limite mémoire par VM en Mio (minimum 512).
    pub limite_memoire_mio: u64,
    /// Nombre de rappels simultanés par VM.
    pub rappels_simultanes: u32,
    /// Politique de relance.
    pub relance: RelancePythonJ6,
}

/// Délais configurables du protocole Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelaisPythonJ6 {
    /// Délai de connexion.
    pub connexion: u64,
    /// Délai d'ouverture d'une session.
    pub nouvelle_session: u64,
    /// Délai d'une requête.
    pub requete: u64,
    /// Délai d'une action.
    pub action: u64,
    /// Délai d'arrêt.
    pub arret: u64,
}

/// Réglages de relance des VM Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelancePythonJ6 {
    /// Première attente.
    pub initiale_s: u64,
    /// Attente maximale.
    pub plafond_s: u64,
    /// Nombre d'échecs avant arrêt des relances.
    pub echecs_avant_en_echec: u32,
}

/// Réglages TLS du point HTTPS commun à RESTCONF et JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfJ4 {
    /// Adresse d'écoute.
    pub adresse: SocketAddr,
    /// Certificat X.509 du serveur.
    pub certificat: PathBuf,
    /// Clé privée TLS.
    pub cle: PathBuf,
    /// Port HTTPS.
    pub port: u16,
    /// Autorité des certificats clients facultative.
    pub autorite_clients: Option<PathBuf>,
    /// Mode d'authentification par certificat client.
    pub certificat_client: String,
    /// Règles ordonnées qui associent un certificat client à un utilisateur.
    pub regles_certificat: Vec<nos_north::tls::RegleNomCertificat>,
    /// Durée d'inactivité des sessions JSON-RPC.
    pub delai_session_jsonrpc_s: u64,
}

/// Réglages d'une porte SSH J4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshJ4 {
    /// Adresse d'écoute.
    pub adresse: SocketAddr,
    /// Port SSH.
    pub port: u16,
    /// Clé privée d'hôte SSH.
    pub cle_hote: PathBuf,
}

/// Limites configurables du serveur J4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitesJ4 {
    /// Taille maximale d'un message, en Mio.
    pub taille_max_mio: usize,
    /// Nombre maximal de sessions authentifiées.
    pub sessions_max: usize,
    /// Nombre maximal de requêtes par session JSON-RPC.
    pub requetes_par_session_jsonrpc: u64,
}

impl Default for LimitesJ4 {
    fn default() -> Self {
        Self {
            taille_max_mio: 16,
            sessions_max: 1_000,
            requetes_par_session_jsonrpc: 10_000,
        }
    }
}

/// Configuration facultative du point de collecte Prometheus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetriquesJ4 {
    /// Adresse d'écoute.
    pub adresse: SocketAddr,
    /// TLS est exigé hors boucle locale.
    pub tls: bool,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DocumentJ4 {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    portes: PortesYaml,
    #[serde(default)]
    limites: LimitesYaml,
    #[serde(default)]
    authentification: AuthYaml,
    #[serde(default)]
    metriques: Option<MetriquesYaml>,
    #[serde(default)]
    donnees: Option<PathBuf>,
    #[serde(default)]
    cache_schemas: Option<PathBuf>,
    #[serde(default)]
    profils: Option<PathBuf>,
    #[serde(default)]
    registre_profils: Option<PathBuf>,
    #[serde(default)]
    compat: Option<CompatYaml>,
    #[serde(default = "admettre_communautaires_defaut")]
    admettre_profils_communautaires: bool,
    #[serde(default)]
    nacm: Option<yaml_serde::Value>,
    #[serde(default)]
    audit: Option<yaml_serde::Value>,
    #[serde(default)]
    alarmes: Option<yaml_serde::Value>,
    #[serde(default)]
    ecarts_direct: Option<yaml_serde::Value>,
    #[serde(default)]
    git: Option<yaml_serde::Value>,
    #[serde(default)]
    regles: Option<yaml_serde::Value>,
    #[serde(default)]
    vagues: Option<yaml_serde::Value>,
    #[serde(default)]
    grappe: Option<GrappeYaml>,
    #[serde(default)]
    file_commits: FileCommitsYaml,
    #[serde(default)]
    flotte: FlotteYaml,
    #[serde(default)]
    mise_a_jour: MiseAJourYaml,
    #[serde(default)]
    serveur: ServeurYaml,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GrappeYaml {
    nom: String,
    id_noeud: u64,
    adresse: String,
    pairs: Vec<PairYaml>,
    #[serde(default)]
    creer: bool,
    certificat: String,
    cle: String,
    autorite: String,
    #[serde(default)]
    delais: DelaisGrappeYaml,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PairYaml {
    id: u64,
    adresse: String,
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DelaisGrappeYaml {
    battement_ms: u64,
    election_min_ms: u64,
    election_max_ms: u64,
    ecriture_s: u64,
}
impl Default for DelaisGrappeYaml {
    fn default() -> Self {
        Self {
            battement_ms: 500,
            election_min_ms: 1500,
            election_max_ms: 3000,
            ecriture_s: 10,
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileCommitsYaml {
    activee_par_defaut: bool,
    delai_nouvel_essai_s: u64,
    parallelisme: usize,
    mode_par_defaut: String,
    option_erreur_par_defaut: String,
}
impl Default for FileCommitsYaml {
    fn default() -> Self {
        Self {
            activee_par_defaut: false,
            delai_nouvel_essai_s: 30,
            parallelisme: 16,
            mode_par_defaut: "atomique".to_owned(),
            option_erreur_par_defaut: "continuer".to_owned(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FlotteYaml {
    memoire_max_mio: u64,
    connexions_max: usize,
    parallelisme_max: usize,
}
impl Default for FlotteYaml {
    fn default() -> Self {
        Self {
            memoire_max_mio: 512,
            connexions_max: 256,
            parallelisme_max: 64,
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MiseAJourYaml {
    commande_redemarrage: String,
}
impl Default for MiseAJourYaml {
    fn default() -> Self {
        Self {
            commande_redemarrage: String::new(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ServeurYaml {
    socket_controle: PathBuf,
}
impl Default for ServeurYaml {
    fn default() -> Self {
        Self {
            socket_controle: PathBuf::from("./nos-controle.sock"),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatYaml {
    chemins_paquets: Vec<PathBuf>,
    repertoire_etat: PathBuf,
    version_ncs_emulee: String,
    #[serde(default)]
    ned_id_profils: std::collections::BTreeMap<String, String>,
    #[serde(default = "python_defaut")]
    python: PythonYaml,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PythonYaml {
    #[serde(default = "python_defaut_commande")]
    commande: String,
    #[serde(default)]
    delais_s: DelaisYaml,
    #[serde(default = "memoire_defaut")]
    limite_memoire_mio: u64,
    #[serde(default = "rappels_defaut")]
    rappels_simultanes: u32,
    #[serde(default)]
    relance: RelanceYaml,
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DelaisYaml {
    connexion: u64,
    nouvelle_session: u64,
    requete: u64,
    action: u64,
    arret: u64,
}
impl Default for DelaisYaml {
    fn default() -> Self {
        Self {
            connexion: 10,
            nouvelle_session: 30,
            requete: 120,
            action: 240,
            arret: 1,
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RelanceYaml {
    initiale_s: u64,
    plafond_s: u64,
    echecs_avant_en_echec: u32,
}
impl Default for RelanceYaml {
    fn default() -> Self {
        Self {
            initiale_s: 1,
            plafond_s: 60,
            echecs_avant_en_echec: 5,
        }
    }
}
fn python_defaut() -> PythonYaml {
    PythonYaml {
        commande: python_defaut_commande(),
        delais_s: DelaisYaml::default(),
        limite_memoire_mio: memoire_defaut(),
        rappels_simultanes: rappels_defaut(),
        relance: RelanceYaml::default(),
    }
}
fn python_defaut_commande() -> String {
    "python3".to_owned()
}
fn memoire_defaut() -> u64 {
    1024
}
fn rappels_defaut() -> u32 {
    8
}
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PortesYaml {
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
    adresse: String,
    #[serde(default = "port_https")]
    port: u16,
    certificat: Option<String>,
    cle: Option<String>,
    #[serde(default)]
    autorite_clients: Option<String>,
    #[serde(default = "certificat_client_defaut")]
    certificat_client: String,
    #[serde(default)]
    regles_certificat: Vec<RegleCertificatYaml>,
    #[serde(default = "inactivite_jsonrpc_defaut")]
    delai_session_jsonrpc_s: u64,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RegleCertificatYaml {
    #[serde(default)]
    empreinte: Option<String>,
    #[serde(default)]
    utilisateur: Option<String>,
    #[serde(default)]
    nom_commun: Option<bool>,
    #[serde(default)]
    san: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SshYaml {
    adresse: String,
    #[serde(default = "port_netconf")]
    port: u16,
    cle_hote: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CliYaml {
    adresse: String,
    #[serde(default = "port_cli")]
    port: u16,
    cle_hote: Option<String>,
    #[serde(default)]
    #[serde(rename = "nom_hote")]
    _nom_hote: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitesYaml {
    #[serde(default = "taille_defaut")]
    taille_max_mio: usize,
    #[serde(default = "sessions_defaut")]
    sessions_max: usize,
    #[serde(default = "requetes_defaut")]
    requetes_par_session_jsonrpc: u64,
}
impl Default for LimitesYaml {
    fn default() -> Self {
        Self {
            taille_max_mio: taille_defaut(),
            sessions_max: sessions_defaut(),
            requetes_par_session_jsonrpc: requetes_defaut(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthYaml {
    #[serde(default = "cache_defaut")]
    duree_cache_s: u64,
}
impl Default for AuthYaml {
    fn default() -> Self {
        Self {
            duree_cache_s: cache_defaut(),
        }
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MetriquesYaml {
    adresse: String,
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
fn taille_defaut() -> usize {
    16
}
fn sessions_defaut() -> usize {
    1_000
}
fn requetes_defaut() -> u64 {
    10_000
}
fn cache_defaut() -> u64 {
    300
}
fn inactivite_jsonrpc_defaut() -> u64 {
    1800
}
fn certificat_client_defaut() -> String {
    "non".to_owned()
}
fn admettre_communautaires_defaut() -> bool {
    true
}

/// Lit une configuration YAML J4 bornée, développe `${VARIABLE}` et refuse les clés inconnues.
pub fn charger_j4(chemin: &Path) -> Result<ConfigurationJ4> {
    let fichier = std::fs::File::open(chemin)
        .with_context(|| format!("ouverture de la configuration {}", chemin.display()))?;
    if fichier
        .metadata()
        .with_context(|| format!("taille de la configuration {}", chemin.display()))?
        .len()
        > 1_048_576
    {
        bail!(
            "configuration {} trop volumineuse (maximum 1 Mio)",
            chemin.display()
        );
    }
    let mut contenu = Vec::new();
    fichier
        .take(1_048_577)
        .read_to_end(&mut contenu)
        .with_context(|| format!("lecture de la configuration {}", chemin.display()))?;
    if contenu.len() > 1_048_576 {
        bail!(
            "configuration {} trop volumineuse (maximum 1 Mio)",
            chemin.display()
        );
    }
    let texte = std::str::from_utf8(&contenu).context("configuration non UTF-8")?;
    let texte = developper_variables(texte)?;
    let brut: DocumentJ4 = yaml_serde::from_str(&texte)
        .with_context(|| format!("analyse YAML de {}", chemin.display()))?;
    if brut.version != 1 {
        bail!("configuration {} : version doit être 1", chemin.display());
    }
    let grappe = brut
        .grappe
        .map(|g| -> Result<GrappeJ8> {
            let adresse = g
                .adresse
                .parse::<SocketAddr>()
                .context("grappe.adresse doit être IP:port")?;
            if g.nom.is_empty()
                || g.nom.len() > 128
                || g.id_noeud == 0
                || g.pairs.len() < 2
                || g.pairs.len() > 4
            {
                bail!("grappe : nom, identifiant ou nombre de pairs hors limites");
            }
            let mut ids = std::collections::BTreeSet::new();
            let mut adresses = std::collections::BTreeSet::new();
            ids.insert(g.id_noeud);
            adresses.insert(adresse);
            let pairs = g
                .pairs
                .into_iter()
                .map(|p| -> Result<PairJ8> {
                    let pair_adresse = p
                        .adresse
                        .parse::<SocketAddr>()
                        .context("grappe.pairs.adresse doit être IP:port")?;
                    if p.id == 0 || !ids.insert(p.id) || !adresses.insert(pair_adresse) {
                        bail!("grappe.pairs contient un identifiant ou une adresse dupliqués");
                    }
                    Ok(PairJ8 {
                        id: p.id,
                        adresse: pair_adresse,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if g.delais.battement_ms == 0
                || g.delais.election_min_ms <= g.delais.battement_ms
                || g.delais.election_max_ms < g.delais.election_min_ms
                || g.delais.ecriture_s == 0
            {
                bail!("grappe.delais est invalide");
            }
            Ok(GrappeJ8 {
                nom: g.nom,
                id_noeud: g.id_noeud,
                adresse,
                pairs,
                creer: g.creer,
                certificat: g.certificat.into(),
                cle: g.cle.into(),
                autorite: g.autorite.into(),
                delais: DelaisGrappeJ8 {
                    battement_ms: g.delais.battement_ms,
                    election_min_ms: g.delais.election_min_ms,
                    election_max_ms: g.delais.election_max_ms,
                    ecriture_s: g.delais.ecriture_s,
                },
            })
        })
        .transpose()?;
    if brut.file_commits.delai_nouvel_essai_s == 0
        || brut.file_commits.parallelisme == 0
        || !["atomique", "non-atomique"].contains(&brut.file_commits.mode_par_defaut.as_str())
        || !["continuer", "retour", "arret"]
            .contains(&brut.file_commits.option_erreur_par_defaut.as_str())
    {
        bail!("file_commits : réglages invalides");
    }
    if brut.flotte.memoire_max_mio == 0
        || brut.flotte.memoire_max_mio > 544
        || brut.flotte.connexions_max == 0
        || brut.flotte.parallelisme_max == 0
    {
        bail!(
            "flotte : budget hors bornes (mémoire 1..544 Mio, connexions et parallélisme positifs)"
        );
    }
    if brut.serveur.socket_controle.as_os_str().is_empty() {
        bail!("serveur.socket_controle ne peut pas être vide");
    }
    let parse_adresse = |texte: &str, porte: &str| -> Result<SocketAddr> {
        let ip = texte
            .parse::<std::net::IpAddr>()
            .with_context(|| format!("{porte}.adresse doit être une adresse IP"))?;
        Ok(SocketAddr::new(ip, 0))
    };
    let restconf = brut.portes.restconf.map(|c| -> Result<RestconfJ4> {
        let adresse = parse_adresse(&c.adresse, "portes.restconf")?;
        let cert = c.certificat.ok_or_else(|| anyhow::anyhow!("portes.restconf.certificat est obligatoire : HTTPS ne peut pas démarrer en clair"))?;
        let cle = c.cle.ok_or_else(|| anyhow::anyhow!("portes.restconf.cle est obligatoire : HTTPS ne peut pas démarrer en clair"))?;
        if !["exiger", "accepter", "non"].contains(&c.certificat_client.as_str()) { bail!("portes.restconf.certificat_client doit valoir exiger, accepter ou non"); }
        let regles_certificat = c
            .regles_certificat
            .into_iter()
            .map(|regle| match (regle.empreinte, regle.utilisateur, regle.nom_commun, regle.san) {
                (Some(empreinte), Some(nom), None, None) if empreinte.starts_with("SHA256:") => {
                    let empreinte_hex = empreinte.trim_start_matches("SHA256:").replace(':', "");
                    if empreinte_hex.len() != 64
                        || !empreinte_hex.bytes().all(|b| b.is_ascii_hexdigit())
                        || nom.is_empty()
                    {
                        bail!("règle de certificat : empreinte SHA256 ou utilisateur invalide");
                    }
                    Ok(nos_north::tls::RegleNomCertificat::Empreinte { empreinte_hex, nom })
                }
                (None, None, Some(true), None) => Ok(nos_north::tls::RegleNomCertificat::NomCommun),
                (None, None, None, Some(san)) => {
                    let genre = match san.as_str() {
                        "rfc822Name" => nos_north::tls::GenreSan::Rfc822,
                        "dNSName" => nos_north::tls::GenreSan::Dns,
                        "iPAddress" => nos_north::tls::GenreSan::Ip,
                        _ => bail!("regles_certificat.san doit être rfc822Name, dNSName ou iPAddress"),
                    };
                    Ok(nos_north::tls::RegleNomCertificat::PremierSan(genre))
                }
                _ => bail!("chaque regle_certificat doit définir exactement une règle reconnue"),
            })
            .collect::<Result<Vec<_>>>()?;
        if c.certificat_client != "non" && c.autorite_clients.is_none() {
            bail!("portes.restconf.autorite_clients est obligatoire si les certificats clients sont activés");
        }
        if c.autorite_clients.is_some() && regles_certificat.is_empty() {
            bail!("portes.restconf.regles_certificat est obligatoire avec une autorité cliente");
        }
        Ok(RestconfJ4 {
            adresse: SocketAddr::new(adresse.ip(), c.port),
            port: c.port,
            certificat: cert.into(),
            cle: cle.into(),
            autorite_clients: c.autorite_clients.map(Into::into),
            certificat_client: c.certificat_client,
            regles_certificat,
            delai_session_jsonrpc_s: c.delai_session_jsonrpc_s,
        })
    }).transpose()?;
    let netconf = brut
        .portes
        .netconf
        .map(|c| -> Result<SshJ4> {
            let adresse = parse_adresse(&c.adresse, "portes.netconf")?;
            let cle_hote = c.cle_hote.ok_or_else(|| {
                anyhow::anyhow!("portes.netconf.cle_hote est obligatoire pour SSH")
            })?;
            Ok(SshJ4 {
                adresse: SocketAddr::new(adresse.ip(), c.port),
                port: c.port,
                cle_hote: cle_hote.into(),
            })
        })
        .transpose()?;
    let cli = brut
        .portes
        .cli
        .map(|c| -> Result<SshJ4> {
            let adresse = parse_adresse(&c.adresse, "portes.cli")?;
            let cle_hote = c
                .cle_hote
                .ok_or_else(|| anyhow::anyhow!("portes.cli.cle_hote est obligatoire pour SSH"))?;
            Ok(SshJ4 {
                adresse: SocketAddr::new(adresse.ip(), c.port),
                port: c.port,
                cle_hote: cle_hote.into(),
            })
        })
        .transpose()?;
    if brut.limites.taille_max_mio == 0
        || brut.limites.taille_max_mio > 1024
        || brut.limites.sessions_max == 0
        || brut.limites.sessions_max > 1_000_000
        || brut.limites.requetes_par_session_jsonrpc == 0
    {
        bail!(
            "limites : valeurs hors bornes (taille 1..1024 Mio, sessions 1..1000000, requêtes > 0)"
        );
    }
    let metriques_j4 = brut
        .metriques
        .map(|m| -> Result<MetriquesJ4> {
            let adresse = m
                .adresse
                .parse::<SocketAddr>()
                .context("metriques.adresse doit être adresse IP:port")?;
            if !adresse.ip().is_loopback() && !m.tls {
                bail!("metriques.tls doit être true hors boucle locale");
            }
            Ok(MetriquesJ4 {
                adresse,
                tls: m.tls,
            })
        })
        .transpose()?;
    let mut base = Configuration::default();
    base.donnees = brut
        .donnees
        .or_else(|| env::var_os("NOS_DONNEES").map(PathBuf::from))
        .unwrap_or(base.donnees);
    base.profils = brut
        .profils
        .or_else(|| env::var_os("NOS_PROFILS").map(PathBuf::from))
        .unwrap_or(base.profils);
    let registre_profils_explicite = brut.registre_profils.is_some();
    let registre_profils = brut
        .registre_profils
        .unwrap_or_else(|| base.profils.join("registre.yaml"));
    let niveaux_support_profils = if registre_profils_explicite || registre_profils.is_file() {
        charger_niveaux_registre_profils(&registre_profils)?
    } else {
        std::collections::BTreeMap::new()
    };
    if brut.admettre_profils_communautaires {
        tracing::warn!(
            "admission des profils communautaires activée ; leur niveau de support reste visible"
        );
    }
    let compat = brut.compat.map(|c| -> Result<CompatJ6> {
        if c.chemins_paquets.is_empty() {
            bail!("compat.chemins_paquets doit contenir au moins un chemin");
        }
        for chemin in &c.chemins_paquets {
            if !chemin.exists() {
                bail!("compat.chemins_paquets : chemin introuvable {}", chemin.display());
            }
            let metadonnees = std::fs::symlink_metadata(chemin)
                .with_context(|| format!("lecture du chemin de paquet {}", chemin.display()))?;
            if !(metadonnees.is_dir() || metadonnees.is_file()) {
                bail!("compat.chemins_paquets : type de fichier interdit {}", chemin.display());
            }
        }
        let version_ok = !c.version_ncs_emulee.is_empty()
            && c.version_ncs_emulee.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !version_ok { bail!("compat.version_ncs_emulee doit être une version numérique séparée par des points"); }
        if c.repertoire_etat.as_os_str().is_empty() { bail!("compat.repertoire_etat ne peut pas être vide"); }
        for (ned, profil) in &c.ned_id_profils {
            if !ned.contains(':') || ned.len() > 256 { bail!("compat.ned_id_profils contient une identité NED invalide"); }
            if profil.is_empty() || !base.profils.join(profil).is_dir() {
                bail!("compat.ned_id_profils référence un profil inconnu : {profil}");
            }
        }
        let d = &c.python.delais_s;
        if [d.connexion, d.nouvelle_session, d.requete, d.action, d.arret].contains(&0) {
            bail!("compat.python.delais_s : chaque délai doit être supérieur à zéro");
        }
        if c.python.limite_memoire_mio < 512 || c.python.rappels_simultanes == 0
            || c.python.relance.initiale_s == 0 || c.python.relance.plafond_s == 0
            || c.python.relance.echecs_avant_en_echec == 0 {
            bail!("compat.python : mémoire, rappels et relance hors bornes");
        }
        if c.python.commande.is_empty() || c.python.commande.len() > 256 || c.python.commande.contains('\0') {
            bail!("compat.python.commande est vide ou invalide");
        }
        Ok(CompatJ6 {
            chemins_paquets: c.chemins_paquets,
            repertoire_etat: c.repertoire_etat,
            version_ncs_emulee: c.version_ncs_emulee,
            ned_id_profils: c.ned_id_profils,
            commande: c.python.commande,
            delais_s: DelaisPythonJ6 { connexion: d.connexion, nouvelle_session: d.nouvelle_session, requete: d.requete, action: d.action, arret: d.arret },
            limite_memoire_mio: c.python.limite_memoire_mio,
            rappels_simultanes: c.python.rappels_simultanes,
            relance: RelancePythonJ6 { initiale_s: c.python.relance.initiale_s, plafond_s: c.python.relance.plafond_s, echecs_avant_en_echec: c.python.relance.echecs_avant_en_echec },
        })
    }).transpose()?;
    base.cache_schemas = brut
        .cache_schemas
        .or_else(|| env::var_os("NOS_CACHE_SCHEMAS").map(PathBuf::from))
        .unwrap_or(cache_par_defaut(&mut |nom| env::var_os(nom))?);
    verifier_cache_hors_depot(&base.cache_schemas)?;
    base.transactions = ReglagesServeur::default();
    Ok(ConfigurationJ4 {
        base,
        restconf,
        netconf,
        cli,
        limites: LimitesJ4 {
            taille_max_mio: brut.limites.taille_max_mio,
            sessions_max: brut.limites.sessions_max,
            requetes_par_session_jsonrpc: brut.limites.requetes_par_session_jsonrpc,
        },
        duree_cache_s: brut.authentification.duree_cache_s,
        metriques_j4,
        admettre_profils_communautaires: brut.admettre_profils_communautaires,
        niveaux_support_profils,
        compat,
        j7: ConfigurationJ7 {
            nacm: brut.nacm,
            audit: brut.audit,
            alarmes: brut.alarmes,
            ecarts_direct: brut.ecarts_direct,
            git: brut.git,
            regles: brut.regles,
            vagues: brut.vagues,
        },
        j8: ConfigurationJ8 {
            grappe,
            file_commits: FileCommitsJ8 {
                activee_par_defaut: brut.file_commits.activee_par_defaut,
                delai_nouvel_essai_s: brut.file_commits.delai_nouvel_essai_s,
                parallelisme: brut.file_commits.parallelisme,
                mode_par_defaut: brut.file_commits.mode_par_defaut,
                option_erreur_par_defaut: brut.file_commits.option_erreur_par_defaut,
            },
            flotte: FlotteJ8 {
                memoire_max_mio: brut.flotte.memoire_max_mio,
                connexions_max: brut.flotte.connexions_max,
                parallelisme_max: brut.flotte.parallelisme_max,
            },
            mise_a_jour: MiseAJourJ8 {
                commande_redemarrage: brut.mise_a_jour.commande_redemarrage,
            },
            serveur: ServeurJ8 {
                socket_controle: brut.serveur.socket_controle,
            },
        },
    })
}

pub(crate) fn charger_niveaux_registre_profils(
    chemin: &Path,
) -> Result<std::collections::BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Registre {
        version_format: u8,
        #[serde(default)]
        profils: std::collections::BTreeMap<String, EntreeProfil>,
    }
    #[derive(serde::Deserialize)]
    struct EntreeProfil {
        niveau: String,
    }
    let fichier = std::fs::File::open(chemin)
        .with_context(|| format!("ouverture du registre de profils {}", chemin.display()))?;
    if fichier.metadata()?.len() > 1_048_576 {
        bail!(
            "registre de profils {} trop volumineux (maximum 1 Mio)",
            chemin.display()
        );
    }
    let mut contenu = Vec::new();
    fichier.take(1_048_577).read_to_end(&mut contenu)?;
    if contenu.len() > 1_048_576 {
        bail!(
            "registre de profils {} trop volumineux (maximum 1 Mio)",
            chemin.display()
        );
    }
    let registre: Registre = yaml_serde::from_slice(&contenu)
        .with_context(|| format!("analyse du registre de profils {}", chemin.display()))?;
    if registre.version_format != 1 {
        bail!(
            "registre de profils {} : version_format doit être 1",
            chemin.display()
        );
    }
    if registre
        .profils
        .keys()
        .any(|nom| nom.is_empty() || nom.len() > 128)
    {
        bail!(
            "registre de profils {} : nom de profil vide ou trop long",
            chemin.display()
        );
    }
    if registre.profils.values().any(|profil| {
        !["communautaire", "simulateur", "certifie"].contains(&profil.niveau.as_str())
    }) {
        bail!(
            "registre de profils {} : niveau de support invalide",
            chemin.display()
        );
    }
    Ok(registre
        .profils
        .into_iter()
        .map(|(nom, profil)| (nom, profil.niveau))
        .collect())
}

fn developper_variables(texte: &str) -> Result<String> {
    let mut resultat = String::with_capacity(texte.len());
    let mut restant = texte;
    while let Some(debut) = restant.find("${") {
        resultat.push_str(&restant[..debut]);
        let apres = &restant[debut + 2..];
        let fin = apres.find('}').ok_or_else(|| {
            anyhow::anyhow!("variable ${{...}} non terminée dans la configuration")
        })?;
        let nom = &apres[..fin];
        if nom.is_empty()
            || nom.len() > 128
            || !nom.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("nom de variable d'environnement invalide dans la configuration");
        }
        let valeur = env::var(nom)
            .with_context(|| format!("variable d'environnement {nom} absente ou non UTF-8"))?;
        if valeur.contains(['\n', '\r']) {
            bail!("la variable d'environnement {nom} contient un retour à la ligne");
        }
        if resultat.len().saturating_add(valeur.len()) > 4_194_304 {
            bail!("configuration développée supérieure à 4 Mio");
        }
        resultat.push_str(&valeur);
        if resultat.len() > 4_194_304 {
            bail!("configuration développée supérieure à 4 Mio");
        }
        restant = &apres[fin + 1..];
    }
    resultat.push_str(restant);
    if resultat.len() > 4_194_304 {
        bail!("configuration développée supérieure à 4 Mio");
    }
    Ok(resultat)
}

/// Chemins effectifs du serveur après application des options et variables d'environnement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Répertoire du magasin NOS.
    pub donnees: PathBuf,
    /// Cache des modèles YANG, obligatoirement extérieur au dépôt.
    pub cache_schemas: PathBuf,
    /// Répertoire contenant les profils d'équipement.
    pub profils: PathBuf,
    /// Délais et parallélisme appliqués aux transactions J2.
    pub transactions: ReglagesServeur,
    /// Endpoint OTLP configuré, réservé pour l'export lorsqu'un SDK est disponible.
    pub otlp: Option<String>,
    /// Adresse locale du serveur Prometheus demandé.
    pub metriques: Option<SocketAddr>,
    /// Destination Prometheus textfile.
    pub metriques_fichier: Option<PathBuf>,
    /// Dossier de paquets NSO chargé au démarrage.
    pub paquets: Option<PathBuf>,
    /// Fichier du substitut déclaratif chargé au démarrage.
    pub substitut: Option<PathBuf>,
}

/// Réglages J2 résolus avec la priorité option, variable d'environnement, défaut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglagesServeur {
    /// Délai de préparation par équipement.
    pub delai_preparation: Duration,
    /// Délai de décision.
    pub delai_decision: Duration,
    /// Délai de confirmation.
    pub delai_confirmation: Duration,
    /// Nombre maximal de préparations simultanées.
    pub parallelisme: usize,
    /// Délai d'acquisition des verrous.
    pub delai_verrou: Duration,
}

impl Default for ReglagesServeur {
    fn default() -> Self {
        Self {
            delai_preparation: Duration::from_secs(30),
            delai_decision: Duration::from_secs(120),
            delai_confirmation: Duration::from_secs(600),
            parallelisme: 16,
            delai_verrou: Duration::from_secs(30),
        }
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            donnees: PathBuf::from("./nos-donnees"),
            cache_schemas: PathBuf::from("./cache/nos/schemas"),
            profils: PathBuf::from("./profils"),
            transactions: ReglagesServeur::default(),
            otlp: None,
            metriques: None,
            metriques_fichier: None,
            paquets: None,
            substitut: None,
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
/// use nos_server::config::charger;
///
/// let args = vec!["--donnees".to_owned(), "/tmp/nos-d".to_owned(), "aide".to_owned()];
/// let Ok((cfg, reste)) = charger(&args) else { return; };
/// assert_eq!(reste, &["aide".to_owned()]);
/// ```
pub fn charger(args: &[String]) -> Result<(Configuration, &[String])> {
    let (globales, reste) = separer_globales_j2(args).context("analyse des options globales J2")?;
    let configuration = depuis_globales(&globales, |nom| env::var_os(nom))?;
    Ok((configuration, reste))
}

/// Analyse les options globales J2, y compris les réglages d'observabilité propres au serveur.
pub fn charger_j2(args: &[String]) -> Result<(Configuration, Vec<String>)> {
    let mut globales_j2 = Vec::new();
    let mut globales_base = Vec::new();
    let mut commande = Vec::new();
    let mut metriques_cli = None;
    let mut otlp_cli = None;
    let mut paquets_cli = None;
    let mut substitut_cli = None;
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
                let valeur = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("l'option {option} attend une valeur"))?;
                if valeur.starts_with("--") {
                    anyhow::bail!("l'option {option} attend une valeur");
                }
                if option == "--metriques" {
                    if metriques_cli.is_some() {
                        anyhow::bail!("l'option --metriques est donnée deux fois");
                    }
                    metriques_cli = Some(
                        valeur
                            .parse::<SocketAddr>()
                            .with_context(|| "--metriques attend une adresse IP:port")?,
                    );
                } else if option == "--otlp" {
                    if otlp_cli.is_some() {
                        anyhow::bail!("l'option --otlp est donnée deux fois");
                    }
                    verifier_url_otlp(valeur)?;
                    otlp_cli = Some(valeur.clone());
                } else if option == "--paquets" {
                    if paquets_cli.replace(PathBuf::from(valeur)).is_some() {
                        anyhow::bail!("l'option --paquets est donnée deux fois");
                    }
                } else if option == "--substitut" {
                    if substitut_cli.replace(PathBuf::from(valeur)).is_some() {
                        anyhow::bail!("l'option --substitut est donnée deux fois");
                    }
                } else if matches!(
                    option,
                    "--config" | "--donnees" | "--cache-schemas" | "--profils"
                ) {
                    globales_base.push(option.to_owned());
                    globales_base.push(valeur.clone());
                } else {
                    globales_j2.push(option.to_owned());
                    globales_j2.push(valeur.clone());
                }
                i += 2;
            }
            _ => {
                commande.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    globales_j2.extend(globales_base);
    globales_j2.extend(commande);
    let (globales, reste) =
        separer_globales_j2(&globales_j2).context("analyse des options globales J2")?;
    let mut configuration = depuis_globales(&globales, |nom| env::var_os(nom))?;
    if let Some(adresse) = metriques_cli {
        configuration.metriques = Some(verifier_adresse_locale(adresse)?);
    }
    if let Some(endpoint) = otlp_cli {
        configuration.otlp = Some(endpoint);
    }
    configuration.paquets = paquets_cli.or_else(|| env::var_os("NOS_PAQUETS").map(PathBuf::from));
    configuration.substitut = substitut_cli.or_else(|| {
        env::var_os("NOS_SUBSTITUT").map(PathBuf::from).or_else(|| {
            (configuration.paquets.is_some())
                .then(trouver_substitut_exemple)
                .flatten()
        })
    });
    if let Some(dossier) = configuration.paquets.as_deref() {
        let metadata = std::fs::metadata(dossier)
            .with_context(|| format!("lecture du dossier --paquets {}", dossier.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--paquets doit désigner un dossier : {}", dossier.display());
        }
        std::fs::read_dir(dossier)
            .with_context(|| format!("dossier --paquets illisible : {}", dossier.display()))?;
    }
    Ok((configuration, reste.to_vec()))
}

fn depuis_globales<F>(globales: &OptionsGlobalesJ2, mut variable: F) -> Result<Configuration>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let donnees = choisir(
        &globales.base.donnees,
        variable("NOS_DONNEES"),
        "./nos-donnees",
    );
    let profils = choisir(&globales.base.profils, variable("NOS_PROFILS"), "./profils");
    let cache_schemas = if let Some(option) = &globales.base.cache_schemas {
        option.clone()
    } else if let Some(valeur) = variable("NOS_CACHE_SCHEMAS") {
        PathBuf::from(valeur)
    } else {
        cache_par_defaut(&mut variable)?
    };
    verifier_cache_hors_depot(&cache_schemas)?;
    let transactions = ReglagesServeur {
        delai_preparation: choisir_duree(
            globales.delai_preparation,
            variable("NOS_DELAI_PREPARATION"),
            30,
            "NOS_DELAI_PREPARATION",
        )?,
        delai_decision: choisir_duree(
            globales.delai_decision,
            variable("NOS_DELAI_DECISION"),
            120,
            "NOS_DELAI_DECISION",
        )?,
        delai_confirmation: choisir_duree(
            globales.delai_confirmation,
            variable("NOS_DELAI_CONFIRMATION"),
            600,
            "NOS_DELAI_CONFIRMATION",
        )?,
        parallelisme: choisir_usize(
            globales.parallelisme,
            variable("NOS_PARALLELISME"),
            16,
            "NOS_PARALLELISME",
        )?,
        delai_verrou: choisir_duree(
            globales.delai_verrou,
            variable("NOS_DELAI_VERROU"),
            30,
            "NOS_DELAI_VERROU",
        )?,
    };
    let metriques = variable("NOS_METRIQUES")
        .map(|v| {
            v.to_string_lossy()
                .parse::<SocketAddr>()
                .context("NOS_METRIQUES doit être une adresse IP:port")
        })
        .transpose()?
        .map(verifier_adresse_locale)
        .transpose()?;
    let metriques_fichier = globales
        .metriques_fichier
        .clone()
        .or_else(|| variable("NOS_METRIQUES_FICHIER").map(PathBuf::from));
    let otlp = otlp_endpoint(variable("NOS_OTLP_ENDPOINT"))?;
    Ok(Configuration {
        donnees,
        cache_schemas,
        profils,
        transactions,
        otlp,
        metriques,
        metriques_fichier,
        paquets: None,
        substitut: trouver_substitut_exemple(),
    })
}

fn trouver_substitut_exemple() -> Option<PathBuf> {
    std::fs::read_dir("exemples")
        .ok()?
        .filter_map(Result::ok)
        .map(|entree| entree.path().join("substitut.yaml"))
        .find(|chemin| chemin.is_file())
}

fn otlp_endpoint(valeur: Option<std::ffi::OsString>) -> Result<Option<String>> {
    let Some(valeur) = valeur else {
        return Ok(None);
    };
    let texte = valeur.to_string_lossy().into_owned();
    verifier_url_otlp(&texte)?;
    Ok(Some(texte))
}

fn verifier_url_otlp(valeur: &str) -> Result<()> {
    if valeur.starts_with("http://") || valeur.starts_with("https://") {
        Ok(())
    } else {
        bail!("endpoint OTLP invalide « {valeur} » : http:// ou https:// attendu")
    }
}

fn choisir_duree(
    option: Option<Duration>,
    env: Option<std::ffi::OsString>,
    defaut: u64,
    nom: &str,
) -> Result<Duration> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(valeur) = env else {
        return Ok(Duration::from_secs(defaut));
    };
    let texte = valeur.to_string_lossy();
    let secondes = texte
        .parse::<u64>()
        .with_context(|| format!("{nom} doit être un entier de secondes"))?;
    if secondes == 0 {
        bail!("{nom} doit être supérieur à zéro");
    }
    Ok(Duration::from_secs(secondes))
}

fn choisir_usize(
    option: Option<usize>,
    env: Option<std::ffi::OsString>,
    defaut: usize,
    nom: &str,
) -> Result<usize> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(valeur) = env else {
        return Ok(defaut);
    };
    let texte = valeur.to_string_lossy();
    let n = texte
        .parse::<usize>()
        .with_context(|| format!("{nom} doit être un entier de 1 à 1024"))?;
    if !(1..=1024).contains(&n) {
        bail!("{nom} doit être un entier de 1 à 1024");
    }
    Ok(n)
}

fn verifier_adresse_locale(adresse: SocketAddr) -> Result<SocketAddr> {
    if adresse.ip().is_loopback() {
        Ok(adresse)
    } else {
        bail!(
            "adresse de métriques refusée : seule une adresse locale (127.0.0.1 ou ::1) est autorisée en J2"
        )
    }
}

fn choisir(
    option: &Option<PathBuf>,
    variable: Option<std::ffi::OsString>,
    defaut: impl AsRef<Path>,
) -> PathBuf {
    option
        .clone()
        .or_else(|| variable.map(PathBuf::from))
        .unwrap_or_else(|| defaut.as_ref().to_path_buf())
}

fn cache_par_defaut<F>(variable: &mut F) -> Result<PathBuf>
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
pub fn verifier_cache_hors_depot(chemin: &Path) -> Result<()> {
    let absolu = if chemin.is_absolute() {
        chemin.to_path_buf()
    } else {
        env::current_dir()?.join(chemin)
    };
    for dossier in absolu.ancestors() {
        if dossier.join(".git").exists() && dossier.join("crates").is_dir() {
            bail!(
                "cache de schémas refusé dans le dépôt git {} : choisir un dossier extérieur",
                dossier.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_j7_accepte_et_conserve_les_sections_operationnelles() {
        let document: DocumentJ4 = yaml_serde::from_str(
            "version: 1\nnacm: {enable_nacm: true}\naudit: {page_max: 1000}\nalarmes: {historique_max: 50}\necarts_direct: {source_preferee: yang-push}\ngit: {branche: main}\nregles: {actives: true}\nvagues: {strategie: canari}\n",
        )
        .expect("sections J7 valides");
        assert!(document.nacm.is_some());
        assert!(document.audit.is_some());
        assert!(document.alarmes.is_some());
        assert!(document.ecarts_direct.is_some());
        assert!(document.git.is_some());
        assert!(document.regles.is_some());
        assert!(document.vagues.is_some());
    }

    // exigence: NSO-PYAPI-DELAI-01
    #[test]
    fn compat_deserialise_les_defauts_documentes_et_refuse_les_clés_inconnues() {
        let document: CompatYaml = yaml_serde::from_str(
            "chemins_paquets: [/tmp/paquets]\nrepertoire_etat: /tmp/etat\nversion_ncs_emulee: '6.1.21'\n",
        ).expect("compat minimal valide");
        assert_eq!(document.python.delais_s.requete, 120);
        assert_eq!(document.python.limite_memoire_mio, 1024);
        assert_eq!(document.python.relance.echecs_avant_en_echec, 5);
        let invalide = yaml_serde::from_str::<CompatYaml>(
            "chemins_paquets: [/tmp/paquets]\nrepertoire_etat: /tmp/etat\nversion_ncs_emulee: '6.1.21'\necoute_tcp: 4000\n",
        );
        assert!(invalide.is_err());
    }
    use nos_north::commandes::OptionsGlobales;
    use std::collections::HashMap;

    fn env_map<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl FnMut(&str) -> Option<std::ffi::OsString> + 'a {
        let map: HashMap<_, _> = pairs.iter().copied().collect();
        move |key| map.get(key).map(std::ffi::OsString::from)
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn option_variable_defaut_pour_les_trois_dossiers() {
        let options = OptionsGlobalesJ2 {
            base: OptionsGlobales {
                donnees: Some("option-data".into()),
                cache_schemas: Some("/tmp/option-cache".into()),
                profils: Some("option-profils".into()),
                ..OptionsGlobales::default()
            },
            delai_preparation: Some(Duration::from_secs(3)),
            delai_decision: Some(Duration::from_secs(13)),
            delai_confirmation: Some(Duration::from_secs(60)),
            parallelisme: Some(2),
            delai_verrou: Some(Duration::from_secs(4)),
            ..OptionsGlobalesJ2::default()
        };
        let config = depuis_globales(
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
        assert_eq!(config.donnees, PathBuf::from("option-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/option-cache"));
        assert_eq!(config.profils, PathBuf::from("option-profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(3)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(13));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(60)
        );
        assert_eq!(config.transactions.parallelisme, 2);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(4));
        let options = OptionsGlobalesJ2::default();
        let config = depuis_globales(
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
        assert_eq!(config.donnees, PathBuf::from("env-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/cache"));
        assert_eq!(config.profils, PathBuf::from("env-profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(7)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(70));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(90)
        );
        assert_eq!(config.transactions.parallelisme, 3);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(8));
        let config = depuis_globales(
            &OptionsGlobalesJ2::default(),
            env_map(&[("HOME", "/tmp/home")]),
        )
        .expect("défauts valides");
        assert_eq!(config.donnees, PathBuf::from("./nos-donnees"));
        assert_eq!(config.profils, PathBuf::from("./profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(30)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(120));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(600)
        );
        assert_eq!(config.transactions.parallelisme, 16);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(30));
        assert_eq!(
            config.cache_schemas,
            PathBuf::from("/tmp/home/.cache/nos/schemas")
        );
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn cache_dans_depot_refuse() {
        let base = env::current_dir().expect("répertoire courant");
        let erreur = verifier_cache_hors_depot(&base.join("crates/nos-yang"))
            .expect_err("cache sous dépôt refusé");
        assert!(erreur.to_string().contains("dépôt git"));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn adresse_metriques_limitee_a_loopback() {
        assert!(verifier_adresse_locale("127.0.0.1:0".parse().expect("adresse valide")).is_ok());
        assert!(verifier_adresse_locale("[::1]:9464".parse().expect("adresse valide")).is_ok());
        assert!(verifier_adresse_locale("0.0.0.0:9464".parse().expect("adresse valide")).is_err());
        assert!(
            verifier_adresse_locale("192.0.2.1:9464".parse().expect("adresse valide")).is_err()
        );
    }

    // exigence: BRIEF-TECH-15
    #[test]
    fn endpoint_otlp_invalide_cite_la_valeur() {
        let erreur = verifier_url_otlp("pas-une-url").expect_err("URL invalide refusée");
        assert!(erreur.to_string().contains("pas-une-url"));
    }

    #[test]
    fn options_paquets_substitut_et_erreurs_de_reglages_sont_couvertes() {
        let dossier_test =
            std::env::temp_dir().join(format!("nos-config-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier_test);
        std::fs::create_dir_all(dossier_test.join("pkgs")).expect("dossier paquets créé");
        let args = [
            "--paquets",
            dossier_test.join("pkgs").to_str().expect("chemin UTF-8"),
            "--substitut",
            "s.yaml",
            "--donnees",
            "db",
            "service",
            "lister",
        ]
        .map(str::to_owned);
        let (config, commande) = charger_j2(&args).expect("options J3 analysées");
        assert_eq!(config.paquets, Some(dossier_test.join("pkgs")));
        assert_eq!(config.substitut, Some(PathBuf::from("s.yaml")));
        assert_eq!(config.donnees, PathBuf::from("db"));
        assert_eq!(commande, vec!["service", "lister"]);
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
            assert!(charger_j2(&args).is_err());
        }
        assert!(
            charger_j2(&[
                String::from("--paquets"),
                dossier_test.join("absent").to_string_lossy().into_owned(),
            ])
            .is_err()
        );
        let fichier = dossier_test.join("pas-un-dossier");
        std::fs::write(&fichier, "contenu").expect("fichier temporaire créé");
        assert!(
            charger_j2(&[
                String::from("--paquets"),
                fichier.to_string_lossy().into_owned()
            ])
            .is_err()
        );
        let (avec_j2, _) = charger_j2(&[
            String::from("--parallelisme"),
            String::from("3"),
            String::from("service"),
            String::from("lister"),
        ])
        .expect("option J2 transmise au parseur global");
        assert_eq!(avec_j2.transactions.parallelisme, 3);
        assert!(
            charger_j2(&[
                String::from("--otlp"),
                String::from("https://collector.example"),
                String::from("--otlp"),
                String::from("https://collector.example"),
            ])
            .is_err()
        );
        let _ = std::fs::remove_dir_all(dossier_test);
        let globales = OptionsGlobalesJ2::default();
        for (nom, valeur) in [
            ("NOS_DELAI_PREPARATION", "0"),
            ("NOS_DELAI_DECISION", "x"),
            ("NOS_DELAI_CONFIRMATION", "-1"),
            ("NOS_DELAI_VERROU", "0"),
            ("NOS_PARALLELISME", "1025"),
        ] {
            assert!(
                depuis_globales(&globales, env_map(&[(nom, valeur), ("HOME", "/tmp/home")]))
                    .is_err()
            );
        }
        assert!(cache_par_defaut(&mut env_map(&[])).is_err());
        assert_eq!(
            cache_par_defaut(&mut env_map(&[("XDG_CACHE_HOME", "/cache")])).expect("XDG accepté"),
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
            depuis_globales(
                &globales,
                env_map(&[("NOS_METRIQUES", "host:9464"), ("HOME", "/tmp/home")])
            )
            .is_err()
        );
    }

    #[test]
    fn charger_retourne_les_arguments_de_commande_apres_les_options_globales() {
        let racine =
            std::env::temp_dir().join(format!("nos-config-charger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&racine).expect("dossier temporaire créé");
        let args = [
            "--donnees".to_owned(),
            racine.join("donnees").to_string_lossy().into_owned(),
            "--cache-schemas".to_owned(),
            racine.join("cache").to_string_lossy().into_owned(),
            "--profils".to_owned(),
            "profils".to_owned(),
            "service".to_owned(),
            "lister".to_owned(),
        ];
        let (configuration, reste) = charger(&args).expect("options globales valides");
        assert_eq!(configuration.donnees, racine.join("donnees"));
        assert_eq!(reste, &["service".to_owned(), "lister".to_owned()]);
        assert!(charger(&["--delai-verrou".to_owned(), "invalide".to_owned()]).is_err());
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn yaml_j4_applique_les_ports_par_defaut_et_developpe_les_variables() {
        let chemin = env::temp_dir().join(format!("nos-j4-config-{}.yaml", std::process::id()));
        let yaml = "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.1\n    certificat: ${HOME}/serveur.pem\n    cle: ${HOME}/serveur.cle\n  netconf:\n    adresse: 127.0.0.1\n    cle_hote: ${HOME}/hote.cle\n  cli:\n    adresse: 127.0.0.1\n    cle_hote: ${HOME}/hote.cle\n";
        std::fs::write(&chemin, yaml).expect("configuration temporaire écrite");
        let configuration = charger_j4(&chemin).expect("configuration J4 valide");
        assert_eq!(configuration.restconf.as_ref().map(|p| p.port), Some(8888));
        assert_eq!(configuration.netconf.as_ref().map(|p| p.port), Some(830));
        assert_eq!(configuration.cli.as_ref().map(|p| p.port), Some(2024));
        assert_eq!(
            configuration
                .restconf
                .as_ref()
                .map(|p| p.delai_session_jsonrpc_s),
            Some(1800)
        );
        assert_eq!(
            configuration.restconf.unwrap().certificat,
            PathBuf::from(env::var("HOME").expect("HOME présent")).join("serveur.pem")
        );
        let _ = std::fs::remove_file(chemin);
    }

    #[test]
    fn yaml_j4_refuse_portes_non_chiffrees_cles_inconnues_et_metriques_exposees() {
        let chemin = env::temp_dir().join(format!("nos-j4-invalide-{}.yaml", std::process::id()));
        for yaml in [
            "version: 1\nportes:\n  restconf: {adresse: 127.0.0.1, port: 8888}\n",
            "version: 1\nportes:\n  netconf: {adresse: 127.0.0.1, port: 830, cle_hote: /tmp/host}\n    http: true\n",
            "version: 1\nmetriques: {adresse: 0.0.0.0:9464, tls: false}\n",
        ] {
            std::fs::write(&chemin, yaml).expect("configuration temporaire écrite");
            assert!(charger_j4(&chemin).is_err());
        }
        let _ = std::fs::remove_file(chemin);
        assert!(developper_variables("${NOS_WP423_VARIABLE_ABSENTE}").is_err());
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registre_j5_charge_les_niveaux_et_refuse_les_versions_inconnues() {
        let dossier = env::temp_dir().join(format!("nos-registre-j5-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).expect("dossier de registre créé");
        let chemin = dossier.join("registre.yaml");
        std::fs::write(
            &chemin,
            "version_format: 1\nprofils:\n  arista-eos:\n    niveau: simulateur\n    version_kit: '1'\n  profil-local:\n    niveau: communautaire\n",
        )
        .expect("registre de conformité écrit");
        let niveaux = charger_niveaux_registre_profils(&chemin).expect("registre valide lu");
        assert_eq!(
            niveaux.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            niveaux.get("profil-local").map(String::as_str),
            Some("communautaire")
        );

        std::fs::write(&chemin, "version_format: 2\nprofils: {}\n")
            .expect("registre invalide écrit");
        assert!(charger_niveaux_registre_profils(&chemin).is_err());
        let _ = std::fs::remove_dir_all(dossier);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn registre_j5_accepte_sa_taille_maximale_bornee() {
        let dossier = env::temp_dir().join(format!("nos-registre-max-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).expect("dossier de registre créé");
        let chemin = dossier.join("registre.yaml");
        let mut yaml = String::from(
            "version_format: 1\nprofils:\n  arista-eos:\n    niveau: simulateur\n    version_kit: '0.0.0'\n",
        );
        yaml.push('#');
        yaml.extend(std::iter::repeat_n('x', 1_048_576 - yaml.len()));
        std::fs::write(&chemin, &yaml).expect("registre maximal écrit");

        let debut = std::time::Instant::now();
        let niveaux = charger_niveaux_registre_profils(&chemin).expect("registre maximal chargé");
        eprintln!("registre de 1048576 octets chargé en {:?}", debut.elapsed());
        assert_eq!(
            niveaux.get("arista-eos").map(String::as_str),
            Some("simulateur")
        );
        assert_eq!(
            std::fs::metadata(&chemin).expect("métadonnées lues").len(),
            1_048_576
        );
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn config_j8_valeurs_par_defaut() {
        let chemin = env::temp_dir().join(format!("nos-j8-defauts-{}.yaml", std::process::id()));
        std::fs::write(&chemin, "version: 1\n").expect("configuration écrite");
        let configuration = charger_j4(&chemin).expect("configuration J8 par défaut");
        assert_eq!(configuration.j8.flotte.memoire_max_mio, 512);
        assert_eq!(configuration.j8.file_commits.parallelisme, 16);
        assert!(configuration.j8.grappe.is_none());
        let _ = std::fs::remove_file(chemin);
    }

    #[test]
    fn config_j8_refuse_tls_desactive() {
        let chemin = env::temp_dir().join(format!("nos-j8-tls-{}.yaml", std::process::id()));
        std::fs::write(&chemin, "version: 1\ngrappe: {tls: false}\n")
            .expect("configuration écrite");
        assert!(charger_j4(&chemin).is_err());
        let _ = std::fs::remove_file(chemin);
    }

    #[test]
    fn config_j8_refuse_cle_inconnue() {
        let chemin = env::temp_dir().join(format!("nos-j8-cle-{}.yaml", std::process::id()));
        std::fs::write(&chemin, "version: 1\ngrappe: {mot_de_passe: secret}\n")
            .expect("configuration écrite");
        assert!(charger_j4(&chemin).is_err());
        let _ = std::fs::remove_file(chemin);
    }

    #[test]
    fn config_j8_secrets_jamais_dans_le_fichier() {
        let chemin = env::temp_dir().join(format!("nos-j8-secret-{}.yaml", std::process::id()));
        std::fs::write(&chemin, "version: 1\nserveur: {mot_de_passe: secret}\n")
            .expect("configuration écrite");
        assert!(charger_j4(&chemin).is_err());
        let _ = std::fs::remove_file(chemin);
    }
}
