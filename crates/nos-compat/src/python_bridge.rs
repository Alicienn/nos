//! Pont gRPC vers l'API Python, dans un processus séparé (contrat de WP601, corps de WP612).
//!
//! Le code Python des paquets tourne dans un **processus séparé** relié au serveur par gRPC
//! (`BRIEF-PROD-1`) : si Python plante, le serveur ne plante pas. Le protocole est
//! `crates/nos-compat/proto/python_bridge.proto` (`package nos.bridge.v1;`, 20 RPC) ; la compilation par
//! `tonic-build` est branchée par WP612.
//!
//! # Principes fixés
//!
//! - **Le processus Python est le client.** Le serveur écoute sur une **socket Unix** (une par VM,
//!   nom court `<n>.sock`, dans un sous-répertoire du répertoire d'état en `0700` créé par
//!   `DirBuilder` avec `mode(0o700)`). **Aucun port réseau** n'est ouvert et aucune option n'en ouvre.
//! - **Un jeton aléatoire de 256 bits par lancement de VM** (lu dans `/dev/urandom`, écrit en 64
//!   caractères hexadécimaux), passé par la variable d'environnement `NOS_PONT_JETON` et exigé dans la
//!   métadonnée gRPC `nos-token` de **chaque** appel, comparé en temps constant. Un jeton n'est valable
//!   que pour le lancement qui l'a produit. Il n'apparaît jamais dans un journal, une erreur, une trace
//!   ou un `Debug` (`BRIEF-SEC-1`, `BRIEF-SEC-5`).
//! - **Commande de lancement** : **aucun shell**. Le pont lance directement `python3 -s -B -c
//!   "import ncs.application as a; a._start_vm()"` with `Command::env_clear()` puis **exactement six
//!   variables** : `PYTHONPATH`, `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM`, `LANG` et `PATH`
//!   minimal (un `sh -c 'ulimit ...'` est exclu : `dash` exporte `PWD`). `PYTHONPATH` = les
//!   [`ConfigBridge::python_bridge_paths`] (le dossier de `ncs` de WP602, puis ceux de `grpcio` et
//!   `protobuf`), **puis** les dossiers du paquet ([`DefinitionVm::python_path`]) : un paquet ne peut
//!   donc pas masquer `ncs`. `python3 -s` est **gardé** (pas de dossier utilisateur) ; les
//!   dépendances installées par `pip install --user` sont rendues par le **chemin explicite** dans
//!   `python_bridge_paths` (WP602 et WP612T le trouvent par
//!   `python3 -c "import site; print(site.getusersitepackages())"`). Pas de `-I` : le mode isolé
//!   ignorerait `PYTHONPATH`. Une entrée de `PYTHONPATH` qui contient `:`, un caractère nul ou qui
//!   n'est pas un chemin absolu est refusée (`VmStartup`). Dossier courant : un dossier vide du
//!   répertoire du pont ; propre groupe de processus (`Command::process_group(0)`).
//!   Limite de mémoire (facultative) : `prlimit --data=<bytes> --` devant la commande, jamais
//!   `RLIMIT_AS` (grpcio réserve beaucoup d'adresses virtuelles et y échoue) ; la valeur minimale
//!   acceptée est [`MIN_MEMORY_MIB`], en dessous : `VmStartup`. [`DefinitionVm::command`] remplace
//!   la commande (tests de WP612T).
//! - **Sortie de la VM** : `stdout` et `stderr` sont **lus** par deux tâches du pont (jamais un tube
//!   laissé sans lecteur : il bloquerait la VM), ligne par ligne, chaque ligne bornée à
//!   `max_log_line_size` et assainie, au plus `max_log_throughput` lignes par seconde (le surplus
//!   est compté et jeté), puis écrites dans le journal du serveur sous le composant
//!   `vm:<name>:stdout|stderr`. Le **jeton est masqué** (remplacé par `***`) dans tout ce que le serveur
//!   journalise, y compris ces lignes. Côté Python, `_pont.py` (WP602) **retire** `NOS_PONT_JETON` de
//!   `os.environ` après l'avoir lu.
//! - **Pas de VM orpheline** : la VM sort d'elle-même quand son flux `Rappels` se ferme ou que son
//!   processus parent change (`os.getppid()` surveillé toutes les
//!   `period_monitoring_parent` ; exigence de WP613 et WP615). Au démarrage, le serveur supprime
//!   les sockets périmées du dossier du pont et vérifie ce dossier (WP612). Voir la proposition, § 6.1.
//! - **Dossier du pont** : `<state_directory>/`[`BRIDGE_DIRECTORY_NAME`], créé en `0700` ; refus
//!   (`InvalidBridgeDirectory`) s'il existe avec d'autres droits, un autre propriétaire (comparé au
//!   propriétaire de `/proc/self`) ou comme lien symbolique.
//! - **Séquence** : `Bonjour` (version du protocole, nom de VM, paquets) → `EnregistrerPoint` →
//!   `ComponentState` → flux bidirectionnel `Rappels`. Par ce flux le serveur envoie `create`,
//!   `pre_modification`, `post_modification`, `stop` et reçoit les réponses ; les appels de la VM
//!   vers le serveur (sessions, transactions, lecture, écriture, schéma, template, journal) sont des
//!   RPC unaires qui citent l'**identifiant de transaction du `create` en cours** : tout autre
//!   identifiant est refusé.
//! - **Limites** : message 16 Mio au plus ([`VERSION_PROTOCOL`] 1) ; 8 rappels simultanés par VM ;
//!   ligne de journal de 8 Kio ; aucune allocation de la taille annoncée par un message avant de
//!   l'avoir bornée. Tout message est une donnée externe : jamais de `panic!`.
//! - **Panne** : exception, `exit`, signal, boucle sans fin, mémoire, sortie inondée, message mal
//!   formé, coupure du flux : la demande en cours reçoit une erreur typée (`ExceptionPython`,
//!   `VmDead`, `TimeoutExceeded`, `BridgeProtocol`), la VM est relancée avec une attente croissante
//!   (1 s doublée, plafond 60 s) et passe en [`VmStatus::InFailure`] après 5 échecs de démarrage.
//!
//! ```no_run
//! use nos_compat::python_bridge::{ConfigBridge, DefinitionVm, PythonBridge};
//! use nos_compat::meta_package::CallbackModel;
//!
//! # async fn exemple() -> Result<(), nos_compat::errors::CompatError> {
//! let bridge = PythonBridge::start(ConfigBridge::default()).await?;
//! let vm = DefinitionVm {
//!     name: "l3vpn".to_owned(),
//!     packages: vec!["l3vpn".to_owned()],
//!     python_path: Vec::new(),
//!     callback_model: CallbackModel::Threading,
//!     components: Vec::new(),
//!     command: None,
//! };
//! let id = bridge.launch_vm(vm).await?;
//! println!("{} VM", bridge.vms_state().len());
//! bridge.stop_vm(&id).await?;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use nos_services::servicepoint::ExternalServiceCallback;

use crate::errors::CompatError;
use crate::meta_package::CallbackModel;

/// Version du protocole du pont (`Bonjour`) : l'entier `1`. Une autre version est refusée
/// (`ProtocolVersion`).
pub const VERSION_PROTOCOL: u32 = 1;

/// Nom de la métadonnée gRPC qui porte le jeton.
pub const TOKEN_METADATA: &str = "nos-jeton";

/// Taille maximale d'un message gRPC : 16 Mio (réglable dans [`ConfigBridge`]).
pub const MESSAGE_SIZE_MAX: usize = 16 * 1024 * 1024;

/// Longueur maximale d'une ligne de journal de VM (8 Kio).
pub const LOG_LINE_SIZE_MAX: usize = 8 * 1024;

const DURATION_MAX_CONFIG: Duration = Duration::from_millis(u32::MAX as u64);

/// Longueur maximale d'un chemin de socket Unix (limite des systèmes : 108 octets, terminateur compris).
pub const SOCKET_LENGTH_MAX: usize = 107;

/// Nom du sous-répertoire du pont, dans le répertoire d'état : `bridge`. Il contient les sockets (`<n>.sock`)
/// et le dossier courant vide des VM.
pub const BRIDGE_DIRECTORY_NAME: &str = "pont";

/// Mémoire minimale acceptée pour `max_memory_mib` : 512 Mio. En dessous, `RLIMIT_DATA` fait échouer
/// `grpcio` au démarrage : `launch_vm` rend `VmStartup`.
pub const MIN_MEMORY_MIB: u64 = 512;

/// Longueur maximale (octets) du nom d'une VM (`vm-name`) : 64.
pub const VM_NAME_LENGTH_MAX: usize = 64;
/// Longueur maximale (octets) d'un nom de composant ou de paquet venant de la VM : 128.
pub const COMPONENT_NAME_LENGTH_MAX: usize = 128;
/// Longueur maximale (octets) d'un nom de classe Python : 256.
pub const CLASS_LENGTH_MAX: usize = 256;
/// Longueur maximale (octets) du message d'une erreur venue de la VM : 1 024.
pub const ERROR_MESSAGE_LENGTH_MAX: usize = 1024;
/// Longueur maximale (octets) de la trace d'une erreur venue de la VM : 8 192.
pub const TRACE_LENGTH_MAX: usize = 8192;
/// Nombre maximal de composants et de paquets dans une VM : 256.
pub const ELEMENTS_VM_MAX: usize = 256;

/// Assainit un texte d'**une seule ligne** venu de la VM (`ErreurPont.class_name`, `.message`,
/// `Log.component`, `point`, `class_name`, `EtatComposantDemande`...) : tout caractère de contrôle
/// (catégories Unicode Cc et Cf : nul, saut de ligne, retour chariot, échappement, `DEL`, marques
/// bidirectionnelles) est remplacé par une espace, puis le texte est tronqué à `max` octets au
/// caractère entier, avec `…` en fin (compté dans `max`) quand il est coupé. Fonction pure, sans
/// panique, quel que soit le texte ; `max` à 0 rend la chaîne vide.
///
/// ```no_run
/// use nos_compat::python_bridge::sanitize_line;
///
/// assert_eq!(sanitize_line("a\u{1b}[31mb\n", 64), "a [31mb ");
/// ```
pub fn sanitize_line(text: &str, max: usize) -> String {
    sanitize(text, max, false)
}

/// Assainit une **trace** venue de la VM : comme [`sanitize_line`], mais le saut de ligne et la
/// tabulation sont gardés.
///
/// ```no_run
/// use nos_compat::python_bridge::sanitize_trace;
///
/// assert_eq!(sanitize_trace("a\nb\u{0}", 64), "a\nb ");
/// ```
pub fn sanitize_trace(text: &str, max: usize) -> String {
    sanitize(text, max, true)
}

fn sanitize(text: &str, max: usize, keep_lines: bool) -> String {
    if max == 0 {
        return String::new();
    }
    let mut own = String::new();
    for c in text.chars() {
        let category = c.is_control()
            || matches!(c as u32, 0x00ad | 0x061c | 0x200e..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff);
        own.push(
            if category && !(keep_lines && (c == '\n' || c == '\t')) {
                ' '
            } else {
                c
            },
        );
    }
    if own.len() <= max {
        return own;
    }
    let suffix = if max >= '…'.len_utf8() { "…" } else { "" };
    let limit = max.saturating_sub(suffix.len());
    let mut end = limit.min(own.len());
    while !own.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut outcome = own[..end].to_owned();
    outcome.push_str(suffix);
    outcome
}

/// Identifiant d'une VM : son nom (`vm-name`, ou le nom du paquet). Unique dans un pont.
///
/// ```
/// use nos_compat::python_bridge::IdVm;
///
/// let id = IdVm::new("l3vpn");
/// assert_eq!(id.name(), "l3vpn");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdVm(String);

impl IdVm {
    /// Construit l'identifiant d'une VM. Fonction écrite.
    pub fn new(name: &str) -> IdVm {
        IdVm(name.to_owned())
    }

    /// Le nom de la VM. Fonction écrite.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// Un composant Python à démarrer dans une VM (`NSO-PYAPI-VM-04`).
///
/// ```
/// use nos_compat::python_bridge::PythonComponent;
///
/// let c = PythonComponent {
///     package: "l3vpn".to_owned(),
///     component: "main".to_owned(),
///     class_name: "l3vpn.main.Main".to_owned(),
///     startup_phase: None,
/// };
/// assert_eq!(c.class_name, "l3vpn.main.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonComponent {
    /// Paquet qui déclare le composant.
    pub package: String,
    /// Nom du composant dans le paquet (alphabet `A-Z a-z 0-9 _ - .`, 1 à
    /// [`COMPONENT_NAME_LENGTH_MAX`] octets).
    pub component: String,
    /// Classe, en notation pointée (`module.Classe` : identifiants Python séparés par des points, 1 à
    /// [`CLASS_LENGTH_MAX`] octets).
    pub class_name: String,
    /// Phase de démarrage (`start-phase`), si donnée.
    pub startup_phase: Option<String>,
}

/// Description d'une VM à lancer : ce que `Loader::definitions_vm` rend et ce que le serveur remet
/// à [`PythonBridge::launch_vm`]. Le chargeur ne dépend pas de la supervision.
///
/// ```
/// use nos_compat::meta_package::CallbackModel;
/// use nos_compat::python_bridge::DefinitionVm;
///
/// let d = DefinitionVm {
///     name: "vm1".to_owned(),
///     packages: vec!["p".to_owned()],
///     python_path: Vec::new(),
///     callback_model: CallbackModel::Threading,
///     components: Vec::new(),
///     command: None,
/// };
/// assert!(d.command.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionVm {
    /// Nom de la VM (`vm-name`, ou le nom du paquet). Alphabet `A-Z a-z 0-9 _ - .`, 1 à
    /// [`VM_NAME_LENGTH_MAX`] octets, premier caractère lettre ou chiffre ; vérifié par `read_meta`
    /// (`MetaInvalid`, élément `vm-name`) et par `launch_vm` (`VmStartup`). Il sert de nom de fichier
    /// de socket : jamais de `/`.
    pub name: String,
    /// Les paquets qui tournent dans cette VM, triés (au plus [`ELEMENTS_VM_MAX`]).
    pub packages: Vec<String>,
    /// Chemin de modules (`PYTHONPATH`) : dossier `python/` de chaque paquet de la VM, puis ceux des
    /// paquets requis qui en ont un (`NSO-PYAPI-VM-02`). Chaque entrée est un chemin **absolu** sans `:`
    /// ni nul : une entrée qui contient `:` est refusée (`VmStartup`), car elle serait coupée en deux
    /// par `PYTHONPATH`.
    pub python_path: Vec<PathBuf>,
    /// Modèle de rappel demandé. `Multiprocessing` est accepté mais la VM tourne en `Threading`, avec
    /// un avertissement dans le journal (`NSO-PYAPI-VM-05`).
    pub callback_model: CallbackModel,
    /// Composants Python à démarrer, dans l'ordre où la VM doit les démarrer : le pont les range par
    /// phase de démarrage puis par ordre de paquet et de fichier, et les rend dans `BonjourReponse`.
    pub components: Vec<PythonComponent>,
    /// Remplace la commande de lancement par défaut (premier élément : le programme). Sert aux tests
    /// de WP612T ; `None` en production.
    pub command: Option<Vec<String>>,
}

/// Réglages du pont (délais, relance, limites). `Default` donne les valeurs du contrat ; chaque test
/// fixe ses propres délais.
///
/// Défauts des quatre délais de NSO : connexion 10 s, nouvelle session 30 s, requête 120 s, action
/// 240 s : valeurs **proposées**, à aligner sur compatibility target par l'observation (étiquette `interop`,
/// cas S15 « quatre délais » de WP619T). Le tableau **RPC -> délai** (tous les RPC), la règle « quel
/// délai l'emporte », la file d'attente du 9e rappel, le passage `Bonjour` -> `Ready` et la
/// conséquence d'un `TimeoutExceeded` sont au § 6.4 de la proposition.
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_bridge::ConfigBridge;
///
/// let c = ConfigBridge::default();
/// assert_eq!(c.stop_timeout, Duration::from_secs(1));
/// assert_eq!(c.max_simultaneous_callbacks, 8);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigBridge {
    /// Répertoire d'état : le pont y crée son sous-répertoire `0700` (sockets) et le dossier courant
    /// vide des VM. Doit être inscriptible, sinon `VmStartup` qui le nomme.
    pub state_directory: PathBuf,
    /// Programme Python par défaut (`python3`).
    pub program_python: String,
    /// Version de NSO émulée, exposée à Python (`__nos_compat__`) ; défaut `6.1.21`.
    pub emulated_ncs_version: String,
    /// Attente maximale du `Bonjour` après le lancement (défaut 10 s ; `new-session`... voir plus bas).
    pub connection_timeout: Duration,
    /// Délai de `OuvrirSession` (défaut 30 s) : `new-session-timeout` de NSO. Voir la table du § 6.4.
    pub new_session_timeout: Duration,
    /// Délai d'un appel de lecture, d'écriture ou d'un `create` (défaut 120 s) : `query-timeout`.
    pub request_timeout: Duration,
    /// Délai d'une action (défaut 240 s) : `action-timeout`. Aucune action en J6.
    pub action_timeout: Duration,
    /// Attente de la fin d'une VM après `stop`, avant de tuer son groupe (défaut 1 s,
    /// `NSO-PYAPI-TIMEOUT-04`).
    pub stop_timeout: Duration,
    /// Temps accordé à une VM, après le lancement, pour dire `Bonjour` puis ouvrir le flux `Rappels`
    /// (passage `Startup` -> `Ready`), au total (défaut 20 s). Au-delà : la VM est tuée et relancée,
    /// et compte pour un échec de démarrage. `connection_timeout` ne mesure que la première moitié
    /// (lancement -> `Bonjour`) ; le reste (`Bonjour` -> flux) dure au plus ce délai moins le temps
    /// déjà écoulé.
    pub flow_open_timeout: Duration,
    /// Période de la surveillance du processus parent par la VM (`os.getppid()`), donnée à la VM par
    /// `Bonjour` (défaut 1 s).
    pub period_monitoring_parent: Duration,
    /// Première attente avant une relance (défaut 1 s).
    pub waiting_relaunch_initial: Duration,
    /// Plafond de l'attente de relance, qui double à chaque échec (défaut 60 s).
    pub waiting_relaunch_max: Duration,
    /// Échecs de démarrage de suite avant le statut `InFailure` (défaut 5).
    pub failures_before_failed: u32,
    /// Limite de mémoire par VM, en Mio (`None` : aucune). Défaut `None`.
    pub max_memory_mib: Option<u64>,
    /// Dossiers ajoutés **en tête** de `PYTHONPATH` : celui du paquet `ncs` de WP602, puis ceux de
    /// `grpcio` et `protobuf` (y compris le dossier de `pip install --user`, que `python3 -s` ne
    /// regarde pas). Chemins absolus, sans `:`. Défaut : vide (WP618 le remplit).
    pub python_bridge_paths: Vec<PathBuf>,
    /// Rappels simultanés au plus par VM (défaut 8).
    pub max_simultaneous_callbacks: u32,
    /// Taille maximale d'un message gRPC (défaut [`MESSAGE_SIZE_MAX`]).
    pub max_message_size: usize,
    /// Taille maximale d'une ligne de journal en octets (défaut 8 Kio) ; le reste est tronqué et
    /// marqué.
    pub max_log_line_size: usize,
    /// Lignes de journal acceptées par seconde et par VM (défaut 1 000) ; le surplus est compté et
    /// jeté.
    pub max_log_throughput: u32,
}

impl ConfigBridge {
    /// Dossier du pont : `<state_directory>/bridge` ([`BRIDGE_DIRECTORY_NAME`]). Les sockets (`<n>.sock`) y
    /// sont, ainsi que le dossier courant vide des VM. Nom **fixé** : aucune autre configuration ne le
    /// déplace. Fonction écrite.
    ///
    /// ```
    /// use nos_compat::python_bridge::ConfigBridge;
    ///
    /// assert!(ConfigBridge::default().directory_bridge().ends_with("pont"));
    /// ```
    pub fn directory_bridge(&self) -> PathBuf {
        self.state_directory.join(BRIDGE_DIRECTORY_NAME)
    }
}

impl Default for ConfigBridge {
    /// Valeurs du contrat (voir la documentation du type). Fonction écrite.
    fn default() -> ConfigBridge {
        ConfigBridge {
            state_directory: PathBuf::from("nos-etat"),
            program_python: "python3".to_owned(),
            emulated_ncs_version: "6.1.21".to_owned(),
            connection_timeout: Duration::from_secs(10),
            new_session_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(120),
            action_timeout: Duration::from_secs(240),
            stop_timeout: Duration::from_secs(1),
            flow_open_timeout: Duration::from_secs(20),
            period_monitoring_parent: Duration::from_secs(1),
            waiting_relaunch_initial: Duration::from_secs(1),
            waiting_relaunch_max: Duration::from_secs(60),
            failures_before_failed: 5,
            max_memory_mib: None,
            python_bridge_paths: Vec::new(),
            max_simultaneous_callbacks: 8,
            max_message_size: MESSAGE_SIZE_MAX,
            max_log_line_size: LOG_LINE_SIZE_MAX,
            max_log_throughput: 1000,
        }
    }
}

/// Statut d'une VM (`show python-vm status`, `NSO-PYAPI-VM-08`).
///
/// ```
/// use nos_compat::python_bridge::VmStatus;
///
/// assert_eq!(VmStatus::InFailure.text(), "en-echec");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmStatus {
    /// Processus lancé, `Bonjour` pas encore reçu (ou relance en attente).
    Startup,
    /// `Bonjour` reçu et flux `Rappels` ouvert.
    Ready,
    /// Arrêtée sur demande.
    WasHalted,
    /// Trop d'échecs de démarrage de suite : plus de relance automatique.
    InFailure,
}

impl VmStatus {
    /// Texte stable utilisé par `python state` : `startup`, `ready_flag`, `stopped`, `en-failure`.
    /// Fonction écrite (table pure).
    ///
    /// ```
    /// assert_eq!(nos_compat::python_bridge::VmStatus::Ready.text(), "prete");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            VmStatus::Startup => "demarrage",
            VmStatus::Ready => "prete",
            VmStatus::WasHalted => "arretee",
            VmStatus::InFailure => "en-echec",
        }
    }
}

/// Statut d'un composant dans une VM (`ComponentState`).
///
/// ```
/// assert_eq!(nos_compat::python_bridge::VmComponentStatus::Starts.text(), "actif");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmComponentStatus {
    /// `setup()` terminé sans erreur.
    Starts,
    /// `setup()` a levé une exception (`teardown()` a été appelé).
    InFailure,
    /// Arrêté (`teardown()` terminé).
    Stopped,
}

impl VmComponentStatus {
    /// Texte stable : `active`, `error`, `stopped`. Fonction écrite.
    pub fn text(self) -> &'static str {
        match self {
            VmComponentStatus::Starts => "actif",
            VmComponentStatus::InFailure => "erreur",
            VmComponentStatus::Stopped => "arrete",
        }
    }
}

/// Dernière erreur d'une VM ou d'un composant : classe, message, trace (jamais de jeton).
///
/// ```
/// use nos_compat::python_bridge::VmError;
///
/// let e = VmError { class_name: "KeyError".to_owned(), message: "x".to_owned(), trace: String::new() };
/// assert_eq!(e.class_name, "KeyError");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmError {
    /// Classe de l'exception, ou type d'incident du pont (`VmDead`, `TimeoutExceeded`).
    pub class_name: String,
    /// Message ou détail.
    pub message: String,
    /// Trace Python (peut être vide).
    pub trace: String,
}

/// État d'un composant d'une VM, tel que la VM l'a signalé.
///
/// ```
/// use nos_compat::python_bridge::{VmComponentState, VmComponentStatus};
///
/// let e = VmComponentState {
///     package: "l3vpn".to_owned(),
///     component: "main".to_owned(),
///     class_name: "l3vpn.main.Main".to_owned(),
///     status: VmComponentStatus::Starts,
///     error: None,
/// };
/// assert!(e.error.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmComponentState {
    /// Paquet.
    pub package: String,
    /// Composant.
    pub component: String,
    /// Classe Python.
    pub class_name: String,
    /// Statut.
    pub status: VmComponentStatus,
    /// Erreur de `setup()`, si le composant est en échec.
    pub error: Option<VmError>,
}

/// État d'une VM : tout ce que `python state` affiche. **Jamais** le jeton ni l'adresse de la socket.
///
/// ```
/// use nos_compat::python_bridge::{VmState, IdVm, VmStatus};
///
/// let e = VmState {
///     id: IdVm::new("vm1"),
///     packages: vec!["p".to_owned()],
///     status: VmStatus::Ready,
///     relaunches: 0,
///     last_error: None,
///     components: Vec::new(),
/// };
/// assert_eq!(e.status, VmStatus::Ready);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmState {
    /// Identifiant (nom) de la VM.
    pub id: IdVm,
    /// Paquets de la VM, triés.
    pub packages: Vec<String>,
    /// Statut.
    pub status: VmStatus,
    /// Nombre de relances depuis `launch_vm`.
    pub relaunches: u32,
    /// Dernière erreur de la VM (exception, mort, délai, protocole).
    pub last_error: Option<VmError>,
    /// Composants et leur statut, dans l'ordre de `DefinitionVm::components`.
    pub components: Vec<VmComponentState>,
}

/// Un point de service enregistré par une VM (`EnregistrerPoint`) : ce que WP618 lit pour
/// l'enregistrer dans le registre de M7.
///
/// ```
/// use nos_compat::python_bridge::{IdVm, RecordedPoint};
///
/// let p = RecordedPoint {
///     point: "l3vpn-servicepoint".to_owned(),
///     vm: IdVm::new("vm1"),
///     class_name: "l3vpn.main.Vpn".to_owned(),
///     pre_modification: false,
///     post_modification: false,
/// };
/// assert!(!p.pre_modification);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPoint {
    /// Nom du point de service.
    pub point: String,
    /// VM qui le sert.
    pub vm: IdVm,
    /// Classe Python enregistrée.
    pub class_name: String,
    /// `pre_modification` enregistré.
    pub pre_modification: bool,
    /// `post_modification` enregistré.
    pub post_modification: bool,
}

/// Compteurs du pont, pour les métriques de WP618.
///
/// ```
/// assert_eq!(nos_compat::python_bridge::BridgeCounters::default().relaunches, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgeCounters {
    /// Lancements de processus.
    pub launches: u64,
    /// Relances après une panne.
    pub relaunches: u64,
    /// Rappels envoyés aux VM.
    pub callbacks: u64,
    /// Rappels terminés en erreur (exception, mort, délai, protocole).
    pub callbacks_in_error: u64,
    /// Délais dépassés.
    pub exceeded_timeouts: u64,
    /// Somme des durées des rappels, en millisecondes.
    pub callbacks_duration_ms: u64,
    /// Lignes de journal de VM écartées par la limite de débit.
    pub lignes_journal_jetées: u64,
}

/// Politique de relance d'une VM : attente croissante et nombre d'échecs. Tout ce qui est pur est ici,
/// pour être testé sans processus.
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_bridge::Supervisor;
///
/// let s = Supervisor::new(Duration::from_secs(1), Duration::from_secs(60), 5);
/// assert_eq!(s.max_failures(), 5);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supervisor {
    initial: Duration,
    cap: Duration,
    max_failures: u32,
}

impl Supervisor {
    /// Construit la politique. Fonction écrite.
    pub fn new(initial: Duration, cap: Duration, max_failures: u32) -> Supervisor {
        Supervisor {
            initial,
            cap,
            max_failures,
        }
    }

    /// Nombre d'échecs de suite avant `InFailure`. Fonction écrite.
    pub fn max_failures(&self) -> u32 {
        self.max_failures
    }

    /// Attente avant la relance qui suit le `n`-ième échec de suite (`n` à partir de 1) : `initial`
    /// doublée à chaque échec, plafonnée, sans débordement.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # fn exemple(s: &nos_compat::python_bridge::Supervisor) {
    /// assert_eq!(s.waiting_relaunch(1), Duration::from_secs(1));
    /// assert_eq!(s.waiting_relaunch(3), Duration::from_secs(4));
    /// # }
    /// ```
    pub fn waiting_relaunch(&self, failures: u32) -> Duration {
        let mut waiting = self.initial;
        for _ in 1..failures {
            waiting = waiting
                .checked_mul(2)
                .unwrap_or(Duration::MAX)
                .min(self.cap);
            if waiting == self.cap {
                break;
            }
        }
        waiting.min(self.cap)
    }

    /// Le statut qui suit le `n`-ième échec de démarrage de suite : `InFailure` à partir de
    /// `max_failures`, sinon `Startup` (relance en attente).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_compat::python_bridge::Supervisor) {
    /// let _statut = s.status_after_failure(5);
    /// # }
    /// ```
    pub fn status_after_failure(&self, failures: u32) -> VmStatus {
        if failures >= self.max_failures {
            VmStatus::InFailure
        } else {
            VmStatus::Startup
        }
    }
}

/// Le pont : lance, surveille, relance et arrête les VM Python, et dialogue avec elles par gRPC.
///
/// Abandonner le `PythonBridge` (`Drop`) arrête toutes les VM de son groupe de processus : aucun
/// processus orphelin, aucune demande pendante (chacune reçoit `BridgeStopped`). **Le `Drop` est écrit
/// par WP612** (le squelette n'en a pas : un corps manquant y paniquerait) ; il tue les
/// groupes de processus **avant** d'attendre les fils, sans attendre `stop_timeout`.
///
/// ```no_run
/// use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
///
/// # async fn exemple() -> Result<(), nos_compat::errors::CompatError> {
/// let bridge = PythonBridge::start(ConfigBridge::default()).await?;
/// assert!(bridge.vms_state().is_empty());
/// # Ok(()) }
/// ```
pub struct PythonBridge {
    inner: Arc<Internal>,
}

struct Internal {
    config: ConfigBridge,
    stopped: AtomicBool,
    vms: Mutex<BTreeMap<String, Arc<VmInternal>>>,
    points: Mutex<BTreeMap<String, RecordedPoint>>,
    counters: Mutex<BridgeCounters>,
    next: AtomicU64,
    directory: PathBuf,
}

struct VmInternal {
    definition: DefinitionVm,
    state: Mutex<VmState>,
    stopped_voluntarily: AtomicBool,
    cycle_process: tokio::sync::Mutex<()>,
    token: Mutex<String>,
    socket: PathBuf,
    child: Mutex<Option<Child>>,
    outputs: Mutex<Option<mpsc::Sender<Result<proto::MessageServeur, Status>>>>,
    waiting: Mutex<BTreeMap<u64, oneshot::Sender<proto::ReponseRappel>>>,
    access: Mutex<BTreeMap<u64, Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>>>,
    deadlines: Mutex<BTreeMap<u64, tokio::time::Instant>>,
    semaphore: Semaphore,
    version_denied: Mutex<Option<u32>>,
    /// Cause de la mort en cours (faute de protocole, délai), publiée par le superviseur.
    cause_death: Mutex<Option<VmError>>,
    log_limiter: Arc<Mutex<LogLimiter>>,
}

struct LogLimiter {
    start: std::time::Instant,
    lines: u32,
    lignes_jetées: u64,
}

mod proto {
    tonic::include_proto!("nos.pont.v1");
}

impl PythonBridge {
    /// Démarre le pont : crée le sous-répertoire [`BRIDGE_DIRECTORY_NAME`] du répertoire d'état en
    /// `0700` (`DirBuilder`, `mode(0o700)`), supprime les sockets `*.sock` périmées
    /// qu'il contient (restes d'un serveur tué par `SIGKILL`), vérifie la configuration (délais non
    /// nuls, `max_memory_mib` au moins [`MIN_MEMORY_MIB`]) et ne lance aucune VM ni aucune socket
    /// (une par VM, à `launch_vm`).
    ///
    /// Si le dossier existe déjà, il est **refusé** quand ses droits ne sont pas exactement `0700`,
    /// quand son propriétaire n'est pas celui du processus du serveur (comparé à `/proc/self`), ou
    /// quand c'est un lien symbolique ou autre chose qu'un dossier : aucun correctif silencieux.
    ///
    /// # Erreurs
    ///
    /// `Io` (répertoire d'état absent ou non inscriptible : le message le nomme),
    /// `InvalidBridgeDirectory` (droits, propriétaire, lien symbolique), `BridgeStopped` jamais.
    ///
    /// ```no_run
    /// use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
    ///
    /// # async fn exemple() -> Result<(), nos_compat::errors::CompatError> {
    /// let _pont = PythonBridge::start(ConfigBridge::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn start(config: ConfigBridge) -> Result<PythonBridge, CompatError> {
        let folder = config.directory_bridge();
        if config.connection_timeout.is_zero()
            || config.new_session_timeout.is_zero()
            || config.request_timeout.is_zero()
            || config.action_timeout.is_zero()
            || config.stop_timeout.is_zero()
            || config.flow_open_timeout.is_zero()
            || config.period_monitoring_parent.is_zero()
            || config.waiting_relaunch_initial.is_zero()
            || config.waiting_relaunch_max < config.waiting_relaunch_initial
            || config.failures_before_failed == 0
            || config.max_simultaneous_callbacks == 0
            || config.max_message_size == 0
        {
            return Err(CompatError::VmStartup {
                vm: "pont".into(),
                reason: "les délais et limites doivent être strictement positifs".into(),
            });
        }
        if [
            config.connection_timeout,
            config.new_session_timeout,
            config.request_timeout,
            config.action_timeout,
            config.stop_timeout,
            config.flow_open_timeout,
            config.period_monitoring_parent,
            config.waiting_relaunch_initial,
            config.waiting_relaunch_max,
        ]
        .into_iter()
        .any(|d| d > DURATION_MAX_CONFIG)
        {
            return Err(vm_startup(
                "pont",
                "un délai dépasse la borne représentable par le protocole",
            ));
        }
        if config.max_message_size > MESSAGE_SIZE_MAX
            || config.max_log_line_size > LOG_LINE_SIZE_MAX
        {
            return Err(vm_startup(
                "pont",
                "les tailles configurées dépassent les limites du protocole",
            ));
        }
        if config.max_memory_mib.is_some_and(|m| m < MIN_MEMORY_MIB) {
            return Err(CompatError::VmStartup {
                vm: "pont".into(),
                reason: format!("la limite mémoire doit être d'au moins {MIN_MEMORY_MIB} Mio"),
            });
        }
        if !config.state_directory.is_dir() {
            return Err(io_compat(&config.state_directory));
        }
        if folder.exists() {
            let meta = fs::symlink_metadata(&folder)
                .map_err(|_| bridge_dir_error(&folder, "lecture des droits impossible"))?;
            let owner = fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(meta.uid());
            let default_value = if meta.file_type().is_symlink() {
                Some("le dossier du pont ne doit pas être un lien symbolique")
            } else if !meta.is_dir() {
                Some("le dossier du pont existe mais n'est pas un dossier")
            } else if meta.uid() != owner {
                Some("le dossier du pont doit appartenir au serveur")
            } else if meta.permissions().mode() & 0o777 != 0o700 {
                Some("le dossier du pont doit avoir les droits 0700")
            } else {
                None
            };
            if let Some(reason) = default_value {
                return Err(bridge_dir_error(&folder, reason));
            }
        } else {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&folder).map_err(|_| io_compat(&folder))?;
        }
        for entry in fs::read_dir(&folder).map_err(|_| io_compat(&folder))? {
            let entry = entry.map_err(|_| io_compat(&folder))?;
            if entry.path().extension().is_some_and(|e| e == "sock") {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(PythonBridge {
            inner: Arc::new(Internal {
                config,
                stopped: AtomicBool::new(false),
                vms: Mutex::new(BTreeMap::new()),
                points: Mutex::new(BTreeMap::new()),
                counters: Mutex::new(BridgeCounters::default()),
                next: AtomicU64::new(1),
                directory: folder,
            }),
        })
    }

    /// Les réglages du pont. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_compat::python_bridge::PythonBridge) {
    /// let _stop = p.config().stop_timeout;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigBridge {
        &self.inner.config
    }

    /// Lance une VM : jeton neuf, socket neuve, processus dans son propre groupe, puis **attend le
    /// `Bonjour`** au plus `connection_timeout`. Rend l'identifiant quand la VM a dit `Bonjour` (elle peut
    /// encore être `Startup` : le flux `Rappels` s'ouvre ensuite, au plus `flow_open_timeout` après
    /// le lancement, sinon la VM est tuée et relancée ; `vms_state` le dit). Les relances suivantes sont
    /// faites par le pont seul. Un `create` demandé pendant `Startup` **attend** (dans son propre
    /// délai, § 6.4 de la proposition) ; si la VM passe `InFailure` ou `WasHalted` pendant l'attente, il rend
    /// `VmDead`.
    ///
    /// Le nom de la VM, les chemins de `PYTHONPATH` (pas de `:`) et `max_memory_mib` (au moins
    /// [`MIN_MEMORY_MIB`]) sont contrôlés avant tout lancement.
    ///
    /// # Erreurs
    ///
    /// `VmAlreadyLaunched`, `BridgeStopped`, `VmStartup` (nom invalide, entrée de `PYTHONPATH` contenant `:`,
    /// commande introuvable, répertoire d'état inutilisable, pas de `Bonjour` dans le délai : le
    /// processus est tué et rien ne reste), `ProtocolVersion` (version annoncée différente : la
    /// réponse de `Bonjour` porte `CODE_ERREUR_VERSION_PROTOCOLE`, VM arrêtée, aucune donnée servie).
    ///
    /// ```no_run
    /// # use nos_compat::python_bridge::{DefinitionVm, PythonBridge};
    /// # async fn exemple(bridge: &PythonBridge, definition: DefinitionVm) -> Result<(), nos_compat::errors::CompatError> {
    /// let _id = bridge.launch_vm(definition).await?;
    /// # Ok(()) }
    /// ```
    pub async fn launch_vm(&self, definition: DefinitionVm) -> Result<IdVm, CompatError> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Err(CompatError::BridgeStopped);
        }
        let name = definition.name.clone();
        if !valid_name(&name)
            || definition.packages.len() > ELEMENTS_VM_MAX
            || definition.components.len() > ELEMENTS_VM_MAX
            || definition.python_path.len() > ELEMENTS_VM_MAX
        {
            return Err(vm_startup(&name, "nom ou nombre de composants invalide"));
        }
        for p in definition
            .python_path
            .iter()
            .chain(self.inner.config.python_bridge_paths.iter())
        {
            let s = p.to_string_lossy();
            if !p.is_absolute() || s.contains(':') || s.contains('\0') {
                return Err(vm_startup(
                    &name,
                    "PYTHONPATH doit contenir des chemins absolus sans ':' ni nul",
                ));
            }
        }
        if definition.callback_model == CallbackModel::Multiprocessing {
            tracing::warn!(
                target: "nos_compat::python",
                vm = %name,
                "modèle multiprocessing demandé : la VM tourne en threading (J6)"
            );
        }
        let socket = self.inner.directory.join(format!("{}.sock", name));
        if socket.as_os_str().as_encoded_bytes().len() > SOCKET_LENGTH_MAX {
            return Err(vm_startup(&name, "chemin de socket Unix trop long"));
        }
        let vm = Arc::new(VmInternal {
            definition: definition.clone(),
            state: Mutex::new(VmState {
                id: IdVm::new(&name),
                packages: definition.packages.clone(),
                status: VmStatus::Startup,
                relaunches: 0,
                last_error: None,
                components: Vec::new(),
            }),
            stopped_voluntarily: AtomicBool::new(false),
            cycle_process: tokio::sync::Mutex::new(()),
            token: Mutex::new(token()),
            socket: socket.clone(),
            child: Mutex::new(None),
            outputs: Mutex::new(None),
            waiting: Mutex::new(BTreeMap::new()),
            access: Mutex::new(BTreeMap::new()),
            deadlines: Mutex::new(BTreeMap::new()),
            semaphore: Semaphore::new(self.inner.config.max_simultaneous_callbacks as usize),
            version_denied: Mutex::new(None),
            cause_death: Mutex::new(None),
            log_limiter: Arc::new(Mutex::new(LogLimiter {
                start: std::time::Instant::now(),
                lines: 0,
                lignes_jetées: 0,
            })),
        });
        {
            let mut vms = lock(&self.inner.vms);
            if vms.contains_key(&name) {
                return Err(CompatError::VmAlreadyLaunched { vm: name });
            }
            vms.insert(name.clone(), vm.clone());
        }
        match start_process(&self.inner, &vm).await {
            Ok(()) => {
                launch_supervisor(self.inner.clone(), vm);
                Ok(IdVm::new(&name))
            }
            Err(e) => {
                lock(&vm.state).last_error = Some(VmError {
                    class_name: "VmDemarrage".into(),
                    message: e.to_string(),
                    trace: String::new(),
                });
                launch_supervisor(self.inner.clone(), vm);
                Err(e)
            }
        }
    }

    /// Arrête une VM : `stop` sur le flux `Rappels`, attente de **la sortie volontaire** pendant au
    /// plus `stop_timeout`, puis arrêt du **groupe** de processus (enfants compris) **avant** d'attendre
    /// le fils (`wait`) : on ne se met jamais à attendre un fils sans avoir déjà tué son groupe, sinon
    /// un petit-fils qui garde les tubes ouverts bloquerait l'attente. Socket supprimée. Les demandes en
    /// cours reçoivent `VmDead`.
    ///
    /// # Erreurs
    ///
    /// `VmUnknown`, `BridgeStopped`.
    ///
    /// ```no_run
    /// # use nos_compat::python_bridge::{IdVm, PythonBridge};
    /// # async fn exemple(bridge: &PythonBridge, id: IdVm) -> Result<(), nos_compat::errors::CompatError> {
    /// bridge.stop_vm(&id).await?;
    /// # Ok(()) }
    /// ```
    pub async fn stop_vm(&self, id: &IdVm) -> Result<(), CompatError> {
        let vm = lock(&self.inner.vms)
            .get(id.name())
            .cloned()
            .ok_or_else(|| CompatError::VmUnknown {
                vm: id.name().to_owned(),
            })?;
        // Publier l'arrêt avant d'attendre un cycle de relance ou de tuer le processus : une tâche
        // de fond déjà réveillée doit pouvoir abandonner son travail sans remettre la VM en marche.
        vm.stopped_voluntarily.store(true, Ordering::SeqCst);
        let _cycle = vm.cycle_process.lock().await;
        lock(&vm.state).status = VmStatus::WasHalted;
        let output = { lock(&vm.outputs).clone() };
        if let Some(tx) = output {
            let _ = tx
                .send(Ok(proto::MessageServeur {
                    id_demande: 0,
                    body: Some(proto::message_serveur::Body::Stop(proto::DemandeArret {
                        timeout_ms: millis(self.inner.config.stop_timeout),
                    })),
                }))
                .await;
        }
        stop_process(&self.inner, &vm, self.inner.config.stop_timeout).await;
        lock(&vm.state).status = VmStatus::WasHalted;
        let _ = fs::remove_file(&vm.socket);
        Ok(())
    }

    /// Arrête toutes les VM puis le pont ; les appels suivants rendent `BridgeStopped`.
    ///
    /// ```no_run
    /// # async fn exemple(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// bridge.stop().await;
    /// # }
    /// ```
    pub async fn stop(&self) {
        if self.inner.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        for vm in vms {
            vm.stopped_voluntarily.store(true, Ordering::SeqCst);
            let _cycle = vm.cycle_process.lock().await;
            stop_process(&self.inner, &vm, Duration::ZERO).await;
            lock(&vm.state).status = VmStatus::WasHalted;
        }
    }

    /// Photographie de l'état de toutes les VM, triée par nom (`NSO-PYAPI-VM-08`). Fonction rapide, sans
    /// attente d'une VM.
    ///
    /// ```no_run
    /// # fn exemple(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// for vm in bridge.vms_state() {
    ///     println!("{} {}", vm.id.name(), vm.status.text());
    /// }
    /// # }
    /// ```
    pub fn vms_state(&self) -> Vec<VmState> {
        let mut states: Vec<_> = lock(&self.inner.vms)
            .values()
            .map(|v| lock(&v.state).clone())
            .collect();
        states.sort_by(|a, b| a.id.cmp(&b.id));
        states
    }

    /// Les points de service enregistrés par les VM, triés par nom de point.
    ///
    /// ```no_run
    /// # fn exemple(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// let _points = bridge.points_recorded();
    /// # }
    /// ```
    pub fn points_recorded(&self) -> Vec<RecordedPoint> {
        lock(&self.inner.points).values().cloned().collect()
    }

    /// Les compteurs du pont (relances, rappels, délais).
    ///
    /// ```no_run
    /// # fn exemple(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// let _c = bridge.counters();
    /// # }
    /// ```
    pub fn counters(&self) -> BridgeCounters {
        let mut counters = *lock(&self.inner.counters);
        counters.lignes_journal_jetées = lock(&self.inner.vms)
            .values()
            .map(|vm| lock(&vm.log_limiter).lignes_jetées)
            .fold(0u64, u64::saturating_add);
        counters
    }

    /// Le rappel externe d'un point de service, utilisable comme `Arc<dyn ExternalServiceCallback>` et
    /// enregistrable par `ServicePointRegistry::record_external_callback`. Choisit la VM qui a
    /// enregistré `point` **à chaque appel** (une VM relancée est de nouveau servie). Pour un point
    /// qu'aucune VM n'a enregistré, l'objet est rendu quand même : son `create` rend
    /// `ExternalCallbackError::Absent` (`MissingCallback`), sans rien envoyer à une VM.
    ///
    /// **Déterminisme** : un point est servi par **une seule** VM (un second `EnregistrerPoint` du même
    /// point par une autre VM est refusé) ; si l'état intermédiaire d'une relance en montrait deux, la
    /// VM de nom le plus petit l'emporte. Le résultat de `callback_for` ne dépend donc jamais d'un ordre
    /// d'arrivée.
    ///
    /// Un `create` : le pont alloue un identifiant de demande et de transaction, envoie la demande sur
    /// `Rappels` avec son délai et le `traceparent`, relaie les appels de la VM vers
    /// `CallbackContext::access`, puis rend les propriétés ou une erreur typée. Jamais plus de
    /// `max_simultaneous_callbacks` demandes en vol par VM ; la réponse est toujours rattachée à **sa**
    /// demande. Un rappel de plus (le 9e quand 8 sont en cours) **attend son tour** dans une file d'attente
    /// **bornée par son propre délai** (le délai court dès l'entrée dans `create`) ; s'il expire avant de
    /// partir, il rend `TimeoutExceeded` avec l'appel `file-callbacks`, et rien n'est envoyé à la VM. Quel
    /// délai l'emporte (`CallbackContext::timeout` ou `request_timeout`), le sort d'un `TimeoutExceeded` (la VM
    /// est tuée, relancée, et les autres demandes en cours de cette VM échouent avec `VmDead`) : § 6.4
    /// de la proposition.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::{ExternalServiceCallback, ServicePointRegistry};
    /// # fn exemple(bridge: &nos_compat::python_bridge::PythonBridge, registry: &ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// let callback: Arc<dyn ExternalServiceCallback> = bridge.callback_for("l3vpn-servicepoint");
    /// registry.record_external_callback("l3vpn-servicepoint", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn callback_for(&self, point: &str) -> Arc<dyn ExternalServiceCallback> {
        Arc::new(BridgeCallback {
            inner: self.inner.clone(),
            point: point.to_owned(),
        })
    }
}

impl Drop for PythonBridge {
    fn drop(&mut self) {
        if self.inner.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        for vm in vms {
            vm.stopped_voluntarily.store(true, Ordering::SeqCst);
            let child = lock(&vm.child).take();
            if let Some(mut child) = child {
                kill_group(child.id());
                let _ = child.wait();
            }
            notify_vm_dead(&vm, "pont abandonné");
            lock(&vm.state).status = VmStatus::WasHalted;
            let _ = fs::remove_file(&vm.socket);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
fn io_compat(p: &Path) -> CompatError {
    CompatError::Io {
        path: p.to_path_buf(),
        message: "accès au répertoire du pont impossible".into(),
    }
}
fn bridge_dir_error(p: &Path, reason: &str) -> CompatError {
    CompatError::InvalidBridgeDirectory {
        directory: p.to_path_buf(),
        reason: reason.into(),
    }
}
fn vm_startup(vm: &str, reason: &str) -> CompatError {
    CompatError::VmStartup {
        vm: vm.into(),
        reason: reason.into(),
    }
}
fn millis(d: Duration) -> u32 {
    d.as_millis().min(u32::MAX as u128) as u32
}
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= VM_NAME_LENGTH_MAX
        && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !n.contains("..")
}
fn token() -> String {
    let mut b = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
    }
    // Lancement refusé si l'aléa système manque ; cette valeur aléatoire ne sert pas de secret.
    String::new()
}
fn new_traceparent() -> Option<String> {
    let random = token();
    if random.len() != 64 {
        return None;
    }
    let trace = &random[..32];
    let span = &random[32..48];
    if trace.bytes().all(|b| b == b'0') || span.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(format!("00-{trace}-{span}-01"))
}
fn constant_time(a: &[u8], b: &[u8]) -> bool {
    let mut d = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        d |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    d == 0
}

async fn start_process(i: &Arc<Internal>, vm: &Arc<VmInternal>) -> Result<(), CompatError> {
    *lock(&vm.cause_death) = None;
    let current_token = lock(&vm.token).clone();
    if current_token.len() != 64 {
        return Err(vm_startup(
            vm.state
                .lock()
                .map(|s| s.id.name().to_owned())
                .unwrap_or_default()
                .as_str(),
            "source d'aléa système indisponible",
        ));
    }
    let _ = fs::remove_file(&vm.socket);
    let listener = UnixListener::bind(&vm.socket).map_err(|e| {
        vm_startup(
            vm.state
                .lock()
                .map(|s| s.id.name().to_owned())
                .unwrap_or_default()
                .as_str(),
            &format!("socket Unix: {e}"),
        )
    })?;
    let mut perms = fs::metadata(&vm.socket)
        .map_err(|_| io_compat(&vm.socket))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&vm.socket, perms).map_err(|_| io_compat(&vm.socket))?;
    let name = vm
        .state
        .lock()
        .map(|s| s.id.name().to_owned())
        .unwrap_or_default();
    let mut cmd = if let Some(args) = &vm.definition.command {
        let (program, rest) = args
            .split_first()
            .ok_or_else(|| vm_startup(&name, "commande de lancement vide"))?;
        let mut c = Command::new(program);
        c.args(rest);
        c
    } else {
        let mut c = Command::new(&i.config.program_python);
        c.args([
            "-s",
            "-B",
            "-c",
            "import ncs.application as a; a._start_vm()",
        ]);
        c
    };
    let paths: Vec<String> = i
        .config
        .python_bridge_paths
        .iter()
        .chain(vm.definition.python_path.iter())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    cmd.env_clear()
        .env("PYTHONPATH", paths.join(":"))
        .env(
            "NOS_PONT_ADRESSE",
            format!("unix://{}", vm.socket.display()),
        )
        .env("NOS_PONT_JETON", &current_token)
        .env("NOS_VM_NOM", &name)
        .env("LANG", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&i.directory)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(m) = i.config.max_memory_mib {
        let bytes = m
            .checked_mul(1024 * 1024)
            .ok_or_else(|| vm_startup(&name, "limite mémoire trop grande"))?;
        let mut c = Command::new("prlimit");
        c.arg(format!("--data={bytes}")).arg("--");
        if let Some(args) = &vm.definition.command {
            c.args(args);
        } else {
            c.arg(&i.config.program_python).args([
                "-s",
                "-B",
                "-c",
                "import ncs.application as a; a._start_vm()",
            ]);
        }
        c.env_clear()
            .env("PYTHONPATH", paths_join(&i.config, &vm.definition))
            .env(
                "NOS_PONT_ADRESSE",
                format!("unix://{}", vm.socket.display()),
            )
            .env("NOS_PONT_JETON", &current_token)
            .env("NOS_VM_NOM", &name)
            .env("LANG", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&i.directory)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd = c;
    }
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd.spawn().map_err(|e| {
        vm_startup(
            &name,
            &format!(
                "lancement du processus {}: {e}",
                sanitize_line(&program, 512)
            ),
        )
    })?;
    if let Some(out) = child.stdout.take() {
        read_output(
            out,
            format!("vm:{name}:stdout"),
            i.config.max_log_line_size,
            i.config.max_log_throughput,
            &current_token,
            vm.log_limiter.clone(),
        );
    }
    if let Some(err) = child.stderr.take() {
        read_output(
            err,
            format!("vm:{name}:stderr"),
            i.config.max_log_line_size,
            i.config.max_log_throughput,
            &current_token,
            vm.log_limiter.clone(),
        );
    }
    *lock(&vm.child) = Some(child);
    if i.stopped.load(Ordering::SeqCst) {
        stop_process(i, vm, Duration::ZERO).await;
        return Err(CompatError::BridgeStopped);
    }
    let i2 = i.clone();
    let vm2 = vm.clone();
    tokio::spawn(async move {
        let incoming = tonic::codegen::tokio_stream::wrappers::UnixListenerStream::new(listener);
        let service = GrpcBridge {
            inner: i2.clone(),
            vm: vm2.clone(),
        };
        let vm3 = vm2.clone();
        if let Err(e) = Server::builder()
            .add_service(
                proto::server_server::ServerServer::new(service)
                    .max_decoding_message_size(i2.config.max_message_size)
                    .max_encoding_message_size(i2.config.max_message_size),
            )
            .serve_with_incoming(incoming)
            .await
        {
            let message = sanitize_line(&e.to_string(), ERROR_MESSAGE_LENGTH_MAX);
            lock(&vm3.state).last_error = Some(VmError {
                class_name: "ServeurGrpc".into(),
                message: message.clone(),
                trace: String::new(),
            });
            tracing::error!(target: "nos_compat::python", error = %e, "serveur gRPC Unix interrompu");
        }
    });
    let child_pid = lock(&vm.child).as_ref().map(Child::id).unwrap_or_default();
    let timeout = i.config.connection_timeout;
    let opening = i.config.flow_open_timeout;
    let mut connected = false;
    let start = tokio::time::Instant::now();
    loop {
        if let Some(cur_path) = lock(&vm.child).as_mut()
            && cur_path.try_wait().ok().flatten().is_some()
        {
            break;
        }
        let ready_flag = lock(&vm.state).status == VmStatus::Ready;
        let flow_open = lock(&vm.outputs).is_some();
        if ready_flag && flow_open {
            connected = true;
            break;
        }
        let version_denied = *lock(&vm.version_denied);
        if let Some(received_entry) = version_denied {
            kill_group(child_pid);
            stop_process(i, vm, Duration::ZERO).await;
            return Err(CompatError::ProtocolVersion {
                expected_value: VERSION_PROTOCOL,
                received_entry,
            });
        }
        let elapsed = start.elapsed();
        if (lock(&vm.state).status != VmStatus::Ready && elapsed >= timeout) || elapsed >= opening {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if connected {
        let mut counters = lock(&i.counters);
        counters.launches = counters.launches.saturating_add(1);
        Ok(())
    } else {
        let flow_expected = lock(&vm.state).status == VmStatus::Ready;
        let server_error = lock(&vm.state)
            .last_error
            .as_ref()
            .filter(|e| e.class_name == "ServeurGrpc")
            .map(|e| format!("; serveur gRPC : {}", e.message))
            .unwrap_or_default();
        kill_group(child_pid);
        stop_process(i, vm, Duration::ZERO).await;
        // Le démarrage a échoué : la VM n'est plus prête (Bonjour a pu réussir sans flux Rappels).
        define_status_if_active(vm, VmStatus::Startup);
        Err(CompatError::VmStartup {
            vm: name,
            reason: format!(
                "{} dans le délai de {} ms{server_error}",
                if flow_expected {
                    "flux Rappels non ouvert"
                } else {
                    "aucun Bonjour"
                },
                if flow_expected {
                    opening.as_millis()
                } else {
                    timeout.as_millis()
                }
            ),
        })
    }
}
fn paths_join(c: &ConfigBridge, d: &DefinitionVm) -> String {
    c.python_bridge_paths
        .iter()
        .chain(d.python_path.iter())
        .map(|p| p.to_string_lossy())
        .collect::<Vec<_>>()
        .join(":")
}
fn read_output<R: std::io::Read + Send + 'static>(
    r: R,
    target: String,
    max: usize,
    throughput: u32,
    secret: &str,
    limiter: Arc<Mutex<LogLimiter>>,
) {
    let secret = secret.to_owned();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(r);
        let mut line = Vec::new();
        loop {
            match read_bounded_line(&mut reader, &mut line, max) {
                Ok((0, false)) | Err(_) => break,
                Ok((_, truncated_text)) => {
                    if truncated_text && max >= '…'.len_utf8() {
                        let end = max - '…'.len_utf8();
                        line.truncate(end.min(line.len()));
                        line.extend_from_slice("…".as_bytes());
                    }
                    if authorize_log(&limiter, throughput) {
                        let s = String::from_utf8_lossy(&line);
                        let s = s.replace(&secret, "***").replace(['\n', '\r'], " ");
                        tracing::info!(target: "nos_compat::python", component = %target, message = %sanitize_line(&s, max));
                    }
                }
            }
        }
    });
}

fn authorize_log(limiter: &Mutex<LogLimiter>, throughput_max: u32) -> bool {
    let mut limit = lock(limiter);
    if limit.start.elapsed() >= Duration::from_secs(1) {
        limit.start = std::time::Instant::now();
        limit.lines = 0;
    }
    if limit.lines >= throughput_max {
        limit.lignes_jetées = limit.lignes_jetées.saturating_add(1);
        return false;
    }
    limit.lines = limit.lines.saturating_add(1);
    true
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<(usize, bool)> {
    line.clear();
    let mut length = 0usize;
    let mut truncated_text = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok((length, truncated_text));
        }
        let line_end = buffer.iter().position(|b| *b == b'\n');
        let consume = line_end.map_or(buffer.len(), |p| p + 1);
        let remaining = max.saturating_sub(line.len());
        let keep = remaining.min(consume);
        line.extend_from_slice(&buffer[..keep]);
        length = length.saturating_add(consume);
        truncated_text |= keep < consume;
        reader.consume(consume);
        if line_end.is_some() {
            return Ok((length, truncated_text));
        }
    }
}
fn kill_group(pid: u32) {
    if pid != 0 {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status();
    }
}

/// Note la cause de la mort d'une VM tuée parce qu'un appel a dépassé son délai.
fn note_delay(vm: &VmInternal, timeout_ms: u32) {
    note_death_cause(
        vm,
        VmError {
            class_name: "DelaiDepasse".into(),
            message: format!("appel requete : délai de {timeout_ms} ms dépassé"),
            trace: String::new(),
        },
    );
}

/// Publie tout de suite la cause de la mort d'une VM et la garde pour le superviseur (qui ne la
/// remplace pas par le code de sortie du processus).
fn note_death_cause(vm: &VmInternal, error: VmError) {
    lock(&vm.state).last_error = Some(error.clone());
    *lock(&vm.cause_death) = Some(error);
}

fn kill_blocked_vm(vm: &VmInternal) {
    if let Some(pid) = lock(&vm.child).as_ref().map(Child::id) {
        kill_group(pid);
    }
    notify_vm_dead(vm, "processus Python bloqué puis arrêté");
}

fn notify_vm_dead(vm: &VmInternal, message: &str) {
    let pending = std::mem::take(&mut *lock(&vm.waiting));
    for (_, tx) in pending {
        let _ = tx.send(proto::ReponseRappel {
            id_demande: 0,
            outcome: Some(proto::reponse_rappel::Outcome::Error(proto::ErreurPont {
                code: proto::CodeErreur::Internal as i32,
                class_name: "VmMorte".into(),
                message: message.into(),
                trace: String::new(),
            })),
        });
    }
    lock(&vm.access).clear();
    lock(&vm.deadlines).clear();
}
async fn stop_process(i: &Arc<Internal>, vm: &Arc<VmInternal>, timeout: Duration) {
    let pid = lock(&vm.child).as_ref().map(Child::id).unwrap_or_default();
    let timeout = timeout.min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    while pid != 0 && tokio::time::Instant::now() < deadline {
        let terminated = lock(&vm.child)
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
            .is_some();
        if terminated {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    kill_group(pid);
    let child = { lock(&vm.child).take() };
    if let Some(mut child) = child {
        // Attente par sondage (jamais un `wait` bloquant sur un fil de l'exécuteur) ; le signal est
        // renvoyé à chaque tour : un signal perdu ne doit pas bloquer l'arrêt.
        for _ in 0..500 {
            if child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
                break;
            }
            kill_group(pid);
            let _ = child.kill();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    notify_vm_dead(vm, "pont arrêté");
    let _ = fs::remove_file(&vm.socket);
    let _ = i;
}

fn launch_supervisor(i: Arc<Internal>, vm: Arc<VmInternal>) {
    tokio::spawn(async move {
        let mut failures = 0u32;
        let policy = Supervisor::new(
            i.config.waiting_relaunch_initial,
            i.config.waiting_relaunch_max,
            i.config.failures_before_failed,
        );
        loop {
            if i.stopped.load(Ordering::SeqCst)
                || vm.stopped_voluntarily.load(Ordering::SeqCst)
                || lock(&vm.state).status == VmStatus::WasHalted
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            let output = {
                let mut child = lock(&vm.child);
                match child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    Some(s) => {
                        *child = None;
                        Some(s)
                    }
                    None => None,
                }
            };
            if i.stopped.load(Ordering::SeqCst) || vm.stopped_voluntarily.load(Ordering::SeqCst) {
                break;
            }
            if let Some(status) = output {
                use std::os::unix::process::ExitStatusExt;
                failures = failures.saturating_add(1);
                let name = vm
                    .state
                    .lock()
                    .map(|e| e.id.name().to_owned())
                    .unwrap_or_default();
                let error = VmError {
                    class_name: "VmMorte".into(),
                    message: status
                        .code()
                        .map(|c| format!("code {c}"))
                        .or_else(|| status.signal().map(|s| format!("signal {s}")))
                        .unwrap_or_else(|| "sortie inconnue".into()),
                    trace: String::new(),
                };
                // La cause notée avant la mort (faute de protocole, délai) passe avant le code de sortie.
                let cause = lock(&vm.cause_death).take();
                lock(&vm.state).last_error = Some(cause.unwrap_or(error));
                let pending = std::mem::take(&mut *lock(&vm.waiting));
                for (_, tx) in pending {
                    let _ = tx.send(proto::ReponseRappel {
                        id_demande: 0,
                        outcome: Some(proto::reponse_rappel::Outcome::Error(
                            proto::ErreurPont {
                                code: proto::CodeErreur::Internal as i32,
                                class_name: "VmMorte".into(),
                                message: "processus Python arrêté".into(),
                                trace: String::new(),
                            },
                        )),
                    });
                }
                if failures >= policy.max_failures() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                if !define_status_if_active(&vm, VmStatus::Startup) {
                    break;
                }
                let waiting = policy.waiting_relaunch(failures);
                let _ = &name;
                tokio::time::sleep(waiting).await;
                let _cycle = vm.cycle_process.lock().await;
                if i.stopped.load(Ordering::SeqCst)
                    || vm.stopped_voluntarily.load(Ordering::SeqCst)
                {
                    break;
                }
                lock(&vm.outputs).take();
                let new_token = token();
                if new_token.is_empty() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                *lock(&vm.token) = new_token;
                {
                    let mut state = lock(&vm.state);
                    state.relaunches = state.relaunches.saturating_add(1);
                }
                {
                    let mut counters = lock(&i.counters);
                    counters.relaunches = counters.relaunches.saturating_add(1);
                }
                match start_process(&i, &vm).await {
                    Ok(()) => {
                        failures = 0;
                    }
                    Err(e) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            } else if lock(&vm.child).is_none() && lock(&vm.state).status == VmStatus::Startup {
                failures = failures.saturating_add(1);
                if failures >= policy.max_failures() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                tokio::time::sleep(policy.waiting_relaunch(failures)).await;
                let _cycle = vm.cycle_process.lock().await;
                if i.stopped.load(Ordering::SeqCst)
                    || vm.stopped_voluntarily.load(Ordering::SeqCst)
                {
                    break;
                }
                *lock(&vm.token) = token();
                {
                    let mut state = lock(&vm.state);
                    state.relaunches = state.relaunches.saturating_add(1);
                }
                {
                    let mut counters = lock(&i.counters);
                    counters.relaunches = counters.relaunches.saturating_add(1);
                }
                match start_process(&i, &vm).await {
                    Ok(()) => {
                        failures = 0;
                    }
                    Err(e) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            }
        }
    });
}

fn define_status_if_active(vm: &VmInternal, status: VmStatus) -> bool {
    let mut state = lock(&vm.state);
    if vm.stopped_voluntarily.load(Ordering::SeqCst) {
        return false;
    }
    state.status = status;
    true
}

struct GrpcBridge {
    inner: Arc<Internal>,
    vm: Arc<VmInternal>,
}
type OutgoingFlow =
    tonic::codegen::tokio_stream::wrappers::ReceiverStream<Result<proto::MessageServeur, Status>>;

struct RpcError {
    code: tonic::Code,
    message: &'static str,
}

impl From<RpcError> for Status {
    fn from(e: RpcError) -> Self {
        match e.code {
            tonic::Code::InvalidArgument => Self::invalid_argument(e.message),
            tonic::Code::Unauthenticated => Self::unauthenticated(e.message),
            tonic::Code::PermissionDenied => Self::permission_denied(e.message),
            tonic::Code::FailedPrecondition => Self::failed_precondition(e.message),
            tonic::Code::ResourceExhausted => Self::resource_exhausted(e.message),
            _ => Self::unknown(e.message),
        }
    }
}

fn auth<T>(r: &Request<T>, vm: &VmInternal) -> Result<(), RpcError> {
    let value = r
        .metadata()
        .get(TOKEN_METADATA)
        .and_then(|m| m.to_str().ok())
        .unwrap_or("");
    if constant_time(value.as_bytes(), lock(&vm.token).as_bytes()) {
        Ok(())
    } else {
        let vm_name = lock(&vm.state).id.name().to_owned();
        tracing::warn!(target: "nos_compat::python", vm = %vm_name, "jeton refusé : appel rejeté");
        Err(RpcError {
            code: tonic::Code::Unauthenticated,
            message: "jeton refusé",
        })
    }
}
fn identity(vm: &VmInternal, c: Option<&proto::Context>) -> Result<(), RpcError> {
    let c = c.ok_or(RpcError {
        code: tonic::Code::InvalidArgument,
        message: "contexte absent",
    })?;
    if c.vm
        != vm
            .state
            .lock()
            .map(|e| e.id.name().to_owned())
            .unwrap_or_default()
    {
        return Err(RpcError {
            code: tonic::Code::PermissionDenied,
            message: "identité VM refusée",
        });
    }
    if c.transaction != 0 && !lock(&vm.access).contains_key(&c.transaction) {
        return Err(RpcError {
            code: tonic::Code::FailedPrecondition,
            message: "transaction inconnue ou terminée",
        });
    }
    Ok(())
}
fn err(code: proto::CodeErreur, class_name: &str, message: &str) -> Option<proto::ErreurPont> {
    Some(proto::ErreurPont {
        code: code as i32,
        class_name: class_name.into(),
        message: sanitize_line(message, ERROR_MESSAGE_LENGTH_MAX),
        trace: String::new(),
    })
}
fn service_error(e: nos_services::errors::ServiceError) -> proto::ErreurPont {
    proto::ErreurPont {
        code: proto::CodeErreur::Data as i32,
        class_name: "ErreurService".into(),
        message: sanitize_line(&e.to_string(), ERROR_MESSAGE_LENGTH_MAX),
        trace: String::new(),
    }
}
fn access(
    vm: &VmInternal,
    c: &proto::Context,
) -> Result<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>, RpcError> {
    lock(&vm.access)
        .get(&c.transaction)
        .cloned()
        .ok_or(RpcError {
            code: tonic::Code::FailedPrecondition,
            message: "transaction inconnue ou terminée",
        })
}

fn request_timeout(vm: &VmInternal, transaction: u64, maximum: Duration) -> Duration {
    lock(&vm.deadlines)
        .get(&transaction)
        .map(|deadline| {
            maximum.min(deadline.saturating_duration_since(tokio::time::Instant::now()))
        })
        .unwrap_or(maximum)
}

#[tonic::async_trait]
impl proto::server_server::Server for GrpcBridge {
    type CallbacksStream = OutgoingFlow;
    async fn hello(
        &self,
        r: Request<proto::BonjourDemande>,
    ) -> Result<Response<proto::BonjourReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.name().to_owned())
            .unwrap_or_default();
        if d.vm != name {
            return Err(Status::permission_denied("identité VM refusée"));
        }
        if d.packages.len() > ELEMENTS_VM_MAX
            || d.packages
                .iter()
                .any(|p| p.len() > COMPONENT_NAME_LENGTH_MAX)
        {
            return Err(Status::resource_exhausted("Bonjour trop grand"));
        }
        if d.version_protocole != VERSION_PROTOCOL {
            *lock(&self.vm.version_denied) = Some(d.version_protocole);
            return Ok(Response::new(proto::BonjourReponse {
                version_protocole: VERSION_PROTOCOL,
                emulated_ncs_version: String::new(),
                delai_nouvelle_session_ms: 0,
                delai_requete_ms: 0,
                delai_action_ms: 0,
                delai_arret_ms: 0,
                max_simultaneous_callbacks: 0,
                max_message_size: 0,
                max_log_line_size: 0,
                components: Vec::new(),
                modele_rappel_demande: 0,
                modele_rappel_effectif: 0,
                delai_ouverture_flux_ms: 0,
                periode_surveillance_parent_ms: 0,
                error: err(
                    proto::CodeErreur::ProtocolVersion,
                    "VersionProtocole",
                    "version de protocole refusée",
                ),
            }));
        }
        let mut state = lock(&self.vm.state);
        if self.vm.stopped_voluntarily.load(Ordering::SeqCst) || state.status == VmStatus::WasHalted
        {
            return Err(Status::failed_precondition("VM arrêtée"));
        }
        if state.status == VmStatus::Ready {
            return Err(Status::already_exists("Bonjour déjà reçu"));
        }
        state.status = VmStatus::Ready;
        state.packages = d.packages;
        let components = self
            .vm
            .definition
            .components
            .iter()
            .map(|c| proto::ComposantADemarrer {
                package: c.package.clone(),
                component: c.component.clone(),
                class_name: c.class_name.clone(),
                startup_phase: c.startup_phase.clone().unwrap_or_default(),
            })
            .collect();
        Ok(Response::new(proto::BonjourReponse {
            version_protocole: VERSION_PROTOCOL,
            emulated_ncs_version: self.inner.config.emulated_ncs_version.clone(),
            delai_nouvelle_session_ms: millis(self.inner.config.new_session_timeout),
            delai_requete_ms: millis(self.inner.config.request_timeout),
            delai_action_ms: millis(self.inner.config.action_timeout),
            delai_arret_ms: millis(self.inner.config.stop_timeout),
            max_simultaneous_callbacks: self.inner.config.max_simultaneous_callbacks,
            max_message_size: self.inner.config.max_message_size.min(u32::MAX as usize) as u32,
            max_log_line_size: self
                .inner
                .config
                .max_log_line_size
                .min(u32::MAX as usize) as u32,
            components,
            modele_rappel_demande: if self.vm.definition.callback_model == CallbackModel::Threading {
                0
            } else {
                1
            },
            modele_rappel_effectif: 0,
            delai_ouverture_flux_ms: millis(self.inner.config.flow_open_timeout),
            periode_surveillance_parent_ms: millis(self.inner.config.period_monitoring_parent),
            error: None,
        }))
    }
    async fn callbacks(
        &self,
        r: Request<tonic::Streaming<proto::MessageVm>>,
    ) -> Result<Response<Self::CallbacksStream>, Status> {
        auth(&r, &self.vm)?;
        if lock(&self.vm.outputs).is_some() {
            return Err(Status::already_exists("flux déjà ouvert"));
        }
        let mut input = r.into_inner();
        let opening =
            tokio::time::timeout(self.inner.config.flow_open_timeout, input.message())
                .await
                .map_err(|_| Status::deadline_exceeded("ouverture du flux expirée"))?
                .map_err(|_| Status::unavailable("flux Rappels interrompu"))?
                .ok_or_else(|| Status::invalid_argument("message d'ouverture absent"))?;
        let name = lock(&self.vm.state).id.name().to_owned();
        match opening.body {
            Some(proto::message_vm::Body::Opening(o)) if o.vm == name => {}
            _ => return Err(Status::permission_denied("identité VM refusée")),
        }
        let (tx, rx) = mpsc::channel(64);
        *lock(&self.vm.outputs) = Some(tx.clone());
        let inner = self.inner.clone();
        let vm = self.vm.clone();
        tokio::spawn(async move {
            let mut fault = None;
            while let Ok(Some(msg)) = input.message().await {
                match msg.body {
                    Some(proto::message_vm::Body::Response(rep)) => {
                        if let Some(waiter) = lock(&vm.waiting).remove(&rep.id_demande) {
                            let _ = waiter.send(rep);
                        } else {
                            fault = Some("réponse à une demande inconnue ou déjà reçue");
                            break;
                        }
                    }
                    _ => {
                        fault = Some("message inattendu sur le flux Rappels");
                        break;
                    }
                }
            }
            if !inner.stopped.load(Ordering::SeqCst) {
                // Une faute de protocole est la cause de la mort ; une simple fin de flux laisse le
                // superviseur dire pourquoi le processus est sorti (code, signal).
                if let Some(reason) = fault {
                    note_death_cause(
                        &vm,
                        VmError {
                            class_name: "ProtocolePont".into(),
                            message: reason.into(),
                            trace: String::new(),
                        },
                    );
                }
                if let Some(pid) = lock(&vm.child).as_ref().map(Child::id) {
                    kill_group(pid);
                }
            }
            *lock(&vm.outputs) = None;
        });
        Ok(Response::new(
            tonic::codegen::tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }
    async fn record_point(
        &self,
        r: Request<proto::EnregistrerPointDemande>,
    ) -> Result<Response<proto::EnregistrerPointReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.point.len() > 128 || d.class_name.len() > 256 {
            return Err(Status::resource_exhausted("champ trop long"));
        }
        // Le contrat demande aussi que le point appartienne aux paquets de la VM, mais rien ne relie un
        // nom de point de service à un paquet (ni le YANG ni `DefinitionVm`) : seule l'identité (jeton
        // lié à la VM) et l'unicité du point sont contrôlées ici.
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let mut points = lock(&self.inner.points);
        if points.get(&d.point).is_some_and(|p| p.vm != name) {
            return Err(Status::already_exists("point déjà enregistré"));
        }
        points.insert(
            d.point.clone(),
            RecordedPoint {
                point: d.point,
                vm: name,
                class_name: sanitize_line(&d.class_name, 256),
                pre_modification: d.pre_modification,
                post_modification: d.post_modification,
            },
        );
        Ok(Response::new(proto::EnregistrerPointReponse {
            error: None,
        }))
    }
    async fn component_state(
        &self,
        r: Request<proto::EtatComposantDemande>,
    ) -> Result<Response<proto::EtatComposantReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let status = match proto::ComponentStatus::try_from(d.status)
            .unwrap_or(proto::ComponentStatus::Unknown)
        {
            proto::ComponentStatus::Starts => VmComponentStatus::Starts,
            proto::ComponentStatus::Stopped => VmComponentStatus::Stopped,
            _ => VmComponentStatus::InFailure,
        };
        let error = d.last_error.map(|e| VmError {
            class_name: sanitize_line(&e.class_name, 256),
            message: sanitize_line(&e.message, 1024),
            trace: sanitize_trace(&e.trace, 8192),
        });
        let mut and = lock(&self.vm.state);
        if let Some(c) = and
            .components
            .iter_mut()
            .find(|c| c.component == d.component && c.package == d.package)
        {
            c.status = status;
            c.error = error.clone()
        } else {
            and.components.push(VmComponentState {
                package: sanitize_line(&d.package, 128),
                component: sanitize_line(&d.component, 128),
                class_name: sanitize_line(&d.class_name, 256),
                status,
                error,
            })
        }
        Ok(Response::new(proto::EtatComposantReponse { error: None }))
    }
    async fn open_session(
        &self,
        r: Request<proto::OuvrirSessionDemande>,
    ) -> Result<Response<proto::OuvrirSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::OuvrirSessionReponse {
            session: self.inner.next.fetch_add(1, Ordering::Relaxed),
            error: None,
        }))
    }
    async fn close_session(
        &self,
        r: Request<proto::FermerSessionDemande>,
    ) -> Result<Response<proto::FermerSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::FermerSessionReponse { error: None }))
    }
    async fn open_transaction(
        &self,
        r: Request<proto::OuvrirTransactionDemande>,
    ) -> Result<Response<proto::OuvrirTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if let Some(proto::ouvrir_transaction_demande::Target::RattacheeA(id)) = d.target {
            if lock(&self.vm.access).contains_key(&id) {
                return Ok(Response::new(proto::OuvrirTransactionReponse {
                    transaction: id,
                    error: None,
                }));
            }
            return Err(Status::failed_precondition("transaction inconnue"));
        }
        Ok(Response::new(proto::OuvrirTransactionReponse {
            transaction: 0,
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "OuvrirTransaction hors rappel n'est pas pris en charge",
            ),
        }))
    }
    async fn close_transaction(
        &self,
        r: Request<proto::FermerTransactionDemande>,
    ) -> Result<Response<proto::FermerTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::FermerTransactionReponse {
            error: None,
        }))
    }
    async fn read(
        &self,
        r: Request<proto::LireDemande>,
    ) -> Result<Response<proto::LireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        field(&d.path, 4096)?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let res = tokio::time::timeout(timeout, a.read(&d.path)).await;
        match res {
            Ok(Ok(v)) => Ok(Response::new(proto::LireReponse {
                present: v.is_some(),
                value: v.unwrap_or_default(),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::LireReponse {
                present: false,
                value: String::new(),
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::LireReponse {
                present: false,
                value: String::new(),
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn write(
        &self,
        r: Request<proto::EcrireDemande>,
    ) -> Result<Response<proto::EcrireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        field(&d.value, 1024 * 1024)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.write(&d.path, &d.value)).await;
        Ok(Response::new(proto::EcrireReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn create(
        &self,
        r: Request<proto::CreerDemande>,
    ) -> Result<Response<proto::CreerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.create(&d.path)).await;
        Ok(Response::new(proto::CreerReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn delete(
        &self,
        r: Request<proto::SupprimerDemande>,
    ) -> Result<Response<proto::SupprimerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.delete(&d.path)).await;
        Ok(Response::new(proto::SupprimerReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn exists(
        &self,
        r: Request<proto::ExisteDemande>,
    ) -> Result<Response<proto::ExisteReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.exists(&d.path)).await;
        Ok(Response::new(proto::ExisteReponse {
            exists: x
                .as_ref()
                .ok()
                .and_then(|r| r.as_ref().ok())
                .copied()
                .unwrap_or(false),
            error: match x {
                Ok(Ok(_)) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn list_keys(
        &self,
        r: Request<proto::ListerClesDemande>,
    ) -> Result<Response<proto::ListerClesReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let since = d.since.map(|k| k.values);
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(
            timeout,
            a.list_keys(&d.path, since.as_deref(), d.batch_size.min(1000)),
        )
        .await;
        match x {
            Ok(Ok(l)) => Ok(Response::new(proto::ListerClesReponse {
                keys: l
                    .keys
                    .into_iter()
                    .map(|v| proto::Key { values: v })
                    .collect(),
                sequence: l.resumption.is_some(),
                resumption: l.resumption.map(|v| proto::Key { values: v }),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ListerClesReponse {
                keys: vec![],
                sequence: false,
                resumption: None,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ListerClesReponse {
                keys: vec![],
                sequence: false,
                resumption: None,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn schema(
        &self,
        r: Request<proto::SchemaDemande>,
    ) -> Result<Response<proto::SchemaReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.schema(&d.path)).await {
            Ok(Ok(n)) => Ok(Response::new(proto::SchemaReponse {
                node: Some(node_proto(n)),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::SchemaReponse {
                node: None,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::SchemaReponse {
                node: None,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn apply_template(
        &self,
        r: Request<proto::AppliquerTemplateDemande>,
    ) -> Result<Response<proto::AppliquerTemplateReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.variables.len() > 1024 {
            return Err(Status::resource_exhausted("trop de variables"));
        }
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let p = nos_services::servicepoint::TemplateParameters {
            name: sanitize_line(&d.name, 256),
            variables: d.variables.into_iter().map(|v| (v.name, v.value)).collect(),
            context_path: (!d.context_path.is_empty()).then_some(d.context_path),
            flags: d.flags,
        };
        let x = tokio::time::timeout(timeout, a.apply_template(&p)).await;
        Ok(Response::new(proto::AppliquerTemplateReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn validate(
        &self,
        r: Request<proto::ValiderDemande>,
    ) -> Result<Response<proto::ValiderReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.validate()).await {
            Ok(Ok(v)) => Ok(Response::new(proto::ValiderReponse {
                warnings: v,
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ValiderReponse {
                warnings: vec![],
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ValiderReponse {
                warnings: vec![],
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn apply(
        &self,
        r: Request<proto::AppliquerDemande>,
    ) -> Result<Response<proto::AppliquerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::AppliquerReponse {
            outcome: String::new(),
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "Appliquer est réservé au gestionnaire de service",
            ),
        }))
    }
    async fn abandon(
        &self,
        r: Request<proto::AbandonnerDemande>,
    ) -> Result<Response<proto::AbandonnerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::AbandonnerReponse {
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "Abandonner est réservé au gestionnaire de service",
            ),
        }))
    }
    async fn log(
        &self,
        r: Request<proto::JournalDemande>,
    ) -> Result<Response<proto::JournalReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.component, 128)?;
        if authorize_log(
            &self.vm.log_limiter,
            self.inner.config.max_log_throughput,
        ) {
            let message = sanitize_line(&d.message, self.inner.config.max_log_line_size);
            let vm_name = lock(&self.vm.state).id.name().to_owned();
            tracing::info!(target:"nos_compat::python",vm=%vm_name,component=%format!("paquet:{}",d.component),message=%message);
        }
        Ok(Response::new(proto::JournalReponse {}))
    }
}

fn field(s: &str, max: usize) -> Result<(), RpcError> {
    if s.len() > max {
        Err(RpcError {
            code: tonic::Code::ResourceExhausted,
            message: "champ du protocole trop long",
        })
    } else {
        Ok(())
    }
}
fn node_proto(n: nos_services::servicepoint::NodeDescription) -> proto::NodeDescription {
    use nos_services::servicepoint::NodeKind as G;
    proto::NodeDescription {
        name: n.name,
        namespace: n.namespace,
        kind: match n.kind {
            G::Other => 0,
            G::Container => 1,
            G::List => 2,
            G::Leaf => 3,
            G::LeafList => 4,
        },
        type_yang: n.type_yang.unwrap_or_default(),
        keys: n.keys,
        children: n.children,
        presence: n.presence,
        config: n.config,
    }
}

struct BridgeCallback {
    inner: Arc<Internal>,
    point: String,
}

struct CallbackMeasure {
    inner: Arc<Internal>,
    start: tokio::time::Instant,
    success: bool,
}

impl CallbackMeasure {
    fn new(inner: Arc<Internal>) -> CallbackMeasure {
        let mut counters = lock(&inner.counters);
        counters.callbacks = counters.callbacks.saturating_add(1);
        drop(counters);
        CallbackMeasure {
            inner,
            start: tokio::time::Instant::now(),
            success: false,
        }
    }
}

impl Drop for CallbackMeasure {
    fn drop(&mut self) {
        let mut counters = lock(&self.inner.counters);
        counters.callbacks_duration_ms = counters
            .callbacks_duration_ms
            .saturating_add(self.start.elapsed().as_millis().min(u64::MAX as u128) as u64);
        if !self.success {
            counters.callbacks_in_error = counters.callbacks_in_error.saturating_add(1);
        }
    }
}

impl nos_services::servicepoint::ExternalServiceCallback for BridgeCallback {
    fn create(
        &self,
        c: nos_services::servicepoint::CallbackContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            nos_services::servicepoint::CallbackResult,
            nos_services::servicepoint::ExternalCallbackError,
        >,
    > {
        Box::pin(async move { callback_create(&self.inner, &self.point, c).await })
    }
    fn capabilities(&self) -> nos_services::servicepoint::CallbackCapabilities {
        lock(&self.inner.points)
            .get(&self.point)
            .map(|p| nos_services::servicepoint::CallbackCapabilities {
                pre_modification: p.pre_modification,
                post_modification: p.post_modification,
            })
            .unwrap_or_default()
    }
}
async fn callback_create(
    i: &Arc<Internal>,
    point: &str,
    c: nos_services::servicepoint::CallbackContext,
) -> Result<
    nos_services::servicepoint::CallbackResult,
    nos_services::servicepoint::ExternalCallbackError,
> {
    let mut measure = CallbackMeasure::new(i.clone());
    let timeout = c
        .timeout
        .unwrap_or(i.config.request_timeout)
        .min(i.config.request_timeout)
        .min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let p = lock(&i.points)
        .get(point)
        .cloned()
        .ok_or(nos_services::servicepoint::ExternalCallbackError::Absent)?;
    let vm = lock(&i.vms).get(p.vm.name()).cloned().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    loop {
        let status = lock(&vm.state).status;
        if matches!(status, VmStatus::InFailure | VmStatus::WasHalted) {
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            });
        }
        if lock(&vm.outputs).is_some() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
        .await
        .map_err(|_| {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                timeout_ms: millis(timeout) as u64,
            }
        })?
        .map_err(
            |_| nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            },
        )?;
    let sender = lock(&vm.outputs).clone().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    let traceparent = c
        .traceparent
        .filter(|trace| !trace.is_empty())
        .map(|trace| sanitize_line(&trace, 128))
        .or_else(new_traceparent)
        .ok_or_else(
            || nos_services::servicepoint::ExternalCallbackError::Protocol {
                reason: "source d'aléa système indisponible pour la trace".into(),
            },
        )?;
    let tx = i.next.fetch_add(1, Ordering::Relaxed);
    lock(&vm.access).insert(tx, c.access.clone());
    lock(&vm.deadlines).insert(tx, deadline);
    let id = i.next.fetch_add(1, Ordering::Relaxed);
    let (ot, or) = oneshot::channel();
    lock(&vm.waiting).insert(id, ot);
    let props = c
        .properties
        .iter()
        .map(|(name, value)| proto::Propriete {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let msg = proto::MessageServeur {
        id_demande: id,
        body: Some(proto::message_serveur::Body::Create(
            proto::DemandeCreate {
                context: Some(proto::Context {
                    vm: p.vm.name().into(),
                    transaction: tx,
                    traceparent,
                }),
                point: point.into(),
                service_path: c.service_path,
                properties: props,
                timeout_ms: millis(timeout),
            },
        )),
    };
    let send = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
    match send {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
            lock(&vm.waiting).remove(&id);
            drop(permit);
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            });
        }
        Err(_) => {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
            lock(&vm.waiting).remove(&id);
            drop(permit);
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
    }
    let result = tokio::time::timeout_at(deadline, or).await;
    lock(&vm.access).remove(&tx);
    lock(&vm.deadlines).remove(&tx);
    drop(permit);
    match result {
        Err(_) => {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            )
        }
        Ok(Err(_)) => Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }),
        Ok(Ok(rep)) => match rep.outcome {
            Some(proto::reponse_rappel::Outcome::Success(s)) => {
                measure.success = true;
                Ok(nos_services::servicepoint::CallbackResult {
                    properties: s
                        .properties
                        .into_iter()
                        .map(|p| (p.name, p.value))
                        .collect(),
                })
            }
            Some(proto::reponse_rappel::Outcome::Error(e)) => {
                match proto::CodeErreur::try_from(e.code).ok() {
                    Some(proto::CodeErreur::Exception) => {
                        Err(nos_services::servicepoint::ExternalCallbackError::Exception {
                            class_name: sanitize_line(&e.class_name, 256),
                            message: sanitize_line(&e.message, 1024),
                            trace: sanitize_trace(&e.trace, 8192),
                        })
                    }
                    Some(proto::CodeErreur::Internal) if e.class_name == "VmMorte" => {
                        Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                            vm: p.vm.name().into(),
                        })
                    }
                    Some(proto::CodeErreur::Timeout) => Err(
                        nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                            timeout_ms: millis(timeout) as u64,
                        },
                    ),
                    _ => Err(nos_services::servicepoint::ExternalCallbackError::Protocol {
                        reason: sanitize_line(&e.message, 1024),
                    }),
                }
            }
            None => Err(nos_services::servicepoint::ExternalCallbackError::Protocol {
                reason: "réponse sans résultat".into(),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn sanitization_bound_lines_and_control() {
        let s = sanitize_line("abc\nxyz", 5);
        assert!(s.len() <= 5);
        assert!(!s.contains('\n'));
    }
    #[test]
    fn waiting_relaunch_double_and_capped() {
        let s = Supervisor::new(Duration::from_millis(300), Duration::from_secs(2), 5);
        assert_eq!(s.waiting_relaunch(3), Duration::from_millis(1200));
        assert_eq!(s.waiting_relaunch(8), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn hello_late_does_not_resurrect_stopped_vm() {
        let definition = DefinitionVm {
            name: "vm-course".into(),
            packages: vec!["paquet".into()],
            python_path: Vec::new(),
            callback_model: CallbackModel::Threading,
            components: Vec::new(),
            command: None,
        };
        let token = "a".repeat(64);
        let vm = Arc::new(VmInternal {
            definition: definition.clone(),
            state: Mutex::new(VmState {
                id: IdVm::new(&definition.name),
                packages: definition.packages.clone(),
                status: VmStatus::Startup,
                relaunches: 0,
                last_error: None,
                components: Vec::new(),
            }),
            stopped_voluntarily: AtomicBool::new(false),
            cycle_process: tokio::sync::Mutex::new(()),
            token: Mutex::new(token.clone()),
            socket: std::env::temp_dir().join("nos622-vm-course.sock"),
            child: Mutex::new(None),
            outputs: Mutex::new(None),
            waiting: Mutex::new(BTreeMap::new()),
            access: Mutex::new(BTreeMap::new()),
            deadlines: Mutex::new(BTreeMap::new()),
            semaphore: Semaphore::new(8),
            version_denied: Mutex::new(None),
            cause_death: Mutex::new(None),
            log_limiter: Arc::new(Mutex::new(LogLimiter {
                start: std::time::Instant::now(),
                lines: 0,
                lignes_jetées: 0,
            })),
        });
        let mut vms = BTreeMap::new();
        vms.insert(definition.name.clone(), vm.clone());
        let inner = Arc::new(Internal {
            config: ConfigBridge::default(),
            stopped: AtomicBool::new(false),
            vms: Mutex::new(vms),
            points: Mutex::new(BTreeMap::new()),
            counters: Mutex::new(BridgeCounters::default()),
            next: AtomicU64::new(0),
            directory: std::env::temp_dir(),
        });
        let bridge = PythonBridge {
            inner: inner.clone(),
        };
        let id = IdVm::new(&definition.name);
        let stopping = bridge.stop_vm(&id).await;
        assert!(stopping.is_ok(), "arrêt volontaire réussi : {stopping:?}");

        let service = GrpcBridge {
            inner,
            vm: vm.clone(),
        };
        let mut request = Request::new(proto::BonjourDemande {
            vm: definition.name,
            version_protocole: VERSION_PROTOCOL,
            packages: Vec::new(),
        });
        let value_token = tonic::metadata::MetadataValue::try_from(token.as_str());
        assert!(value_token.is_ok(), "métadonnée de jeton valide");
        if let Ok(value) = value_token {
            request.metadata_mut().insert(TOKEN_METADATA, value);
        }
        let hello = proto::server_server::Server::hello(&service, request).await;
        assert!(matches!(hello, Err(status) if status.code() == tonic::Code::FailedPrecondition));
        assert_eq!(lock(&vm.state).status, VmStatus::WasHalted);
    }
    #[test]
    fn comparison_token_accounts_for_length() {
        assert!(constant_time(b"abc", b"abc"));
        assert!(!constant_time(b"abc", b"ab"));
    }

    #[test]
    fn reading_log_stores_only_bound_and_drains_line() {
        let mut reader = Cursor::new(vec![b'x'; 1024 * 1024]);
        let mut line = Vec::new();
        let outcome = read_bounded_line(&mut reader, &mut line, 32);
        assert!(outcome.is_ok());
        let (length, truncated_text) = match outcome {
            Ok(v) => v,
            Err(e) => panic!("lecture du flux de journal: {e}"),
        };
        assert_eq!(length, 1024 * 1024);
        assert!(truncated_text);
        assert_eq!(line, vec![b'x'; 32]);
        assert_eq!(reader.position(), 1024 * 1024);
    }

    #[test]
    fn shared_log_limiter_counts_discarded_lines() {
        let limiter = Mutex::new(LogLimiter {
            start: std::time::Instant::now(),
            lines: 0,
            lignes_jetées: 0,
        });
        assert!(authorize_log(&limiter, 1));
        assert!(!authorize_log(&limiter, 1));
        assert_eq!(lock(&limiter).lignes_jetées, 1);
    }

    #[tokio::test]
    async fn start_refuses_protocol_sizes_out_of_bounds() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let folder = std::env::temp_dir().join(format!(
            "nos612-limites-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let creation = fs::create_dir_all(&folder);
        assert!(
            creation.is_ok(),
            "création du dossier d'état de test: {creation:?}"
        );

        for (message, line, connection) in [
            (
                MESSAGE_SIZE_MAX + 1,
                LOG_LINE_SIZE_MAX,
                Duration::from_secs(10),
            ),
            (
                MESSAGE_SIZE_MAX,
                LOG_LINE_SIZE_MAX + 1,
                Duration::from_secs(10),
            ),
            (MESSAGE_SIZE_MAX, LOG_LINE_SIZE_MAX, Duration::MAX),
        ] {
            let config = ConfigBridge {
                state_directory: folder.clone(),
                max_message_size: message,
                max_log_line_size: line,
                connection_timeout: connection,
                ..ConfigBridge::default()
            };
            let outcome = PythonBridge::start(config).await;
            assert!(matches!(&outcome, Err(CompatError::VmStartup { .. })));
            if let Ok(bridge) = outcome {
                bridge.stop().await;
            }
        }

        let deletion = fs::remove_dir_all(&folder);
        assert!(
            deletion.is_ok(),
            "suppression du dossier de test: {deletion:?}"
        );
    }
}
