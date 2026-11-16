//! Simulateur NETCONF sur SSH : trames, processeur de messages, serveur, journal.
//!
//! Contrat de WP014, implémenté par WP015 (le serveur) ; WP016 branche les réglages
//! (latence, pannes, particularités). `nos-testkit` ne dépend d'aucune crate produit.
//!
//! Le client de test ([`crate::client_netconf`]) a son propre code de trames : il ne
//! réutilise rien de ce module hormis les types de données, pour que l'un vérifie l'autre.
//!
//! # Fonctionnement
//!
//! Chaque connexion SSH a un gestionnaire `russh` ; la demande du sous-système `netconf`
//! lance une tâche par session NETCONF. La tâche envoie le `<hello>` du serveur, attend celui
//! du client (délai `hello_timeout`), puis décode les trames, passe chaque message au
//! [`NetconfProcessor`] et renvoie la réponse. Le magasin est partagé par toutes les
//! sessions d'un simulateur (`Arc<Mutex<_>>`) ; les verrous NETCONF y sont tenus par numéro
//! de session.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey, run_stream,
};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::sim_behaviors::{
    Random, Behaviors, Effect, OperationStep, FailuresState, Latency, Quirks,
};
use crate::sim_store::{
    XmlAttribute, Datastore, RpcError, SubtreeFilter, SimulatedStore, NS_NETCONF_BASE, NodeXml,
    OperationDefault, ErrorOption, LightSchema, Severity, CopySource, TagError, ErrorType,
    protocol_error,
};

/// Version de la base NETCONF négociée dans les `<hello>` (RFC 6241 §8.1, RFC 6242 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionBase {
    /// NETCONF 1.0 : messages terminés par `]]>]]>`.
    V1_0,
    /// NETCONF 1.1 : messages découpés en blocs (RFC 6242 §4.2).
    V1_1,
}

impl VersionBase {
    /// URN de la capacité de base (`urn:ietf:params:netconf:base:1.0` ou `...:1.1`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::VersionBase;
    /// assert!(VersionBase::V1_1.urn().ends_with("1.1"));
    /// ```
    pub fn urn(&self) -> &'static str {
        match self {
            VersionBase::V1_0 => "urn:ietf:params:netconf:base:1.0",
            VersionBase::V1_1 => "urn:ietf:params:netconf:base:1.1",
        }
    }
}

/// Encode un message avec les trames de la version donnée.
///
/// En 1.0 : le message suivi de `]]>]]>`. En 1.1 : un ou plusieurs blocs `\n#<size>\n...`
/// puis `\n##\n` (RFC 6242 §4.2).
///
/// ```no_run
/// use nos_testkit::sim_netconf::{encode_frame, VersionBase};
/// let bytes = encode_frame(VersionBase::V1_0, "<hello/>");
/// assert!(bytes.ends_with(b"]]>]]>"));
/// ```
pub fn encode_frame(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut bytes = Vec::with_capacity(message.len() + MARK_END_10.len());
            bytes.extend_from_slice(message.as_bytes());
            bytes.extend_from_slice(MARK_END_10);
            bytes
        }
        VersionBase::V1_1 => {
            let mut bytes = Vec::with_capacity(message.len() + 16);
            if !message.is_empty() {
                bytes.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                bytes.extend_from_slice(message.as_bytes());
            }
            bytes.extend_from_slice(b"\n##\n");
            bytes
        }
    }
}

/// Marque de fin de message en base 1.0 (RFC 6242 §4.3).
const MARK_END_10: &[u8] = b"]]>]]>";

/// Plus grande taille de bloc permise en base 1.1 (RFC 6242 §4.2).
const BLOCK_MAX: u64 = 4_294_967_295;

/// Découpe un flux d'octets en messages NETCONF complets.
#[derive(Debug)]
pub struct FrameDecoder {
    version: VersionBase,
    max_size: usize,
    /// Octets reçus et pas encore consommés.
    buffer: Vec<u8>,
    /// Base 1.0 : longueur du tampon déjà examinée sans trouver la marque de fin.
    sweep: usize,
    /// Base 1.1 : contenu des blocs déjà lus du message en cours.
    message: Vec<u8>,
    /// Base 1.1 : octets (en-têtes compris) des blocs déjà lus du message en cours.
    raw: Vec<u8>,
}

impl FrameDecoder {
    /// Crée un décodeur pour une version et une taille maximale de message.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let _x = FrameDecoder::new(VersionBase::V1_0, 64 * 1024 * 1024);
    /// ```
    pub fn new(version: VersionBase, max_size: usize) -> FrameDecoder {
        FrameDecoder {
            version,
            max_size,
            buffer: Vec::new(),
            sweep: 0,
            message: Vec::new(),
            raw: Vec::new(),
        }
    }

    /// Change de version de trames (après l'échange des `<hello>`, RFC 6242 §4.1).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let mut d = FrameDecoder::new(VersionBase::V1_0, 1024);
    /// d.switch_to(VersionBase::V1_1);
    /// ```
    pub fn switch_to(&mut self, version: VersionBase) {
        self.version = version;
        self.sweep = 0;
    }

    /// Ajoute des octets reçus et renvoie les messages devenus complets (le reste est gardé).
    ///
    /// # Erreurs
    ///
    /// [`FrameError`] si l'en-tête ou la taille d'un bloc est invalide, si un message
    /// dépasse la taille maximale ou si le texte n'est pas de l'UTF-8.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{FrameDecoder, VersionBase};
    /// let mut d = FrameDecoder::new(VersionBase::V1_0, 1024);
    /// let messages = d.push(b"<hello/>]]>]]>");
    /// assert_eq!(messages.map(|m| m.len()).ok(), Some(1));
    /// ```
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<String>, FrameError> {
        Ok(self
            .push_raw(bytes, usize::MAX)?
            .into_iter()
            .map(|(message, _)| message)
            .collect())
    }

    /// Comme [`FrameDecoder::push`], mais rend aussi les octets exacts de chaque message
    /// (trames comprises) et s'arrête après `limit` messages ; le reste attend dans le
    /// tampon (utile pour changer de version après le `<hello>`).
    pub(crate) fn push_raw(
        &mut self,
        bytes: &[u8],
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, FrameError> {
        self.buffer.extend_from_slice(bytes);
        let mut output = Vec::new();
        while output.len() < limit {
            let next = match self.version {
                VersionBase::V1_0 => self.extract_10()?,
                VersionBase::V1_1 => self.extract_11()?,
            };
            match next {
                Some(message) => output.push(message),
                None => break,
            }
        }
        Ok(output)
    }

    fn too_big(&self) -> FrameError {
        FrameError::MessageTooBig {
            limit: self.max_size,
        }
    }

    /// Base 1.0 : un message se termine par `]]>]]>`.
    fn extract_10(&mut self) -> Result<Option<(String, Vec<u8>)>, FrameError> {
        let brand = MARK_END_10.len();
        let departure = self.sweep.saturating_sub(brand - 1);
        let found = self
            .buffer
            .get(departure..)
            .and_then(|remains| remains.windows(brand).position(|w| w == MARK_END_10))
            .map(|p| p + departure);
        let Some(position) = found else {
            if self.buffer.len() > self.max_size.saturating_add(brand) {
                return Err(self.too_big());
            }
            self.sweep = self.buffer.len();
            return Ok(None);
        };
        self.sweep = 0;
        let raw: Vec<u8> = self.buffer.drain(..position + brand).collect();
        if position > self.max_size {
            return Err(self.too_big());
        }
        let load = raw.get(..position).unwrap_or_default().to_vec();
        let text = String::from_utf8(load).map_err(|_| FrameError::Utf8Invalid)?;
        Ok(Some((text, raw)))
    }

    /// Base 1.1 : blocs `\n#<size>\n<données>` puis `\n##\n` (RFC 6242 §4.2).
    fn extract_11(&mut self) -> Result<Option<(String, Vec<u8>)>, FrameError> {
        loop {
            let Some(step) = self.read_header_11()? else {
                return Ok(None);
            };
            match step {
                BlockStep::End => {
                    self.raw.extend(self.buffer.drain(..4));
                    let message = std::mem::take(&mut self.message);
                    let raw = std::mem::take(&mut self.raw);
                    let text =
                        String::from_utf8(message).map_err(|_| FrameError::Utf8Invalid)?;
                    return Ok(Some((text, raw)));
                }
                BlockStep::Block { start, size } => {
                    let block: Vec<u8> = self.buffer.drain(..start + size).collect();
                    self.message
                        .extend_from_slice(block.get(start..).unwrap_or_default());
                    self.raw.extend_from_slice(&block);
                }
            }
        }
    }

    /// Examine le début du tampon : `None` s'il est incomplet, une erreur s'il est invalide.
    /// Le bloc n'est pas consommé ici.
    fn read_header_11(&self) -> Result<Option<BlockStep>, FrameError> {
        let buffer = &self.buffer;
        match buffer.first() {
            None => return Ok(None),
            Some(b'\n') => {}
            Some(_) => return Err(FrameError::InvalidHeader),
        }
        match buffer.get(1) {
            None => return Ok(None),
            Some(b'#') => {}
            Some(_) => return Err(FrameError::InvalidHeader),
        }
        match buffer.get(2) {
            None => return Ok(None),
            Some(b'#') => {
                return match buffer.get(3) {
                    None => Ok(None),
                    Some(b'\n') => Ok(Some(BlockStep::End)),
                    Some(_) => Err(FrameError::InvalidHeader),
                };
            }
            Some(_) => {}
        }
        let after = buffer.get(2..).unwrap_or_default();
        let digits = match after.iter().position(|b| *b == b'\n') {
            Some(end) => after.get(..end).unwrap_or_default(),
            None => {
                // En-tête incomplet : refuser tout de suite ce qui ne peut plus devenir valide.
                if after.len() > 10 || !after.iter().all(u8::is_ascii_digit) {
                    return Err(FrameError::InvalidBlockSize);
                }
                return Ok(None);
            }
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(FrameError::InvalidBlockSize);
        }
        let size: u64 = std::str::from_utf8(digits)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(FrameError::InvalidBlockSize)?;
        if size == 0 || size > BLOCK_MAX {
            return Err(FrameError::InvalidBlockSize);
        }
        let size = usize::try_from(size).map_err(|_| FrameError::InvalidBlockSize)?;
        if self.message.len().saturating_add(size) > self.max_size {
            return Err(self.too_big());
        }
        let start = 3 + digits.len();
        if buffer.len() < start + size {
            return Ok(None);
        }
        Ok(Some(BlockStep::Block { start, size }))
    }
}

/// Ce que le début du tampon contient en base 1.1.
enum BlockStep {
    /// `\n##\n` : fin du message.
    End,
    /// Un bloc complet : longueur de l'en-tête et du contenu.
    Block { start: usize, size: usize },
}

/// Erreur de décodage des trames (RFC 6242 §4).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrameError {
    /// L'en-tête d'un bloc (`\n#`) est invalide.
    #[error("en-tête de bloc invalide")]
    InvalidHeader,
    /// La taille d'un bloc est invalide (zéro, non numérique, hors limites).
    #[error("taille de bloc invalide")]
    InvalidBlockSize,
    /// Le message dépasse la taille maximale.
    #[error("message trop grand (limite : {limit} octets)")]
    MessageTooBig {
        /// La limite configurée, en octets.
        limit: usize,
    },
    /// Le message n'est pas de l'UTF-8 valide.
    #[error("message non UTF-8")]
    Utf8Invalid,
}

/// Identifiants acceptés par le simulateur.
///
/// `Debug` masque les secrets (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Authentication {
    /// Authentification par mot de passe.
    Password {
        /// Nom d'utilisateur.
        user: String,
        /// Mot de passe (jamais affiché).
        password: String,
    },
    /// Authentification par clé publique.
    PublicKeys {
        /// Nom d'utilisateur.
        user: String,
        /// Clés autorisées, au format `authorized_keys` d'OpenSSH.
        openssh_keys: Vec<String>,
    },
}

impl fmt::Debug for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Authentication::Password { user, .. } => f
                .debug_struct("MotDePasse")
                .field("utilisateur", user)
                .field("mot_de_passe", &"***")
                .finish(),
            Authentication::PublicKeys {
                user,
                openssh_keys,
            } => f
                .debug_struct("ClesPubliques")
                .field("utilisateur", user)
                .field(
                    "cles_openssh",
                    &format_args!("*** ({})", openssh_keys.len()),
                )
                .finish(),
        }
    }
}

/// Module YANG servi par `<get-schema>` (RFC 6022 §3.1) et listé dans la YANG library.
///
/// Dans les listes calculées (`/netconf-state/schemas`, `/yang-library`, `/modules-state`),
/// chaque module a `conformance-type` = `implement` ; ses `feature` et ses `deviation`
/// sont **vides**. Le format de schéma servi est `yang` seulement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Nom du module.
    pub name: String,
    /// Révision (`AAAA-MM-JJ`).
    pub revision: String,
    /// Espace de noms (URI).
    pub namespace_names: String,
    /// Texte YANG du module.
    pub text: String,
}

/// Clé d'hôte SSH partageable entre plusieurs simulateurs (une flotte n'en génère qu'une).
///
/// `Debug` n'affiche que l'empreinte, jamais la clé privée.
pub struct SharedHostKey {
    key: PrivateKey,
}

impl fmt::Debug for SharedHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CleHotePartagee")
            .field("empreinte", &self.fingerprint())
            .finish()
    }
}

impl SharedHostKey {
    /// Génère une nouvelle clé d'hôte (Ed25519).
    ///
    /// # Erreurs
    ///
    /// [`SimulatorError::HostKey`] si la génération échoue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::SharedHostKey;
    /// assert!(SharedHostKey::generate().is_ok());
    /// ```
    pub fn generate() -> Result<SharedHostKey, SimulatorError> {
        let pair = Ed25519Keypair::from_seed(&random_seed());
        let key = PrivateKey::new(KeypairData::Ed25519(pair), "nos-sim").map_err(|e| {
            SimulatorError::HostKey {
                path: None,
                reason: e.to_string(),
            }
        })?;
        Ok(SharedHostKey { key })
    }

    /// Lit une clé d'hôte au format OpenSSH.
    ///
    /// # Erreurs
    ///
    /// [`SimulatorError::HostKey`] si le fichier est illisible ou invalide.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::sim_netconf::SharedHostKey;
    /// assert!(SharedHostKey::do_load(Path::new("cle_hote")).is_ok());
    /// ```
    pub fn do_load(path: &Path) -> Result<SharedHostKey, SimulatorError> {
        let error = |reason: String| SimulatorError::HostKey {
            path: Some(path.to_path_buf()),
            reason,
        };
        let text = std::fs::read_to_string(path).map_err(|e| error(e.to_string()))?;
        let key = PrivateKey::from_openssh(text.as_bytes()).map_err(|e| error(e.to_string()))?;
        if key.is_encrypted() {
            return Err(error("clé chiffrée non prise en charge".to_string()));
        }
        Ok(SharedHostKey { key })
    }

    /// Empreinte de la clé, au format OpenSSH : `SHA256:<base64 without =>`.
    ///
    /// ```no_run
    /// # fn f(key: &nos_testkit::sim_netconf::SharedHostKey) {
    /// assert!(key.fingerprint().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// 32 octets imprévisibles pour la clé d'hôte générée : l'état aléatoire de la bibliothèque
/// standard (initialisé par le système), mélangé à l'heure, au processus et à un compteur.
/// Suffisant pour la clé d'un simulateur de test ; pas pour un secret de production.
fn random_seed() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut seed = [0_u8; 32];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        let mut hash = state.build_hasher();
        hash.write_usize(i);
        hash.write_u128(time);
        hash.write_u32(std::process::id());
        chunk.copy_from_slice(&hash.finish().to_le_bytes());
    }
    seed
}

/// Origine de la clé d'hôte d'un simulateur.
#[derive(Debug, Clone)]
pub enum HostKey {
    /// Clé lue dans un fichier au format OpenSSH.
    File(PathBuf),
    /// Clé générée au démarrage, propre à ce simulateur.
    Generated,
    /// Clé déjà chargée, partagée (une flotte n'en génère qu'une pour tous ses équipements).
    Shared(Arc<SharedHostKey>),
}

/// Version du commit confirmé annoncée et gérée par le simulateur (J2, WP203).
///
/// | Valeur | Capacité annoncée | `<confirmed/>`, `<confirm-timeout>` | `<persist>`, `<persist-id>`, `<cancel-commit>` |
/// |---|---|---|---|
/// | `NoneEntry` | aucune (J0) | refusés (`operation-not-supported`) | refusés |
/// | `V1_0` | `urn:ietf:params:netconf:capability:confirmed-commit:1.0` | acceptés (confirmation sur la **même** session, retour à la fin de session) | **refusés** (`operation-not-supported`) |
/// | `V1_1` | `urn:ietf:params:netconf:capability:confirmed-commit:1.1` | acceptés | acceptés |
///
/// Sert à tester le repli `1.0` de M4 (`ModeProtection::ConfirmedCandidate { with_persist: false }`).
///
/// ```
/// use nos_testkit::sim_netconf::ConfirmedCommitVersion;
///
/// assert_ne!(ConfirmedCommitVersion::V1_0, ConfirmedCommitVersion::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ConfirmedCommitVersion {
    /// Pas de commit confirmé (comportement de J0, défaut de `ConfigSimulator::new_value`).
    #[default]
    NoneEntry,
    /// `:confirmed-commit:1.0` seul.
    V1_0,
    /// `:confirmed-commit:1.1` (défaut de `ConfigSimulator::new_j2`).
    V1_1,
}

/// Configuration d'un simulateur NETCONF.
///
/// Pas de `PartialEq` : la clé d'hôte partagée est opaque.
#[derive(Debug, Clone)]
pub struct ConfigSimulator {
    /// Nom du simulateur (utilisé dans les journaux et les flottes).
    pub name: String,
    /// Adresse d'écoute (port 0 : choisi par le système).
    pub listen: SocketAddr,
    /// Identifiants acceptés.
    pub authentication: Authentication,
    /// Origine de la clé d'hôte.
    pub host_key: HostKey,
    /// Versions de base annoncées dans le `<hello>`.
    pub versions_base: Vec<VersionBase>,
    /// Annonce et gère `:candidate`.
    pub with_candidate: bool,
    /// Annonce `:writable-running` (`running` modifiable).
    pub running_modifiable: bool,
    /// Capacités annoncées en plus des capacités de base.
    pub capabilities_additional: Vec<String>,
    /// Schéma léger du magasin.
    pub schema: LightSchema,
    /// Configuration initiale : élément `<data>`, partagée par `Arc` (copiée à la première
    /// modification d'un datastore seulement).
    pub config_initial: Option<Arc<NodeXml>>,
    /// Réglages de latence, de pannes et de particularités.
    pub behaviors: Behaviors,
    /// Garde un journal des messages.
    pub write_log: bool,
    /// Délai maximal pour recevoir le `<hello>` du client.
    pub hello_timeout: Duration,
    /// Taille maximale d'un message, en octets.
    pub max_message_size: usize,
    /// Modules YANG servis par `<get-schema>` et la YANG library.
    pub modules: Vec<ModuleYang>,
    /// **J2 (WP203)** : annonce et gère `:confirmed-commit:1.1` (`<confirmed/>`, `<confirm-timeout>`,
    /// `<persist>`, `<persist-id>`, `<cancel-commit>`). Défaut `false` (J0/J1 inchangés) ;
    /// `ConfigSimulator::new_j2` le met à `true`.
    pub with_confirmed_commit: bool,
    /// **J2 (WP203)** : version du commit confirmé (`with_confirmed_commit`). Reste cohérente avec
    /// `with_confirmed_commit` : `NoneEntry` ⇔ `false`. Défaut `NoneEntry` ; `new_j2` : `V1_1`.
    pub confirmed_commit_version: ConfirmedCommitVersion,
    /// **J2 (WP203)** : annonce et gère `:validate:1.1`. Défaut `false`.
    pub with_validate: bool,
    /// **J2 (WP203)** : horloge **manuelle** : les minuteurs de commit confirmé ne bougent que par
    /// `SimulatorHandle::advance`. Défaut `false` (temps réel).
    pub manual_clock: bool,
    /// **J2 (WP203)** : le minuteur d'un commit confirmé ne revient jamais (équipement qui ne se
    /// remet pas en arrière seul). Défaut `false`.
    pub ignore_timer: bool,
}

impl ConfigSimulator {
    /// Crée une configuration avec les valeurs par défaut.
    ///
    /// Valeurs : écoute `127.0.0.1:0`, clé d'hôte `Generated`, les deux versions de base,
    /// `candidate` et `running` modifiables, journal actif, `hello_timeout` de 30 s, 64 Mio,
    /// aucun module, aucune capacité supplémentaire, comportements neutres.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let user = std::env::var("NOS_SIM_UTILISATEUR").unwrap_or_default();
    /// let password = std::env::var("NOS_SIM_MOT_DE_PASSE").unwrap_or_default();
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::Password { user, password },
    /// );
    /// assert!(config.write_log);
    /// ```
    pub fn new_value(name: &str, authentication: Authentication) -> ConfigSimulator {
        ConfigSimulator {
            name: name.to_string(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            authentication,
            host_key: HostKey::Generated,
            versions_base: vec![VersionBase::V1_0, VersionBase::V1_1],
            with_candidate: true,
            running_modifiable: true,
            capabilities_additional: Vec::new(),
            schema: LightSchema::empty(),
            config_initial: None,
            behaviors: Behaviors::default(),
            write_log: true,
            hello_timeout: Duration::from_secs(30),
            max_message_size: 64 * 1024 * 1024,
            modules: Vec::new(),
            with_confirmed_commit: false,
            confirmed_commit_version: ConfirmedCommitVersion::NoneEntry,
            with_validate: false,
            manual_clock: false,
            ignore_timer: false,
        }
    }

    /// Configuration **J2** : comme [`ConfigSimulator::new_value`] avec `:confirmed-commit:1.1` et
    /// `:validate:1.1` annoncés et gérés (`candidate_announced` de WP223T). Le `<hello>` contient alors
    /// `urn:ietf:params:netconf:capability:confirmed-commit:1.1` et
    /// `urn:ietf:params:netconf:capability:validate:1.1`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let c = ConfigSimulator::new_j2(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// assert!(c.with_confirmed_commit && c.with_validate);
    /// ```
    pub fn new_j2(name: &str, authentication: Authentication) -> ConfigSimulator {
        let mut config = ConfigSimulator::new_value(name, authentication);
        config.with_confirmed_commit = true;
        config.confirmed_commit_version = ConfirmedCommitVersion::V1_1;
        config.with_validate = true;
        config
    }

    /// **J2 (WP203)** : règle la version du commit confirmé (voir [`ConfirmedCommitVersion`]) ; met aussi
    /// `with_confirmed_commit` (`version != NoneEntry`). `V1_0` : le `<hello>` annonce
    /// `:confirmed-commit:1.0` **seulement**, et `<persist>`, `<persist-id>` et `<cancel-commit>` sont
    /// refusés. Ne change ni `new_value` ni `new_j2`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, ConfirmedCommitVersion};
    /// let c = ConfigSimulator::new_j2(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// )
    /// .with_confirmed_commit(ConfirmedCommitVersion::V1_0);
    /// assert_eq!(c.confirmed_commit_version, ConfirmedCommitVersion::V1_0);
    /// ```
    pub fn with_confirmed_commit(mut self, version: ConfirmedCommitVersion) -> ConfigSimulator {
        self.confirmed_commit_version = version;
        self.with_confirmed_commit = version != ConfirmedCommitVersion::NoneEntry;
        self
    }
}

/// Erreur de lecture d'un `<hello>` du client.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HelloError {
    /// Le message n'est pas un `<hello>` bien formé.
    #[error("<hello> invalide")]
    XmlInvalid,
    /// Aucune version de base en commun avec le serveur.
    #[error("aucune version de base commune")]
    WithoutCommonVersion,
    /// Le client a envoyé un `<session-id>` (réservé au serveur, RFC 6241 §8.1).
    #[error("<session-id> interdit dans le <hello> du client")]
    SessionIdPresent,
}

/// Réponse du processeur à un message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessorResponse {
    /// Message à renvoyer (`None` : aucune réponse).
    pub xml: Option<String>,
    /// Fermer la session après l'envoi (`<close-session>`).
    pub close: bool,
    /// Session à fermer de force (`<kill-session>`), s'il y en a une.
    pub kill_session: Option<u32>,
}

/// Processeur de messages NETCONF : transforme un `<rpc>` en `<rpc-reply>`, sans réseau.
///
/// Il sert au simulateur SSH et aux mesures de traitement (`bench`).
#[derive(Debug)]
pub struct NetconfProcessor {
    store: Arc<Mutex<SimulatedStore>>,
    versions_base: Vec<VersionBase>,
    capabilities_additional: Vec<String>,
    running_modifiable: bool,
    modules: Vec<ModuleYang>,
    prefix_response: Option<String>,
    attributes_response: Vec<(String, String)>,
    confirmed_commit_version: ConfirmedCommitVersion,
    with_validate: bool,
    ignore_timer: bool,
    manual_clock: bool,
    clock: Mutex<Duration>,
    start: Instant,
    /// Version de base négociée de chaque session (RFC 6242 §4.1) : elle décide de la
    /// réponse à un message illisible (RFC 6241 annexe A, `malformed-message`).
    versions_sessions: Mutex<HashMap<u32, VersionBase>>,
}

impl NetconfProcessor {
    /// Crée un processeur au-dessus d'un magasin partagé et d'une configuration.
    ///
    /// Le processeur lit dans `config` : `versions_base`, `capabilities_additional`,
    /// `running_modifiable`, `modules` et, dans `behaviors.quirks`,
    /// `prefix_response` et `attributes_response`. Il **n'applique pas** lui-même
    /// `Quirks::apply` : `Simulator::start` l'a déjà fait, et un test qui
    /// construit le processeur seul passe une configuration déjà ajustée. `name`, `listen`,
    /// `authentication` et `host_key` sont ignorés.
    ///
    /// Capacités annoncées dans `hello_server` :
    /// - une capacité de base par version de `versions_base` ;
    /// - `urn:ietf:params:netconf:capability:candidate:1.0` si le magasin possède
    ///   `candidate` (`SimulatedStore::owns_candidate`), et `...:validate`/`confirmed-commit`
    ///   jamais ;
    /// - `urn:ietf:params:netconf:capability:writable-running:1.0` si `running_modifiable` ;
    /// - la capacité `ietf-netconf-monitoring` (RFC 6022 §2) **dès que `modules` est non
    ///   vide** ;
    /// - puis `capabilities_additional`, dans l'ordre.
    ///
    /// ```no_run
    /// use std::sync::{Arc, Mutex};
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, NetconfProcessor};
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// let store = Arc::new(Mutex::new(m));
    /// let _p = NetconfProcessor::new(store, &config);
    /// ```
    pub fn new(
        store: Arc<Mutex<SimulatedStore>>,
        config: &ConfigSimulator,
    ) -> NetconfProcessor {
        let quirks = &config.behaviors.quirks;
        NetconfProcessor {
            store,
            versions_base: config.versions_base.clone(),
            capabilities_additional: config.capabilities_additional.clone(),
            running_modifiable: config.running_modifiable,
            modules: config.modules.clone(),
            prefix_response: quirks
                .prefix_response
                .clone()
                .filter(|p| !p.is_empty()),
            attributes_response: quirks.attributes_response.clone(),
            confirmed_commit_version: config.confirmed_commit_version,
            with_validate: config.with_validate,
            ignore_timer: config.ignore_timer,
            manual_clock: config.manual_clock,
            clock: Mutex::new(Duration::ZERO),
            start: Instant::now(),
            versions_sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Texte du `<hello>` du serveur pour une session (RFC 6241 §8.1).
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// assert!(p.hello_server(1).contains("session-id"));
    /// # }
    /// ```
    pub fn hello_server(&self, session_id: u32) -> String {
        let mut capabilities = NodeXml::element(Some(NS_NETCONF_BASE), "capabilities");
        for capability in self.capabilities_announced() {
            capabilities = capabilities.with_child(
                NodeXml::element(Some(NS_NETCONF_BASE), "capability").with_text(&capability),
            );
        }
        NodeXml::element(Some(NS_NETCONF_BASE), "hello")
            .with_child(capabilities)
            .with_child(
                NodeXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .with_text(&session_id.to_string()),
            )
            .serialize()
    }

    /// Lit le `<hello>` du client et renvoie la version de base à utiliser.
    ///
    /// La version est la plus haute annoncée par les deux côtés (RFC 6242 §4.1) ; les
    /// versions du serveur sont celles de `versions_base`.
    ///
    /// # Erreurs
    ///
    /// [`HelloError`] : XML invalide, aucune version commune, `<session-id>` présent.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// assert!(p.process_hello_client("<hello/>").is_err());
    /// # }
    /// ```
    pub fn process_hello_client(&self, xml: &str) -> Result<VersionBase, HelloError> {
        let hello = NodeXml::parse(xml).map_err(|_| HelloError::XmlInvalid)?;
        if hello.name != "hello" || hello.namespace_names.as_deref() != Some(NS_NETCONF_BASE) {
            return Err(HelloError::XmlInvalid);
        }
        let capabilities = named_child(&hello, "capabilities").ok_or(HelloError::XmlInvalid)?;
        if named_child(&hello, "session-id").is_some() {
            return Err(HelloError::SessionIdPresent);
        }
        let announced_items: Vec<&str> = capabilities
            .children
            .iter()
            .filter(|c| c.name == "capability")
            .filter_map(|c| c.text.as_deref().map(str::trim))
            .collect();
        [VersionBase::V1_1, VersionBase::V1_0]
            .into_iter()
            .find(|v| self.versions_base.contains(v) && announced_items.contains(&v.urn()))
            .ok_or(HelloError::WithoutCommonVersion)
    }

    /// Traite un message d'une session établie.
    ///
    /// Gère les opérations de RFC 6241 §7.1 à §7.9 (`get-config`, `edit-config`,
    /// `copy-config`, `delete-config`, `lock`, `unlock`, `get`, `close-session`,
    /// `kill-session`) et `commit`, `discard-changes` (§8.3).
    ///
    /// Les attributs du `<rpc>` sont renvoyés dans le `<rpc-reply>` (§4.2) ; un `message-id`
    /// absent donne `missing-attribute` (§4.1), un message illisible `malformed-message`.
    /// `prefix_response` et `attributes_response` des particularités s'appliquent à chaque
    /// `<rpc-reply>`.
    ///
    /// Supervision et schémas (seulement si `modules` est non vide ; sinon ces opérations
    /// et ces données sont absentes et donnent `operation-not-supported` / un `<data/>`
    /// sans ces sous-arbres) :
    /// - `<get-schema>` (RFC 6022 §3.1, format `yang`) renvoie le texte du module ; module
    ///   inconnu ou format autre que `yang` → `invalid-value` ; `version` omise alors que
    ///   le module existe en plusieurs révisions → `operation-failed` avec
    ///   `error-app-tag` = `data-not-unique` ;
    /// - `<get>` renvoie en plus `/netconf-state/schemas` (RFC 6022 §2), `/yang-library`
    ///   (RFC 8525 §3) et `/modules-state` (RFC 7895 §2), calculés depuis `modules`.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::NetconfProcessor) {
    /// let r = p.process(1, "<rpc message-id=\"1\"><get/></rpc>");
    /// assert!(r.xml.is_some());
    /// # }
    /// ```
    pub fn process(&self, session_id: u32, message: &str) -> ProcessorResponse {
        if !self.manual_clock {
            lock(&self.store).verify_expiration(self.now(), self.ignore_timer);
        }
        let root = match NodeXml::parse(message) {
            Ok(root) if is_rpc(&root) => root,
            _ => return self.unreadable_message(session_id),
        };
        let attributes = root.attributes.clone();
        if !root
            .attributes
            .iter()
            .any(|a| a.namespace_names.is_none() && a.name == "message-id")
        {
            return self.respond(&attributes, Output::error(attribute_missing()));
        }
        let Some(operation) = root.children.first() else {
            return self.respond(&attributes, Output::error(element_missing("operation")));
        };
        let output = self.execute(session_id, operation);
        self.respond(&attributes, output)
    }

    /// Réponse `<rpc-error>` imposée à un message (injection d'erreur de WP016), avec les
    /// attributs du `<rpc>` reçu quand il est lisible.
    pub(crate) fn error_response(&self, message: &str, error: RpcError) -> ProcessorResponse {
        let attributes = NodeXml::parse(message)
            .ok()
            .filter(is_rpc)
            .map(|r| r.attributes)
            .unwrap_or_default();
        self.respond(&attributes, Output::error(error))
    }

    /// Note la version de base négociée d'une session (appelé après le `<hello>`).
    pub(crate) fn record_session(&self, session_id: u32, version: VersionBase) {
        lock(&self.versions_sessions).insert(session_id, version);
    }

    /// Oublie une session terminée.
    pub(crate) fn forget_session(&self, session_id: u32) {
        lock(&self.versions_sessions).remove(&session_id);
        lock(&self.store).terminate_session(session_id);
    }

    /// Capacités annoncées dans le `<hello>` du serveur, dans l'ordre du contrat.
    pub(crate) fn capabilities_announced(&self) -> Vec<String> {
        let mut capabilities: Vec<String> = self
            .versions_base
            .iter()
            .map(|v| v.urn().to_string())
            .collect();
        if lock(&self.store).owns_candidate() {
            capabilities.push(CAP_CANDIDATE.to_string());
        }
        match self.confirmed_commit_version {
            ConfirmedCommitVersion::NoneEntry => {}
            ConfirmedCommitVersion::V1_0 => capabilities.push(CAP_CONFIRMED_10.to_string()),
            ConfirmedCommitVersion::V1_1 => capabilities.push(CAP_CONFIRMED_11.to_string()),
        }
        if self.with_validate {
            capabilities.push(CAP_VALIDATE_11.to_string());
        }
        if self.running_modifiable {
            capabilities.push(CAP_WRITABLE_RUNNING.to_string());
        }
        if !self.modules.is_empty() {
            capabilities.push(format!(
                "{NS_MONITORING}?module=ietf-netconf-monitoring&revision=2010-10-04"
            ));
        }
        capabilities.extend(self.capabilities_additional.iter().cloned());
        capabilities
    }

    /// Version de base de la session ; à défaut, celle que le serveur imposerait seul.
    fn version_session(&self, session_id: u32) -> VersionBase {
        lock(&self.versions_sessions)
            .get(&session_id)
            .copied()
            .unwrap_or(if self.versions_base.contains(&VersionBase::V1_1) {
                VersionBase::V1_1
            } else {
                VersionBase::V1_0
            })
    }

    /// Message illisible : `malformed-message` (base 1.1) ou fermeture (base 1.0, RFC 6241
    /// annexe A : ce code n'existe que pour un pair en base 1.1).
    fn unreadable_message(&self, session_id: u32) -> ProcessorResponse {
        if self.version_session(session_id) == VersionBase::V1_0 {
            return ProcessorResponse {
                xml: None,
                close: true,
                kill_session: None,
            };
        }
        let mut error = protocol_error(TagError::MalformedMessage, "message illisible");
        error.error_type = ErrorType::Rpc;
        self.respond(&[], Output::error(error))
    }

    fn respond(&self, attributes: &[XmlAttribute], output: Output) -> ProcessorResponse {
        let mut response = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
        response.attributes = attributes.to_vec();
        for (name, value) in &self.attributes_response {
            response.attributes.push(XmlAttribute {
                namespace_names: None,
                name: name.clone(),
                value: value.clone(),
            });
        }
        response.children = output.body;
        let xml = match &self.prefix_response {
            Some(path_prefix) => response.serialize_with_prefix(path_prefix, NS_NETCONF_BASE),
            None => response.serialize(),
        };
        ProcessorResponse {
            xml: Some(xml),
            close: output.close,
            kill_session: output.kill,
        }
    }

    fn execute(&self, session: u32, operation: &NodeXml) -> Output {
        match operation.name.as_str() {
            "get-config" => self.get_config(operation),
            "get" => self.get(operation),
            "edit-config" => self.edit_config(session, operation),
            "copy-config" => self.copy_config(session, operation),
            "delete-config" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).delete(session, ds)),
                Err(e) => Output::error(e),
            },
            "lock" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).acquire_lock(ds, session)),
                Err(e) => Output::error(e),
            },
            "unlock" => match datastore_of(operation, "target") {
                Ok(ds) => Output::since(lock(&self.store).unlock(ds, session)),
                Err(e) => Output::error(e),
            },
            "close-session" => {
                lock(&self.store).terminate_session(session);
                Output {
                    close: true,
                    ..Output::ok()
                }
            }
            "kill-session" => self.kill_session(session, operation),
            "commit" => self.commit(session, operation),
            "cancel-commit" => self.cancel_commit(session, operation),
            "validate" => self.validate(operation),
            "discard-changes" => self.discard_changes(session),
            "get-schema" => self.get_schema(operation),
            other => Output::error(protocol_error(
                TagError::OperationNotSupported,
                &format!("opération non prise en charge : {other}"),
            )),
        }
    }

    fn get_config(&self, operation: &NodeXml) -> Output {
        let ds = match datastore_of(operation, "source") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        let filter = match filter_of(operation) {
            Ok(f) => f,
            Err(e) => return Output::error(e),
        };
        match lock(&self.store).read(ds, filter.as_ref()) {
            Ok(data) => Output::content(data),
            Err(e) => Output::error(e),
        }
    }

    fn get(&self, operation: &NodeXml) -> Output {
        let filter = match filter_of(operation) {
            Ok(f) => f,
            Err(e) => return Output::error(e),
        };
        let mut data = lock(&self.store).snapshot(Datastore::Running);
        if !self.modules.is_empty() {
            data.children.push(self.monitoring_state());
            data.children.push(self.yang_library());
            data.children.push(self.state_modules());
        }
        Output::content(match filter {
            Some(f) => f.apply(&data),
            None => data,
        })
    }

    fn edit_config(&self, session: u32, operation: &NodeXml) -> Output {
        let ds = match datastore_of(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        if let Err(e) = self.permitted_writing(ds) {
            return Output::error(e);
        }
        let Some(config) = named_child(operation, "config") else {
            return Output::error(element_missing("config"));
        };
        let default_value = match child_text(operation, "default-operation") {
            None | Some("merge") => OperationDefault::Merge,
            Some("replace") => OperationDefault::Replace,
            Some("none") => OperationDefault::NoneEntry,
            Some(other) => return Output::error(value_invalid("default-operation", other)),
        };
        let option = match child_text(operation, "error-option") {
            None | Some("stop-on-error") => ErrorOption::StopOnError,
            Some("continue-on-error") => ErrorOption::ContinueOnError,
            Some("rollback-on-error") => {
                // RFC 6241 §8.5 : l'option n'existe que si la capacité est annoncée.
                if !self
                    .capabilities_additional
                    .iter()
                    .any(|c| c == CAP_ROLLBACK_ON_ERROR)
                {
                    return Output::error(protocol_error(
                        TagError::OperationNotSupported,
                        "rollback-on-error n'est pas annoncé",
                    ));
                }
                ErrorOption::RollbackOnError
            }
            Some(other) => return Output::error(value_invalid("error-option", other)),
        };
        match lock(&self.store).edit(session, ds, config, default_value, option) {
            Ok(()) => Output::ok(),
            Err(errors) => Output::errors(errors),
        }
    }

    fn copy_config(&self, session: u32, operation: &NodeXml) -> Output {
        let target = match datastore_of(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Output::error(e),
        };
        if let Err(e) = self.permitted_writing(target) {
            return Output::error(e);
        }
        let Some(source) = named_child(operation, "source") else {
            return Output::error(element_missing("source"));
        };
        let Some(content) = source.children.first() else {
            return Output::error(element_missing("source"));
        };
        let source = match content.name.as_str() {
            "running" => CopySource::Datastore(Datastore::Running),
            "candidate" => CopySource::Datastore(Datastore::Candidate),
            "config" => CopySource::Config(content.clone()),
            other => {
                return Output::error(protocol_error(
                    TagError::OperationNotSupported,
                    &format!("source non prise en charge : {other}"),
                ));
            }
        };
        Output::since(lock(&self.store).do_copy(session, target, source))
    }

    /// `running` n'est modifiable que si `:writable-running` est annoncé (RFC 6241 §8.2).
    fn permitted_writing(&self, ds: Datastore) -> Result<(), RpcError> {
        if ds == Datastore::Running && !self.running_modifiable {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                ":writable-running n'est pas annoncé",
            ));
        }
        Ok(())
    }

    fn kill_session(&self, session: u32, operation: &NodeXml) -> Output {
        let Some(text) = child_text(operation, "session-id") else {
            return Output::error(element_missing("session-id"));
        };
        let Ok(target) = text.parse::<u32>() else {
            return Output::error(value_invalid("session-id", text));
        };
        if target == session {
            return Output::error(protocol_error(
                TagError::InvalidValue,
                "une session ne se tue pas elle-même (utiliser <close-session>)",
            ));
        }
        lock(&self.store).terminate_session(target);
        Output {
            kill: Some(target),
            ..Output::ok()
        }
    }

    fn commit(&self, session: u32, operation: &NodeXml) -> Output {
        let confirmed = named_child(operation, "confirmed").is_some();
        let persist = child_text(operation, "persist");
        let persist_id = child_text(operation, "persist-id");
        let timeout = match child_text(operation, "confirm-timeout") {
            None => Duration::from_secs(600),
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n > 0 => Duration::from_secs(n),
                _ => return Output::error(value_invalid("confirm-timeout", v)),
            },
        };
        let extended = confirmed
            || persist.is_some()
            || persist_id.is_some()
            || named_child(operation, "confirm-timeout").is_some();
        if extended && self.confirmed_commit_version == ConfirmedCommitVersion::NoneEntry {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":confirmed-commit n'est pas annoncé",
            ));
        }
        if !confirmed && (persist.is_some() || named_child(operation, "confirm-timeout").is_some())
        {
            return Output::error(value_invalid(
                "commit",
                "persist et confirm-timeout exigent <confirmed/>",
            ));
        }
        if self.confirmed_commit_version != ConfirmedCommitVersion::V1_1
            && (persist.is_some() || persist_id.is_some())
        {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "persist nécessite :confirmed-commit:1.1",
            ));
        }
        let mut store = lock(&self.store);
        if confirmed {
            Output::since(store.confirmed_commit(
                session,
                timeout,
                persist,
                persist_id,
                self.now(),
            ))
        } else {
            Output::since(store.confirm(session, persist_id, self.now()))
        }
    }

    fn cancel_commit(&self, session: u32, operation: &NodeXml) -> Output {
        if self.confirmed_commit_version != ConfirmedCommitVersion::V1_1 {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "<cancel-commit> exige :confirmed-commit:1.1",
            ));
        }
        Output::since(
            lock(&self.store).cancel_commit(session, child_text(operation, "persist-id")),
        )
    }

    fn validate(&self, operation: &NodeXml) -> Output {
        if !self.with_validate {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":validate n'est pas annoncé",
            ));
        }
        if named_child(operation, "source")
            .and_then(|s| s.children.first())
            .is_none_or(|d| d.name != "candidate")
        {
            return Output::error(protocol_error(
                TagError::BadElement,
                "<validate> exige <source><candidate/></source>",
            ));
        }
        Output::since(lock(&self.store).validate_candidate_content())
    }

    fn now(&self) -> Duration {
        if self.manual_clock {
            *lock(&self.clock)
        } else {
            self.start.elapsed()
        }
    }

    fn advance(&self, duration: Duration) {
        if self.manual_clock {
            let mut clock = lock(&self.clock);
            *clock = clock.saturating_add(duration);
            lock(&self.store).verify_expiration(*clock, self.ignore_timer);
        }
    }

    fn restart_server(&self) {
        lock(&self.store).restart_server();
        lock(&self.versions_sessions).clear();
    }

    fn verify_timer(&self) {
        if !self.manual_clock {
            lock(&self.store).verify_expiration(self.now(), self.ignore_timer);
        }
    }

    fn discard_changes(&self, session: u32) -> Output {
        let mut store = lock(&self.store);
        if !store.owns_candidate() {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                ":candidate n'est pas annoncé",
            ));
        }
        if let Some(holder) = store.lock_holder(Datastore::Candidate)
            && holder != session
        {
            return Output::error(protocol_error(
                TagError::InUse,
                &format!("candidate est verrouillée par la session {holder}"),
            ));
        }
        store.abandon_candidate(session);
        Output::ok()
    }

    fn get_schema(&self, operation: &NodeXml) -> Output {
        if self.modules.is_empty() {
            return Output::error(protocol_error(
                TagError::OperationNotSupported,
                "<get-schema> n'est pas disponible sans module",
            ));
        }
        let Some(identifier) = child_text(operation, "identifier") else {
            return Output::error(element_missing("identifier"));
        };
        if let Some(format) = child_text(operation, "format")
            && format != "yang"
        {
            return Output::error(value_invalid("format", format));
        }
        let candidates: Vec<&ModuleYang> = self
            .modules
            .iter()
            .filter(|m| m.name == identifier)
            .collect();
        let version = child_text(operation, "version").filter(|v| !v.is_empty());
        let module = match (version, candidates.as_slice()) {
            (_, []) => return Output::error(value_invalid("identifier", identifier)),
            (Some(v), list) => list.iter().find(|m| m.revision == v).copied(),
            (None, [only]) => Some(*only),
            (None, _) => {
                let mut error = protocol_error(
                    TagError::OperationFailed,
                    "plusieurs révisions de ce module : préciser <version>",
                );
                error.app_tag = Some("data-not-unique".to_string());
                return Output::error(error);
            }
        };
        match module {
            Some(m) => {
                Output::content(NodeXml::element(Some(NS_MONITORING), "data").with_text(&m.text))
            }
            None => Output::error(value_invalid("version", version.unwrap_or_default())),
        }
    }

    /// `/netconf-state/schemas` (RFC 6022 §2).
    fn monitoring_state(&self) -> NodeXml {
        let field =
            |name: &str, text: &str| NodeXml::element(Some(NS_MONITORING), name).with_text(text);
        let mut schemas = NodeXml::element(Some(NS_MONITORING), "schemas");
        for module in &self.modules {
            schemas = schemas.with_child(
                NodeXml::element(Some(NS_MONITORING), "schema")
                    .with_child(field("identifier", &module.name))
                    .with_child(field("version", &module.revision))
                    .with_child(field("format", "yang"))
                    .with_child(field("namespace", &module.namespace_names))
                    .with_child(field("location", "NETCONF")),
            );
        }
        NodeXml::element(Some(NS_MONITORING), "netconf-state").with_child(schemas)
    }

    /// `/yang-library` (RFC 8525 §3) : un seul jeu de modules, `complete`.
    fn yang_library(&self) -> NodeXml {
        let field = |name: &str, text: &str| {
            NodeXml::element(Some(NS_YANG_LIBRARY), name).with_text(text)
        };
        let mut set = NodeXml::element(Some(NS_YANG_LIBRARY), "module-set")
            .with_child(field("name", "complete"));
        for module in &self.modules {
            set = set.with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "module")
                    .with_child(field("name", &module.name))
                    .with_child(field("revision", &module.revision))
                    .with_child(field("namespace", &module.namespace_names)),
            );
        }
        NodeXml::element(Some(NS_YANG_LIBRARY), "yang-library")
            .with_child(set)
            .with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "schema")
                    .with_child(field("name", "complete"))
                    .with_child(field("module-set", "complete")),
            )
            .with_child(field("content-id", &self.fingerprint_modules()))
    }

    /// `/modules-state` (RFC 7895 §2).
    fn state_modules(&self) -> NodeXml {
        let field = |name: &str, text: &str| {
            NodeXml::element(Some(NS_YANG_LIBRARY), name).with_text(text)
        };
        let mut state = NodeXml::element(Some(NS_YANG_LIBRARY), "modules-state")
            .with_child(field("module-set-id", &self.fingerprint_modules()));
        for module in &self.modules {
            state = state.with_child(
                NodeXml::element(Some(NS_YANG_LIBRARY), "module")
                    .with_child(field("name", &module.name))
                    .with_child(field("revision", &module.revision))
                    .with_child(field("namespace", &module.namespace_names))
                    .with_child(field("conformance-type", "implement")),
            );
        }
        state
    }

    /// Identifiant du jeu de modules : empreinte FNV-1a des noms et révisions.
    fn fingerprint_modules(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for module in &self.modules {
            for byte in module
                .name
                .bytes()
                .chain(std::iter::once(b'@'))
                .chain(module.revision.bytes())
                .chain(std::iter::once(b';'))
            {
                h ^= u64::from(byte);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        format!("{h:016x}")
    }
}

const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const NS_YANG_LIBRARY: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";
const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";

/// Verrou d'un `Mutex` ; un verrou empoisonné (panique dans un autre fil) reste utilisable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Contenu d'un `<rpc-reply>` et suites à donner à la session.
struct Output {
    body: Vec<NodeXml>,
    close: bool,
    kill: Option<u32>,
}

impl Output {
    fn ok() -> Output {
        Output::content(NodeXml::element(Some(NS_NETCONF_BASE), "ok"))
    }

    fn content(node: NodeXml) -> Output {
        Output {
            body: vec![node],
            close: false,
            kill: None,
        }
    }

    fn errors(errors: Vec<RpcError>) -> Output {
        Output {
            body: errors.iter().map(RpcError::to_xml).collect(),
            close: false,
            kill: None,
        }
    }

    fn error(error: RpcError) -> Output {
        Output::errors(vec![error])
    }

    fn since(outcome: Result<(), RpcError>) -> Output {
        match outcome {
            Ok(()) => Output::ok(),
            Err(e) => Output::error(e),
        }
    }
}

fn is_rpc(root: &NodeXml) -> bool {
    root.name == "rpc" && matches!(root.namespace_names.as_deref(), None | Some(NS_NETCONF_BASE))
}

fn named_child<'a>(node: &'a NodeXml, name: &str) -> Option<&'a NodeXml> {
    node.children.iter().find(|e| e.name == name)
}

fn child_text<'a>(node: &'a NodeXml, name: &str) -> Option<&'a str> {
    named_child(node, name)
        .and_then(|e| e.text.as_deref())
        .map(str::trim)
}

fn info_base(name: &str, text: &str) -> NodeXml {
    NodeXml::element(Some(NS_NETCONF_BASE), name).with_text(text)
}

fn element_missing(name: &str) -> RpcError {
    let mut error = protocol_error(
        TagError::MissingElement,
        &format!("élément <{name}> manquant"),
    );
    error.info.push(info_base("bad-element", name));
    error
}

fn attribute_missing() -> RpcError {
    let mut error = protocol_error(TagError::MissingAttribute, "attribut message-id manquant");
    error.error_type = ErrorType::Rpc;
    error.severity = Severity::Error;
    error.info.push(info_base("bad-attribute", "message-id"));
    error.info.push(info_base("bad-element", "rpc"));
    error
}

fn value_invalid(element: &str, value: &str) -> RpcError {
    let mut error = protocol_error(
        TagError::InvalidValue,
        &format!("valeur « {value} » invalide pour <{element}>"),
    );
    error.info.push(info_base("bad-element", element));
    error
}

/// Datastore désigné par `<parent><running/></parent>` (`source` ou `target`).
fn datastore_of(operation: &NodeXml, parent: &str) -> Result<Datastore, RpcError> {
    let Some(parent_xml) = named_child(operation, parent) else {
        return Err(element_missing(parent));
    };
    match parent_xml.children.first().map(|e| e.name.as_str()) {
        Some("running") => Ok(Datastore::Running),
        Some("candidate") => Ok(Datastore::Candidate),
        Some(other) => Err(protocol_error(
            TagError::OperationNotSupported,
            &format!("datastore non pris en charge : {other}"),
        )),
        None => Err(element_missing(parent)),
    }
}

/// Filtre de sous-arbre de l'opération, s'il y en a un.
fn filter_of(operation: &NodeXml) -> Result<Option<SubtreeFilter>, RpcError> {
    named_child(operation, "filter")
        .map(SubtreeFilter::parse)
        .transpose()
}

/// Point d'entrée du serveur SSH + NETCONF.
#[derive(Debug)]
pub struct Simulator;

impl Simulator {
    /// Démarre un simulateur : serveur SSH (`russh`) avec le sous-système `netconf`.
    ///
    /// Applique d'abord `config.behaviors.quirks` à la configuration
    /// (`Quirks::apply`). Sortie : la poignée qui permet de l'interroger et de
    /// l'arrêter.
    ///
    /// # Erreurs
    ///
    /// [`SimulatorError`] : écoute impossible, clé d'hôte illisible, configuration
    /// incohérente (par exemple `config_initial` dont la racine n'est pas `<data>`),
    /// erreur interne.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, Simulator};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let user = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let password = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::Password { user, password },
    /// );
    /// let sim = Simulator::start(config).await?;
    /// println!("écoute sur {}", sim.address());
    /// sim.stop().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start(config: ConfigSimulator) -> Result<SimulatorHandle, SimulatorError> {
        let mut config = config;
        if config.behaviors.quirks != Quirks::default() {
            let quirks = config.behaviors.quirks.clone();
            quirks.apply(&mut config);
        }
        let key = match &config.host_key {
            HostKey::File(path) => Arc::new(SharedHostKey::do_load(path)?),
            HostKey::Generated => Arc::new(SharedHostKey::generate()?),
            HostKey::Shared(key) => Arc::clone(key),
        };
        let store = SimulatedStore::new(
            config.schema.clone(),
            config.config_initial.clone(),
            config.with_candidate,
        )
        .map_err(|e| SimulatorError::Configuration {
            reason: e.to_string(),
        })?;
        let store = Arc::new(Mutex::new(store));
        let (user, password, authorized_keys) = identifiers(&config.authentication)?;
        let listen = config.listen;
        let listener =
            TcpListener::bind(listen)
                .await
                .map_err(|source| SimulatorError::Listen {
                    address: listen,
                    source,
                })?;
        let address = listener
            .local_addr()
            .map_err(|source| SimulatorError::Listen {
                address: listen,
                source,
            })?;
        let behaviors = &config.behaviors;
        let latency =
            (behaviors.latency != Latency::default()).then_some(behaviors.latency);
        let active_notifications = config.capabilities_additional.iter().any(|c| {
            c == crate::sim_notifications::CAP_NOTIFICATION
                || c == crate::sim_notifications::CAP_INTERLEAVE
                || c.contains("ietf-subscribed-notifications")
                || c.contains("ietf-yang-push")
        });
        let ctx = Arc::new(Context {
            name: config.name.clone(),
            processor: NetconfProcessor::new(Arc::clone(&store), &config),
            notifications: crate::sim_notifications::SimNotifications::new(
                crate::sim_notifications::ConfigSimulatedNotifications::by_default(),
            )
            .map_err(|e| SimulatorError::Configuration {
                reason: e.to_string(),
            })?,
            active_notifications,
            hello_timeout: config.hello_timeout,
            max_size: config.max_message_size,
            write_log: config.write_log,
            log: Mutex::new(Vec::new()),
            start: Instant::now(),
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            user,
            password,
            authorized_keys,
            latency,
            random: latency.map(|_| Mutex::new(Random::new(behaviors.seed))),
            outages: (!behaviors.outages.is_empty())
                .then(|| Mutex::new(FailuresState::new(&behaviors.outages))),
            #[cfg(test)]
            effect_test: Mutex::new(None),
        });
        let config_ssh = Arc::new(ConfigSsh {
            keys: vec![key.key.clone()],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..ConfigSsh::default()
        });
        let (stopping, observer) = watch::channel(false);
        let task = tokio::spawn(loop_acceptance(
            Arc::clone(&ctx),
            listener,
            config_ssh,
            observer,
        ));
        Ok(SimulatorHandle {
            ctx,
            address,
            fingerprint: key.fingerprint(),
            stopping,
            task,
        })
    }
}

/// Poignée d'un simulateur démarré.
pub struct SimulatorHandle {
    ctx: Arc<Context>,
    address: SocketAddr,
    fingerprint: String,
    stopping: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl fmt::Debug for SimulatorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoigneeSimulateur")
            .field("nom", &self.ctx.name)
            .field("adresse", &self.address)
            .finish()
    }
}

impl SimulatorHandle {
    /// Retourne le moteur partagé des notifications et des abonnements simulés.
    pub fn notifications(&self) -> crate::sim_notifications::SimNotifications {
        self.ctx.notifications.clone()
    }
    /// Nom du simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _name = sim.name();
    /// # }
    /// ```
    pub fn name(&self) -> &str {
        &self.ctx.name
    }

    /// Adresse réelle d'écoute (le port choisi si la configuration demandait le port 0).
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _address = sim.address();
    /// # }
    /// ```
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Empreinte de la clé d'hôte, au format OpenSSH : `SHA256:<base64 without =>`.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// assert!(sim.fingerprint_host_key().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn fingerprint_host_key(&self) -> String {
        self.fingerprint.clone()
    }

    /// Capacités annoncées dans le `<hello>` du serveur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _capacites = sim.capabilities();
    /// # }
    /// ```
    pub fn capabilities(&self) -> Vec<String> {
        self.ctx.processor.capabilities_announced()
    }

    /// Copie du contenu d'un datastore : élément `<data>`. Si le datastore est absent
    /// (`candidate` sans `with_candidate`), un `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _donnees = sim.config(Datastore::Running);
    /// # }
    /// ```
    pub fn config(&self, ds: Datastore) -> NodeXml {
        lock(&self.ctx.processor.store).snapshot(ds)
    }

    /// Remplace le contenu d'un datastore sans passer par une session ; `config` est un
    /// élément `<data>`. Sans effet si le datastore est absent ou si la racine n'est pas
    /// `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, NodeXml};
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.replace_config(Datastore::Running, NodeXml::element(None, "data"));
    /// # }
    /// ```
    pub fn replace_config(&self, ds: Datastore, config: NodeXml) {
        lock(&self.ctx.processor.store).replace_data(ds, config);
    }

    /// Messages journalisés depuis le démarrage (ou le dernier `clear_log`).
    ///
    /// **Sens du point de vue de l'équipement** : `Direction::Received` = reçu par le simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _messages = sim.log();
    /// # }
    /// ```
    pub fn log(&self) -> Vec<LogMessage> {
        lock(&self.ctx.log).clone()
    }

    /// **J2 (WP203)** : fait avancer l'horloge **manuelle** (`manual_clock`) de `duration` : les commits
    /// confirmés dont l'échéance est atteinte reviennent à l'état d'avant. Ne fait avancer rien d'autre
    /// (ni latences, ni délais des pannes). Sans effet en temps réel.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.advance(std::time::Duration::from_secs(601));
    /// # }
    /// ```
    pub fn advance(&self, duration: Duration) {
        self.ctx.processor.advance(duration);
    }

    /// **J2 (WP203)** : redémarre l'équipement simulé (`SimulatedStore::restart_server`) : oublie verrous et
    /// commit en attente, restaure l'état d'avant un commit confirmé (`RFC6241-8.4.1-MUST-5`) et ferme les
    /// sessions ouvertes.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.restart_server();
    /// # }
    /// ```
    pub fn restart_server(&self) {
        self.ctx.processor.restart_server();
        let sessions = lock(&self.ctx.sessions);
        for signal in sessions.values() {
            signal.notify_one();
        }
    }

    /// **J2 (WP203)** : le commit confirmé en attente, s'il y en a un.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// assert!(sim.confirmation_pending().is_none());
    /// # }
    /// ```
    pub fn confirmation_pending(&self) -> Option<crate::sim_store::SimulatedConfirmation> {
        lock(&self.ctx.processor.store)
            .confirmation_pending()
            .cloned()
    }

    /// Efface le journal.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.clear_log();
    /// # }
    /// ```
    pub fn clear_log(&self) {
        lock(&self.ctx.log).clear();
    }

    /// Nombre de sessions NETCONF ouvertes en ce moment.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::SimulatorHandle) {
    /// let _n = sim.sessions_open();
    /// # }
    /// ```
    pub fn sessions_open(&self) -> usize {
        lock(&self.ctx.sessions).len()
    }

    /// Arrête le simulateur : ferme l'écoute et les sessions.
    ///
    /// ```no_run
    /// # async fn f(sim: nos_testkit::sim_netconf::SimulatorHandle) {
    /// sim.stop().await;
    /// # }
    /// ```
    pub async fn stop(self) {
        let _ = self.stopping.send(true);
        let _ = self.task.await;
    }
}

/// Sens d'un message journalisé, **du point de vue de l'équipement** (le simulateur ou
/// l'cible externe capturé).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Message **reçu par l'équipement**.
    Received,
    /// Message **envoyé par l'équipement**.
    Sent,
}

/// Message du journal d'échanges.
///
/// **Le sens est celui de l'équipement** : `Direction::Received` = reçu par l'équipement. Le journal
/// du simulateur (`SimulatorHandle::log`) et celui produit par l'action de scénario
/// `capture: log` ont cette même vue, même quand le journal vient du client de test
/// (le moteur inverse alors les sens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogMessage {
    /// Session NETCONF concernée.
    pub session_id: u32,
    /// Sens du message, du point de vue de l'équipement.
    pub direction: Direction,
    /// Instant, en millisecondes depuis le démarrage du journal.
    pub instant_ms: u64,
    /// Texte du message, sans les trames.
    pub xml: String,
    /// Octets reçus ou envoyés tels quels, trames comprises : le journal des octets reçus
    /// sert à comparer exactement ce que l'outil envoie.
    pub bytes: Vec<u8>,
}

/// Écrit un journal en YAML : liste de `{session_id, direction, instant_ms, xml, bytes}`.
///
/// **Le sens est celui de l'équipement** : `direction` vaut `received` (reçu par l'équipement) ou
/// `sent`. `bytes` est écrit en hexadécimal minuscule, sans séparateur (deux chiffres par
/// octet ; chaîne vide pour aucun octet), de sorte que
/// `log_from_yaml(&log_to_yaml(j)) == Ok(j)` pour tout journal.
///
/// ```no_run
/// use nos_testkit::sim_netconf::log_to_yaml;
/// let yaml = log_to_yaml(&[]);
/// assert!(!yaml.is_empty());
/// ```
pub fn log_to_yaml(log: &[LogMessage]) -> String {
    let entries: Vec<LogEntry> = log
        .iter()
        .map(|m| LogEntry {
            session_id: m.session_id,
            direction: match m.direction {
                Direction::Received => "recu".to_string(),
                Direction::Sent => "envoye".to_string(),
            },
            instant_ms: m.instant_ms,
            xml: m.xml.clone(),
            bytes: hex_from_bytes(&m.bytes),
        })
        .collect();
    yaml_serde::to_string(&entries).unwrap_or_else(|_| "[]\n".to_string())
}

/// Une entrée du journal telle qu'elle est écrite en YAML.
#[derive(Serialize, Deserialize)]
struct LogEntry {
    session_id: u32,
    direction: String,
    instant_ms: u64,
    xml: String,
    #[serde(default)]
    bytes: String,
}

fn hex_from_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|o| format!("{o:02x}")).collect()
}

fn bytes_from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text
                .get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        })
        .collect()
}

/// Lit un journal écrit par [`log_to_yaml`].
///
/// La clé `bytes` est facultative à la lecture (absente : vide), ce qui permet de lire des
/// journaux écrits à la main ; si elle est présente, elle doit être de l'hexadécimal de
/// longueur paire.
///
/// # Erreurs
///
/// [`LogError::Yaml`] si le YAML est invalide ou ne respecte pas le format (clé
/// manquante, `direction` inconnu, hexadécimal invalide).
///
/// ```no_run
/// use nos_testkit::sim_netconf::log_from_yaml;
/// assert!(log_from_yaml("[]").is_ok());
/// ```
pub fn log_from_yaml(text: &str) -> Result<Vec<LogMessage>, LogError> {
    let error = |message: String| LogError::Yaml { message };
    let entries: Vec<LogEntry> =
        yaml_serde::from_str(text).map_err(|e| error(e.to_string()))?;
    entries
        .into_iter()
        .map(|e| {
            let direction = match e.direction.as_str() {
                "recu" => Direction::Received,
                "envoye" => Direction::Sent,
                other => return Err(error(format!("sens inconnu : {other}"))),
            };
            let bytes = bytes_from_hex(&e.bytes)
                .ok_or_else(|| error(format!("octets : hexadécimal invalide « {} »", e.bytes)))?;
            Ok(LogMessage {
                session_id: e.session_id,
                direction,
                instant_ms: e.instant_ms,
                xml: e.xml,
                bytes,
            })
        })
        .collect()
}

/// Erreur de lecture d'un journal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LogError {
    /// Le YAML est invalide.
    #[error("journal : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
}

/// Erreur de démarrage ou de fonctionnement du simulateur.
#[derive(Debug, Error)]
pub enum SimulatorError {
    /// L'adresse d'écoute n'a pas pu être ouverte.
    #[error("écoute impossible sur {address} : {source}")]
    Listen {
        /// L'adresse demandée.
        address: SocketAddr,
        /// L'erreur système.
        source: std::io::Error,
    },
    /// La clé d'hôte n'a pas pu être lue ou générée.
    #[error("clé d'hôte {path:?} : {reason}")]
    HostKey {
        /// Le fichier de la clé (`None` : clé générée).
        path: Option<PathBuf>,
        /// Pourquoi elle est refusée.
        reason: String,
    },
    /// La configuration est incohérente.
    #[error("configuration invalide : {reason}")]
    Configuration {
        /// Ce qui est incohérent.
        reason: String,
    },
    /// Erreur interne inattendue.
    #[error("erreur interne : {reason}")]
    Internal {
        /// Description de l'erreur.
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Serveur SSH : contexte partagé, acceptation, sessions
// ---------------------------------------------------------------------------

/// État partagé par toutes les connexions d'un simulateur.
struct Context {
    name: String,
    processor: NetconfProcessor,
    notifications: crate::sim_notifications::SimNotifications,
    active_notifications: bool,
    hello_timeout: Duration,
    max_size: usize,
    write_log: bool,
    log: Mutex<Vec<LogMessage>>,
    start: Instant,
    /// Sessions NETCONF ouvertes : numéro, signal de fermeture (`kill-session`).
    sessions: Mutex<HashMap<u32, Arc<Notify>>>,
    next_id: AtomicU32,
    user: String,
    password: Option<String>,
    authorized_keys: Vec<PublicKey>,
    /// `Some` seulement si la latence n'est pas neutre (sinon `sim_behaviors` n'est pas appelé).
    latency: Option<Latency>,
    random: Option<Mutex<Random>>,
    /// `Some` seulement s'il y a des pannes.
    outages: Option<Mutex<FailuresState>>,
    /// Effet imposé au prochain message (tests : évite de dépendre des réglages de pannes).
    #[cfg(test)]
    effect_test: Mutex<Option<Effect>>,
}

impl Context {
    fn write_log(&self, session_id: u32, direction: Direction, xml: &str, bytes: Vec<u8>) {
        if !self.write_log {
            return;
        }
        let instant_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        lock(&self.log).push(LogMessage {
            session_id,
            direction,
            instant_ms,
            xml: xml.to_string(),
            bytes,
        });
    }

    /// Envoie un message encadré et le journalise ; faux si le canal est fermé.
    async fn send(
        &self,
        channel: &mut Channel<Msg>,
        session_id: u32,
        version: VersionBase,
        xml: &str,
    ) -> bool {
        let bytes = encode_frame(version, xml);
        if self.write_log {
            self.write_log(session_id, Direction::Sent, xml, bytes.clone());
        }
        channel.data_bytes(bytes).await.is_ok()
    }

    fn kill(&self, session_id: u32) {
        if let Some(signal) = lock(&self.sessions).get(&session_id) {
            signal.notify_one();
        }
    }

    fn authorized_key(&self, user: &str, key: &PublicKey) -> bool {
        user == self.user
            && self
                .authorized_keys
                .iter()
                .any(|k| k.key_data() == key.key_data())
    }
}

/// Identifiants du simulateur : utilisateur, mot de passe éventuel, clés publiques autorisées.
fn identifiers(
    authentication: &Authentication,
) -> Result<(String, Option<String>, Vec<PublicKey>), SimulatorError> {
    match authentication {
        Authentication::Password {
            user,
            password,
        } => Ok((user.clone(), Some(password.clone()), Vec::new())),
        Authentication::PublicKeys {
            user,
            openssh_keys,
        } => {
            let keys = openssh_keys
                .iter()
                .map(|line| {
                    PublicKey::from_openssh(line.trim()).map_err(|e| {
                        SimulatorError::Configuration {
                            reason: format!("clé publique autorisée invalide : {e}"),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((user.clone(), None, keys))
        }
    }
}

/// Accepte les connexions TCP jusqu'à l'arrêt, puis attend (au plus 2 s) leur fin.
async fn loop_acceptance(
    ctx: Arc<Context>,
    listener: TcpListener,
    config: Arc<ConfigSsh>,
    mut stopping: watch::Receiver<bool>,
) {
    let mut connections: JoinSet<()> = JoinSet::new();
    let mut timer = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            _ = timer.tick() => ctx.processor.verify_timer(),
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                if connection_refused(&ctx) {
                    drop(socket);
                    continue;
                }
                connections.spawn(serve_connection(
                    Arc::clone(&ctx),
                    Arc::clone(&config),
                    socket,
                    stopping.clone(),
                ));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    let waiting = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(2), waiting).await;
    connections.abort_all();
}

/// Applique les pannes de connexion (WP016) : vrai si la connexion doit être coupée.
fn connection_refused(ctx: &Context) -> bool {
    let Some(outages) = &ctx.outages else {
        return false;
    };
    matches!(
        lock(outages).on_connection(),
        Some(Effect::RefuseConnection | Effect::CutConnection)
    )
}

/// Où en est une connexion SSH (pour fermer celles qui n'ouvrent jamais `netconf`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    /// Connectée, pas encore authentifiée.
    Opened,
    /// Authentifiée, sous-système `netconf` pas encore ouvert.
    Authenticated,
    /// Sous-système `netconf` ouvert.
    Netconf,
}

/// Instant limite d'une connexion qui n'a pas progressé ; `None` si le délai déborde.
fn deadline(timeout: Duration) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(timeout)
}

/// Coupe la connexion TCP sans aucun message SSH (comme une panne réseau).
fn cut_raw(socket: &std::net::TcpStream) {
    let _ = socket.shutdown(std::net::Shutdown::Both);
}

async fn serve_connection(
    ctx: Arc<Context>,
    config: Arc<ConfigSsh>,
    socket: TcpStream,
    mut stopping: watch::Receiver<bool>,
) {
    // `russh` garde le flux dans une tâche détachée : une copie du descripteur permet de
    // couper la connexion de l'extérieur.
    let Ok(socket) = socket.into_std() else {
        return;
    };
    let Ok(coupeur) = socket.try_clone() else {
        return;
    };
    let Ok(socket) = TcpStream::from_std(socket) else {
        return;
    };
    let (etat_tx, mut state) = watch::channel(ConnectionState::Opened);
    let do_cut = Arc::new(Notify::new());
    let timeout = ctx.hello_timeout;
    let manager = Manager {
        ctx,
        stopping: stopping.clone(),
        channels: HashMap::new(),
        state: etat_tx,
        do_cut: Arc::clone(&do_cut),
    };
    let Ok(mut session) = run_stream(config, socket, manager).await else {
        return;
    };
    let handle = session.handle();
    let mut limit = deadline(timeout);
    loop {
        tokio::select! {
            _ = stopping.changed() => {
                let _ = handle
                    .disconnect(Disconnect::ByApplication, "arrêt du simulateur".to_string(), "fr".to_string())
                    .await;
                break;
            }
            _ = &mut session => break,
            () = do_cut.notified() => {
                cut_raw(&coupeur);
                break;
            }
            () = async {
                match limit {
                    Some(instant) => tokio::time::sleep_until(instant).await,
                    None => std::future::pending().await,
                }
            } => {
                cut_raw(&coupeur);
                break;
            }
            Ok(()) = state.changed() => {
                limit = match *state.borrow_and_update() {
                    ConnectionState::Opened => limit,
                    ConnectionState::Authenticated => deadline(timeout),
                    ConnectionState::Netconf => None,
                };
            }
        }
    }
}

/// Gestionnaire `russh` d'une connexion : authentification et sous-système `netconf`.
struct Manager {
    ctx: Arc<Context>,
    stopping: watch::Receiver<bool>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    state: watch::Sender<ConnectionState>,
    /// Signal de coupure brute de la connexion (effet `CutConnection`).
    do_cut: Arc<Notify>,
}

impl Handler for Manager {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        let accepted = user == self.ctx.user
            && self.ctx.password.as_deref() == Some(password);
        Ok(if accepted {
            let _ = self.state.send(ConnectionState::Authenticated);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.authorized_key(user, offer.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.authorized_key(user, key.public_key) {
            let _ = self.state.send(ConnectionState::Authenticated);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        response.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.channels.remove(&channel) {
            Some(is_open) if name == "netconf" => {
                session.channel_success(channel)?;
                let _ = self.state.send(ConnectionState::Netconf);
                tokio::spawn(serve_session(
                    Arc::clone(&self.ctx),
                    is_open,
                    self.stopping.clone(),
                    Arc::clone(&self.do_cut),
                ));
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }
}

/// Retire la session des tables du simulateur à la fin de sa tâche, quelle que soit la cause.
struct SessionGuard {
    ctx: Arc<Context>,
    id: u32,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.ctx.processor.forget_session(self.id);
        self.ctx.notifications.close_session(self.id);
        lock(&self.ctx.sessions).remove(&self.id);
    }
}

/// Événement de lecture d'un canal.
enum Event {
    Bytes(Vec<u8>),
    End,
}

/// Ce qu'une tâche de session tient pour lire le canal et en sortir (fermeture, `kill-session`, arrêt).
struct Link<'a> {
    channel: &'a mut Channel<Msg>,
    kill: &'a Notify,
    stopping: &'a mut watch::Receiver<bool>,
    /// Octets reçus pendant une attente (délai injecté), à décoder ensuite.
    received_list: Vec<u8>,
}

impl Link<'_> {
    /// Attend des octets du client, ou la fin de la session (fermeture, `kill-session`, arrêt).
    async fn next(&mut self) -> Event {
        loop {
            tokio::select! {
                message = self.channel.wait() => match message {
                    Some(ChannelMsg::Data { data }) => return Event::Bytes(data.to_vec()),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Event::End,
                    Some(_) => {}
                },
                () = self.kill.notified() => return Event::End,
                _ = self.stopping.changed() => return Event::End,
            }
        }
    }

    /// Attend `duration`. Faux si la session se termine avant (fermeture du canal,
    /// `kill-session`, arrêt du simulateur) : il ne faut alors rien répondre. Les octets
    /// reçus entre-temps sont gardés dans `received_list`.
    async fn wait(&mut self, duration: Duration) -> bool {
        let end = tokio::time::sleep(duration);
        tokio::pin!(end);
        loop {
            tokio::select! {
                () = &mut end => return true,
                message = self.channel.wait() => match message {
                    Some(ChannelMsg::Data { data }) => self.received_list.extend_from_slice(&data),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return false,
                    Some(_) => {}
                },
                () = self.kill.notified() => return false,
                _ = self.stopping.changed() => return false,
            }
        }
    }
}

/// Tâche d'une session NETCONF.
async fn serve_session(
    ctx: Arc<Context>,
    mut channel: Channel<Msg>,
    mut stopping: watch::Receiver<bool>,
    do_cut: Arc<Notify>,
) {
    let id = ctx.next_id.fetch_add(1, Ordering::Relaxed);
    let kill = Arc::new(Notify::new());
    lock(&ctx.sessions).insert(id, Arc::clone(&kill));
    let _guard = SessionGuard {
        ctx: Arc::clone(&ctx),
        id,
    };
    let end = dialoguer(&ctx, &mut channel, id, &kill, &mut stopping).await;
    if end == Some(End::Severed) {
        // Coupure brute : aucun message SSH (ni fin de canal) ne doit partir avant.
        do_cut.notify_one();
        return;
    }
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

/// Suite à donner après un message.
#[derive(PartialEq, Eq)]
enum Sequence {
    Continue,
    Terminate,
    /// Couper la connexion TCP sans message.
    Cut,
}

/// Comment une session se termine.
#[derive(PartialEq, Eq)]
enum End {
    Normal,
    Severed,
}

/// Échange des `<hello>` puis boucle des `<rpc>`. `None` : la session s'arrête avant d'avoir
/// commencé (délai, `<hello>` invalide, trame invalide, canal fermé) ; `Some(_)` : elle s'est
/// terminée après l'échange.
async fn dialoguer(
    ctx: &Context,
    channel: &mut Channel<Msg>,
    id: u32,
    kill: &Notify,
    stopping: &mut watch::Receiver<bool>,
) -> Option<End> {
    let mut notifications = ctx.notifications.open_session(id);
    let mut decoder = FrameDecoder::new(VersionBase::V1_0, ctx.max_size);
    let hello = ctx.processor.hello_server(id);
    if !ctx.send(channel, id, VersionBase::V1_0, &hello).await {
        return None;
    }
    let mut binding = Link {
        channel,
        kill,
        stopping,
        received_list: Vec::new(),
    };
    let waiting_hello = async {
        loop {
            match binding.next().await {
                Event::End => return None,
                Event::Bytes(bytes) => {
                    let mut messages = decoder.push_raw(&bytes, 1).ok()?;
                    if let Some((xml, raw)) = messages.pop() {
                        ctx.write_log(id, Direction::Received, &xml, raw);
                        return ctx.processor.process_hello_client(&xml).ok();
                    }
                }
            }
        }
    };
    let version = tokio::time::timeout(ctx.hello_timeout, waiting_hello)
        .await
        .ok()??;
    decoder.switch_to(version);
    ctx.processor.record_session(id, version);
    let mut waiting = decoder.push_raw(&[], usize::MAX).ok()?;
    loop {
        for (xml, raw) in std::mem::take(&mut waiting) {
            match process_rpc(ctx, &mut binding, id, version, xml, raw).await {
                Sequence::Continue => {}
                Sequence::Terminate => return Some(End::Normal),
                Sequence::Cut => return Some(End::Severed),
            }
        }
        if !binding.received_list.is_empty() {
            let bytes = std::mem::take(&mut binding.received_list);
            match decoder.push_raw(&bytes, usize::MAX) {
                Ok(messages) => {
                    waiting = messages;
                    continue;
                }
                Err(_) => return Some(End::Normal),
            }
        }
        tokio::select! {
            event = binding.next() => match event {
                Event::End => return Some(End::Normal),
                Event::Bytes(bytes) => match decoder.push_raw(&bytes, usize::MAX) {
                    Ok(messages) => waiting = messages,
                    Err(_) => return Some(End::Normal),
                },
            },
            message = notifications.recv() => if let Some(message) = message
                && !ctx.send(binding.channel, id, version, &message).await { return Some(End::Normal); }
        }
    }
}

/// Nom local de l'opération d'un `<rpc>` (pour les pannes par opération).
fn operation_name(xml: &str) -> String {
    NodeXml::parse(xml)
        .ok()
        .and_then(|r| r.children.first().map(|e| e.name.clone()))
        .unwrap_or_default()
}

/// Effet de panne à appliquer au message reçu, s'il y en a un.
fn effect_of_message(ctx: &Context, xml: &str) -> Option<Effect> {
    #[cfg(test)]
    if let Some(effect) = lock(&ctx.effect_test).take() {
        return Some(effect);
    }
    let outages = ctx.outages.as_ref()?;
    lock(outages).on_message(&operation_name(xml))
}

/// Traite un `<rpc>` : pannes, traitement, latence, réponse.
async fn process_rpc(
    ctx: &Context,
    binding: &mut Link<'_>,
    id: u32,
    version: VersionBase,
    xml: String,
    raw: Vec<u8>,
) -> Sequence {
    ctx.write_log(id, Direction::Received, &xml, raw);
    let mut close_after = false;
    let mut imposed = None;
    match effect_of_message(ctx, &xml) {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RpcError { tag, message }) => {
            imposed = Some(protocol_error(tag, &message));
        }
        Some(Effect::RefuseConnection) | None => {}
    }
    let operation = operation_name(&xml);
    let effect_received = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::Received));
    match effect_received {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => imposed = Some(protocol_error(tag, &message)),
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    let mut response = match imposed {
        Some(error) => ctx.processor.error_response(&xml, error),
        None => process_rpc_notifications(ctx, id, &xml)
            .unwrap_or_else(|| ctx.processor.process(id, &xml)),
    };
    let step = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::Applied));
    match step {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => {
            response = ctx
                .processor
                .error_response(&xml, protocol_error(tag, &message))
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    if let (Some(latency), Some(random)) = (&ctx.latency, &ctx.random) {
        let size = response.xml.as_ref().map_or(0, String::len);
        let duration = latency.compute(size, &mut lock(random));
        if !duration.is_zero() && !binding.wait(duration).await {
            return Sequence::Terminate;
        }
    }
    let step = ctx
        .outages
        .as_ref()
        .and_then(|p| lock(p).on_step(&operation, OperationStep::BeforeResponse));
    match step {
        Some(Effect::Silent) => return Sequence::Continue,
        Some(Effect::CutConnection) => return Sequence::Cut,
        Some(Effect::Timeout(duration)) => {
            if !binding.wait(duration).await {
                return Sequence::Terminate;
            }
        }
        Some(Effect::RpcError { tag, message }) => {
            response = ctx
                .processor
                .error_response(&xml, protocol_error(tag, &message))
        }
        Some(Effect::CloseAfterResponse) => close_after = true,
        Some(Effect::RefuseConnection) | None => {}
    }
    if let Some(text) = &response.xml
        && !ctx.send(binding.channel, id, version, text).await
    {
        return Sequence::Terminate;
    }
    if let Some(target) = response.kill_session {
        ctx.kill(target);
    }
    if response.close || close_after {
        Sequence::Terminate
    } else {
        Sequence::Continue
    }
}

fn process_rpc_notifications(ctx: &Context, id: u32, xml: &str) -> Option<ProcessorResponse> {
    if !ctx.active_notifications {
        return None;
    }
    let rpc = NodeXml::parse(xml).ok()?;
    let capabilities = ctx.processor.capabilities_announced();
    let interleave = capabilities
        .iter()
        .any(|c| c == crate::sim_notifications::CAP_INTERLEAVE);
    let content = ctx
        .notifications
        .process_rpc(id, &rpc, interleave, ctx.start.elapsed())?;
    let mut root = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
    root.attributes = rpc.attributes;
    match content {
        Ok(body) => root.children.push(body),
        Err(error) => root.children.push(error.to_xml()),
    }
    Some(ProcessorResponse {
        xml: Some(root.serialize()),
        close: false,
        kill_session: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client;

    const BASE: &str = NS_NETCONF_BASE;
    const CAP_10: &str = "urn:ietf:params:netconf:base:1.0";
    const CAP_11: &str = "urn:ietf:params:netconf:base:1.1";
    const NS: &str = "urn:test:u";

    fn config() -> ConfigSimulator {
        ConfigSimulator::new_value(
            "t",
            Authentication::Password {
                user: "u".to_string(),
                password: "secret-xyz".to_string(),
            },
        )
    }

    fn processor(config: &ConfigSimulator) -> NetconfProcessor {
        let store = SimulatedStore::new(
            config.schema.clone(),
            config.config_initial.clone(),
            config.with_candidate,
        )
        .unwrap();
        NetconfProcessor::new(Arc::new(Mutex::new(store)), config)
    }

    fn module(name: &str, revision: &str) -> ModuleYang {
        ModuleYang {
            name: name.to_string(),
            revision: revision.to_string(),
            namespace_names: format!("urn:test:{name}"),
            text: format!("module {name} {{}}"),
        }
    }

    fn rpc(p: &NetconfProcessor, session: u32, body: &str) -> NodeXml {
        let r = p.process(
            session,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\">{body}</rpc>"),
        );
        NodeXml::parse(&r.xml.unwrap()).unwrap()
    }

    fn tags(response: &NodeXml) -> Vec<TagError> {
        response
            .named_children(Some(BASE), "rpc-error")
            .iter()
            .map(|e| RpcError::from_xml(e).unwrap().tag)
            .collect()
    }

    fn is_ok(response: &NodeXml) -> bool {
        tags(response).is_empty() && response.child(Some(BASE), "ok").is_some()
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn decoder_block_exact_maximum_size() {
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(
            d.push(b"\n#10\n0123456789\n##\n").unwrap(),
            ["0123456789"]
        );
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(
            d.push(b"\n#6\nabcdef\n#4\nghij\n##\n").unwrap(),
            ["abcdefghij"]
        );
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(
            d.push(b"\n#6\nabcdef\n#5\nghijk\n##\n"),
            Err(FrameError::MessageTooBig { limit: 10 })
        );
        let mut d = FrameDecoder::new(VersionBase::V1_1, 10);
        assert_eq!(d.push(b"\n##\n").unwrap(), [""]);
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn decoder_end_mark_cut_and_pending_limit() {
        let mut d = FrameDecoder::new(VersionBase::V1_0, 100);
        assert!(d.push(b"<a/>]").unwrap().is_empty());
        assert!(d.push(b"]>]").unwrap().is_empty());
        assert_eq!(d.push(b"]>").unwrap(), ["<a/>"]);
        // Au plus taille_max + 6 octets en attente sans marque.
        let mut d = FrameDecoder::new(VersionBase::V1_0, 10);
        assert!(d.push(&[b'a'; 16]).unwrap().is_empty());
        assert_eq!(
            d.push(b"a"),
            Err(FrameError::MessageTooBig { limit: 10 })
        );
        // Un message vide est un message.
        let mut d = FrameDecoder::new(VersionBase::V1_0, 10);
        assert_eq!(d.push(b"]]>]]>").unwrap(), [""]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decoder_exact_bytes_and_limit() {
        let mut d = FrameDecoder::new(VersionBase::V1_1, 100);
        let first: &[u8] = b"\n#3\n<a>\n#4\n</a>\n##\n";
        let second: &[u8] = b"\n#4\n<b/>\n##\n";
        let mut everything = first.to_vec();
        everything.extend_from_slice(second);
        let one = d.push_raw(&everything, 1).unwrap();
        assert_eq!(one, vec![("<a></a>".to_string(), first.to_vec())]);
        let two = d.push_raw(&[], usize::MAX).unwrap();
        assert_eq!(two, vec![("<b/>".to_string(), second.to_vec())]);
        assert!(d.push_raw(&[], usize::MAX).unwrap().is_empty());
        let mut d = FrameDecoder::new(VersionBase::V1_0, 100);
        let raw = d.push_raw(b"<a/>]]>]]><b/>", 10).unwrap();
        assert_eq!(raw, vec![("<a/>".to_string(), b"<a/>]]>]]>".to_vec())]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decoder_invalid_headers() {
        let case: [(&[u8], FrameError); 6] = [
            (b"\n#\n", FrameError::InvalidBlockSize),
            (b"\nx", FrameError::InvalidHeader),
            (b"\n##x", FrameError::InvalidHeader),
            (b"\n#12345678901", FrameError::InvalidBlockSize),
            (b"\n#1a", FrameError::InvalidBlockSize),
            (
                b"\n#99999999999999999999999\n",
                FrameError::InvalidBlockSize,
            ),
        ];
        for (bytes, expected) in case {
            let mut d = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
            assert_eq!(d.push(bytes), Err(expected), "{bytes:?}");
        }
        let mut d = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
        let mut ten = FrameDecoder::new(VersionBase::V1_1, 1 << 20);
        assert!(ten.push(b"\n#1234567890").unwrap().is_empty());
        assert!(d.push(b"\n#1234").unwrap().is_empty());
        assert!(d.push(b"\n").unwrap().is_empty());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn encoding_frames() {
        assert_eq!(encode_frame(VersionBase::V1_1, ""), b"\n##\n");
        assert_eq!(encode_frame(VersionBase::V1_0, ""), b"]]>]]>");
        let long = "x".repeat(123);
        let bytes = encode_frame(VersionBase::V1_1, &long);
        assert!(bytes.starts_with(b"\n#123\n"));
        assert!(bytes.ends_with(b"\n##\n"));
        assert_eq!(bytes.len(), 6 + 123 + 4);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn secrets_not_displayed() {
        let c = config();
        let text = format!("{c:?}");
        assert!(!text.contains("secret-xyz"), "{text}");
        assert!(text.contains("***"));
        let a = Authentication::Password {
            user: "alice".to_string(),
            password: "pw-12345".to_string(),
        };
        let text = format!("{a:?}");
        assert!(text.contains("alice") && text.contains("***") && !text.contains("pw-12345"));
        let keys = Authentication::PublicKeys {
            user: "bob".to_string(),
            openssh_keys: vec!["ssh-ed25519 AAAAC3Nza-cle-publique".to_string()],
        };
        let text = format!("{keys:?}");
        assert!(
            text.contains("bob") && !text.contains("AAAAC3Nza"),
            "{text}"
        );
        let key = SharedHostKey::generate().unwrap();
        let text = format!("{key:?}");
        assert!(
            text.contains("SHA256:") && !text.contains("PRIVATE"),
            "{text}"
        );
        assert!(format!("{:?}", HostKey::Shared(Arc::new(key))).contains("SHA256:"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn host_key_generated_loaded_and_denied() {
        let a = SharedHostKey::generate().unwrap();
        let b = SharedHostKey::generate().unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert!(a.fingerprint().starts_with("SHA256:") && !a.fingerprint().ends_with('='));
        let folder = std::env::temp_dir().join(format!("nos-sim-cle-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("cle");
        let pem = a
            .key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&file, pem.as_bytes()).unwrap();
        assert_eq!(
            SharedHostKey::do_load(&file).unwrap().fingerprint(),
            a.fingerprint()
        );
        let bad = folder.join("mauvais");
        std::fs::write(&bad, "pas une clé").unwrap();
        assert!(matches!(
            SharedHostKey::do_load(&bad),
            Err(SimulatorError::HostKey { path: Some(c), .. }) if c == bad
        ));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn credentials_and_keys_authorized() {
        let (u, password, keys) = identifiers(&Authentication::Password {
            user: "u".to_string(),
            password: "p".to_string(),
        })
        .unwrap();
        assert_eq!(
            (u.as_str(), password.as_deref(), keys.len()),
            ("u", Some("p"), 0)
        );
        let key = SharedHostKey::generate().unwrap();
        let line = format!("  {}  ", key.key.public_key().to_openssh().unwrap());
        let (_, password, keys) = identifiers(&Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec![line],
        })
        .unwrap();
        assert!(password.is_none());
        assert_eq!(keys.len(), 1);
        let error = identifiers(&Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec!["pas une clé".to_string()],
        });
        assert!(matches!(
            error,
            Err(SimulatorError::Configuration { .. })
        ));
    }

    // exigence: RFC6241-8.1-MUST-2
    #[test]
    fn capabilities_in_contract_order() {
        let mut c = config();
        c.modules = vec![module("m", "2024-01-01")];
        c.capabilities_additional = vec!["urn:x".to_string()];
        let caps = processor(&c).capabilities_announced();
        assert_eq!(caps.len(), 6, "{caps:?}");
        assert_eq!((caps[0].as_str(), caps[1].as_str()), (CAP_10, CAP_11));
        assert_eq!(caps[2], "urn:ietf:params:netconf:capability:candidate:1.0");
        assert_eq!(
            caps[3],
            "urn:ietf:params:netconf:capability:writable-running:1.0"
        );
        assert!(caps[4].starts_with(NS_MONITORING), "{}", caps[4]);
        assert_eq!(caps[5], "urn:x");
        c.with_candidate = false;
        c.running_modifiable = false;
        c.versions_base = vec![VersionBase::V1_1];
        let caps = processor(&c).capabilities_announced();
        assert_eq!(caps.len(), 3);
        assert_eq!(caps[0], CAP_11);
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn identifier_of_module_set() {
        let with = |modules: Vec<ModuleYang>| {
            let mut c = config();
            c.modules = modules;
            processor(&c).fingerprint_modules()
        };
        let a = with(vec![module("m", "2024-01-01")]);
        assert_eq!(a, with(vec![module("m", "2024-01-01")]));
        assert_ne!(a, with(vec![module("m", "2024-01-02")]));
        assert_ne!(a, with(vec![module("n", "2024-01-01")]));
        assert_eq!(a.len(), 16);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn out_of_protocol_messages() {
        let p = processor(&config());
        for message in [
            format!("<hello xmlns=\"{BASE}\"/>"),
            "<rpc xmlns=\"urn:autre\" message-id=\"1\"/>".to_string(),
        ] {
            let r = p.process(1, &message);
            let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
            assert_eq!(tags(&response), [TagError::MalformedMessage]);
        }
        let without_operation = rpc(&p, 1, "");
        assert_eq!(tags(&without_operation), [TagError::MissingElement]);
        // Le `<rpc>` sans espace de noms est toléré.
        let r = p.process(1, "<rpc message-id=\"3\"><get/></rpc>");
        assert!(r.xml.unwrap().contains("message-id=\"3\""));
    }

    // exigence: RFC6241-8.1-MUST-3
    #[test]
    fn hello_and_message_id_with_namespaces() {
        let p = processor(&config());
        let hello = format!(
            "<hello xmlns=\"urn:x\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        assert_eq!(
            p.process_hello_client(&hello),
            Err(HelloError::XmlInvalid)
        );
        let other = format!("<autre xmlns=\"{BASE}\"><capabilities/></autre>");
        assert_eq!(
            p.process_hello_client(&other),
            Err(HelloError::XmlInvalid)
        );
        let r = p.process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" xmlns:x=\"urn:z\" x:message-id=\"1\"><get/></rpc>"),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&response), [TagError::MissingAttribute]);
        let r = p.process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\" autre=\"2\"><get/></rpc>"),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert!(response.child(Some(BASE), "data").is_some());
    }

    // exigence: RFC6241-3-SHOULD-1
    #[test]
    fn session_version_and_unreadable_message() {
        let p = processor(&config());
        p.record_session(7, VersionBase::V1_0);
        let r = p.process(7, "<bad");
        assert!(r.xml.is_none() && r.close && r.kill_session.is_none());
        let r = p.process(8, "<bad");
        assert!(r.xml.is_some() && !r.close);
        p.record_session(9, VersionBase::V1_1);
        assert!(p.process(9, "<bad").xml.is_some());
        p.forget_session(7);
        assert!(p.process(7, "<bad").xml.is_some());
        assert_eq!(p.version_session(9), VersionBase::V1_1);
        let mut c = config();
        c.versions_base = vec![VersionBase::V1_0];
        assert_eq!(processor(&c).version_session(1), VersionBase::V1_0);
    }

    // exigence: RFC6241-4.2-MUST-1
    #[test]
    fn quirks_response() {
        let mut c = config();
        c.behaviors.quirks.prefix_response = Some("nc".to_string());
        c.behaviors.quirks.attributes_response = vec![("x".to_string(), "y".to_string())];
        let p = processor(&c);
        let r = p.process(1, &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><lock><target><running/></target></lock></rpc>"));
        let xml = r.xml.unwrap();
        assert!(
            xml.starts_with(&format!("<nc:rpc-reply xmlns:nc=\"{BASE}\"")),
            "{xml}"
        );
        let tree = NodeXml::parse(&xml).unwrap();
        assert_eq!(tree.name, "rpc-reply");
        assert_eq!(tree.namespace_names.as_deref(), Some(BASE));
        assert_eq!(tree.attributes.len(), 2);
        assert!(tree.child(Some(BASE), "ok").is_some());
        c.behaviors.quirks.prefix_response = Some(String::new());
        c.behaviors.quirks.attributes_response = Vec::new();
        let r = processor(&c).process(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><get/></rpc>"),
        );
        assert!(r.xml.unwrap().starts_with("<rpc-reply xmlns="));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn response_imposed_error() {
        let p = processor(&config());
        let error = protocol_error(TagError::ResourceDenied, "refusé");
        let r = p.error_response(
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"42\"><get/></rpc>"),
            error.clone(),
        );
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&response), [TagError::ResourceDenied]);
        assert_eq!(response.attributes.len(), 1);
        let r = p.error_response("pas du xml", error);
        let response = NodeXml::parse(&r.xml.unwrap()).unwrap();
        assert!(response.attributes.is_empty());
        assert_eq!(
            operation_name(&format!("<rpc xmlns=\"{BASE}\"><commit/></rpc>")),
            "commit"
        );
        assert_eq!(operation_name("<rpc/>"), "");
        assert_eq!(operation_name("pas du xml"), "");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn parameters_get_config_and_get() {
        let p = processor(&config());
        let t = |body: &str| tags(&rpc(&p, 1, body));
        assert_eq!(t("<get-config/>"), [TagError::MissingElement]);
        assert_eq!(
            t("<get-config><source/></get-config>"),
            [TagError::MissingElement]
        );
        assert_eq!(
            t("<get-config><source><startup/></source></get-config>"),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            t("<get><filter type=\"xpath\" select=\"/x\"/></get>"),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            t("<get-config><source><running/></source><filter type=\"xpath\"/></get-config>"),
            [TagError::OperationNotSupported]
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn parameters_edit_config() {
        let mut c = config();
        c.running_modifiable = true;
        let p = processor(&c);
        let config_xml = format!("<config><top xmlns=\"{NS}\"/></config>");
        let edit = |extra: &str| {
            format!("<edit-config><target><running/></target>{extra}{config_xml}</edit-config>")
        };
        assert!(is_ok(&rpc(&p, 1, &edit(""))));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<default-operation>autre</default-operation>")
            )),
            [TagError::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &edit("<error-option>autre</error-option>"))),
            [TagError::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<error-option>rollback-on-error</error-option>")
            )),
            [TagError::OperationNotSupported]
        );
        assert!(is_ok(&rpc(
            &p,
            1,
            &edit("<error-option>continue-on-error</error-option>")
        )));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config>{config_xml}</edit-config>")
            )),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config><target><startup/></target>{config_xml}</edit-config>")
            )),
            [TagError::OperationNotSupported]
        );
    }

    fn edition_rollback(announced: bool) -> NetconfProcessor {
        let mut c = config();
        c.running_modifiable = true;
        if announced {
            c.capabilities_additional = vec![CAP_ROLLBACK_ON_ERROR.to_string()];
        }
        processor(&c)
    }

    fn edit_rollback(body: &str) -> String {
        format!(
            "<edit-config><target><running/></target>             <error-option>rollback-on-error</error-option>             <config><top xmlns=\"{NS}\">{body}</top></config></edit-config>"
        )
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_announces_edition_succeeded() {
        let p = edition_rollback(true);
        assert!(
            p.capabilities_announced()
                .iter()
                .any(|c| c == CAP_ROLLBACK_ON_ERROR)
        );
        assert!(is_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let running = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert!(
            running.child(Some(NS), "top").is_some(),
            "édition appliquée"
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_announces_failure_leaves_config_unchanged() {
        let p = edition_rollback(true);
        assert!(is_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let prior = p.store.lock().unwrap().snapshot(Datastore::Running);
        // <a/> serait ajouté, puis <x/> en `create` échoue (data-exists) : rien ne doit rester.
        let body =
            "<a/><x xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" nc:operation=\"create\"/>";
        let response = rpc(&p, 1, &edit_rollback(body));
        assert_eq!(tags(&response), [TagError::DataExists]);
        let after = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert_eq!(
            after, prior,
            "la cible revient à son état d'avant l'édition"
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_not_announced_is_refused() {
        let p = edition_rollback(false);
        assert_eq!(
            tags(&rpc(&p, 1, &edit_rollback("<x/>"))),
            [TagError::OperationNotSupported]
        );
        let running = p.store.lock().unwrap().snapshot(Datastore::Running);
        assert!(running.child(Some(NS), "top").is_none(), "rien d'appliqué");
    }

    // exigence: RFC6241-7.3-MUST-1
    #[test]
    fn parameters_copy_config_and_delete_config() {
        let mut c = config();
        c.running_modifiable = false;
        let p = processor(&c);
        let inline = format!("<config><top xmlns=\"{NS}\"><x/></top></config>");
        let copy = |target: &str, source: &str| {
            format!(
                "<copy-config><target><{target}/></target><source>{source}</source></copy-config>"
            )
        };
        assert!(is_ok(&rpc(&p, 1, &copy("candidate", &inline))));
        let candidate = p.store.lock().unwrap().snapshot(Datastore::Candidate);
        assert_eq!(candidate.children[0].name, "top");
        assert_eq!(
            tags(&rpc(&p, 1, &copy("running", "<candidate/>"))),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copy("candidate", "<url>x</url>"))),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copy("candidate", ""))),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<copy-config><target><candidate/></target></copy-config>"
            )),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<copy-config/>")),
            [TagError::MissingElement]
        );
        assert!(is_ok(&rpc(
            &p,
            1,
            "<delete-config><target><candidate/></target></delete-config>"
        )));
        assert!(
            p.store
                .lock()
                .unwrap()
                .snapshot(Datastore::Candidate)
                .children
                .is_empty()
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<delete-config><target><startup/></target></delete-config>"
            )),
            [TagError::OperationNotSupported]
        );
        assert_eq!(tags(&rpc(&p, 1, "<lock/>")), [TagError::MissingElement]);
        assert_eq!(
            tags(&rpc(&p, 1, "<lock><target><startup/></target></lock>")),
            [TagError::OperationNotSupported]
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn sessions_killed_and_closed_release_locks() {
        let p = processor(&config());
        let lock_running = "<lock><target><running/></target></lock>";
        assert!(is_ok(&rpc(&p, 5, lock_running)));
        let kill = rpc(
            &p,
            2,
            "<kill-session><session-id>5</session-id></kill-session>",
        );
        assert!(is_ok(&kill));
        assert_eq!(
            p.store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running),
            None
        );
        assert_eq!(
            tags(&rpc(&p, 2, "<kill-session/>")),
            [TagError::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                2,
                "<kill-session><session-id>abc</session-id></kill-session>"
            )),
            [TagError::InvalidValue]
        );
        assert!(is_ok(&rpc(&p, 3, lock_running)));
        let r = p.process(
            3,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"9\"><close-session/></rpc>"),
        );
        assert!(r.close);
        assert_eq!(
            p.store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running),
            None
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[test]
    fn commit_confirmed_and_discard_locked() {
        let p = processor(&config());
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><confirmed/></commit>")),
            [TagError::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><persist>x</persist></commit>")),
            [TagError::OperationNotSupported]
        );
        assert!(is_ok(&rpc(
            &p,
            2,
            "<lock><target><candidate/></target></lock>"
        )));
        assert_eq!(tags(&rpc(&p, 1, "<discard-changes/>")), [TagError::InUse]);
        assert!(is_ok(&rpc(&p, 2, "<discard-changes/>")));
    }

    // exigence: RFC6022-5-MUST-2
    #[test]
    fn parameters_get_schema() {
        let mut c = config();
        c.modules = vec![
            module("m", "2023-01-01"),
            module("m", "2024-01-01"),
            module("n", "2022-02-02"),
        ];
        let p = processor(&c);
        let gs = |inner: &str| {
            tags(&rpc(
                &p,
                1,
                &format!("<get-schema xmlns=\"{NS_MONITORING}\">{inner}</get-schema>"),
            ))
        };
        assert_eq!(gs(""), [TagError::MissingElement]);
        assert_eq!(
            gs("<identifier>n</identifier><format>yin</format>"),
            [TagError::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>n</identifier><version>2000-01-01</version>"),
            [TagError::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>m</identifier>"),
            [TagError::OperationFailed]
        );
        assert!(gs("<identifier>n</identifier>").is_empty());
        assert!(gs("<identifier>n</identifier><version></version>").is_empty());
        assert!(
            gs("<identifier>m</identifier><version>2024-01-01</version><format>yang</format>")
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn log_yaml_edge_cases() {
        assert_eq!(bytes_from_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(bytes_from_hex(""), Some(vec![]));
        for bad in ["abc", "zz", "+1", "0g"] {
            assert_eq!(bytes_from_hex(bad), None, "{bad}");
        }
        assert_eq!(hex_from_bytes(&[0, 15, 255]), "000fff");
        let message =
            log_from_yaml("- {session_id: 1, direction: ailleurs, instant_ms: 5, xml: x}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("sens inconnu"), "{message}");
        let message =
            log_from_yaml("- {session_id: 1, direction: recu, instant_ms: 5, xml: x, bytes: zz}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("hexadécimal"), "{message}");
        let log = vec![LogMessage {
            session_id: 4,
            direction: Direction::Sent,
            instant_ms: 9,
            xml: "<a>\n\"quoted\": &</a>".to_string(),
            bytes: vec![1, 2, 3],
        }];
        assert_eq!(
            log_from_yaml(&log_to_yaml(&log)),
            Ok(log)
        );
    }

    struct AcceptAll;

    impl client::Handler for AcceptAll {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Lit des messages jusqu'à ce que `buffer` contienne la marque de fin `]]>]]>`.
    async fn read_message(channel: &mut Channel<client::Msg>, buffer: &mut Vec<u8>) -> String {
        let brand = b"]]>]]>";
        loop {
            if let Some(position) = buffer.windows(brand.len()).position(|w| w == brand) {
                let message: Vec<u8> = buffer.drain(..position + brand.len()).collect();
                return String::from_utf8(message[..position].to_vec()).unwrap();
            }
            let message = tokio::time::timeout(Duration::from_secs(5), channel.wait())
                .await
                .expect("délai");
            if let Some(ChannelMsg::Data { data }) = message {
                buffer.extend_from_slice(&data);
            }
        }
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_abrupt_connection_releases_locks() {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        let sim = Simulator::start(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "netconf").await.unwrap();
        let mut buffer = Vec::new();
        let hello = read_message(&mut channel, &mut buffer).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        let lock = format!(
            "<rpc xmlns=\"{BASE}\" message-id=\"1\"><lock><target><running/></target></lock></rpc>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &lock).as_slice())
            .await
            .unwrap();
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<ok"), "{response}");
        assert_eq!(sim.sessions_open(), 1);
        assert_eq!(
            sim.ctx
                .processor
                .store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running),
            Some(1)
        );
        // Coupure sans `close-session` ni fermeture SSH propre.
        drop(channel);
        drop(handle);
        let limit = tokio::time::Instant::now() + Duration::from_secs(5);
        while sim.sessions_open() != 0
            || sim
                .ctx
                .processor
                .store
                .lock()
                .unwrap()
                .lock_holder(Datastore::Running)
                .is_some()
        {
            assert!(tokio::time::Instant::now() < limit, "verrou jamais libéré");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_with_invalid_authorized_key() {
        let mut c = config();
        c.authentication = Authentication::PublicKeys {
            user: "u".to_string(),
            openssh_keys: vec!["pas une clé".to_string()],
        };
        let outcome = Simulator::start(c).await;
        assert!(matches!(
            outcome,
            Err(SimulatorError::Configuration { .. })
        ));
    }

    // exigence: RFC6242-3-SHOULD-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sub_system_unknown_rejected() {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        let sim = Simulator::start(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "autre").await.unwrap();
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), channel.wait())
                .await
                .expect("délai");
            match message {
                Some(ChannelMsg::Failure) => break,
                Some(ChannelMsg::Success) | None => panic!("refus attendu"),
                Some(_) => {}
            }
        }
        assert_eq!(sim.sessions_open(), 0);
        sim.stop().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_rejection_fast_and_debug() {
        let sim = Simulator::start(config()).await.unwrap();
        assert!(format!("{sim:?}").contains("\"t\""));
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            AcceptAll,
        )
        .await
        .unwrap();
        let start = Instant::now();
        let outcome = handle.authenticate_password("u", "mauvais").await.unwrap();
        assert!(!outcome.success());
        assert!(start.elapsed() < Duration::from_millis(600));
        sim.stop().await;
    }

    /// Client de test qui note comment la connexion s'est terminée.
    #[derive(Clone, Default)]
    struct Tracking {
        closed: Arc<std::sync::atomic::AtomicBool>,
        disconnect_received: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Tracking {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        async fn wait_closed(&self, limit: Duration) -> bool {
            let end = tokio::time::Instant::now() + limit;
            while !self.is_closed() {
                if tokio::time::Instant::now() >= end {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        }
    }

    impl client::Handler for Tracking {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn disconnected(
            &mut self,
            reason: client::DisconnectReason<Self::Error>,
        ) -> Result<(), Self::Error> {
            if matches!(reason, client::DisconnectReason::ReceivedDisconnect(_)) {
                self.disconnect_received.store(true, Ordering::SeqCst);
            }
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn config_password(hello_timeout: Duration) -> ConfigSimulator {
        let mut c = config();
        c.authentication = Authentication::Password {
            user: "u".to_string(),
            password: "p-test-123".to_string(),
        };
        c.hello_timeout = hello_timeout;
        c
    }

    async fn connect_ssh(sim: &SimulatorHandle) -> (client::Handle<Tracking>, Tracking) {
        let tracked = Tracking::default();
        let handle = client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            tracked.clone(),
        )
        .await
        .unwrap();
        (handle, tracked)
    }

    async fn authenticate(handle: &mut client::Handle<Tracking>) {
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
    }

    /// Connexion complète : authentifiée, sous-système ouvert, `<hello>` échangés.
    async fn session_netconf(
        sim: &SimulatorHandle,
    ) -> (client::Handle<Tracking>, Tracking, Channel<client::Msg>, Vec<u8>) {
        let (mut handle, tracked) = connect_ssh(sim).await;
        authenticate(&mut handle).await;
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "netconf").await.unwrap();
        let mut buffer = Vec::new();
        let hello = read_message(&mut channel, &mut buffer).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        channel
            .data(encode_frame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        (handle, tracked, channel, buffer)
    }

    async fn send_rpc(channel: &mut Channel<client::Msg>, id: u32, body: &str) {
        let rpc = format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{body}</rpc>");
        channel
            .data(encode_frame(VersionBase::V1_0, &rpc).as_slice())
            .await
            .unwrap();
    }

    async fn wait_sessions(sim: &SimulatorHandle, expected: usize, limit: Duration) -> bool {
        let end = tokio::time::Instant::now() + limit;
        while sim.sessions_open() != expected {
            if tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    fn impose(sim: &SimulatorHandle, effect: Effect) {
        *lock(&sim.ctx.effect_test) = Some(effect);
    }

    const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_channel_close() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        assert!(wait_sessions(&sim, 1, Duration::from_secs(5)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        channel.eof().await.unwrap();
        channel.close().await.unwrap();
        assert!(
            wait_sessions(&sim, 0, Duration::from_secs(5)).await,
            "la session reste bloquée dans le délai"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_kill_session() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_h1, _s1, mut canal1, _t1) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut canal1, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_h2, _s2, mut canal2, mut tampon2) = session_netconf(&sim).await;
        assert_eq!(sim.sessions_open(), 2);
        send_rpc(
            &mut canal2,
            2,
            "<kill-session><session-id>1</session-id></kill-session>",
        )
        .await;
        let response = read_message(&mut canal2, &mut tampon2).await;
        assert!(response.contains("<ok"), "{response}");
        assert!(
            wait_sessions(&sim, 1, Duration::from_secs(5)).await,
            "la session tuée reste bloquée dans le délai"
        );
        // Aucune réponse n'est envoyée à la session tuée.
        let mut received = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), canal1.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                received = true;
            }
        }
        assert!(!received, "réponse reçue après kill-session");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_interrupted_by_stop_without_response() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_secs(120)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sim_ctx = Arc::clone(&sim.ctx);
        let start = Instant::now();
        sim.stop().await;
        assert!(start.elapsed() < Duration::from_millis(1500));
        assert!(
            wait_sessions_ctx(&sim_ctx, Duration::from_secs(2)).await,
            "la tâche de session ne se termine pas à l'arrêt"
        );
        let mut received = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), channel.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                received = true;
            }
        }
        assert!(!received, "réponse reçue après l'arrêt");
    }

    async fn wait_sessions_ctx(ctx: &Context, limit: Duration) -> bool {
        let end = tokio::time::Instant::now() + limit;
        while !lock(&ctx.sessions).is_empty() {
            if tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_guards_received_messages_during_wait() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, mut buffer) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_millis(400)));
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_rpc(&mut channel, 2, GET_CONFIG).await;
        let first_one = read_message(&mut channel, &mut buffer).await;
        let second = read_message(&mut channel, &mut buffer).await;
        assert!(first_one.contains("message-id=\"1\""), "{first_one}");
        assert!(second.contains("message-id=\"2\""), "{second}");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn short_timeout_terminated_normally() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut channel, mut buffer) = session_netconf(&sim).await;
        impose(&sim, Effect::Timeout(Duration::from_millis(300)));
        let start = Instant::now();
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<data"), "{response}");
        assert!(start.elapsed() >= Duration::from_millis(250));
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_without_authentication_closed_after_hello_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, tracked) = connect_ssh(&sim).await;
        assert!(!tracked.is_closed());
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "connexion inactive jamais fermée"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_authenticated_without_netconf_closed_after_hello_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(500)))
            .await
            .unwrap();
        let (mut handle, tracked) = connect_ssh(&sim).await;
        authenticate(&mut handle).await;
        assert!(!tracked.is_closed());
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "connexion authentifiée inactive jamais fermée"
        );
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_counts_from_authentication() {
        let sim = Simulator::start(config_password(Duration::from_millis(1500)))
            .await
            .unwrap();
        let (mut handle, tracked) = connect_ssh(&sim).await;
        tokio::time::sleep(Duration::from_millis(1000)).await;
        authenticate(&mut handle).await;
        // 2,0 s depuis la connexion mais 1,0 s seulement depuis l'authentification.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(
            !tracked.is_closed(),
            "fermée avant la fin du délai compté depuis l'authentification"
        );
        assert!(tracked.wait_closed(Duration::from_secs(5)).await);
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_with_netconf_is_not_closed_by_timeout() {
        let sim = Simulator::start(config_password(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, tracked, mut channel, mut buffer) = session_netconf(&sim).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!tracked.is_closed());
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        let response = read_message(&mut channel, &mut buffer).await;
        assert!(response.contains("<data"), "{response}");
        sim.stop().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cut_connection_closes_socket_without_ssh_message() {
        let sim = Simulator::start(config_password(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, tracked, mut channel, _tampon) = session_netconf(&sim).await;
        impose(&sim, Effect::CutConnection);
        send_rpc(&mut channel, 1, GET_CONFIG).await;
        assert!(
            tracked.wait_closed(Duration::from_secs(5)).await,
            "connexion non coupée"
        );
        assert!(
            !tracked.disconnect_received.load(Ordering::SeqCst),
            "un message SSH de déconnexion a été envoyé"
        );
        assert!(wait_sessions(&sim, 0, Duration::from_secs(5)).await);
        sim.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn configuration_j2_announces_confirmed_commit_11_and_validate() {
        let c = ConfigSimulator::new_j2(
            "t",
            Authentication::Password {
                user: "u".into(),
                password: "m".into(),
            },
        );
        let capabilities = processor(&c).capabilities_announced();
        assert!(capabilities.contains(&CAP_CONFIRMED_11.to_string()));
        assert!(capabilities.contains(&CAP_VALIDATE_11.to_string()));
    }
}
