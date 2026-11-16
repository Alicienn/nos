//! Client NETCONF de test (SSH, RFC 6242 ; opérations de RFC 6241).
//!
//! Contrat de WP017. Ce client a **son propre**
//! code de trames : il ne réutilise pas celui du simulateur, pour que l'un vérifie l'autre.
//! Une `<rpc-error>` n'est **pas** une [`ClientError`] : elle est dans
//! [`RpcResponse::errors`].

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use thiserror::Error;

use crate::sim_netconf::{LogMessage, Direction, VersionBase};
use crate::sim_store::{
    Datastore, RpcError, XmlError, NS_NETCONF_BASE, NodeXml, OperationDefault, ErrorOption,
    Severity,
};

/// Fin de message de la base 1.0 (RFC 6242 §4.3).
const END_10: &[u8] = b"]]>]]>";
/// Taille maximale d'un message reçu, en octets (protège la mémoire du client).
const MESSAGE_SIZE_MAX: usize = 256 * 1024 * 1024;

/// Secret de connexion. `Debug` masque les valeurs (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    /// Mot de passe.
    Password(String),
    /// Chemin d'un fichier de clé privée.
    PrivateKey(PathBuf),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Password(_) => f.write_str("MotDePasse(\"***\")"),
            Secret::PrivateKey(_) => f.write_str("ClePrivee(\"***\")"),
        }
    }
}

/// Politique de vérification de la clé d'hôte du serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accepte n'importe quelle clé (banc et simulateurs seulement).
    AcceptEverything,
    /// N'accepte que la clé dont l'empreinte est `SHA256:<base64 without =>`.
    Fingerprint(String),
}

/// Paramètres d'une connexion NETCONF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionParameters {
    /// Nom ou adresse de l'hôte.
    pub host: String,
    /// Port TCP.
    pub port: u16,
    /// Nom d'utilisateur.
    pub user: String,
    /// Secret (jamais affiché).
    pub secret: Secret,
    /// Vérification de la clé d'hôte.
    pub host_key: HostKeyPolicy,
    /// Délai maximal de connexion et de chaque échange.
    pub timeout: Duration,
    /// Versions de base annoncées dans le `<hello>`.
    pub versions: Vec<VersionBase>,
}

/// Options de `<edit-config>`. `Default` (dérivé) : `Merge` et `StopOnError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsEdition {
    /// `default-operation`.
    pub default_operation: OperationDefault,
    /// `error-option`.
    pub option_error: ErrorOption,
}

/// Réponse à un RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcResponse {
    /// `message-id` de la réponse.
    pub message_id: String,
    /// `true` si et seulement si la réponse ne contient **aucune** `<rpc-error>` de sévérité
    /// `error` : `<ok/>` seul, `<data>` seul, ou même une réponse vide (ni `<ok/>` ni
    /// `<data>`, par exemple un `<rpc-reply>` à contenu propre à une opération) donnent
    /// `true`. Une `<rpc-error>` de sévérité `warning` ne rend pas `ok` faux (elle reste
    /// dans `errors`).
    pub ok: bool,
    /// Les `<rpc-error>` de la réponse (une erreur de protocole n'est pas une erreur du client).
    pub errors: Vec<RpcError>,
    /// L'élément `<data>` d'un `get` ou `get-config`.
    pub data: Option<NodeXml>,
    /// Le texte brut de la réponse, sans les trames.
    pub raw: String,
}

/// Point d'entrée du client.
#[derive(Debug)]
pub struct ClientNetconf;

impl ClientNetconf {
    /// Ouvre une session NETCONF : connexion SSH, sous-système `netconf`, échange des
    /// `<hello>`, choix de la version de base (RFC 6242 §3, §4.1).
    ///
    /// # Erreurs
    ///
    /// [`ClientError`] : connexion refusée, authentification refusée, clé d'hôte refusée,
    /// `<hello>` invalide, délai dépassé.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::client_netconf::{
    ///     ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret,
    /// };
    /// use nos_testkit::sim_netconf::VersionBase;
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let session = ClientNetconf::connect(ConnectionParameters {
    ///     host: "127.0.0.1".into(),
    ///     port: 830,
    ///     user: std::env::var("NOS_SIM_UTILISATEUR")?,
    ///     secret: Secret::Password(std::env::var("NOS_SIM_MOT_DE_PASSE")?),
    ///     host_key: HostKeyPolicy::AcceptEverything,
    ///     timeout: Duration::from_secs(10),
    ///     versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    /// })
    /// .await?;
    /// println!("session {}", session.id_session());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect(
        parameters: ConnectionParameters,
    ) -> Result<SessionNetconf, ClientError> {
        let timeout = parameters.timeout;
        match tokio::time::timeout(timeout, establish(parameters)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(ClientError::Timeout {
                operation: "connexion".to_string(),
                duration: timeout,
            }),
        }
    }
}

/// Session NETCONF ouverte. Les méthodes réseau sont `async`.
pub struct SessionNetconf {
    handle: client::Handle<Handle>,
    channel: NetconfChannel,
    id: u32,
    capabilities: Vec<String>,
    version: VersionBase,
    timeout: Duration,
    next_id: u64,
    log: Vec<LogMessage>,
    start: Instant,
}

impl SessionNetconf {
    /// Identifiant de session donné par le serveur dans son `<hello>`.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _id = session.id_session();
    /// # }
    /// ```
    pub fn id_session(&self) -> u32 {
        self.id
    }

    /// Capacités annoncées par le serveur.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _a_candidate = session
    ///     .capabilities_server()
    ///     .iter()
    ///     .any(|c| c.contains(":candidate"));
    /// # }
    /// ```
    pub fn capabilities_server(&self) -> &[String] {
        &self.capabilities
    }

    /// Version de base négociée.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _version = session.version_base();
    /// # }
    /// ```
    pub fn version_base(&self) -> VersionBase {
        self.version
    }

    /// Envoie un RPC : `content` est placé dans `<rpc message-id="...">`, le `message-id` de
    /// la réponse est vérifié.
    ///
    /// # Erreurs
    ///
    /// [`ClientError`] ; en particulier [`ClientError::MessageIdIncoherent`]. Une
    /// `<rpc-error>` du serveur est dans `RpcResponse::errors`, pas ici.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.rpc("<get/>").await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc(&mut self, content: &str) -> Result<RpcResponse, ClientError> {
        self.next_id += 1;
        let id = self.next_id.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\">{content}</rpc>");
        let raw = self.exchange(&message, "réponse").await?;
        let response = read_response(&raw)?;
        if response.message_id != id {
            return Err(ClientError::MessageIdIncoherent {
                expected: id,
                received: response.message_id,
            });
        }
        Ok(response)
    }

    /// Envoie un message tel quel (trames ajoutées, rien d'autre) et renvoie la réponse brute.
    ///
    /// Sert aux tests de messages invalides.
    ///
    /// # Erreurs
    ///
    /// [`ClientError::Frame`], [`ClientError::Timeout`], [`ClientError::ClosedSession`].
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let raw = session.rpc_raw("<rpc/>").await?;
    /// assert!(raw.contains("rpc-reply"));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc_raw(&mut self, message: &str) -> Result<String, ClientError> {
        self.exchange(message, "réponse").await
    }

    /// `<get-config>` (RFC 6241 §7.1) avec un filtre de sous-arbre facultatif (contenu de
    /// `<filter type="subtree">`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.get_config(Datastore::Running, None).await?;
    /// assert!(response.data.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_config(
        &mut self,
        ds: Datastore,
        filter: Option<&str>,
    ) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<get-config><source><{}/></source>{}</get-config>",
            datastore_name(ds),
            xml_filter(filter)
        );
        self.rpc(&content).await
    }

    /// `<edit-config>` (RFC 6241 §7.2) ; `config` est le contenu de `<config>`.
    ///
    /// ```no_run
    /// use nos_testkit::client_netconf::OptionsEdition;
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session
    ///     .edit_config(Datastore::Candidate, "<a xmlns=\"urn:x\"/>", OptionsEdition::default())
    ///     .await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn edit_config(
        &mut self,
        ds: Datastore,
        config: &str,
        options: OptionsEdition,
    ) -> Result<RpcResponse, ClientError> {
        let operation = match options.default_operation {
            OperationDefault::Merge => "merge",
            OperationDefault::Replace => "replace",
            OperationDefault::NoneEntry => "none",
        };
        let error = match options.option_error {
            ErrorOption::StopOnError => "stop-on-error",
            ErrorOption::ContinueOnError => "continue-on-error",
            ErrorOption::RollbackOnError => "rollback-on-error",
        };
        let content = format!(
            "<edit-config><target><{}/></target><default-operation>{operation}</default-operation><error-option>{error}</error-option><config>{config}</config></edit-config>",
            datastore_name(ds)
        );
        self.rpc(&content).await
    }

    /// `<copy-config>` (RFC 6241 §7.3) ; `source` est le contenu de `<source>` (par exemple
    /// `<running/>` ou `<config>...</config>`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.copy_config(Datastore::Candidate, "<running/>").await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn copy_config(
        &mut self,
        target: Datastore,
        source: &str,
    ) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<copy-config><target><{}/></target><source>{source}</source></copy-config>",
            datastore_name(target)
        );
        self.rpc(&content).await
    }

    /// `<delete-config>` (RFC 6241 §7.4).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.delete_config(Datastore::Candidate).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn delete_config(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!(
            "<delete-config><target><{}/></target></delete-config>",
            datastore_name(ds)
        );
        self.rpc(&content).await
    }

    /// `<lock>` (RFC 6241 §7.5).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.lock(Datastore::Running).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn lock(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!("<lock><target><{}/></target></lock>", datastore_name(ds));
        self.rpc(&content).await
    }

    /// `<unlock>` (RFC 6241 §7.6).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.unlock(Datastore::Running).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unlock(&mut self, ds: Datastore) -> Result<RpcResponse, ClientError> {
        let content = format!("<unlock><target><{}/></target></unlock>", datastore_name(ds));
        self.rpc(&content).await
    }

    /// `<get>` (RFC 6241 §7.7) avec un filtre de sous-arbre facultatif.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.get(None).await?;
    /// assert!(response.data.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get(&mut self, filter: Option<&str>) -> Result<RpcResponse, ClientError> {
        let content = format!("<get>{}</get>", xml_filter(filter));
        self.rpc(&content).await
    }

    /// `<commit>` (RFC 6241 §8.3.4.1).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.commit().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(&mut self) -> Result<RpcResponse, ClientError> {
        self.rpc("<commit/>").await
    }

    /// `<discard-changes>` (RFC 6241 §8.3.4.2).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.discard_changes().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discard_changes(&mut self) -> Result<RpcResponse, ClientError> {
        self.rpc("<discard-changes/>").await
    }

    /// `<kill-session>` (RFC 6241 §7.9) pour la session d'identifiant `id`.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.kill_session(2).await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn kill_session(&mut self, id: u32) -> Result<RpcResponse, ClientError> {
        let content = format!("<kill-session><session-id>{id}</session-id></kill-session>");
        self.rpc(&content).await
    }

    /// `<close-session>` (RFC 6241 §7.8) puis fermeture de la connexion. Consomme la session.
    ///
    /// ```no_run
    /// # async fn f(session: nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let response = session.close_session().await?;
    /// assert!(response.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn close_session(mut self) -> Result<RpcResponse, ClientError> {
        let outcome = self.rpc("<close-session/>").await;
        let _ = self.channel.close().await;
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "fin de session", "fr")
            .await;
        outcome
    }

    /// Journal des messages échangés par cette session, **du point de vue du client** :
    /// `Direction::Sent` = envoyé par le client, `Direction::Received` = reçu par le client. C'est
    /// l'inverse de la vue « équipement » des journaux de simulateur ; l'action de scénario
    /// `capture: log` inverse les sens pour écrire la vue **équipement**
    /// (`Direction::Received` = reçu par l'équipement).
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _messages = session.log();
    /// # }
    /// ```
    pub fn log(&self) -> Vec<LogMessage> {
        self.log.clone()
    }
}

/// Erreur du client (hors `<rpc-error>`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientError {
    /// La connexion TCP ou SSH a échoué.
    #[error("connexion à {host}:{port} impossible : {reason}")]
    Connection {
        /// Hôte visé.
        host: String,
        /// Port visé.
        port: u16,
        /// Cause.
        reason: String,
    },
    /// L'authentification est refusée.
    #[error("authentification refusée pour l'utilisateur {user}")]
    Authentication {
        /// Nom d'utilisateur.
        user: String,
    },
    /// La clé d'hôte du serveur ne correspond pas à l'empreinte attendue.
    #[error("clé d'hôte refusée : attendue {expected_value}, reçue {received_entry}")]
    HostKeyRefused {
        /// Empreinte attendue.
        expected_value: String,
        /// Empreinte reçue.
        received_entry: String,
    },
    /// Le `<hello>` du serveur est invalide ou la négociation échoue.
    #[error("<hello> : {reason}")]
    Hello {
        /// Cause.
        reason: String,
    },
    /// Une trame est invalide.
    #[error("trame invalide : {reason}")]
    Frame {
        /// Cause.
        reason: String,
    },
    /// Le délai est dépassé.
    #[error("délai dépassé pendant {operation} ({duration:?})")]
    Timeout {
        /// Ce qui était en cours.
        operation: String,
        /// Durée attendue.
        duration: Duration,
    },
    /// La session a été fermée par le serveur.
    #[error("session fermée")]
    ClosedSession,
    /// Une réponse n'est pas du XML valide.
    #[error("XML invalide : {0}")]
    Xml(#[from] XmlError),
    /// Le `message-id` de la réponse n'est pas celui de la requête.
    #[error("message-id incohérent : attendu {expected}, reçu {received}")]
    MessageIdIncoherent {
        /// Identifiant envoyé.
        expected: String,
        /// Identifiant reçu.
        received: String,
    },
}

// ---------------------------------------------------------------------------------------
// Trames (code propre au client, indépendant de celui du simulateur)
// ---------------------------------------------------------------------------------------

/// Encode un message avec les trames de la version donnée (RFC 6242 §4.2 et §4.3).
fn encoder(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut bytes = message.as_bytes().to_vec();
            bytes.extend_from_slice(END_10);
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

/// Un message complet lu sur le canal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceivedMessage {
    /// Texte du message, sans les trames.
    text: String,
    /// Octets lus, trames comprises.
    bytes: Vec<u8>,
}

/// Décodeur de trames du client : reçoit des morceaux d'octets de taille quelconque et rend
/// les messages complets, un par un.
#[derive(Debug)]
struct Decoder {
    version: VersionBase,
    buffer: Vec<u8>,
    /// Début de la zone de `buffer` déjà balayée sans y trouver `]]>]]>` (base 1.0).
    swept: usize,
}

impl Decoder {
    fn new() -> Decoder {
        Decoder {
            version: VersionBase::V1_0,
            buffer: Vec::new(),
            swept: 0,
        }
    }

    /// Change de version ; les octets déjà reçus sont conservés.
    fn switch_to(&mut self, version: VersionBase) {
        self.version = version;
        self.swept = 0;
    }

    fn add(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// Extrait le prochain message complet, s'il y en a un.
    fn next(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        match self.version {
            VersionBase::V1_0 => self.next_10(),
            VersionBase::V1_1 => self.next_11(),
        }
    }

    fn next_10(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        let departure = self.swept.saturating_sub(END_10.len() - 1);
        let position = self.buffer[departure..]
            .windows(END_10.len())
            .position(|window| window == END_10)
            .map(|p| p + departure);
        let Some(position) = position else {
            if self.buffer.len() > MESSAGE_SIZE_MAX + END_10.len() {
                return Err(frame("message trop grand"));
            }
            self.swept = self.buffer.len();
            return Ok(None);
        };
        let end = position + END_10.len();
        let bytes: Vec<u8> = self.buffer.drain(..end).collect();
        self.swept = 0;
        let text = utf8_text(&bytes[..position])?;
        Ok(Some(ReceivedMessage { text, bytes }))
    }

    fn next_11(&mut self) -> Result<Option<ReceivedMessage>, ClientError> {
        let mut position = 0usize;
        let mut body: Vec<u8> = Vec::new();
        loop {
            // en-tête de bloc : « \n# », puis la taille et « \n », ou « #\n » pour la fin
            if self.byte(position, b'\n')?.is_none() || self.byte(position + 1, b'#')?.is_none() {
                return Ok(None);
            }
            let Some(&first) = self.buffer.get(position + 2) else {
                return Ok(None);
            };
            if first == b'#' {
                if self.byte(position + 3, b'\n')?.is_none() {
                    return Ok(None);
                }
                let bytes: Vec<u8> = self.buffer.drain(..position + 4).collect();
                let text = utf8_text(&body)?;
                return Ok(Some(ReceivedMessage { text, bytes }));
            }
            let mut size: usize = 0;
            let mut digits = 0usize;
            let mut cursor = position + 2;
            loop {
                let Some(&c) = self.buffer.get(cursor) else {
                    return Ok(None);
                };
                if c == b'\n' {
                    break;
                }
                let valid = c.is_ascii_digit() && !(digits == 0 && c == b'0');
                if !valid || digits >= 10 {
                    return Err(frame("taille de bloc invalide"));
                }
                size = size * 10 + usize::from(c - b'0');
                digits += 1;
                cursor += 1;
            }
            if digits == 0 || size > u32::MAX as usize {
                return Err(frame("taille de bloc invalide"));
            }
            if body.len() + size > MESSAGE_SIZE_MAX {
                return Err(frame("message trop grand"));
            }
            let block_start = cursor + 1;
            let block_end = block_start + size;
            if self.buffer.len() < block_end {
                return Ok(None);
            }
            body.extend_from_slice(&self.buffer[block_start..block_end]);
            position = block_end;
        }
    }

    /// Contrôle l'octet à `position` : `Ok(Some(()))` s'il vaut `expected`, `Ok(None)` s'il
    /// n'est pas encore arrivé, une erreur de trame sinon.
    fn byte(&self, position: usize, expected: u8) -> Result<Option<()>, ClientError> {
        match self.buffer.get(position) {
            None => Ok(None),
            Some(&o) if o == expected => Ok(Some(())),
            Some(_) => Err(frame("en-tête de bloc invalide")),
        }
    }
}

fn frame(reason: &str) -> ClientError {
    ClientError::Frame {
        reason: reason.to_string(),
    }
}

fn utf8_text(bytes: &[u8]) -> Result<String, ClientError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| frame("message non UTF-8"))
}

// ---------------------------------------------------------------------------------------
// Canal NETCONF
// ---------------------------------------------------------------------------------------

/// Le sous-système `netconf` ouvert, avec son décodeur.
struct NetconfChannel {
    channel: russh::Channel<client::Msg>,
    decoder: Decoder,
}

impl NetconfChannel {
    async fn send(&self, bytes: &[u8]) -> Result<(), ClientError> {
        self.channel
            .data(bytes)
            .await
            .map_err(|_| ClientError::ClosedSession)
    }

    /// Attend le prochain message complet.
    async fn receive(&mut self) -> Result<ReceivedMessage, ClientError> {
        loop {
            if let Some(message) = self.decoder.next()? {
                return Ok(message);
            }
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) => self.decoder.add(&data),
                Some(ChannelMsg::Failure) => {
                    return Err(ClientError::Hello {
                        reason: "sous-système netconf refusé par le serveur".to_string(),
                    });
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(ClientError::ClosedSession);
                }
                Some(_) => {}
            }
        }
    }

    async fn close(&self) -> Result<(), russh::Error> {
        self.channel.eof().await?;
        self.channel.close().await
    }
}

/// Gestionnaire SSH du client : vérifie la clé d'hôte et garde l'empreinte reçue.
struct Handle {
    policy: HostKeyPolicy,
    received_entry: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handle {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(certificate) => certificate
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
        };
        let accepted_flag = fingerprint_accepted(&self.policy, &fingerprint);
        if let Ok(mut received_entry) = self.received_entry.lock() {
            *received_entry = Some(fingerprint);
        }
        Ok(accepted_flag)
    }
}

/// `true` si la politique accepte l'empreinte reçue (`SHA256:<base64>`, `=` final toléré).
fn fingerprint_accepted(policy: &HostKeyPolicy, received_entry: &str) -> bool {
    match policy {
        HostKeyPolicy::AcceptEverything => true,
        HostKeyPolicy::Fingerprint(expected_value) => {
            expected_value.trim_end_matches('=') == received_entry.trim_end_matches('=')
        }
    }
}

/// Établit la session : SSH, authentification, sous-système, `<hello>`.
async fn establish(parameters: ConnectionParameters) -> Result<SessionNetconf, ClientError> {
    let start = Instant::now();
    let received_entry = Arc::new(Mutex::new(None));
    let handle = Handle {
        policy: parameters.host_key.clone(),
        received_entry: received_entry.clone(),
    };
    let configuration = Arc::new(client::Config::default());
    let address = (parameters.host.as_str(), parameters.port);
    let mut handle = client::connect(configuration, address, handle)
        .await
        .map_err(|e| {
            let fingerprint = received_entry.lock().ok().and_then(|g| g.clone());
            connection_error(&parameters, fingerprint.as_deref(), &e)
        })?;
    authenticate(&mut handle, &parameters).await?;
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| ssh_error(&parameters, &e))?;
    channel
        .request_subsystem(true, "netconf")
        .await
        .map_err(|e| ssh_error(&parameters, &e))?;
    let mut channel = NetconfChannel {
        channel,
        decoder: Decoder::new(),
    };

    // RFC 6241 §8.1 : chaque pair envoie son <hello> sans attendre l'autre.
    let hello_client = build_hello(&parameters.versions);
    let client_bytes = encoder(VersionBase::V1_0, &hello_client);
    channel.send(&client_bytes).await?;
    let hello = channel.receive().await?;
    let server = read_hello(&hello.text)?;
    let version = choose_version(&parameters.versions, &server.capabilities)?;
    channel.decoder.switch_to(version);

    let mut session = SessionNetconf {
        handle,
        channel,
        id: server.session_id,
        capabilities: server.capabilities,
        version,
        timeout: parameters.timeout,
        next_id: 0,
        log: Vec::new(),
        start,
    };
    session.write_log(Direction::Sent, &hello_client, client_bytes);
    session.write_log(Direction::Received, &hello.text, hello.bytes);
    Ok(session)
}

fn ms_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn authenticate(
    handle: &mut client::Handle<Handle>,
    parameters: &ConnectionParameters,
) -> Result<(), ClientError> {
    let outcome = match &parameters.secret {
        Secret::Password(password) => handle
            .authenticate_password(parameters.user.clone(), password.clone())
            .await
            .map_err(|e| ssh_error(parameters, &e))?,
        Secret::PrivateKey(path) => {
            let key = russh::keys::load_secret_key(path, None).map_err(|_| {
                ClientError::Connection {
                    host: parameters.host.clone(),
                    port: parameters.port,
                    reason: "clé privée illisible".to_string(),
                }
            })?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| ssh_error(parameters, &e))?
                .flatten();
            handle
                .authenticate_publickey(
                    parameters.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|e| ssh_error(parameters, &e))?
        }
    };
    if outcome.success() {
        Ok(())
    } else {
        Err(ClientError::Authentication {
            user: parameters.user.clone(),
        })
    }
}

fn ssh_error(parameters: &ConnectionParameters, e: &russh::Error) -> ClientError {
    ClientError::Connection {
        host: parameters.host.clone(),
        port: parameters.port,
        reason: e.to_string(),
    }
}

/// Erreur de `client::connect` : clé d'hôte refusée si l'empreinte reçue ne correspond pas à
/// celle qui était attendue, sinon connexion impossible.
fn connection_error(
    parameters: &ConnectionParameters,
    received_entry: Option<&str>,
    e: &russh::Error,
) -> ClientError {
    if let (HostKeyPolicy::Fingerprint(expected_value), Some(received_entry)) = (&parameters.host_key, received_entry)
        && !fingerprint_accepted(&parameters.host_key, received_entry)
    {
        return ClientError::HostKeyRefused {
            expected_value: expected_value.clone(),
            received_entry: received_entry.to_string(),
        };
    }
    ssh_error(parameters, e)
}

// ---------------------------------------------------------------------------------------
// <hello> et réponses
// ---------------------------------------------------------------------------------------

/// Le `<hello>` du client : les capacités de base des versions demandées.
fn build_hello(versions: &[VersionBase]) -> String {
    let mut capabilities = NodeXml::element(Some(NS_NETCONF_BASE), "capabilities");
    for version in versions {
        capabilities = capabilities.with_child(
            NodeXml::element(Some(NS_NETCONF_BASE), "capability").with_text(version.urn()),
        );
    }
    NodeXml::element(Some(NS_NETCONF_BASE), "hello")
        .with_child(capabilities)
        .serialize()
}

/// Ce que le client retient du `<hello>` du serveur.
#[derive(Debug, PartialEq, Eq)]
struct HelloServer {
    session_id: u32,
    capabilities: Vec<String>,
}

fn hello_error(reason: &str) -> ClientError {
    ClientError::Hello {
        reason: reason.to_string(),
    }
}

/// Lit le `<hello>` du serveur (RFC 6241 §8.1) : `<session-id>` obligatoire.
fn read_hello(xml: &str) -> Result<HelloServer, ClientError> {
    let hello = NodeXml::parse(xml).map_err(|e| ClientError::Hello {
        reason: e.to_string(),
    })?;
    if hello.name != "hello" || hello.namespace_names.as_deref() != Some(NS_NETCONF_BASE) {
        return Err(hello_error("le premier message n'est pas un <hello>"));
    }
    let capabilities: Vec<String> = hello
        .child(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or_else(|| hello_error("<capabilities> absent"))?
        .named_children(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.text.as_deref().map(|t| t.trim().to_string()))
        .collect();
    let session_id = hello
        .child(Some(NS_NETCONF_BASE), "session-id")
        .and_then(|n| n.text.as_deref())
        .ok_or_else(|| hello_error("<session-id> absent"))?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| hello_error("<session-id> invalide"))?;
    Ok(HelloServer {
        session_id,
        capabilities,
    })
}

/// Version la plus haute annoncée par les deux côtés (RFC 6242 §4.1).
fn choose_version(
    requested_items: &[VersionBase],
    capabilities: &[String],
) -> Result<VersionBase, ClientError> {
    [VersionBase::V1_1, VersionBase::V1_0]
        .into_iter()
        .find(|v| requested_items.contains(v) && capabilities.iter().any(|c| c == v.urn()))
        .ok_or_else(|| hello_error("aucune version de base commune"))
}

fn datastore_name(ds: Datastore) -> &'static str {
    match ds {
        Datastore::Running => "running",
        Datastore::Candidate => "candidate",
    }
}

fn xml_filter(filter: Option<&str>) -> String {
    filter.map_or_else(String::new, |f| {
        format!("<filter type=\"subtree\">{f}</filter>")
    })
}

/// Analyse un `<rpc-reply>`.
fn read_response(raw: &str) -> Result<RpcResponse, ClientError> {
    let root = NodeXml::parse(raw)?;
    if root.name != "rpc-reply" {
        return Err(ClientError::Frame {
            reason: format!("<rpc-reply> attendu, <{}> reçu", root.name),
        });
    }
    let message_id = root
        .attributes
        .iter()
        .find(|a| a.name == "message-id")
        .map(|a| a.value.clone())
        .unwrap_or_default();
    let errors = root
        .named_children(Some(NS_NETCONF_BASE), "rpc-error")
        .into_iter()
        .map(RpcError::from_xml)
        .collect::<Result<Vec<RpcError>, XmlError>>()?;
    let ok = !errors.iter().any(|e| e.severity == Severity::Error);
    let data = root.child(Some(NS_NETCONF_BASE), "data").cloned();
    Ok(RpcResponse {
        message_id,
        ok,
        errors,
        data,
        raw: raw.to_string(),
    })
}

impl SessionNetconf {
    /// Envoie un message (trames ajoutées) et attend le message suivant, dans le délai.
    async fn exchange(&mut self, message: &str, operation: &str) -> Result<String, ClientError> {
        let timeout = self.timeout;
        match tokio::time::timeout(timeout, self.exchange_without_timeout(message)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(ClientError::Timeout {
                operation: operation.to_string(),
                duration: timeout,
            }),
        }
    }

    async fn exchange_without_timeout(&mut self, message: &str) -> Result<String, ClientError> {
        let bytes = encoder(self.version, message);
        self.channel.send(&bytes).await?;
        self.write_log(Direction::Sent, message, bytes);
        let received = self.channel.receive().await?;
        self.write_log(Direction::Received, &received.text, received.bytes);
        Ok(received.text)
    }

    fn write_log(&mut self, direction: Direction, xml: &str, bytes: Vec<u8>) {
        self.log.push(LogMessage {
            session_id: self.id,
            direction,
            instant_ms: ms_since(self.start),
            xml: xml.to_string(),
            bytes,
        });
    }
}

impl fmt::Debug for SessionNetconf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNetconf")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(d: &mut Decoder, bytes: &[u8]) -> Vec<String> {
        d.add(bytes);
        let mut output = Vec::new();
        while let Some(m) = d.next().unwrap() {
            output.push(m.text);
        }
        output
    }

    #[test]
    fn encoder_formats() {
        assert_eq!(encoder(VersionBase::V1_0, "<a/>"), b"<a/>]]>]]>".to_vec());
        assert_eq!(
            encoder(VersionBase::V1_1, "<a/>"),
            b"\n#4\n<a/>\n##\n".to_vec()
        );
        assert_eq!(encoder(VersionBase::V1_1, ""), b"\n##\n".to_vec());
    }

    #[test]
    fn decoder_10_cut_mark() {
        let mut d = Decoder::new();
        assert!(push(&mut d, b"<a/>]]>").is_empty());
        assert_eq!(push(&mut d, b"]]><b/>]]"), vec!["<a/>".to_string()]);
        assert_eq!(push(&mut d, b">]]>"), vec!["<b/>".to_string()]);
    }

    #[test]
    fn decoder_10_bytes_and_two_messages() {
        let mut d = Decoder::new();
        d.add(b"<a/>]]>]]><b/>]]>]]>");
        let a = d.next().unwrap().unwrap();
        assert_eq!(a.text, "<a/>");
        assert_eq!(a.bytes, b"<a/>]]>]]>".to_vec());
        assert_eq!(d.next().unwrap().unwrap().text, "<b/>");
        assert!(d.next().unwrap().is_none());
    }

    #[test]
    fn decoder_11_blocks() {
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        let m = b"\n#2\n<a\n#3\n/>x\n##\n";
        for o in m.iter().take(m.len() - 1) {
            assert!(push(&mut d, &[*o]).is_empty());
        }
        assert_eq!(
            push(&mut d, &m[m.len() - 1..]),
            vec!["<a/>x".to_string()]
        );
    }

    #[test]
    fn decoder_11_invalid() {
        let case: [&[u8]; 7] = [
            b"x",
            b"\n#zz\n",
            b"\n#0\n",
            b"\n#\n",
            b"\n#12345678901\n",
            b"\n#1\nab\n##\n",
            b"\n#4294967296\n",
        ];
        for raw in case {
            let mut d = Decoder::new();
            d.switch_to(VersionBase::V1_1);
            d.add(raw);
            assert!(
                matches!(d.next(), Err(ClientError::Frame { .. })),
                "{raw:?}"
            );
        }
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        d.add(b"\n#2\n\xff\xfe\n##\n");
        assert!(matches!(d.next(), Err(ClientError::Frame { .. })));
        let mut d = Decoder::new();
        d.add(b"\xff]]>]]>");
        assert!(matches!(d.next(), Err(ClientError::Frame { .. })));
    }

    #[test]
    fn decoder_11_incomplete() {
        let mut d = Decoder::new();
        d.switch_to(VersionBase::V1_1);
        let case: [&[u8]; 8] = [
            b"",
            b"\n",
            b"\n#",
            b"\n#1",
            b"\n#1\n",
            b"\n#1\na",
            b"\n#1\na\n##",
            b"\n#",
        ];
        for raw in case {
            d.buffer.clear();
            d.add(raw);
            assert!(d.next().unwrap().is_none(), "{raw:?}");
        }
    }

    #[test]
    fn hello_client_and_server() {
        let h = build_hello(&[VersionBase::V1_0, VersionBase::V1_1]);
        assert!(h.contains(VersionBase::V1_0.urn()) && h.contains(VersionBase::V1_1.urn()));
        assert!(!h.contains("session-id"));
        let s = format!(
            "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities><capability> {} </capability><capability>urn:x</capability></capabilities><session-id>7</session-id></hello>",
            VersionBase::V1_1.urn()
        );
        let lu = read_hello(&s).unwrap();
        assert_eq!(lu.session_id, 7);
        assert_eq!(lu.capabilities.len(), 2);
        assert_eq!(lu.capabilities[0], VersionBase::V1_1.urn());
    }

    #[test]
    fn hello_invalid() {
        let case = [
            "<hello".to_string(),
            "<autre/>".to_string(),
            "<hello xmlns=\"urn:x\"/>".to_string(),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"/>"),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/></hello>"),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>0</session-id></hello>"
            ),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>x</session-id></hello>"
            ),
        ];
        for c in case {
            assert!(
                matches!(read_hello(&c), Err(ClientError::Hello { .. })),
                "{c}"
            );
        }
    }

    #[test]
    fn version_choice() {
        let two = vec![
            VersionBase::V1_0.urn().to_string(),
            VersionBase::V1_1.urn().to_string(),
        ];
        let everything = [VersionBase::V1_0, VersionBase::V1_1];
        assert_eq!(choose_version(&everything, &two).unwrap(), VersionBase::V1_1);
        assert_eq!(
            choose_version(&[VersionBase::V1_0], &two).unwrap(),
            VersionBase::V1_0
        );
        assert_eq!(
            choose_version(&everything, &two[..1]).unwrap(),
            VersionBase::V1_0
        );
        assert!(choose_version(&[], &two).is_err());
        assert!(choose_version(&everything, &[]).is_err());
        assert!(choose_version(&[VersionBase::V1_1], &two[..1]).is_err());
    }

    #[test]
    fn reading_responses() {
        let ok = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"3\"><data><a/></data></rpc-reply>"
        );
        let r = read_response(&ok).unwrap();
        assert!(r.ok);
        assert_eq!(r.message_id, "3");
        assert_eq!(r.data.unwrap().name, "data");
        assert_eq!(r.raw, ok);
        let err = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>"
        );
        let r = read_response(&err).unwrap();
        assert!(!r.ok);
        assert_eq!(r.message_id, "");
        assert_eq!(r.errors.len(), 1);
        assert!(r.data.is_none());
        assert!(matches!(
            read_response("<hello/>"),
            Err(ClientError::Frame { .. })
        ));
        assert!(matches!(
            read_response("<rpc-reply"),
            Err(ClientError::Xml(_))
        ));
        let bad_value = format!("<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error/></rpc-reply>");
        assert!(matches!(read_response(&bad_value), Err(ClientError::Xml(_))));
    }

    #[test]
    fn filters_and_datastores() {
        assert_eq!(datastore_name(Datastore::Running), "running");
        assert_eq!(datastore_name(Datastore::Candidate), "candidate");
        assert_eq!(xml_filter(None), "");
        assert_eq!(
            xml_filter(Some("<a/>")),
            "<filter type=\"subtree\"><a/></filter>"
        );
    }

    fn params(key: HostKeyPolicy) -> ConnectionParameters {
        ConnectionParameters {
            host: "h".into(),
            port: 22,
            user: "u".into(),
            secret: Secret::Password("m".into()),
            host_key: key,
            timeout: Duration::from_secs(1),
            versions: vec![],
        }
    }

    #[test]
    fn fingerprints() {
        let e = HostKeyPolicy::Fingerprint("SHA256:abc=".into());
        assert!(fingerprint_accepted(&e, "SHA256:abc"));
        assert!(!fingerprint_accepted(&e, "SHA256:abd"));
        assert!(fingerprint_accepted(&HostKeyPolicy::AcceptEverything, "x"));
        let err = russh::Error::Disconnect;
        let p = params(e);
        assert!(matches!(
            connection_error(&p, Some("SHA256:zzz"), &err),
            ClientError::HostKeyRefused { .. }
        ));
        assert!(matches!(
            connection_error(&p, Some("SHA256:abc"), &err),
            ClientError::Connection { .. }
        ));
        assert!(matches!(
            connection_error(&p, None, &err),
            ClientError::Connection { .. }
        ));
        let p = params(HostKeyPolicy::AcceptEverything);
        assert!(matches!(
            connection_error(&p, Some("x"), &err),
            ClientError::Connection { host, port: 22, .. } if host == "h"
        ));
    }

    #[test]
    fn secret_and_defaults() {
        assert_eq!(
            format!("{:?}", Secret::Password("zz".into())),
            "MotDePasse(\"***\")"
        );
        assert_eq!(
            format!("{:?}", Secret::PrivateKey("zz".into())),
            "ClePrivee(\"***\")"
        );
        let o = OptionsEdition::default();
        assert_eq!(o.default_operation, OperationDefault::Merge);
        assert_eq!(o.option_error, ErrorOption::StopOnError);
        assert!(ms_since(Instant::now()) < 1000);
    }
}
